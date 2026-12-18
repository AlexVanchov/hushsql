package backend

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/AlexVanchov/hushsql/internal/fsafe"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
)

const defaultConnectTimeout = 10 * time.Second

// Reasons a guard ended a backend connection.
const (
	LimitNone = iota
	LimitTimeout
	LimitBytes
)

// guard is the backend socket with a deadline and a byte budget for the
// statement in progress: a dead or flooding backend cannot hold a session.
type guard struct {
	net.Conn
	writeTimeout time.Duration

	mu       sync.Mutex
	deadline time.Time
	budget   atomic.Int64 // bytes the statement may still read; negative: no limit
	limited  atomic.Bool
	tripped  atomic.Int32
}

// arm sets the deadline (zero: none) and read budget (negative: none) of
// the next statement.
func (g *guard) arm(deadline time.Time, maxBytes int64) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.deadline = deadline
	g.mu.Unlock()
	g.limited.Store(maxBytes >= 0)
	g.budget.Store(maxBytes)
	_ = g.Conn.SetDeadline(deadline)
}

func (g *guard) Read(b []byte) (int, error) {
	n, err := g.Conn.Read(b)
	if g.limited.Load() && g.budget.Add(-int64(n)) < 0 {
		g.tripped.CompareAndSwap(LimitNone, LimitBytes)
		// The rest of the result is never read: the connection is done.
		_ = g.Conn.Close()
		return 0, errors.New("backend: result exceeds the byte limit")
	}
	g.note(err)
	return n, err
}

func (g *guard) Write(b []byte) (int, error) {
	if g.writeTimeout > 0 {
		d := time.Now().Add(g.writeTimeout)
		g.mu.Lock()
		if !g.deadline.IsZero() && g.deadline.Before(d) {
			d = g.deadline
		}
		g.mu.Unlock()
		_ = g.Conn.SetWriteDeadline(d)
	}
	n, err := g.Conn.Write(b)
	g.note(err)
	return n, err
}

func (g *guard) note(err error) {
	var ne net.Error
	if err != nil && errors.As(err, &ne) && ne.Timeout() {
		g.tripped.CompareAndSwap(LimitNone, LimitTimeout)
	}
}

// The client library sets its own deadlines only with its timeouts, which
// are not used; these keep the statement deadline in force if it ever does.
func (g *guard) SetDeadline(t time.Time) error      { return g.Conn.SetDeadline(g.clamp(t)) }
func (g *guard) SetReadDeadline(t time.Time) error  { return g.Conn.SetReadDeadline(g.clamp(t)) }
func (g *guard) SetWriteDeadline(t time.Time) error { return g.Conn.SetWriteDeadline(g.clamp(t)) }

func (g *guard) clamp(t time.Time) time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.deadline.IsZero() && (t.IsZero() || t.After(g.deadline)) {
		return g.deadline
	}
	return t
}

// connect dials, wraps the socket in a guard and logs in, over TLS when
// the configuration has one: the library then fails instead of falling back.
func (cfg Config) connect(db string, caps uint32) (*client.Conn, *guard, error) {
	timeout := cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = defaultConnectTimeout
	}
	var g *guard
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: timeout}
		nc, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		g = &guard{Conn: nc, writeTimeout: cfg.WriteTimeout}
		g.budget.Store(-1)
		// Covers the TLS and MySQL handshakes; arm() replaces it.
		g.arm(time.Now().Add(timeout), -1)
		return g, nil
	}
	opts := []client.Option{}
	if cfg.TLS != nil {
		opts = append(opts, func(c *client.Conn) error {
			c.SetTLSConfig(cfg.TLS.Clone())
			return nil
		})
	}
	for bit := uint32(1); bit != 0 && caps != 0; bit <<= 1 {
		if caps&bit == 0 {
			continue
		}
		b := bit
		opts = append(opts, func(c *client.Conn) error { return c.SetCapability(b) })
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := client.ConnectWithDialer(ctx, "tcp", cfg.Addr, cfg.User, cfg.Password, db, dial, opts...)
	if err != nil {
		return nil, nil, err
	}
	return c, g, nil
}

// tlsFailure recognises a connect error that is about TLS itself.
func tlsFailure(err error) error {
	var ce *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	var ci x509.CertificateInvalidError
	switch {
	case errors.As(err, &ce), errors.As(err, &ua), errors.As(err, &he), errors.As(err, &ci):
		return errors.New("backend: TLS: the server certificate did not verify")
	case strings.Contains(err.Error(), "does not support TLS"):
		return errors.New("backend: TLS: the server does not offer TLS")
	case strings.Contains(err.Error(), "tls: "):
		return errors.New("backend: TLS handshake failed")
	}
	return nil
}

// TLSConfig builds the backend client configuration. mode is "required"
// (encrypt, do not verify) or "verify" (verify chain and name against ca).
func TLSConfig(mode, caPath, serverName, addr string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	switch mode {
	case "required":
		cfg.InsecureSkipVerify = true
		return cfg, nil
	case "verify":
	default:
		return nil, fmt.Errorf("backend: tls mode %q", mode)
	}
	pem, err := fsafe.ReadPrivate(caPath)
	if err != nil {
		return nil, fmt.Errorf("backend: tls ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("backend: tls ca holds no certificate")
	}
	cfg.RootCAs = pool
	if serverName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		serverName = host
	}
	cfg.ServerName = serverName
	return cfg, nil
}

// Arm bounds the statement about to run: a deadline for all its backend
// round trips and a cap on the bytes read back (negative: none).
func (c *Conn) Arm(deadline time.Time, maxBytes int64) { c.guard.arm(deadline, maxBytes) }

// Limit reports whether a guard limit ended this connection, and which.
func (c *Conn) Limit() int {
	if c.guard == nil {
		return LimitNone
	}
	return int(c.guard.tripped.Load())
}

// Abort closes the socket under a statement that another goroutine is
// running; the client library's own Close is not safe for that.
func (c *Conn) Abort() {
	if c.guard != nil {
		_ = c.guard.Conn.Close()
	}
}

// Encrypted reports whether the connection runs over TLS.
func (c *Conn) Encrypted() bool {
	_, ok := c.Conn.Conn.Conn.(*tls.Conn)
	return ok
}

var killing atomic.Int32

// Kill asks MySQL to end the session of an abandoned connection and waits
// briefly for the answer. The caller closes the socket afterwards: MySQL
// lets a statement finish, and commit, once it only sees the client gone.
// Best effort; it reports whether MySQL confirmed the kill.
func (p *Pool) Kill(id uint32) bool {
	// A few at a time: a flood of timeouts must not become a flood of logins.
	if killing.Add(1) > 8 {
		killing.Add(-1)
		return false
	}
	done := make(chan bool, 1)
	go func() {
		defer killing.Add(-1)
		cfg := p.cfg
		if cfg.ConnectTimeout <= 0 || cfg.ConnectTimeout > killWait {
			cfg.ConnectTimeout = killWait
		}
		c, g, err := cfg.connect("", 0)
		if err != nil {
			done <- false
			return
		}
		defer c.Close()
		g.arm(time.Now().Add(killWait), 1<<16)
		_, err = c.Execute("KILL " + strconv.FormatUint(uint64(id), 10))
		done <- err == nil
	}()
	select {
	case ok := <-done:
		return ok
	case <-time.After(killWait):
		return false
	}
}

const killWait = 3 * time.Second

// IsTimeout reports a MySQL max_execution_time interruption.
func IsTimeout(err error) bool {
	var me *mysql.MyError
	return errors.As(err, &me) && (me.Code == 3024 || me.Code == 1317)
}

// Probe connects as the backend account and closes again. An unreachable
// backend is retried until wait has passed; a TLS failure is final.
func Probe(cfg Config, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	if cfg.ConnectTimeout <= 0 || cfg.ConnectTimeout > 5*time.Second {
		cfg.ConnectTimeout = 5 * time.Second
	}
	for {
		c, _, err := cfg.connect("", 0)
		if err == nil {
			_, encrypted := c.Conn.Conn.(*tls.Conn)
			_ = c.Close()
			if cfg.TLS != nil && !encrypted {
				return errors.New("backend: TLS: the connection is not encrypted")
			}
			return nil
		}
		var me *mysql.MyError
		if errors.As(err, &me) {
			return fmt.Errorf("backend: login failed (error %d)", me.Code)
		}
		if terr := tlsFailure(err); terr != nil {
			return terr
		}
		if !time.Now().Before(deadline) {
			return errors.New("backend: not reachable")
		}
		time.Sleep(time.Second)
	}
}
