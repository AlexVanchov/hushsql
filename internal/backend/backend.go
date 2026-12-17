package backend

import (
	"crypto/tls"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
)

const defaultMaxConns = 200

var ErrPoolExhausted = errors.New("backend: connection limit reached")

type Config struct {
	Addr     string
	User     string
	Password string
	MaxConns int
	// TLS is the client configuration for the backend connection; nil
	// means plaintext. See guard.go for the timeouts.
	TLS            *tls.Config
	ConnectTimeout time.Duration
	WriteTimeout   time.Duration
}

func ParseDSN(dsn string) (Config, error) {
	cfg := Config{MaxConns: defaultMaxConns}
	at := strings.LastIndex(dsn, "@")
	if at < 0 {
		return cfg, errors.New("backend: dsn missing '@'")
	}
	cred, rest := dsn[:at], dsn[at+1:]
	user, pass, _ := strings.Cut(cred, ":")
	cfg.User = user
	cfg.Password = pass
	if !strings.HasPrefix(rest, "tcp(") {
		return cfg, errors.New("backend: dsn must use tcp(host:port)")
	}
	end := strings.Index(rest, ")")
	if end < 0 {
		return cfg, errors.New("backend: dsn missing ')'")
	}
	cfg.Addr = rest[4:end]
	if cfg.Addr == "" || cfg.User == "" {
		return cfg, errors.New("backend: dsn needs user and address")
	}
	if !strings.Contains(cfg.Addr, ":") {
		cfg.Addr += ":3306"
	}
	return cfg, nil
}

type Pool struct {
	cfg  Config
	mu   sync.Mutex
	used int
}

func NewPool(cfg Config) *Pool {
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMaxConns
	}
	return &Pool{cfg: cfg}
}

type Conn struct {
	*client.Conn
	pool  *Pool
	guard *guard
	once  sync.Once
}

func (p *Pool) Acquire(db string) (*Conn, error) {
	return p.AcquireWith(db, 0)
}

// AcquireWith opens a connection that also sets the given optional client
// capability flags (for example CLIENT_FOUND_ROWS).
func (p *Pool) AcquireWith(db string, caps uint32) (*Conn, error) {
	p.mu.Lock()
	if p.used >= p.cfg.MaxConns {
		p.mu.Unlock()
		return nil, ErrPoolExhausted
	}
	p.used++
	p.mu.Unlock()

	c, g, err := p.cfg.connect(db, caps)
	if err != nil {
		p.free()
		return nil, err
	}
	if err := c.SetCharset("utf8mb4"); err != nil {
		_ = c.Close()
		p.free()
		return nil, err
	}
	g.arm(time.Time{}, -1)
	return &Conn{Conn: c, pool: p, guard: g}, nil
}

func (p *Pool) free() {
	p.mu.Lock()
	p.used--
	p.mu.Unlock()
}

func (c *Conn) Release() {
	c.once.Do(func() {
		_ = c.Conn.Close()
		c.pool.free()
	})
}
