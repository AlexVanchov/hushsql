package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/AlexVanchov/hushsql/internal/authn"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/metrics"
	"github.com/AlexVanchov/hushsql/internal/policy"
)

const prodUsage = "hushsql passwd"

// setupLog installs the process logger; the stdlib log package writes
// through it too.
func setupLog(l policy.Log) {
	var level slog.Level
	_ = level.UnmarshalText([]byte(l.Level))
	opt := &slog.HandlerOptions{Level: level}
	var h slog.Handler = slog.NewTextHandler(os.Stderr, opt)
	if l.Format == policy.LogJSON {
		h = slog.NewJSONHandler(os.Stderr, opt)
	}
	slog.SetDefault(slog.New(h))
	log.SetFlags(0)
	log.SetOutput(stdLog{})
}

// stdLog carries lines of the standard logger; its warnings keep their level.
type stdLog struct{}

func (stdLog) Write(b []byte) (int, error) {
	msg := strings.TrimPrefix(strings.TrimSpace(string(b)), "hushsql: ")
	level := slog.LevelInfo
	if strings.HasPrefix(msg, "WARNING: ") {
		msg, level = strings.TrimPrefix(msg, "WARNING: "), slog.LevelWarn
	}
	slog.Log(context.Background(), level, msg)
	return len(b), nil
}

// backendTransport applies the policy's backend TLS and timeouts to cfg.
func backendTransport(pol *policy.Policy, cfg *backend.Config) error {
	lim := pol.Limits.WithDefaults()
	cfg.ConnectTimeout = time.Duration(lim.BackendConnectTimeout)
	cfg.WriteTimeout = time.Duration(lim.BackendWriteTimeout)
	if lim.MaxConnections > 0 {
		cfg.MaxConns = lim.MaxConnections
	}
	t := pol.Backend.TLS
	if t.Mode == policy.BackendTLSDisabled || t.Mode == "" {
		return nil
	}
	tc, err := backend.TLSConfig(t.Mode, t.CA, t.ServerName, cfg.Addr)
	if err != nil {
		return err
	}
	cfg.TLS = tc
	return nil
}

// passwdCmd reads a password from standard input and prints its verifier
// for a user's password_hash. The password is never an argument.
func passwdCmd(args []string) {
	if len(args) != 0 {
		usage()
	}
	fail := func(msg string) {
		fmt.Fprintln(os.Stderr, "hushsql passwd: "+msg)
		os.Exit(1)
	}
	in := bufio.NewReader(os.Stdin)
	read := func(prompt string) string {
		tty := isTerminal(os.Stdin)
		if tty {
			fmt.Fprint(os.Stderr, prompt)
			restore := noEcho(os.Stdin)
			defer func() {
				restore()
				fmt.Fprintln(os.Stderr)
			}()
		}
		line, err := in.ReadString('\n')
		if err != nil && (err != io.EOF || line == "") {
			fail("no password on standard input")
		}
		return strings.TrimRight(line, "\r\n")
	}
	pw := read("Password: ")
	if isTerminal(os.Stdin) && read("Again: ") != pw {
		fail("the passwords differ")
	}
	if len(pw) < policy.MinPasswordLength {
		fail(fmt.Sprintf("the password is shorter than %d characters", policy.MinPasswordLength))
	}
	h, err := authn.Hash([]byte(pw))
	if err != nil {
		fail("hashing failed")
	}
	fmt.Println(h)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// readiness answers /readyz: backend reachable and audit log writable.
// The result is kept for a moment so that scrapes do not become logins.
type readiness struct {
	cfg   backend.Config
	audit string

	mu   sync.Mutex
	at   time.Time
	last error
}

func (r *readiness) check() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.at) < 2*time.Second {
		return r.last
	}
	r.at = time.Now()
	r.last = nil
	if err := backend.Probe(r.cfg, 0); err != nil {
		slog.Warn("readiness: backend check failed", "error", err.Error())
		r.last = errors.New("backend")
	} else if r.audit != "" {
		f, err := os.OpenFile(r.audit, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			slog.Warn("readiness: audit log not writable", "error", err.Error())
			r.last = errors.New("audit")
		} else {
			_ = f.Close()
		}
	}
	return r.last
}

// serveMetrics starts the optional HTTP listener.
func serveMetrics(addr string, ready metrics.Ready) (stop func(), err error) {
	if addr == "" {
		return func() {}, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("metrics: %w", err)
	}
	srv := metrics.NewServer(ready)
	go func() { _ = srv.Serve(ln) }()
	slog.Info("metrics listening", "addr", ln.Addr().String())
	return func() { _ = srv.Close() }, nil
}
