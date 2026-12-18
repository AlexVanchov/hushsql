package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlexVanchov/hushsql/internal/authn"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/policy"
)

func runStdin(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "HUSHSQL_TEST_MAIN=1")
	cmd.Stdin = strings.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return o.String(), e.String(), code
}

func TestPasswd(t *testing.T) {
	const pw = "a-long-test-password"
	for _, in := range []string{pw + "\n", pw, pw + "\r\n"} {
		out, errOut, code := runStdin(t, in, "passwd")
		if code != 0 {
			t.Fatalf("passwd: %s", errOut)
		}
		if strings.Contains(out+errOut, pw) {
			t.Fatal("passwd printed the password")
		}
		hash := strings.TrimSpace(out)
		if !authn.IsHash(hash) || strings.Count(out, "\n") != 1 {
			t.Fatalf("passwd output: %q", out)
		}
		v, err := authn.Parse(hash)
		if err != nil {
			t.Fatal(err)
		}
		if !v.Verify([]byte(pw)) || v.Verify([]byte(pw+"x")) {
			t.Fatal("the printed verifier does not match the password")
		}
	}
	for name, c := range map[string]struct {
		in   string
		args []string
		want string
	}{
		"short":    {"short\n", []string{"passwd"}, "shorter than 12 characters"},
		"empty":    {"", []string{"passwd"}, "no password on standard input"},
		"argument": {"", []string{"passwd", pw}, "usage"},
	} {
		out, errOut, code := runStdin(t, c.in, c.args...)
		if code == 0 || !strings.Contains(strings.ToLower(errOut), c.want) || out != "" {
			t.Errorf("%s: code %d, stdout %q, stderr %q", name, code, out, errOut)
		}
		if strings.Contains(errOut, pw) || strings.Contains(errOut, "short\n") {
			t.Errorf("%s: the message repeats the input", name)
		}
	}
}

func TestBackendTransport(t *testing.T) {
	dir := t.TempDir()
	parse := func(tls string) *policy.Policy {
		t.Helper()
		p, err := policy.Parse([]byte(`backend: {dsn: "u:backend-pw@tcp(db.internal:3306)/"` + tls + `}` + "\nlimits: {backend_connect_timeout: 3s, backend_write_timeout: 4s, max_connections: 9}\n"))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg := backend.Config{Addr: "db.internal:3306"}
	if err := backendTransport(parse(""), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.TLS != nil || cfg.ConnectTimeout != 3*time.Second || cfg.WriteTimeout != 4*time.Second || cfg.MaxConns != 9 {
		t.Fatalf("no tls section: %+v", cfg)
	}

	cfg = backend.Config{Addr: "db.internal:3306"}
	if err := backendTransport(parse(", tls: {mode: required}"), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.TLS == nil || !cfg.TLS.InsecureSkipVerify {
		t.Fatalf("required: %+v", cfg.TLS)
	}

	// verify needs a readable CA: without it there is no configuration at all.
	missing := filepath.Join(dir, "none.pem")
	cfg = backend.Config{Addr: "db.internal:3306"}
	if err := backendTransport(parse(", tls: {ca: "+missing+"}"), &cfg); err == nil || cfg.TLS != nil {
		t.Fatalf("missing ca: %v %+v", err, cfg.TLS)
	}
}

func TestReadiness(t *testing.T) {
	bcfg := backend.Config{Addr: "127.0.0.1:1", User: "u", ConnectTimeout: time.Second}
	down := &readiness{probe: func() error { return backend.Probe(bcfg, 0) }}
	if err := down.check(); err == nil || err.Error() != "backend" {
		t.Fatalf("backend down: %v", err)
	}
	// The answer is kept for a moment: a scrape loop does not become a login loop.
	first := down.at
	_ = down.check()
	if down.at != first {
		t.Fatal("second check within the interval ran again")
	}

	// Backend up: the audit log decides, by its last append and without writing.
	failed := false
	up := &readiness{probe: func() error { return nil }, auditFailed: func() bool { return failed }}
	if err := up.check(); err != nil {
		t.Fatalf("ready: %v", err)
	}
	failed = true
	up.at = time.Time{}
	if err := up.check(); err == nil || err.Error() != "audit" {
		t.Fatalf("after a failed audit append: %v", err)
	}
	failed = false
	up.at = time.Time{}
	if err := up.check(); err != nil {
		t.Fatalf("after the next good append: %v", err)
	}

	stop, err := serveMetrics("127.0.0.1:0", down.check)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if _, err := serveMetrics("not an address", down.check); err == nil {
		t.Fatal("bad metrics address accepted")
	}
}

func TestMetricsEndpoint(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	ready := error(nil)
	stop, err := serveMetrics(addr, func() error { return ready })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	get := func(path string) (int, string) {
		t.Helper()
		resp, err := http.Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/metrics"); code != 200 || !strings.Contains(body, "hushsql_connections_total") {
		t.Fatalf("/metrics: %d", code)
	}
	if code, _ := get("/healthz"); code != 200 {
		t.Fatalf("/healthz: %d", code)
	}
	if code, _ := get("/readyz"); code != 200 {
		t.Fatalf("/readyz: %d", code)
	}
	ready = io.ErrUnexpectedEOF
	if code, body := get("/readyz"); code != 503 || !strings.HasPrefix(body, "not ready") {
		t.Fatalf("/readyz when not ready: %d %q", code, body)
	}
	if code, _ := get("/debug/pprof/"); code != 404 {
		t.Fatalf("/debug/pprof/: %d", code)
	}
}

func TestSetupLog(t *testing.T) {
	old, oldLog := os.Stderr, slog.Default()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	setupLog(policy.Log{Format: policy.LogJSON, Level: "warn"})
	os.Stderr = old
	defer func() {
		slog.SetDefault(oldLog)
		log.SetOutput(old)
	}()

	slog.Info("not shown")
	slog.Warn("shown", "user", "app")
	// The standard logger goes through the same handler, warnings as warnings.
	log.Printf("hushsql: legacy line")
	log.Printf("hushsql: WARNING: legacy warning")
	if slog.Default().Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("level warn lets info through")
	}
	w.Close()
	out, _ := io.ReadAll(r)
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], `{"time":"`) || !strings.Contains(lines[0], `"msg":"shown","user":"app"`) ||
		!strings.Contains(lines[1], `"level":"WARN","msg":"legacy warning"`) {
		t.Fatalf("log output: %q", out)
	}
}
