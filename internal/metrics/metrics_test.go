package metrics

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWriteFormat(t *testing.T) {
	Statements.Inc("HSH008")
	Statements.Inc("ok")
	Reveals.Add(3)
	var b strings.Builder
	Write(&b)
	out := b.String()
	for _, want := range []string{
		"# TYPE hushsql_statements_total counter\n",
		`hushsql_statements_total{outcome="HSH008"} `,
		`hushsql_statements_total{outcome="ok"} `,
		"hushsql_reveals_total ",
		"# HELP hushsql_auth_failures_total ",
		"hushsql_auth_failures_total 0\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "hushsql_") {
			t.Errorf("bad line %q", line)
		}
	}
}

func TestHandler(t *testing.T) {
	var notReady error
	srv := httptest.NewServer(Handler(func() error { return notReady }))
	defer srv.Close()
	get := func(path string) (int, string) {
		r, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}
	if c, b := get("/healthz"); c != 200 || b != "ok\n" {
		t.Fatalf("healthz: %d %q", c, b)
	}
	if c, _ := get("/readyz"); c != 200 {
		t.Fatalf("readyz: %d", c)
	}
	notReady = errors.New("backend")
	if c, b := get("/readyz"); c != 503 || !strings.Contains(b, "backend") {
		t.Fatalf("readyz when not ready: %d %q", c, b)
	}
	if c, b := get("/metrics"); c != 200 || !strings.Contains(b, "hushsql_connections_total") {
		t.Fatalf("metrics: %d", c)
	}
	if c, _ := get("/debug/pprof/"); c != 404 {
		t.Fatalf("unexpected path served: %d", c)
	}
}
