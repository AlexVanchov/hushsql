package policy

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// What weakens the login or the backend connection has to be asked for.
func TestThirdStrictSwitches(t *testing.T) {
	dir := t.TempDir()
	key := writeFile(t, dir, "master.key", "x", 0o600)
	pub := writeFile(t, dir, "auth.pub", "x", 0o600)
	good := strictPolicy(key, pub)
	load := func(doc string) error {
		_, err := LoadStrict(writeFile(t, dir, "p.yaml", doc, 0o600))
		return err
	}
	for _, c := range []struct{ name, add, sw, want string }{
		{"lockout off", "auth: {max_failures: -1}\n", "allow_no_lockout", "insecure.allow_no_lockout"},
		{"unverified backend", "", "allow_unverified_backend", "insecure.allow_unverified_backend"},
	} {
		doc := good + c.add
		if c.name == "unverified backend" {
			doc = strings.Replace(doc, `/"}`, `/", tls: {mode: required}}`, 1)
		}
		if err := load(doc); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err := load(strings.Replace(doc, "insecure: {", "insecure: {"+c.sw+": true, ", 1)); err != nil {
			t.Errorf("%s with its switch: %v", c.name, err)
		}
	}
	// Parse alone, as tests use it, asks for neither.
	if _, err := Parse([]byte(good + "auth: {max_failures: -1}\n")); err != nil {
		t.Error(err)
	}
}

func TestThirdValidateChecksRevokedFile(t *testing.T) {
	dir := t.TempDir()
	key := writeFile(t, dir, "master.key", "x", 0o600)
	pub := writeFile(t, dir, "auth.pub", "x", 0o600)
	list := writeFile(t, dir, "revoked.txt", "#end 0\n", 0o600)
	doc := strings.Replace(strictPolicy(key, pub), "public_key: "+pub, "public_key: "+pub+", revoked_file: "+list, 1)
	load := func() error {
		done := make(chan error, 1)
		go func() {
			_, err := LoadStrict(writeFile(t, dir, "p.yaml", doc, 0o600))
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(3 * time.Second):
			t.Fatal("loading blocks")
			return nil
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o640, 0o644} {
		if err := os.Chmod(list, mode); err != nil {
			t.Fatal(err)
		}
		if err := load(); err != nil {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o666, 0o660, 0o602} {
		if err := os.Chmod(list, mode); err != nil {
			t.Fatal(err)
		}
		if err := load(); err == nil || !strings.Contains(err.Error(), "revoked_file") || !strings.Contains(err.Error(), "writable by group or others") {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	if err := load(); err == nil || !strings.Contains(err.Error(), "revoked_file") {
		t.Errorf("missing list: %v", err)
	}
	if err := syscall.Mkfifo(list, 0o600); err != nil {
		t.Skip("no FIFO here:", err)
	}
	if err := load(); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("FIFO: %v", err)
	}
	_ = filepath.Base(list)
}

// The budget counters join role and user with a NUL.
func TestThirdNamesHoldNoControlCharacters(t *testing.T) {
	base := `
backend: {dsn: "root:x@tcp(127.0.0.1:3306)/"}
users:
  USER: {password: p, role: ROLE}
roles:
  ROLE: {plaintext_budget: 1, budget_scope: user}
`
	for _, bad := range []string{`"a\0b"`, `"a\0uapp"`, `"a\nb"`, `"a\x7fb"`} {
		for _, what := range []string{"USER", "ROLE"} {
			doc := strings.ReplaceAll(base, what, bad)
			doc = strings.ReplaceAll(strings.ReplaceAll(doc, "USER", "app"), "ROLE", "app")
			if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "control character") {
				t.Errorf("%s named %s: %v", what, bad, err)
			}
		}
	}
	doc := strings.ReplaceAll(strings.ReplaceAll(base, "USER", `"app user"`), "ROLE", "app-role_1")
	if _, err := Parse([]byte(doc)); err != nil {
		t.Error(err)
	}
}

func TestThirdUnauthenticatedDefault(t *testing.T) {
	for _, c := range []struct{ conns, set, want int }{
		{0, 0, 100}, {200, 0, 100}, {9, 0, 4}, {1, 0, 1}, {-1, 0, 100}, {50, 7, 7}, {50, -1, -1},
	} {
		l := Limits{MaxConnections: c.conns, MaxUnauthenticated: c.set}.WithDefaults()
		if l.MaxUnauthenticated != c.want {
			t.Errorf("max_connections %d, max_unauthenticated %d: got %d, want %d", c.conns, c.set, l.MaxUnauthenticated, c.want)
		}
	}
}
