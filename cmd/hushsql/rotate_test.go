package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/server"

	"github.com/AlexVanchov/hushsql/internal/audit"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/rotate"
)

func genKey(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := crypt.GenerateKeyFile(p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKeyProviderFromPolicy(t *testing.T) {
	dir := t.TempDir()
	k1, k2 := genKey(t, dir, "1.key"), genKey(t, dir, "2.key")

	old, err := newKeyProvider(policy.Keys{Path: k1})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := crypt.NewEngine(old).Encrypt("t", "c", "1", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}

	// The key of the path form is key id 1 of a ring.
	ring := policy.Keys{Ring: policy.KeyRing{1: k1, 2: k2}, Current: 2}
	kp, err := newKeyProvider(ring)
	if err != nil {
		t.Fatal(err)
	}
	e := crypt.NewEngine(kp)
	if pt, err := e.Decrypt("t", "c", "1", stored); err != nil || string(pt) != "v" {
		t.Fatalf("value written before the ring: %v", err)
	}
	if id, _ := e.CurrentKeyID(); id != 2 {
		t.Fatalf("current key id %d", id)
	}
	if keys, err := masterKeys(ring); err != nil || len(keys) != 2 || bytes.Equal(keys[0], keys[1]) {
		t.Fatalf("master keys: %d, %v", len(keys), err)
	}

	data, _ := os.ReadFile(k1)
	same := filepath.Join(dir, "same.key")
	os.WriteFile(same, data, 0o600)
	if _, err := newKeyProvider(policy.Keys{Ring: policy.KeyRing{1: k1, 2: same}, Current: 1}); err == nil {
		t.Fatal("two ids with the same key accepted")
	}

	// The audit key may not be any key of the ring.
	pol := &policy.Policy{Keys: ring, Audit: policy.Audit{Path: filepath.Join(dir, "a.jsonl"), Key: same}}
	if l, err := openAudit(pol); err == nil || !strings.Contains(err.Error(), "must differ") {
		if l != nil {
			l.Close()
		}
		t.Fatalf("audit key equal to an old master key: %v", err)
	}
}

// Configuration errors are reported before any backend connection.
func TestRotateConfigErrors(t *testing.T) {
	dir := t.TempDir()
	k1 := genKey(t, dir, "1.key")
	open := genKey(t, dir, "open.key")
	os.Chmod(open, 0o644)
	n := 0
	doc := func(keys, tables string) string {
		n++
		p := filepath.Join(dir, "p"+string(rune('0'+n))+".yaml")
		os.WriteFile(p, []byte("backend: {dsn: \"u:backend-secret-1@tcp(127.0.0.1:1)/\"}\ninsecure: {allow_plaintext_clients: true, allow_plaintext_backend: true}\nkeys: "+keys+"\n"+tables), 0o600)
		return p
	}
	tables := "tables:\n  customers: {subject: id, sensitive: {email: {}}}\n"
	for name, c := range map[string]struct{ path, want string }{
		"no protected table": {doc("{path: "+k1+"}", ""), "protects no table"},
		"open ring file":     {doc("{ring: {1: "+k1+", 2: "+open+"}, current: 1}", tables), "keys.ring[2]"},
		"current not in":     {doc("{ring: {1: "+k1+"}, current: 2}", tables), "not in keys.ring"},
	} {
		var out bytes.Buffer
		code, err := runRotate(&out, c.path, rotate.Filter{}, rotate.Options{}, true, "")
		if code != 1 || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: code %d, err %v", name, code, err)
		}
	}
}

// The tool's audit entries go to a chain of their own, one writer at a time.
func TestRotateAuditLog(t *testing.T) {
	dir := t.TempDir()
	pol := &policy.Policy{
		Keys:  policy.Keys{Path: genKey(t, dir, "master.key")},
		Audit: policy.Audit{Path: filepath.Join(dir, "audit.jsonl"), Key: genKey(t, dir, "audit.key")},
	}
	rec, err := openRotateAudit(pol)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []string{"rotate:start", "rotate:complete rotated=2 superseded=0 failed=0 remaining=0"} {
		if err := rec.append([]string{"db.customers"}, o); err != nil {
			t.Fatal(err)
		}
	}
	rec.close()

	key, err := loadKeyFile(pol.Audit.Key)
	if err != nil {
		t.Fatal(err)
	}
	path := pol.Audit.Path + rotateAuditSuffix
	rep, err := audit.VerifyFiles([]string{path}, audit.VerifyOptions{Key: key})
	if err != nil || rep.Entries != 2 {
		t.Fatalf("verify: %v, %+v", err, rep)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"role":"rotate"`) || !strings.Contains(string(data), `"outcome":"rotate:complete rotated=2`) {
		t.Fatal("entries do not carry role and outcome")
	}
	// The server's own log was not created or touched.
	if _, err := os.Stat(pol.Audit.Path); !os.IsNotExist(err) {
		t.Fatalf("the server's audit log exists: %v", err)
	}
	// The lock ends with the run; the chain continues.
	rec, err = openRotateAudit(pol)
	if err != nil {
		t.Fatalf("second run after the first: %v", err)
	}
	if err := rec.append(nil, "rotate:start"); err != nil {
		t.Fatal(err)
	}
	rec.close()
	if rep, err := audit.VerifyFiles([]string{path}, audit.VerifyOptions{Key: key}); err != nil || rep.Entries != 3 {
		t.Fatalf("verify after the second run: %v", err)
	}
	// Same key rule as the server: not a master key.
	pol.Audit.Key = pol.Keys.Path + ".copy"
	master, _ := os.ReadFile(pol.Keys.Path)
	os.WriteFile(pol.Audit.Key, master, 0o600)
	if _, err := openRotateAudit(pol); err == nil {
		t.Fatal("the master key was accepted as audit key")
	}
}

// A writing run takes its lock before it connects, with or without an audit log.
func TestRotateLock(t *testing.T) {
	dir := t.TempDir()
	k1 := genKey(t, dir, "1.key")
	n := 0
	doc := func(extra string) string {
		n++
		p := filepath.Join(dir, "lock"+string(rune('0'+n))+".yaml")
		os.WriteFile(p, []byte("backend: {dsn: \"u:backend-secret-1@tcp(127.0.0.1:1)/\"}\nlimits: {backend_connect_timeout: 1s}\ninsecure: {allow_plaintext_clients: true, allow_plaintext_backend: true}\nkeys: {path: "+k1+"}\ntables:\n  customers: {subject: id, sensitive: {email: {}}}\n"+extra), 0o600)
		return p
	}
	run := func(path, lock string, opt rotate.Options, status bool) error {
		var out bytes.Buffer
		code, err := runRotate(&out, path, rotate.Filter{}, opt, status, lock)
		if code != 1 || err == nil {
			t.Fatalf("code %d, err %v", code, err)
		}
		return err
	}
	shapes := filepath.Join(dir, "shapes.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	flagLock := filepath.Join(dir, "my.lock")
	for name, c := range map[string]struct{ policy, flag, lock string }{
		"next to the shape registry": {doc("shapes: {file: " + shapes + "}\n"), "", shapes + ".rotate.lock"},
		"next to the audit log":      {doc("shapes: {file: " + shapes + "}\naudit: {path: " + auditPath + "}\n"), "", auditPath + ".rotate.lock"},
		"-lock":                      {doc("shapes: {file: " + shapes + "}\n"), flagLock, flagLock},
		"-lock, nothing else":        {doc(""), flagLock, flagLock},
	} {
		unlock, err := lockFile(c.lock)
		if err != nil {
			t.Fatal(err)
		}
		if err := run(c.policy, c.flag, rotate.Options{}, false); !strings.Contains(err.Error(), "another rotate run") {
			t.Errorf("%s: a second writing run was not refused: %v", name, err)
		}
		// Runs that write nothing do not wait for the lock: they get as far as the backend.
		for _, readOnly := range []struct {
			opt    rotate.Options
			status bool
		}{{rotate.Options{}, true}, {rotate.Options{DryRun: true}, false}} {
			if err := run(c.policy, c.flag, readOnly.opt, readOnly.status); !strings.HasPrefix(err.Error(), "backend") {
				t.Errorf("%s: read-only run: %v", name, err)
			}
		}
		unlock()
		if err := run(c.policy, c.flag, rotate.Options{}, false); !strings.HasPrefix(err.Error(), "backend") {
			t.Errorf("%s: with the lock free: %v", name, err)
		}
	}
	// No audit log, no shape registry, no -lock: a writing run has nowhere to lock and does not start.
	if err := run(doc(""), "", rotate.Options{}, false); !strings.Contains(err.Error(), "-lock") {
		t.Errorf("no lock path: %v", err)
	}
}

type stallHandler struct{ server.EmptyHandler }

func (stallHandler) HandleQuery(q string) (*mysql.Result, error) {
	if q == "STALL" {
		time.Sleep(3 * time.Second)
	}
	return mysql.NewResultReserveResultset(0), nil
}

// A backend that stops answering must end the run.
func TestRotateStatementDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := server.NewServer("8.4.0", mysql.DEFAULT_COLLATION_ID, mysql.AUTH_NATIVE_PASSWORD, nil, nil)
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer nc.Close()
				ah := server.NewInMemoryAuthenticationHandler(mysql.AUTH_NATIVE_PASSWORD)
				_ = ah.AddUser("proxy", "backend-pw")
				c, err := srv.NewCustomizedConn(nc, ah, stallHandler{})
				if err != nil {
					return
				}
				for c.HandleCommand() == nil {
				}
			}()
		}
	}()
	conn, err := backend.NewPool(backend.Config{Addr: ln.Addr().String(), User: "proxy", Password: "backend-pw"}).Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	db := &deadlined{conn: conn, timeout: 300 * time.Millisecond}
	if _, err := db.Execute("SELECT 1"); err != nil {
		t.Fatalf("a statement within its deadline: %v", err)
	}
	start := time.Now()
	if _, err := db.Execute("STALL"); err == nil {
		t.Fatal("a stalled statement returned")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the deadline took %s", d)
	}
	if conn.Limit() != backend.LimitTimeout {
		t.Fatalf("limit %d after the deadline", conn.Limit())
	}
}
