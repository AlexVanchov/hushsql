package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlexVanchov/hushsql/internal/audit"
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
		code, err := runRotate(&out, c.path, rotate.Filter{}, rotate.Options{}, true)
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
	if _, err := openRotateAudit(pol); err == nil || !strings.Contains(err.Error(), "another rotate run") {
		t.Fatalf("a second run got the log: %v", err)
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
