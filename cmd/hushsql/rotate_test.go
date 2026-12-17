package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
