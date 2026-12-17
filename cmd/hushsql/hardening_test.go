package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlexVanchov/hushsql/internal/audit"
	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
)

// TestMain lets the test binary act as the hushsql command.
func TestMain(m *testing.M) {
	if os.Getenv("HUSHSQL_TEST_MAIN") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func run(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "HUSHSQL_TEST_MAIN=1")
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

func writeLog(t *testing.T, path string, key []byte, n int) {
	t.Helper()
	l, err := audit.OpenOptions(path, audit.Options{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := l.Append(audit.Entry{Role: "app", Table: "customers", Outcome: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
}

func TestAuditCommands(t *testing.T) {
	dir := t.TempDir()
	keyPath, otherKey := filepath.Join(dir, "audit.key"), filepath.Join(dir, "other.key")
	for _, p := range []string{keyPath, otherKey} {
		if out, code := run(t, "keygen", p); code != 0 {
			t.Fatalf("keygen: %s", out)
		}
	}
	key, err := loadKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	kid, _ := audit.KeyID(key)

	plain := filepath.Join(dir, "plain.jsonl")
	writeLog(t, plain, nil, 3)
	out, code := run(t, "audit", "verify", plain)
	if code != 0 || !strings.HasPrefix(out, "OK 3 entries\n") || !strings.Contains(out, "chain: sha256, unkeyed") {
		t.Fatalf("unkeyed verify: %d %s", code, out)
	}

	keyed := filepath.Join(dir, "keyed.jsonl")
	writeLog(t, keyed, key, 4)
	out, code = run(t, "audit", "verify", "-key", keyPath, keyed)
	if code != 0 || !strings.HasPrefix(out, "OK 4 entries\nseq 1..4 hash ") || !strings.Contains(out, "chain: hmac-sha256, key id "+kid) {
		t.Fatalf("keyed verify: %d %s", code, out)
	}
	if out, code = run(t, "audit", "verify", keyed); code != 1 || !strings.Contains(out, "log is keyed") || !strings.Contains(out, kid) {
		t.Fatalf("keyed log without -key: %d %s", code, out)
	}
	if out, code = run(t, "audit", "verify", "-key", otherKey, keyed); code != 1 || !strings.Contains(out, "wrong audit key") {
		t.Fatalf("wrong key: %d %s", code, out)
	}
	if out, code = run(t, "audit", "verify", "-key", keyPath, plain); code != 1 || !strings.Contains(out, "not keyed") {
		t.Fatalf("-key on an unkeyed log: %d %s", code, out)
	}

	out, code = run(t, "audit", "head", "-key", keyPath, keyed)
	f := strings.Fields(out)
	if code != 0 || len(f) != 2 || f[0] != "4" || len(f[1]) != 64 {
		t.Fatalf("head: %d %s", code, out)
	}
	if out, code = run(t, "audit", "verify", "-key", keyPath, "-expect-seq", f[0], "-expect-hash", f[1], keyed); code != 0 {
		t.Fatalf("anchor: %d %s", code, out)
	}
	if out, code = run(t, "audit", "verify", "-key", keyPath, "-expect-seq", "9", "-expect-hash", f[1], keyed); code != 1 || !strings.Contains(out, "tail is missing") {
		t.Fatalf("anchor past the end: %d %s", code, out)
	}
	// Cut the tail: the head file gives it away.
	data, _ := os.ReadFile(keyed)
	lines := strings.SplitAfter(string(data), "\n")
	os.WriteFile(keyed, []byte(strings.Join(lines[:2], "")), 0o600)
	if out, code = run(t, "audit", "verify", "-key", keyPath, keyed); code != 1 || !strings.Contains(out, "tail is missing") {
		t.Fatalf("cut tail: %d %s", code, out)
	}
	if out, code = run(t, "audit", "head", "-key", keyPath, keyed); code != 1 {
		t.Fatalf("head of a cut log: %d %s", code, out)
	}
	// The key never appears in output.
	raw, _ := os.ReadFile(keyPath)
	if strings.Contains(out, strings.TrimSpace(string(raw))) {
		t.Fatal("key in output")
	}

	for _, bad := range [][]string{
		{"audit"}, {"audit", "verify"}, {"audit", "check", plain}, {"audit", "head"}, {"audit", "head", plain, plain},
		{"audit", "verify", "-expect-seq", "3", plain}, {"audit", "verify", "-expect-hash", f[1], plain},
		{"audit", "head", "-partial", plain}, {"audit", "verify", "-nope", plain},
	} {
		if out, code := run(t, bad...); code != 2 {
			t.Errorf("%v: exit %d %s", bad, code, out)
		}
	}
	// A key file readable by others is refused, like the master key.
	os.Chmod(otherKey, 0o644)
	if out, code = run(t, "audit", "verify", "-key", otherKey, keyed); code != 1 || !strings.Contains(out, "audit key") {
		t.Fatalf("loose key file: %d %s", code, out)
	}
}

func TestOpenAuditKeyRules(t *testing.T) {
	dir := t.TempDir()
	master, auditKey := filepath.Join(dir, "master.key"), filepath.Join(dir, "audit.key")
	if err := crypt.GenerateKeyFile(master); err != nil {
		t.Fatal(err)
	}
	if err := crypt.GenerateKeyFile(auditKey); err != nil {
		t.Fatal(err)
	}
	pol := &policy.Policy{Keys: policy.Keys{Path: master}, Audit: policy.Audit{Path: filepath.Join(dir, "a.jsonl"), Key: auditKey, Sync: policy.AuditSyncAlways}}
	l, err := openAudit(pol)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(audit.Entry{Role: "app"}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	key, _ := loadKeyFile(auditKey)
	if rep, err := audit.VerifyFiles([]string{pol.Audit.Path}, audit.VerifyOptions{Key: key}); err != nil || rep.Entries != 1 || rep.KeyID == "" {
		t.Fatalf("keyed log: %+v %v", rep, err)
	}

	// The same bytes under another file name are still the master key.
	copyPath := filepath.Join(dir, "copy.key")
	data, _ := os.ReadFile(master)
	os.WriteFile(copyPath, data, 0o600)
	same := *pol
	same.Audit.Key = copyPath
	same.Audit.Path = filepath.Join(dir, "b.jsonl")
	if l, err := openAudit(&same); err == nil || !strings.Contains(err.Error(), "must differ") {
		if l != nil {
			l.Close()
		}
		t.Fatalf("audit key equal to the master key: %v", err)
	}
	if _, err := os.Stat(same.Audit.Path); err == nil {
		t.Fatal("log created despite the refused key")
	}
	for name, path := range map[string]string{"missing": filepath.Join(dir, "none.key"), "malformed": filepath.Join(dir, "short.key")} {
		os.WriteFile(filepath.Join(dir, "short.key"), []byte("abcd\n"), 0o600)
		bad := *pol
		bad.Audit.Key = path
		if l, err := openAudit(&bad); err == nil {
			l.Close()
			t.Fatalf("%s audit key accepted", name)
		}
	}
}
