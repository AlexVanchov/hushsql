package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, data string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func strictPolicy(key, pub string) string {
	return `
backend: {dsn: "hushproxy:backend-secret-1@tcp(mysql:3306)/"}
insecure: {allow_plaintext_clients: true, allow_plaintext_backend: true, allow_plaintext_passwords: true}
keys: {provider: file, path: ` + key + `}
subject_tokens: {alg: EdDSA, public_key: ` + pub + `}
users:
  app: {password: app-test-password, role: app}
tables:
  customers: {subject: id, sensitive: {email: {}}}
roles:
  app: {plaintext_budget: 1}
`
}

func TestLoadStrict(t *testing.T) {
	dir := t.TempDir()
	key := writeFile(t, dir, "master.key", "x", 0o600)
	pub := writeFile(t, dir, "auth.pub", "x", 0o600)
	good := strictPolicy(key, pub)
	load := func(doc string) error {
		_, err := LoadStrict(writeFile(t, dir, "p.yaml", doc, 0o600))
		return err
	}
	if err := load(good); err != nil {
		t.Fatal(err)
	}
	p, err := LoadStrict(writeFile(t, dir, "p.yaml", strings.Replace(good, `/"}`, `/", allow_privileged_account: true}`, 1), 0o600))
	if err != nil || !p.Backend.AllowPrivilegedAccount {
		t.Fatalf("allow_privileged_account: %+v %v", p, err)
	}

	t.Setenv("HUSH_T_PLACEHOLDER", "x-CHANGE_ME-x")
	for name, c := range map[string]struct{ old, new, want string }{
		"placeholder password": {"app-test-password", "CHANGE_ME", "CHANGE_ME"},
		"placeholder dsn":      {"backend-secret-1", "CHANGE_ME", "CHANGE_ME"},
		"placeholder inside":   {"backend-secret-1", "xxCHANGE_MExx", "CHANGE_ME"},
		"placeholder from env": {"app-test-password", `"${HUSH_T_PLACEHOLDER}"`, "CHANGE_ME"},
		"placeholder key":      {"  app:", "  CHANGE_ME:", "CHANGE_ME"},
		"short password":       {"app-test-password", "elevenchars", "shorter than 12"},
	} {
		err := load(strings.Replace(good, c.old, c.new, 1))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, secret := range []string{"backend-secret-1", "app-test-password", "elevenchars", "x-CHANGE"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: message holds a value: %v", name, err)
			}
		}
	}
	if err := load(strings.Replace(good, "app-test-password", "twelve-chars", 1)); err != nil {
		t.Errorf("12 characters refused: %v", err)
	}
	// A comment may name the placeholder.
	if err := load("# replace every CHANGE_ME\n" + good); err != nil {
		t.Errorf("comment refused: %v", err)
	}

	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o602, 0o644, 0o660} {
		k := writeFile(t, dir, "loose.key", "x", mode)
		if err := load(strictPolicy(k, pub)); err == nil || !strings.Contains(err.Error(), "keys.path") {
			t.Errorf("key file mode %o: %v", mode, err)
		}
		if err := load(strictPolicy(key, k)); err == nil || !strings.Contains(err.Error(), "subject_tokens.public_key") {
			t.Errorf("public key mode %o: %v", mode, err)
		}
	}
	if err := load(strictPolicy(filepath.Join(dir, "missing"), pub)); err == nil {
		t.Error("missing key file accepted")
	}
	if err := load(strictPolicy(dir, pub)); err == nil {
		t.Error("directory as key file accepted")
	}
	ro := writeFile(t, dir, "ro.key", "x", 0o400)
	if err := load(strictPolicy(ro, pub)); err != nil {
		t.Errorf("mode 400 refused: %v", err)
	}
}

func TestExamplePolicyIsRefused(t *testing.T) {
	data, err := os.ReadFile("../../hushsql.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// A checkout may be group-writable; the content is what is under test.
	_, err = LoadStrict(writeFile(t, t.TempDir(), "example.yaml", string(data), 0o600))
	if err == nil || !strings.Contains(err.Error(), "CHANGE_ME") {
		t.Fatalf("example policy: %v", err)
	}
}
