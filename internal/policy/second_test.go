package policy

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A decode error must not quote the value it could not decode.
func TestSecondDecodeErrorsQuoteNoValue(t *testing.T) {
	const secret = "s3cr3t-Pa55w0rd-value"
	base := "backend: {dsn: \"u:p@tcp(h)/\"}\n"
	t.Setenv("HUSH_T_SECRET", secret)
	for name, doc := range map[string]string{
		"scalar into a map":       base + "users:\n  app: " + secret + "\n",
		"scalar into a struct":    base + "tls: " + secret + "\n",
		"scalar into a list":      base + "subject_tokens: {public_keys: " + secret + "}\n",
		"string into an int":      base + "limits: {max_connections: " + secret + "}\n",
		"string into a bool":      base + "insecure: {allow_plaintext_clients: " + secret + "}\n",
		"env value into an int":   base + "limits: {max_connections: \"${HUSH_T_SECRET}\"}\n",
		"env value into a map":    base + "roles: \"${HUSH_T_SECRET}\"\n",
		"bad duration":            base + "auth: {lockout: " + secret + "}\n",
		"bad budget":              base + "roles: {app: {plaintext_budget: " + secret + "}}\n",
		"bad role maximum":        base + "roles: {app: {plaintext_budget: 1, budget_scope: user, plaintext_budget_role_max: " + secret + "}}\n",
		"bad scope":               base + "roles: {app: {budget_scope: " + secret + "}}\n",
		"password as a list item": base + "users: {app: {password: [" + secret + "], role: app}}\n",
		"syntax error":            base + "users: {app: {password: \"" + secret + ", role: app}}\n",
		"tab indentation":         base + "users:\n\tapp: {password: " + secret + "}\n",
		"duplicate key":           base + "users: {app: {password: " + secret + ", password: " + secret + "}}\n",
		"unknown anchor":          base + "users: {app: {password: *" + secret + "}}\n",
	} {
		_, err := Parse([]byte(doc))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		msg := err.Error()
		if strings.Contains(msg, secret) || strings.Contains(msg, secret[:5]) {
			t.Errorf("%s: the error quotes the value: %s", name, msg)
		}
		if !strings.HasPrefix(msg, "policy: ") {
			t.Errorf("%s: %s", name, msg)
		}
		switch name {
		case "bad duration", "bad budget", "bad role maximum", "bad scope", "syntax error", "tab indentation", "unknown anchor":
		default:
			if !strings.Contains(msg, "line ") {
				t.Errorf("%s: no line number: %s", name, msg)
			}
		}
	}
	// The name of an unknown field is not a value and stays in the message.
	_, err := Parse([]byte(base + "users: {app: {pasword: " + secret + ", role: app}}\n"))
	if err == nil || !strings.Contains(err.Error(), "pasword") || !strings.Contains(err.Error(), "line 2") || strings.Contains(err.Error(), secret) {
		t.Errorf("unknown field: %v", err)
	}
}

func TestSecondPolicyFilePermissions(t *testing.T) {
	dir := t.TempDir()
	key := writeFile(t, dir, "master.key", "x", 0o600)
	pub := writeFile(t, dir, "auth.pub", "x", 0o600)
	inline := strictPolicy(key, pub)
	t.Setenv("HUSH_T_DSN_PASSWORD", "backend-secret-1")
	t.Setenv("HUSH_T_DSN", "hushproxy:backend-secret-1@tcp(mysql:3306)/")
	// No secret in the file: the backend password comes from the environment, the user has a verifier.
	hash := "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$" + strings.Repeat("A", 43)
	t.Setenv("HUSH_T_HASH", hash)
	noSecret := func(dsn string) string {
		return `
backend: {dsn: "` + dsn + `"}
insecure: {allow_plaintext_clients: true, allow_plaintext_backend: true}
keys: {provider: file, path: ` + key + `}
subject_tokens: {alg: EdDSA, public_key: ` + pub + `}
users:
  app: {password_hash: "${HUSH_T_HASH}", role: app}
tables:
  customers: {subject: id, sensitive: {email: {}}}
roles:
  app: {plaintext_budget: 1}
`
	}
	// password_hash needs TLS; the permission check is what is under test here.
	n := 0
	permError := func(doc string, mode os.FileMode) string {
		n++
		_, err := LoadStrict(writeFile(t, dir, "p"+strconv.Itoa(n)+".yaml", doc, mode))
		if err == nil {
			return ""
		}
		if strings.Contains(err.Error(), "backend-secret-1") {
			t.Fatalf("the error quotes a secret: %v", err)
		}
		if strings.Contains(err.Error(), "writable by group or others") || strings.Contains(err.Error(), "accessible by group or others") {
			return err.Error()
		}
		return ""
	}
	fromEnv, fromEnvDSN, noPassword := noSecret("hushproxy:${HUSH_T_DSN_PASSWORD}@tcp(mysql:3306)/"), noSecret("${HUSH_T_DSN}"), noSecret("hushproxy@tcp(mysql:3306)/")
	for _, c := range []struct {
		name string
		doc  string
		mode os.FileMode
		want string
	}{
		{"inline secrets, private", inline, 0o600, ""},
		{"inline secrets, owner read-only", inline, 0o400, ""},
		{"inline secrets, group-readable", inline, 0o640, "accessible"},
		{"inline secrets, world-readable", inline, 0o604, "accessible"},
		{"inline secrets, 644", inline, 0o644, "accessible"},
		{"inline secrets, group-writable", inline, 0o660, "writable"},
		{"password from env, 644", fromEnv, 0o644, ""},
		{"password from env, 640", fromEnv, 0o640, ""},
		{"whole DSN from env, 644", fromEnvDSN, 0o644, ""},
		{"DSN without a password, 644", noPassword, 0o644, ""},
		{"password from env, group-writable", fromEnv, 0o664, "writable"},
		{"password from env, world-writable", fromEnv, 0o646, "writable"},
		{"password from env, write-only group bit", fromEnv, 0o620, "writable"},
		// A verifier can be guessed against offline: it is kept as private as a password.
		{"verifier written into the file, 644", strings.Replace(fromEnv, "${HUSH_T_HASH}", hash, 1), 0o644, "accessible"},
		{"verifier written into the file, 600", strings.Replace(fromEnv, "${HUSH_T_HASH}", hash, 1), 0o600, ""},
		{"inline DSN password with a verifier, 644", noSecret("hushproxy:backend-secret-1@tcp(mysql:3306)/"), 0o644, "accessible"},
		{"inline user password, DSN from env, 644", strings.Replace(inline, `"hushproxy:backend-secret-1@tcp(mysql:3306)/"`, `"${HUSH_T_DSN}"`, 1), 0o644, "accessible"},
	} {
		got := permError(c.doc, c.mode)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: permission error %q, want %q", c.name, got, c.want)
		}
	}
	if _, err := LoadStrict(dir); err == nil {
		t.Error("a directory was loaded as policy")
	}
}

// Verifiers with different costs would tell known users apart by timing.
func TestSecondVerifierParametersMustAgree(t *testing.T) {
	h := func(params string) string {
		return "$argon2id$v=19$" + params + "$c29tZXNhbHRzb21lc2FsdA$" + strings.Repeat("A", 43)
	}
	doc := func(a, b string) string {
		return "backend: {dsn: \"u:backend-secret-1@tcp(h)/\"}\ntls: {cert: /c, key: /k}\n" +
			"users:\n  a: {password_hash: \"" + a + "\", role: r}\n  b: {password_hash: \"" + b + "\", role: r}\nroles: {r: {}}\n"
	}
	check := func(a, b string) error {
		p, err := Parse([]byte(doc(a, b)))
		if err != nil {
			t.Fatal(err)
		}
		return p.verifierParams()
	}
	if err := check(h("m=19456,t=2,p=1"), h("m=19456,t=2,p=1")); err != nil {
		t.Errorf("same parameters: %v", err)
	}
	if err := check(h("m=65536,t=3,p=2"), h("m=65536,t=3,p=2")); err != nil {
		t.Errorf("same stronger parameters: %v", err)
	}
	for _, other := range []string{"m=65536,t=2,p=1", "m=19456,t=3,p=1", "m=19456,t=2,p=2"} {
		if err := check(h("m=19456,t=2,p=1"), h(other)); err == nil || strings.Contains(err.Error(), "AAAA") {
			t.Errorf("%s beside the default: %v", other, err)
		}
	}
}

func TestSecondRoleMaximum(t *testing.T) {
	p, err := Parse([]byte(`
backend: {dsn: "x@tcp(h)/"}
roles:
  sess: {plaintext_budget: 2/min, budget_scope: session, plaintext_budget_role_max: 5/min}
  user: {plaintext_budget: 2/min, budget_scope: user, plaintext_budget_role_max: 3}
  open: {plaintext_budget: 2/min, budget_scope: session}
`))
	if err != nil {
		t.Fatal(err)
	}
	if p.Roles["sess"].BudgetRoleMax != 5 || p.Roles["user"].BudgetRoleMax != 3 || p.Roles["open"].BudgetRoleMax != 0 {
		t.Fatalf("parsed maxima: %+v %+v %+v", p.Roles["sess"], p.Roles["user"], p.Roles["open"])
	}
	at := time.Unix(1700000000, 0)
	b := NewBudgets(p, func() time.Time { return at })
	// Reconnecting gives a new session counter, not a new allowance for the role.
	granted := 0
	for session := uint32(1); session <= 10; session++ {
		for i := 0; i < 3; i++ {
			if b.TakeFor("sess", "app", session) {
				granted++
			}
		}
	}
	if granted != 5 {
		t.Errorf("session scope with a role maximum of 5 granted %d", granted)
	}
	granted = 0
	for _, u := range []string{"a", "b", "c", "d"} {
		for i := 0; i < 3; i++ {
			if b.TakeFor("user", u, 1) {
				granted++
			}
		}
	}
	if granted != 3 {
		t.Errorf("user scope with a role maximum of 3 granted %d", granted)
	}
	// A refused take does not use up the role's allowance.
	at = at.Add(time.Minute)
	for i := 0; i < 10; i++ {
		b.TakeFor("sess", "app", 1)
	}
	if !b.TakeFor("sess", "app", 2) || !b.TakeFor("sess", "app", 2) || !b.TakeFor("sess", "app", 3) || b.TakeFor("sess", "app", 4) {
		t.Error("refused takes were charged to the role, or the maximum was passed")
	}
	// Without a maximum the scope behaves as before.
	for session := uint32(1); session <= 4; session++ {
		if !b.TakeFor("open", "app", session) {
			t.Error("session scope without a maximum refused")
		}
	}
	for name, doc := range map[string]string{
		"maximum without a scope":  "roles: {r: {plaintext_budget: 2, plaintext_budget_role_max: 5}}",
		"maximum with role scope":  "roles: {r: {plaintext_budget: 2, budget_scope: role, plaintext_budget_role_max: 5}}",
		"maximum below the budget": "roles: {r: {plaintext_budget: 9, budget_scope: session, plaintext_budget_role_max: 5}}",
		"maximum of zero":          "roles: {r: {plaintext_budget: 2, budget_scope: session, plaintext_budget_role_max: 0}}",
		"negative maximum":         "roles: {r: {plaintext_budget: 2, budget_scope: session, plaintext_budget_role_max: -1}}",
		"maximum is not a number":  "roles: {r: {plaintext_budget: 2, budget_scope: session, plaintext_budget_role_max: many}}",
		"maximum is a list":        "roles: {r: {plaintext_budget: 2, budget_scope: session, plaintext_budget_role_max: [5]}}",
	} {
		if _, err := Parse([]byte("backend: {dsn: \"x@tcp(h)/\"}\n" + doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
