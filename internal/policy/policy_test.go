package policy

import (
	"strings"
	"testing"
)

const base = `
listen: ":3306"
backend: {dsn: "root:pw@tcp(mysql:3306)/"}
keys: {provider: file, path: /k/master.key}
subject_tokens: {alg: EdDSA, public_key: /k/auth.pub}
users:
  app: {password: app-pass, role: app}
  mailer: {password: mailer-pass, role: mailer}
tables:
  Customers:
    subject: id
    sensitive:
      Email: {normalize: email, mask: email}
      phone: {normalize: digits, mask: last4, type: varchar(32)}
      ssn: {}
roles:
  app: {plaintext_budget: 200/min}
  mailer: {actions: [SEND_MAIL], plaintext_budget: 0}
shapes: {mode: enforce, file: /s.json}
audit: {path: /a.jsonl}
smtp:
  host: sink:1025
  from: no@x.test
  templates:
    welcome: {subject: "Welcome", body: "Hello {{name}}"}
`

func TestParseFull(t *testing.T) {
	p, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if p.Listen != ":3306" || p.Backend.DSN != "root:pw@tcp(mysql:3306)/" || p.Keys.Path != "/k/master.key" ||
		p.SubjectTokens.PublicKey != "/k/auth.pub" || p.Shapes.Mode != ShapesEnforce || p.Shapes.File != "/s.json" ||
		p.Audit.Path != "/a.jsonl" || p.SMTP.Host != "sink:1025" || p.SMTP.From != "no@x.test" {
		t.Fatalf("scalars: %+v", p)
	}
	if tpl := p.SMTP.Templates["welcome"]; tpl == nil || tpl.Subject != "Welcome" || tpl.Body != "Hello {{name}}" {
		t.Fatalf("template: %+v", tpl)
	}
	tb := p.Table("CUSTOMERS")
	if tb == nil || tb.Name != "Customers" || tb.Subject != "id" || p.Table("customers") != tb {
		t.Fatalf("table: %+v", tb)
	}
	if p.Table("orders") != nil {
		t.Fatal("unexpected table")
	}
	e := tb.Column("email")
	if e == nil || e.Name != "Email" || e.Normalize != NormalizeEmail || e.Mask != MaskEmail || e.Type != DefaultColumnType {
		t.Fatalf("email: %+v", e)
	}
	ph := tb.Column("PHONE")
	if ph == nil || ph.Normalize != NormalizeDigits || ph.Mask != MaskLast4 || ph.Type != "varchar(32)" {
		t.Fatalf("phone: %+v", ph)
	}
	ssn := tb.Column("ssn")
	if ssn == nil || ssn.Normalize != NormalizeNone || ssn.Mask != MaskFull {
		t.Fatalf("ssn: %+v", ssn)
	}
	if tb.Column("id") != nil {
		t.Fatal("subject must not be sensitive")
	}
	if r := p.Roles["app"]; r.PlaintextBudget != 200 || r.Can(ActionSendMail) {
		t.Fatalf("app role: %+v", r)
	}
	if r := p.Roles["mailer"]; r.PlaintextBudget != 0 || !r.Can(ActionSendMail) {
		t.Fatalf("mailer role: %+v", r)
	}
	if u := p.Users["app"]; u.Name != "app" || u.Password != "app-pass" || u.Role != "app" {
		t.Fatalf("user: %+v", u)
	}
}

func TestDefaults(t *testing.T) {
	p, err := Parse([]byte(`backend: {dsn: "u:p@tcp(h:1)/"}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.Listen != ":3306" || p.Shapes.Mode != ShapesLearn || p.Keys.Provider != "file" || p.SubjectTokens.Alg != "EdDSA" {
		t.Fatalf("defaults: %+v", p)
	}
}

func TestBudgets(t *testing.T) {
	ok := map[string]int{"0": 0, "200/min": 200, "7": 7, `"15/min"`: 15}
	for in, want := range ok {
		p, err := Parse([]byte(`backend: {dsn: x@tcp(h)/}` + "\nroles: {r: {plaintext_budget: " + in + "}}"))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := p.Roles["r"].PlaintextBudget; got != want {
			t.Fatalf("%s: got %d", in, got)
		}
	}
	for _, in := range []string{"-1", "200/hour", "200 / min", "abc", "1.5", "[1]", "/min", "99999999999999999999/min"} {
		if _, err := Parse([]byte(`backend: {dsn: x@tcp(h)/}` + "\nroles: {r: {plaintext_budget: " + in + "}}")); err == nil {
			t.Fatalf("%s: expected error", in)
		}
	}
}

func TestEnvExpansion(t *testing.T) {
	t.Setenv("HUSH_T_PW", "s3cret")
	t.Setenv("HUSH_T_HOST", "db")
	p, err := Parse([]byte(strings.Replace(base, "app-pass", `"${HUSH_T_PW}"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if p.Users["app"].Password != "s3cret" {
		t.Fatalf("got %q", p.Users["app"].Password)
	}
	p, err = Parse([]byte(`backend: {dsn: "root:${HUSH_T_PW}@tcp(${HUSH_T_HOST}:3306)/"}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.Backend.DSN != "root:s3cret@tcp(db:3306)/" {
		t.Fatalf("got %q", p.Backend.DSN)
	}
	if _, err := Parse([]byte(`backend: {dsn: "${HUSH_T_UNSET_VAR}"}`)); err == nil {
		t.Fatal("unset variable must fail")
	}
}

func TestRejects(t *testing.T) {
	cases := map[string][2]string{
		"unknown top key":      {"listen: \":3306\"", "listen: \":3306\"\nbogus: 1"},
		"unknown backend key":  {`backend: {dsn: "root:pw@tcp(mysql:3306)/"}`, `backend: {dsn: "root:pw@tcp(mysql:3306)/", x: 1}`},
		"unknown table key":    {"    subject: id", "    subject: id\n    extra: 1"},
		"unknown column key":   {"{normalize: email, mask: email}", "{normalize: email, mask: email, colour: red}"},
		"unknown role key":     {"{plaintext_budget: 200/min}", "{plaintext_budget: 200/min, x: 1}"},
		"unknown user key":     {"{password: app-pass, role: app}", "{password: app-pass, role: app, x: 1}"},
		"unknown template key": {`{subject: "Welcome", body: "Hello {{name}}"}`, `{subject: "Welcome", body: "Hello {{name}}", cc: a}`},
		"unknown smtp key":     {"  from: no@x.test", "  from: no@x.test\n  port: 1"},
		"unknown shapes key":   {"{mode: enforce, file: /s.json}", "{mode: enforce, file: /s.json, x: 1}"},
		"unknown role ref":     {"{password: app-pass, role: app}", "{password: app-pass, role: admin}"},
		"empty password":       {"{password: app-pass, role: app}", "{password: '', role: app}"},
		"unknown mask":         {"mask: last4", "mask: first4"},
		"unknown normalize":    {"normalize: digits", "normalize: phone"},
		"unknown action":       {"actions: [SEND_MAIL]", "actions: [SEND_SMS]"},
		"bad budget":           {"plaintext_budget: 200/min", "plaintext_budget: 200/sec"},
		"bad shapes mode":      {"mode: enforce", "mode: audit"},
		"bad alg":              {"alg: EdDSA", "alg: HS256"},
		"bad provider":         {"provider: file", "provider: vault"},
		"subject sensitive":    {"      ssn: {}", "      id: {}"},
		"dup table case":       {"roles:", "  customers: {subject: id}\nroles:"},
		"dup column case":      {"      ssn: {}", "      ssn: {}\n      SSN: {}"},
		"no subject":           {"    subject: id\n", "    \n"},
		"dup yaml key":         {"audit: {path: /a.jsonl}", "audit: {path: /a.jsonl}\naudit: {path: /b}"},
	}
	for name, c := range cases {
		if !strings.Contains(base, c[0]) {
			t.Fatalf("%s: fixture text not found", name)
		}
		doc := strings.Replace(base, c[0], c[1], 1)
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := Parse([]byte(strings.Replace(base, `backend: {dsn: "root:pw@tcp(mysql:3306)/"}`, "", 1))); err == nil {
		t.Error("missing dsn: expected error")
	}
	if _, err := Parse(nil); err == nil {
		t.Error("empty: expected error")
	}
}

func TestLoadShippedFiles(t *testing.T) {
	for _, f := range []string{"../../deploy/hushsql.yaml", "../../hushsql.example.yaml"} {
		p, err := Load(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if p.Table("customers").Column("email") == nil || p.Users["app"].Role != "app" || p.Roles["app"].PlaintextBudget != 200 {
			t.Fatalf("%s: unexpected content", f)
		}
	}
	if _, err := Load("does-not-exist.yaml"); err == nil {
		t.Fatal("missing file must fail")
	}
}
