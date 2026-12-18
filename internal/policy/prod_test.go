package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testHash = "$argon2id$v=19$m=19456,t=2,p=1$jm89A5QurjkwJ+G66EdIhQ$6QpkKIv77Oe1tWgWOrTJhYqdkauwVVoOhsQh3TiWOzo"

func TestProdDefaults(t *testing.T) {
	p, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if p.TLS.Enabled() || p.TLS.Required() || p.TLS.MinVersion != "1.2" || p.Backend.TLS.Mode != BackendTLSDisabled {
		t.Fatalf("tls defaults: %+v %+v", p.TLS, p.Backend.TLS)
	}
	if p.Insecure != (Insecure{}) {
		t.Fatalf("insecure defaults: %+v", p.Insecure)
	}
	if p.Auth.MaxFailures != 10 || p.Auth.FailureWindow != Duration(time.Minute) || p.Auth.Lockout != Duration(time.Minute) {
		t.Fatalf("auth defaults: %+v", p.Auth)
	}
	// Every limit is on without a limits section.
	if p.Limits != DefaultLimits() {
		t.Fatalf("limits defaults: %+v", p.Limits)
	}
	d := DefaultLimits()
	for name, v := range map[string]int{
		"max_connections": d.MaxConnections, "max_user_connections": d.MaxUserConnections, "max_packet_bytes": d.MaxPacketBytes,
		"max_query_bytes": d.MaxQueryBytes, "max_prepared_statements": d.MaxPreparedStatements, "max_parameters": d.MaxParameters,
		"max_in_list": d.MaxInList, "max_result_rows": d.MaxResultRows, "max_result_bytes": d.MaxResultBytes,
		"max_mail_json_bytes": d.MaxMailJSONBytes, "max_shapes": d.MaxShapes,
		"handshake_timeout": int(d.HandshakeTimeout), "idle_timeout": int(d.IdleTimeout), "client_write_timeout": int(d.ClientWriteTimeout),
		"statement_timeout": int(d.StatementTimeout), "backend_connect_timeout": int(d.BackendConnectTimeout), "backend_write_timeout": int(d.BackendWriteTimeout),
	} {
		if v <= 0 {
			t.Errorf("default %s is off", name)
		}
	}
	if p.Log != (Log{Format: LogText, Level: "info"}) || p.Metrics.Listen != "" || p.Shutdown.Grace != Duration(10*time.Second) {
		t.Fatalf("operability defaults: %+v %+v %+v", p.Log, p.Metrics, p.Shutdown)
	}
}

func TestProdOptions(t *testing.T) {
	p, err := Parse([]byte(strings.Replace(base, `backend: {dsn: "root:pw@tcp(mysql:3306)/"}`, `
tls: {cert: /k/cert.pem, key: /k/key.pem, min_version: "1.3", client_ca: /k/clients.pem}
backend:
  dsn: "root:pw@tcp(mysql:3306)/"
  tls: {ca: /k/ca.pem, server_name: db.internal}
insecure: {allow_plaintext_backend: true}
auth: {max_failures: 3, failure_window: 30s, lockout: 5m}
limits: {max_connections: 7, max_in_list: -1, statement_timeout: 2s, max_result_bytes: 1048576}
log: {format: json, level: WARN}
metrics: {listen: "127.0.0.1:9104"}
shutdown: {grace: 3s}
`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !p.TLS.Enabled() || !p.TLS.Required() || p.TLS.MinVersion != "1.3" || p.TLS.ClientCA != "/k/clients.pem" {
		t.Fatalf("tls: %+v", p.TLS)
	}
	// A CA without a mode means verify.
	if p.Backend.TLS != (BackendTLS{CA: "/k/ca.pem", ServerName: "db.internal", Mode: BackendTLSVerify}) {
		t.Fatalf("backend tls: %+v", p.Backend.TLS)
	}
	if !p.Insecure.AllowPlaintextBackend || p.Insecure.AllowPlaintextClients || p.Insecure.AllowPlaintextPasswords {
		t.Fatalf("insecure: %+v", p.Insecure)
	}
	if p.Auth != (Auth{MaxFailures: 3, FailureWindow: Duration(30 * time.Second), Lockout: Duration(5 * time.Minute)}) {
		t.Fatalf("auth: %+v", p.Auth)
	}
	l := p.Limits
	if l.MaxConnections != 7 || l.MaxInList != -1 || l.StatementTimeout != Duration(2*time.Second) || l.MaxResultBytes != 1<<20 {
		t.Fatalf("limits: %+v", l)
	}
	// The rest keep their defaults.
	if l.MaxPreparedStatements != DefaultLimits().MaxPreparedStatements || l.IdleTimeout != DefaultLimits().IdleTimeout {
		t.Fatalf("limits not set lost their default: %+v", l)
	}
	if p.Log != (Log{Format: LogJSON, Level: "warn"}) || p.Metrics.Listen != "127.0.0.1:9104" || p.Shutdown.Grace != Duration(3*time.Second) {
		t.Fatalf("operability: %+v %+v %+v", p.Log, p.Metrics, p.Shutdown)
	}

	off := false
	p.TLS.Require = &off
	if p.TLS.Required() {
		t.Fatal("require: false ignored")
	}
}

func TestOver(t *testing.T) {
	for _, c := range []struct {
		n, limit int
		want     bool
	}{{5, 5, false}, {6, 5, true}, {1 << 30, -1, false}, {1, 0, false}} {
		if Over(c.n, c.limit) != c.want {
			t.Errorf("Over(%d, %d)", c.n, c.limit)
		}
	}
}

func TestProdRejects(t *testing.T) {
	dsn := `backend: {dsn: "root:pw@tcp(mysql:3306)/"}`
	for name, c := range map[string]struct{ add, want string }{
		"cert without key":        {`tls: {cert: /c.pem}`, "both cert and key"},
		"key without cert":        {`tls: {key: /k.pem}`, "both cert and key"},
		"require without cert":    {`tls: {require: true}`, "need tls.cert"},
		"client ca without cert":  {`tls: {client_ca: /ca.pem}`, "need tls.cert"},
		"old tls version":         {`tls: {cert: /c.pem, key: /k.pem, min_version: "1.1"}`, "min_version"},
		"unknown tls key":         {`tls: {cert: /c.pem, key: /k.pem, ciphers: x}`, "ciphers"},
		"log format":              {`log: {format: xml}`, "log.format"},
		"log level":               {`log: {level: loud}`, "log.level"},
		"tiny packet":             {`limits: {max_packet_bytes: 100}`, "max_packet_bytes"},
		"unknown limit":           {`limits: {max_everything: 1}`, "max_everything"},
		"unknown insecure switch": {`insecure: {allow_all: true}`, "allow_all"},
	} {
		_, err := Parse([]byte(strings.Replace(base, dsn, dsn+"\n"+c.add, 1)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct{ tls, want string }{
		"verify without ca": {`{mode: verify}`, "needs backend.tls.ca"},
		"ca with disabled":  {`{mode: disabled, ca: /ca.pem}`, "need mode required or verify"},
		"unknown mode":      {`{mode: preferred}`, "backend.tls.mode"},
	} {
		_, err := Parse([]byte(strings.Replace(base, dsn, `backend: {dsn: "root:pw@tcp(mysql:3306)/", tls: `+c.tls+`}`, 1)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUserCredentials(t *testing.T) {
	user := `app: {password: app-pass, role: app}`
	p, err := Parse([]byte(strings.Replace(base, user, `app: {password_hash: "`+testHash+`", role: app}`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if u := p.Users["app"]; u.PasswordHash != testHash || u.Password != "" {
		t.Fatalf("user: %+v", u)
	}
	for name, c := range map[string]struct{ user, want string }{
		"both":         {`app: {password: app-pass, password_hash: "` + testHash + `", role: app}`, "both password and password_hash"},
		"neither":      {`app: {role: app}`, "has no password_hash"},
		"not a hash":   {`app: {password_hash: "app-secret-value", role: app}`, "password_hash"},
		"other scheme": {`app: {password_hash: "$2b$12$abcdefghijklmnopqrstuuJ8Q9mZ0J1J1J1J1J1J1J1J1J1J1J1J1", role: app}`, "password_hash"},
		"weak memory":  {`app: {password_hash: "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", role: app}`, "argon2id memory"},
	} {
		_, err := Parse([]byte(strings.Replace(base, user, c.user, 1)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		// The message names the user, never the value.
		if strings.Contains(err.Error(), "app-secret-value") || strings.Contains(err.Error(), "app-pass") {
			t.Errorf("%s: error holds the value: %v", name, err)
		}
	}
}

// What LoadStrict refuses about transport and stored passwords, and the
// explicit switch that allows each.
func TestStrictTransportAndPasswords(t *testing.T) {
	dir := t.TempDir()
	key := writeFile(t, dir, "master.key", "x", 0o600)
	pub := writeFile(t, dir, "auth.pub", "x", 0o600)
	cert := writeFile(t, dir, "cert.pem", "x", 0o600)
	tkey := writeFile(t, dir, "key.pem", "x", 0o600)
	ca := writeFile(t, dir, "ca.pem", "x", 0o600)
	open := writeFile(t, dir, "open-key.pem", "x", 0o644)
	doc := func(tls, btls, insecure, user string) string {
		return `
backend: {dsn: "hushproxy:backend-secret-1@tcp(mysql:3306)/"` + btls + `}
` + tls + `
insecure: {` + insecure + `}
keys: {provider: file, path: ` + key + `}
subject_tokens: {alg: EdDSA, public_key: ` + pub + `}
users:
  app: {` + user + `, role: app}
tables:
  customers: {subject: id, sensitive: {email: {}}}
roles:
  app: {plaintext_budget: 1}
`
	}
	tlsOn := "tls: {cert: " + cert + ", key: " + tkey + "}"
	tlsOptional := "tls: {cert: " + cert + ", key: " + tkey + ", require: false}"
	verify := ", tls: {ca: " + ca + "}"
	hash := `password_hash: "` + testHash + `"`
	plain := "password: app-test-password"

	for name, c := range map[string]struct{ doc, want string }{
		"hardened":                   {doc(tlsOn, verify, "", hash), ""},
		"backend required":           {doc(tlsOn, ", tls: {mode: required}", "", hash), "does not verify the backend certificate"},
		"backend required allowed":   {doc(tlsOn, ", tls: {mode: required}", "allow_unverified_backend: true", hash), ""},
		"everything allowed":         {doc("", "", "allow_plaintext_clients: true, allow_plaintext_backend: true, allow_plaintext_passwords: true", plain), ""},
		"optional TLS allowed":       {doc(tlsOptional, verify, "allow_plaintext_clients: true", hash), ""},
		"no client TLS":              {doc("", verify, "allow_plaintext_passwords: true", plain), "clients may connect without TLS"},
		"client TLS optional":        {doc(tlsOptional, verify, "", hash), "clients may connect without TLS"},
		"no backend TLS":             {doc(tlsOn, "", "", hash), "the backend connection is not encrypted"},
		"backend TLS disabled":       {doc(tlsOn, ", tls: {mode: disabled}", "", hash), "the backend connection is not encrypted"},
		"plaintext password":         {doc(tlsOn, verify, "", plain), "password is stored in plaintext"},
		"short plaintext password":   {doc(tlsOn, verify, "allow_plaintext_passwords: true", "password: short-pass"), "shorter than 12 characters"},
		"hash without TLS":           {doc("", verify, "allow_plaintext_clients: true", hash), "password_hash needs tls"},
		"TLS key readable by others": {doc("tls: {cert: "+cert+", key: "+open+"}", verify, "", hash), "must not be accessible by group or others"},
		"missing backend CA":         {doc(tlsOn, ", tls: {ca: "+filepath.Join(dir, "none.pem")+"}", "", hash), "backend.tls.ca"},
		"missing client CA":          {doc("tls: {cert: "+cert+", key: "+tkey+", client_ca: "+filepath.Join(dir, "none.pem")+"}", verify, "", hash), "tls.client_ca"},
	} {
		_, err := LoadStrict(writeFile(t, dir, "p.yaml", c.doc, 0o600))
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "app-test-password") || strings.Contains(err.Error(), "short-pass") || strings.Contains(err.Error(), "backend-secret-1")) {
			t.Errorf("%s: error holds a password: %v", name, err)
		}
	}
}

// The example policy is complete: with its placeholders filled in and its
// files present it passes the strict checks, new sections included.
func TestExamplePolicyPassesOnceFilledIn(t *testing.T) {
	b, err := os.ReadFile("../../hushsql.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(b)
	p, err := Parse(b)
	if err != nil {
		t.Fatalf("example does not parse: %v", err)
	}
	if !p.TLS.Required() || p.Backend.TLS.Mode != BackendTLSVerify || p.Insecure != (Insecure{}) {
		t.Fatalf("example is not the hardened setting: %+v %+v %+v", p.TLS, p.Backend.TLS, p.Insecure)
	}
	for name, u := range p.Users {
		if u.Password != "" || u.PasswordHash == "" {
			t.Fatalf("example user %s does not use password_hash", name)
		}
	}
	if p.Limits != DefaultLimits() {
		t.Fatalf("example changes the default limits: %+v", p.Limits)
	}
	if p.SMTP.TLS != SMTPTLSStartTLS || time.Duration(p.SMTP.Timeout) != 10*time.Second {
		t.Fatalf("example mail transport: %+v", p.SMTP)
	}
	if p.Metrics.Listen != "127.0.0.1:9104" || p.Log.Format != LogJSON {
		t.Fatalf("example operability: %+v %+v", p.Metrics, p.Log)
	}

	dir := t.TempDir()
	if strings.Count(raw, "CHANGE_ME") < 2 {
		t.Fatal("example has no placeholders left to test")
	}
	doc := strings.ReplaceAll(raw, "./", dir+"/")
	doc = strings.ReplaceAll(doc, `"CHANGE_ME"`, `"`+testHash+`"`)
	doc = strings.ReplaceAll(doc, "CHANGE_ME", "backend-secret-1")
	for _, f := range []string{"master.key", "auth.pub", "tls-cert.pem", "tls-key.pem", "backend-ca.pem"} {
		writeFile(t, dir, f, "x", 0o600)
	}
	writeFile(t, dir, "revoked.txt", "#end 0\n", 0o600)
	if _, err := LoadStrict(writeFile(t, dir, "p.yaml", doc, 0o600)); err != nil {
		t.Fatalf("example with placeholders filled in: %v", err)
	}
}

func TestShapesCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shapes.json")
	r, err := OpenShapes(path, ShapesLearn)
	if err != nil {
		t.Fatal(err)
	}
	skipped := 0
	r.SetMax(3, func() { skipped++ })
	for _, fp := range []string{"a", "b", "a"} {
		if err := r.Learn("app", fp); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Learn("mailer", "a"); err != nil {
		t.Fatal(err)
	}
	if skipped != 0 {
		t.Fatal("counted before the registry was full")
	}
	// Full: nothing more is recorded, nothing fails, each one is counted.
	for _, fp := range []string{"c", "d", "c"} {
		if err := r.Learn("app", fp); err != nil {
			t.Fatalf("learning past the cap failed: %v", err)
		}
		if r.Known("app", fp) {
			t.Fatalf("shape %s recorded past the cap", fp)
		}
	}
	if skipped != 3 {
		t.Fatalf("%d shapes counted as not learned, want 3", skipped)
	}
	// A known shape is not a new one.
	if err := r.Learn("app", "a"); err != nil || skipped != 3 {
		t.Fatalf("known shape counted: %d %v", skipped, err)
	}
	e, err := OpenShapes(path, ShapesEnforce)
	if err != nil {
		t.Fatal(err)
	}
	if !e.Known("app", "a") || !e.Known("app", "b") || !e.Known("mailer", "a") || e.Known("app", "c") {
		t.Fatal("persisted registry does not hold exactly the capped set")
	}
}
