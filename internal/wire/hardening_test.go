package wire

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/audit"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
	"github.com/AlexVanchov/hushsql/internal/subject"
)

// issuer signs subject tokens for a verifier built from its public key.
type issuer struct {
	priv    ed25519.PrivateKey
	pubPath string
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "auth.pub")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &issuer{priv: priv, pubPath: p}
}

func (i *issuer) token(payload string) string {
	enc := base64.RawURLEncoding
	in := enc.EncodeToString([]byte(`{"alg":"EdDSA"}`)) + "." + enc.EncodeToString([]byte(payload))
	return in + "." + enc.EncodeToString(ed25519.Sign(i.priv, []byte(in)))
}

// A token set on a session is re-validated at every reveal: expiry and
// revocation end the reveals of a connection that stays open.
func TestRevealRevalidatesSessionToken(t *testing.T) {
	pol, err := policy.Parse([]byte("backend: {dsn: x@tcp(h)/}\nroles: {app: {plaintext_budget: 3/min}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	iss := newIssuer(t)
	revoked := filepath.Join(t.TempDir(), "revoked.txt")
	if err := os.WriteFile(revoked, []byte("#end 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	v, err := subject.New(subject.Config{PublicKey: iss.pubPath, Options: subject.Options{RevokedFile: revoked}})
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_800_000_000, 0)
	now := func() time.Time { return clock }
	e := testEngine()
	e.role = "app"
	e.sh.opt = Options{Budgets: policy.NewBudgets(pol, now), Now: now, Verifier: v}
	col := &sqlx.Sensitive{Table: "customers", Column: "phone", Mask: "last4"}
	ct, _ := e.sh.cr.Encrypt("customers", "phone", "12", []byte("+1 555 000 1234"))
	const plain, masked = "+1 555 000 1234", "****1234"

	session := func(jti string, exp int64) {
		t.Helper()
		c, err := v.Verify(iss.token(fmt.Sprintf(`{"sub":"12","exp":%d,"jti":"%s"}`, exp, jti)), clock)
		if err != nil {
			t.Fatal(err)
		}
		e.claims = c
	}

	// Expiry while the session stays open.
	session("j-exp", clock.Unix()+30)
	if got := e.cellValue(col, "12", ct); got != plain {
		t.Fatalf("valid token: %q", got)
	}
	clock = clock.Add(29 * time.Second)
	if got := e.cellValue(col, "12", ct); got != plain {
		t.Fatalf("one second before exp: %q", got)
	}
	clock = clock.Add(time.Second)
	e.stats = revealStats{}
	if got := e.cellValue(col, "12", ct); got != masked || e.stats.denied || e.stats.revealed != 0 {
		t.Fatalf("revealed at exp: %q %+v", got, e.stats)
	}

	// Revocation of the jti while the session stays open.
	clock = clock.Add(time.Minute) // fresh budget window
	session("j-rev", clock.Unix()+3600)
	if got := e.cellValue(col, "12", ct); got != plain {
		t.Fatalf("before revocation: %q", got)
	}
	if err := os.WriteFile(revoked, []byte("j-rev\n#end 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Second)
	e.stats = revealStats{}
	for i := 0; i < 5; i++ {
		if got := e.cellValue(col, "12", ct); got != masked {
			t.Fatalf("revealed after revocation: %q", got)
		}
	}
	// A revoked token is not a budget overrun and spends no budget.
	if e.stats.denied || e.stats.revealed != 0 {
		t.Fatalf("revoked token touched the budget: %+v", e.stats)
	}
	session("j-new", clock.Unix()+3600)
	for i := 0; i < 2; i++ { // 1 used before revocation + 2 = the minute's 3
		if got := e.cellValue(col, "12", ct); got != plain {
			t.Fatalf("budget was spent by the revoked token (reveal %d): %q", i, got)
		}
	}

	// Revocation of the whole subject.
	if err := os.WriteFile(revoked, []byte("sub:12\n#end 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	if got := e.cellValue(col, "12", ct); got != masked {
		t.Fatalf("revealed after subject revocation: %q", got)
	}

	// The list becomes unreadable: nothing is revealed until it is back.
	os.WriteFile(revoked, []byte("#end 0\n"), 0o644)
	clock = clock.Add(time.Second)
	if got := e.cellValue(col, "12", ct); got != plain {
		t.Fatalf("cleared list: %q", got)
	}
	os.Remove(revoked)
	clock = clock.Add(time.Second)
	if got := e.cellValue(col, "12", ct); got != masked {
		t.Fatalf("revealed with an unreadable revocation list: %q", got)
	}
}

func TestBudgetScopeSession(t *testing.T) {
	pol, err := policy.Parse([]byte("backend: {dsn: x@tcp(h)/}\nroles:\n  app: {plaintext_budget: 2/min, budget_scope: session}\n  shared: {plaintext_budget: 2/min}\n"))
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_800_000_000, 0)
	now := func() time.Time { return clock }
	budgets := policy.NewBudgets(pol, now)
	col := &sqlx.Sensitive{Table: "customers", Column: "phone", Mask: "last4"}
	mk := func(role string, conn uint32) *hushEngine {
		e := testEngine()
		e.role = role
		e.sess = &Session{User: "u", Role: role, ConnID: conn}
		e.sh.opt = Options{Budgets: budgets, Now: now}
		e.claims = &subject.Claims{Sub: "12", Exp: clock.Unix() + 60}
		return e
	}
	reveals := func(e *hushEngine) int {
		ct, _ := e.sh.cr.Encrypt("customers", "phone", "12", []byte("+1 555 000 1234"))
		n := 0
		for i := 0; i < 5; i++ {
			if e.cellValue(col, "12", ct) == "+1 555 000 1234" {
				n++
			}
		}
		return n
	}
	// Scope session: a busy session does not use up another session's minute.
	if a, b := reveals(mk("app", 1)), reveals(mk("app", 2)); a != 2 || b != 2 {
		t.Fatalf("session scope: %d and %d reveals, want 2 and 2", a, b)
	}
	// Default scope: the role's sessions share one counter.
	if a, b := reveals(mk("shared", 1)), reveals(mk("shared", 2)); a != 2 || b != 0 {
		t.Fatalf("role scope: %d and %d reveals, want 2 and 0", a, b)
	}
}

const hardeningPolicy = `
backend: {dsn: "x@tcp(h)/"}
tables: {customers: {subject: id, sensitive: {email: {}}}}
roles: {app: {plaintext_budget: 0}}
`

// queryEngine is an engine wired to the fake backend with an audit log.
func queryEngine(t *testing.T, attempt bool) (*hushEngine, *fakeBackend, *audit.Log, string) {
	t.Helper()
	pol, err := policy.Parse([]byte(hardeningPolicy))
	if err != nil {
		t.Fatal(err)
	}
	f := startFake(t)
	be, err := client.Connect(f.addr, "root", "pw", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	e := testEngine()
	e.sh.pol = pol
	e.sh.opt.Audit = l
	e.sh.opt.AuditAttempt = attempt
	e.role = "app"
	e.be = be
	e.cache = map[string][]sqlx.Column{".customers": {
		{Name: "id", Type: "bigint"}, {Name: "note", Type: "varchar(20)"},
		{Name: "email", Type: "varbinary(1065)"}, {Name: "email__bidx", Type: "binary(16)"},
	}}
	return e, f, l, path
}

func outcomes(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		i := strings.Index(line, `"outcome":"`)
		rest := line[i+len(`"outcome":"`):]
		out = append(out, rest[:strings.Index(rest, `"`)])
	}
	return out
}

func (f *fakeBackend) ran(sub string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, q := range f.queries {
		if strings.Contains(q, sub) {
			n++
		}
	}
	return n
}

const protectedWrite = "DELETE FROM customers WHERE id = 5"

// sentWrite is how protectedWrite reaches the backend (re-serialized).
const sentWrite = "DELETE FROM `customers`"

func TestAuditAttemptBeforeExecution(t *testing.T) {
	e, f, l, path := queryEngine(t, true)
	if _, err := e.Query(protectedWrite); err != nil {
		t.Fatal(err)
	}
	if f.ran(sentWrite) != 1 {
		t.Fatalf("backend queries: %v", f.queries)
	}
	if got := outcomes(t, path); len(got) != 2 || got[0] != "attempt" || got[1] != "ok" {
		t.Fatalf("outcomes %v, want [attempt ok]", got)
	}
	// Statements that touch no protected table get no attempt entry.
	if _, err := e.Query("DELETE FROM other WHERE id = 5"); err != nil {
		t.Fatal(err)
	}
	if got := outcomes(t, path); len(got) != 2 {
		t.Fatalf("pass-through statement audited: %v", got)
	}
	// A rejected statement is audited once, as before.
	if _, err := e.Query("SELECT * FROM customers ORDER BY email"); err == nil {
		t.Fatal("ORDER BY on a sensitive column accepted")
	}
	if got := outcomes(t, path); len(got) != 3 || got[2] != "rejected:HSH001" {
		t.Fatalf("outcomes %v", got)
	}

	// The log stops working: the statement is refused and never reaches the backend.
	_ = l.Close()
	before := f.ran(sentWrite)
	for i := 0; i < 3; i++ {
		_, err := e.Query(protectedWrite)
		if !errors.Is(err, errAudit) {
			t.Fatalf("statement with a dead audit log: %v", err)
		}
	}
	if f.ran(sentWrite) != before {
		t.Fatal("statement executed although its attempt could not be audited")
	}
	// Prepared statements take the same path.
	ps := &Prepared{Handle: &hushStmt{sql: protectedWrite, plan: mustClassify(t, e, protectedWrite), gen: e.sh.gen.Load()}}
	if _, err := e.Execute(ps, nil); !errors.Is(err, errAudit) || f.ran(sentWrite) != before {
		t.Fatalf("prepared statement with a dead audit log: %v", err)
	}
	// Other tables are not held back by the audit log.
	if _, err := e.Query("DELETE FROM other WHERE id = 6"); err != nil {
		t.Fatalf("unprotected statement: %v", err)
	}

	// It works again (a new log on the same file): statements run again.
	nl, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer nl.Close()
	e.sh.opt.Audit = nl
	if _, err := e.Query(protectedWrite); err != nil {
		t.Fatal(err)
	}
	if f.ran(sentWrite) != before+1 {
		t.Fatalf("statement did not run after the log recovered: %v", f.queries)
	}
	if n, err := audit.Verify(path); err != nil || n != 5 {
		t.Fatalf("audit log: %d entries, %v", n, err)
	}
}

func mustClassify(t *testing.T, e *hushEngine, q string) *sqlx.Plan {
	t.Helper()
	p, err := sqlx.Classify(q, e.sh.pol, e.columns)
	if err != nil || p.Action != sqlx.ActionRewrite {
		t.Fatalf("classify %q: %v", q, err)
	}
	return p
}

// Default (on_failure: report): no attempt entry, and the statement has
// already run when the audit append fails.
func TestAuditDefaultKeepsOrdering(t *testing.T) {
	e, f, l, path := queryEngine(t, false)
	if _, err := e.Query(protectedWrite); err != nil {
		t.Fatal(err)
	}
	if got := outcomes(t, path); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("outcomes %v, want [ok]", got)
	}
	_ = l.Close()
	if _, err := e.Query(protectedWrite); !errors.Is(err, errAudit) {
		t.Fatalf("err %v", err)
	}
	if f.ran(sentWrite) != 2 {
		t.Fatalf("default mode should execute before auditing: %v", f.queries)
	}
}

func TestAuditBackendError(t *testing.T) {
	e, _, l, path := queryEngine(t, false)
	plan := mustClassify(t, e, protectedWrite)
	dup := &mysql.MyError{Code: mysql.ER_DUP_ENTRY, State: "23000", Message: "Duplicate entry 'secret@example.test' for key 'x'"}
	if _, err := e.finish(plan, nil, dup); err != error(dup) {
		t.Fatalf("backend error not passed on: %v", err)
	}
	if _, err := e.finish(plan, nil, errors.New("connection lost: secret")); err == nil {
		t.Fatal("error swallowed")
	}
	// Statements on unprotected tables are not audited.
	if _, err := e.finish(&sqlx.Plan{Shape: "s"}, nil, dup); err != error(dup) {
		t.Fatal(err)
	}
	if got := outcomes(t, path); len(got) != 2 || got[0] != "error:1062" || got[1] != "error" {
		t.Fatalf("outcomes %v", got)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "secret") || strings.Contains(string(data), "Duplicate") {
		t.Fatal("error message text reached the audit log")
	}
	// The error entry cannot be written: the client sees the audit failure.
	_ = l.Close()
	if _, err := e.finish(plan, nil, dup); !errors.Is(err, errAudit) {
		t.Fatalf("err %v", err)
	}
}
