package policy

import (
	"strings"
	"testing"
	"time"
)

const minimal = "backend: {dsn: x@tcp(h)/}\n"

func TestHardeningDefaults(t *testing.T) {
	p, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	st := p.SubjectTokens
	if st.RequireTbl || st.Audience != "" || st.Issuer != "" || st.MaxLifetime != 0 || st.RevokedFile != "" || len(st.PublicKeys) != 0 {
		t.Fatalf("subject_tokens defaults: %+v", st)
	}
	if p.Audit.Key != "" || p.Audit.Sync != AuditSyncNone || p.Audit.OnFailure != AuditOnFailureReport {
		t.Fatalf("audit defaults: %+v", p.Audit)
	}
	for name, r := range p.Roles {
		if r.BudgetScope != BudgetScopeRole {
			t.Fatalf("role %s scope %q", name, r.BudgetScope)
		}
	}
	// A policy without an audit section keeps valid defaults too.
	if p, err = Parse([]byte(minimal)); err != nil || p.Audit.Sync != AuditSyncNone || p.Audit.OnFailure != AuditOnFailureReport {
		t.Fatalf("minimal: %+v %v", p, err)
	}
}

func TestHardeningOptions(t *testing.T) {
	p, err := Parse([]byte(minimal + `
keys: {path: /k/master.key}
subject_tokens:
  public_key: /k/a.pub
  public_keys: [/k/b.pub, /k/c.pub]
  require_tbl: true
  audience: hushsql
  issuer: https://auth.example.test
  max_lifetime: 15m
  revoked_file: /k/revoked.txt
roles:
  a: {plaintext_budget: 5/min, budget_scope: user}
  b: {plaintext_budget: 5/min, budget_scope: session}
  c: {plaintext_budget: 5/min, budget_scope: role}
audit: {path: /a.jsonl, key: /k/audit.key, sync: always, on_failure: reject}
`))
	if err != nil {
		t.Fatal(err)
	}
	st := p.SubjectTokens
	if !st.RequireTbl || st.Audience != "hushsql" || st.Issuer != "https://auth.example.test" ||
		time.Duration(st.MaxLifetime) != 15*time.Minute || st.RevokedFile != "/k/revoked.txt" ||
		len(st.PublicKeys) != 2 || st.PublicKeys[1] != "/k/c.pub" || st.PublicKey != "/k/a.pub" {
		t.Fatalf("subject_tokens: %+v", st)
	}
	if p.Audit.Key != "/k/audit.key" || p.Audit.Sync != AuditSyncAlways || p.Audit.OnFailure != AuditOnFailureReject {
		t.Fatalf("audit: %+v", p.Audit)
	}
	if p.Roles["a"].BudgetScope != BudgetScopeUser || p.Roles["b"].BudgetScope != BudgetScopeSession || p.Roles["c"].BudgetScope != BudgetScopeRole {
		t.Fatalf("scopes: %+v %+v %+v", p.Roles["a"], p.Roles["b"], p.Roles["c"])
	}
	if p, err := Parse([]byte(minimal + "subject_tokens: {public_keys: [/k/b.pub], max_lifetime: 90s}\naudit: {path: /a, sync: interval}\n")); err != nil ||
		time.Duration(p.SubjectTokens.MaxLifetime) != 90*time.Second || p.Audit.Sync != AuditSyncInterval {
		t.Fatalf("public_keys only: %v", err)
	}
}

func TestHardeningRejects(t *testing.T) {
	for name, y := range map[string]string{
		"scope":                  "roles: {a: {budget_scope: tenant}}",
		"scope case":             "roles: {a: {budget_scope: User}}",
		"sync":                   "audit: {path: /a, sync: sometimes}",
		"on_failure":             "audit: {path: /a, on_failure: ignore}",
		"audit key without path": "audit: {key: /k/audit.key}",
		"sync without path":      "audit: {sync: always}",
		"reject without path":    "audit: {on_failure: reject}",
		"audit key is master":    "keys: {path: /k/master.key}\naudit: {path: /a, key: /k/master.key}",
		"lifetime zero":          "subject_tokens: {public_key: /p, max_lifetime: 0s}",
		"lifetime negative":      "subject_tokens: {public_key: /p, max_lifetime: -5m}",
		"lifetime bare number":   "subject_tokens: {public_key: /p, max_lifetime: 900}",
		"lifetime sub-second":    "subject_tokens: {public_key: /p, max_lifetime: 1500ms}",
		"lifetime list":          "subject_tokens: {public_key: /p, max_lifetime: [5m]}",
		"empty key path":         `subject_tokens: {public_keys: ["/p", ""]}`,
		"require_tbl, no key":    "subject_tokens: {require_tbl: true}",
		"audience, no key":       "subject_tokens: {audience: x}",
		"issuer, no key":         "subject_tokens: {issuer: x}",
		"lifetime, no key":       "subject_tokens: {max_lifetime: 5m}",
		"revoked, no key":        "subject_tokens: {revoked_file: /r}",
		"unknown token option":   "subject_tokens: {public_key: /p, require_aud: true}",
		"unknown audit option":   "audit: {path: /a, fsync: true}",
	} {
		if _, err := Parse([]byte(minimal + y + "\n")); err == nil || !strings.HasPrefix(err.Error(), "policy:") {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

func TestBudgetScopes(t *testing.T) {
	p, err := Parse([]byte(minimal + `roles:
  byrole: {plaintext_budget: 2/min}
  byuser: {plaintext_budget: 2/min, budget_scope: user}
  bysess: {plaintext_budget: 2/min, budget_scope: session}
  zero: {plaintext_budget: 0, budget_scope: session}
`))
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(6000, 0)
	b := NewBudgets(p, func() time.Time { return clock })
	take := func(role, user string, sess uint32, n int) int {
		got := 0
		for i := 0; i < n; i++ {
			if b.TakeFor(role, user, sess) {
				got++
			}
		}
		return got
	}
	// role: one counter whatever the user or session.
	if a, c := take("byrole", "u1", 1, 5), take("byrole", "u2", 2, 5); a != 2 || c != 0 {
		t.Fatalf("role scope: %d %d", a, c)
	}
	// user: per user, shared by that user's sessions.
	if a, c, d := take("byuser", "u1", 1, 5), take("byuser", "u1", 2, 5), take("byuser", "u2", 3, 5); a != 2 || c != 0 || d != 2 {
		t.Fatalf("user scope: %d %d %d", a, c, d)
	}
	// session: per connection, even for the same user.
	if a, c := take("bysess", "u1", 1, 5), take("bysess", "u1", 2, 5); a != 2 || c != 2 {
		t.Fatalf("session scope: %d %d", a, c)
	}
	// Counters of different roles and scopes never mix.
	if take("bysess", "u1", 1, 1) != 0 || take("byuser", "u1", 9, 1) != 0 {
		t.Fatal("exhausted counter granted")
	}
	if take("zero", "u", 1, 3) != 0 || take("missing", "u", 1, 3) != 0 {
		t.Fatal("zero budget or unknown role granted")
	}
	clock = clock.Add(time.Minute)
	if take("bysess", "u1", 1, 5) != 2 || take("byuser", "u1", 1, 5) != 2 || take("byrole", "x", 7, 5) != 2 {
		t.Fatal("new window did not reset every counter")
	}
	if len(b.used) != 3 {
		t.Fatalf("old window counters were kept: %d", len(b.used))
	}
	var nb *Budgets
	if nb.TakeFor("byrole", "u", 1) {
		t.Fatal("nil budgets granted")
	}
}
