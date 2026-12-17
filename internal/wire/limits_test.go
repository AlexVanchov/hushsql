package wire

import (
	"strings"
	"testing"

	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/metrics"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

func limitPlan(t *testing.T, q string) *sqlx.Plan {
	t.Helper()
	pol, err := policy.Parse([]byte(mailPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}
	p, err := sqlx.Classify(q, pol, func(string, string) ([]sqlx.Column, error) {
		return []sqlx.Column{{Name: "id", Type: "bigint"}, {Name: "email", Type: "varbinary(1065)"}, {Name: "email__bidx", Type: "binary(16)"}}, nil
	})
	if err != nil {
		t.Fatalf("%q: %v", q, err)
	}
	return p
}

func TestStatementLimitsOnProtectedTables(t *testing.T) {
	e := mailEngine(t, "app", nil, nil)
	e.sh.lim = policy.Limits{MaxParameters: 3, MaxInList: 2}
	in := func(n int) string {
		v := make([]string, n)
		for i := range v {
			v[i] = "'a" + string(rune('a'+i)) + "@x.test'"
		}
		return strings.Join(v, ", ")
	}
	for q, want := range map[string]string{
		"SELECT id FROM customers WHERE id IN (?, ?, ?)":                               "",
		"SELECT id FROM customers WHERE id IN (?, ?, ?, ?)":                            "too many parameters",
		"SELECT id FROM customers WHERE email IN (" + in(2) + ")":                      "",
		"SELECT id FROM customers WHERE email IN (" + in(3) + ")":                      "too many values compared",
		"SELECT id FROM customers WHERE email = 'a@x.test' OR email = 'b@x.test'":      "",
		"SELECT id FROM customers WHERE email = ? OR email = ? OR email = ?":           "too many values compared",
		"DELETE FROM customers WHERE email IN (" + in(3) + ")":                         "too many values compared",
		"UPDATE customers SET email = 'n@x.test' WHERE email IN (" + in(3) + ")":       "too many values compared",
		"UPDATE customers SET email = 'n@x.test' WHERE email IN (" + in(2) + ")":       "",
		"SELECT id FROM customers WHERE id IN (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)": "",
	} {
		plan := limitPlan(t, q)
		if plan.Action == sqlx.ActionReject {
			t.Errorf("%q: rejected by the classifier", q)
			continue
		}
		r := e.limited(plan)
		switch {
		case want == "" && r != nil:
			t.Errorf("%q: %v", q, r)
		case want != "" && (r == nil || r.Code != CodeLimit || !strings.Contains(r.Msg, want)):
			t.Errorf("%q: %v, want %s", q, r, want)
		}
	}

	// Statements that touch no protected table are not counted here.
	plain := limitPlan(t, "SELECT ?, ?, ?, ?, ?, ?")
	if len(plain.Tables) != 0 || e.limited(plain) != nil {
		t.Fatal("pass-through statement limited")
	}
	// A negative limit is off.
	e.sh.lim = policy.Limits{MaxParameters: -1, MaxInList: -1}
	if r := e.limited(limitPlan(t, "SELECT id FROM customers WHERE email IN ("+in(20)+") AND id IN (?, ?, ?, ?, ?)")); r != nil {
		t.Fatalf("limits off: %v", r)
	}
}

func TestMailJSONLimit(t *testing.T) {
	m := &fakeMailer{}
	e := mailEngine(t, "mailer", m, nil)
	e.sh.lim = policy.Limits{MaxMailJSONBytes: 64}
	before := metrics.LimitsHit.Value("mail_json_bytes")
	big := `{"name":"` + strings.Repeat("z", 100) + `"}`
	// No backend is attached: the rejection comes before any row is fetched.
	plan := mailPlan(t, "SELECT SEND_MAIL(email, 'welcome', ?) FROM customers WHERE id = ?")
	for _, v := range []any{big, []byte(big), mysql.TypedBytes{Type: mysql.MYSQL_TYPE_VAR_STRING, Bytes: []byte(big)}} {
		if _, err := e.run(plan, []any{v, int64(1)}, false); rejectCode(err) != CodeLimit {
			t.Fatalf("%T over the limit: %v", v, err)
		}
	}
	lit := mailPlan(t, "SELECT SEND_MAIL(email, 'welcome', '"+big+"') FROM customers WHERE id = 1")
	if _, err := e.run(lit, nil, true); rejectCode(err) != CodeLimit {
		t.Fatalf("literal over the limit: %v", err)
	}
	if len(m.sent) != 0 {
		t.Fatal("mail sent by a rejected statement")
	}
	if metrics.LimitsHit.Value("mail_json_bytes") != before+4 {
		t.Fatal("limit not counted")
	}
}

func TestValueLen(t *testing.T) {
	if valueLen("abc") != 3 || valueLen([]byte("ab")) != 2 || valueLen(mysql.TypedBytes{Bytes: []byte("a")}) != 1 || valueLen(int64(5)) != 0 || valueLen(nil) != 0 {
		t.Fatal("valueLen")
	}
}
