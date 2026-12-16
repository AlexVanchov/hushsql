package wire

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
	"github.com/AlexVanchov/hushsql/internal/subject"
)

// Review finding 3: backend errors on protected tables keep code and state only.
func TestReviewScrubBackendError(t *testing.T) {
	be := &mysql.MyError{Code: mysql.ER_DUP_ENTRY, State: "23000", Message: "Duplicate entry '\x8f\x01\xfe' for key 'customers.email__bidx'"}
	err := scrubErr(be)
	var me *mysql.MyError
	if !errors.As(err, &me) || me.Code != mysql.ER_DUP_ENTRY || me.State != "23000" {
		t.Fatalf("code/state lost: %v", err)
	}
	if strings.Contains(me.Message, "\x8f") || strings.Contains(me.Message, "Duplicate entry") || strings.Contains(me.Message, "bidx") {
		t.Fatalf("message not scrubbed: %q", me.Message)
	}
	rj := &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "x"}
	if scrubErr(rj) != error(rj) || scrubErr(nil) != nil {
		t.Fatal("rejections and nil must pass unchanged")
	}
}

// Review finding 4: a token with a tbl claim reveals only in that table.
func TestReviewTokenTable(t *testing.T) {
	pol, err := policy.Parse([]byte("backend: {dsn: x@tcp(h)/}\nroles: {app: {plaintext_budget: 100/min}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_800_000_000, 0)
	now := func() time.Time { return clock }
	e := testEngine()
	e.role = "app"
	e.sh.opt = Options{Budgets: policy.NewBudgets(pol, now), Now: now}
	cust := &sqlx.Sensitive{Table: "customers", Column: "email", Mask: "email"}
	acct := &sqlx.Sensitive{Table: "accounts", Column: "email", Mask: "email"}
	ctC, _ := e.sh.cr.Encrypt("customers", "email", "5", []byte("c@cust.test"))
	ctA, _ := e.sh.cr.Encrypt("accounts", "email", "5", []byte("a@acct.test"))
	for _, c := range []struct {
		tbl          string
		wantC, wantA string
	}{
		{"", "c@cust.test", "a@acct.test"},
		{"customers", "c@cust.test", "***@acct.test"},
		{"CUSTOMERS", "c@cust.test", "***@acct.test"},
		{"accounts", "***@cust.test", "a@acct.test"},
		{"other", "***@cust.test", "***@acct.test"},
	} {
		e.claims = &subject.Claims{Sub: "5", Exp: clock.Unix() + 60, Tbl: c.tbl}
		if got := e.cellValue(cust, "5", ctC); got != c.wantC {
			t.Errorf("tbl %q customers: %q want %q", c.tbl, got, c.wantC)
		}
		if got := e.cellValue(acct, "5", ctA); got != c.wantA {
			t.Errorf("tbl %q accounts: %q want %q", c.tbl, got, c.wantA)
		}
	}
}

// Review finding 5: a mask is never computed from a value that did not
// decrypt for this row, column and table.
func TestReviewMaskNeedsDecryption(t *testing.T) {
	e := testEngine()
	email := &sqlx.Sensitive{Table: "customers", Column: "email", Mask: "email"}
	phone := &sqlx.Sensitive{Table: "customers", Column: "phone", Mask: "last4"}
	ct7, _ := e.sh.cr.Encrypt("customers", "email", "7", []byte("alice@example.com"))
	ph7, _ := e.sh.cr.Encrypt("customers", "phone", "7", []byte("+1 555 000 1234"))
	other, _ := e.sh.cr.Encrypt("accounts", "email", "7", []byte("alice@example.com"))
	tampered := append([]byte(nil), ct7...)
	tampered[len(tampered)-1] ^= 1
	for _, c := range []struct {
		col     *sqlx.Sensitive
		subject string
		stored  []byte
		want    string
	}{
		{email, "7", ct7, "***@example.com"},
		{email, "8", ct7, "****"},                         // copied to another row
		{email, "7", ph7, "****"},                         // copied from another column
		{phone, "7", ct7, "****"},                         // copied to another column
		{email, "7", other, "****"},                       // copied from another table
		{email, "7", tampered, "****"},                    // modified ciphertext
		{email, "7", ct7[:20], "****"},                    // truncated
		{email, "7", []byte("alice@example.com"), "****"}, // plaintext written around the server
	} {
		if got := e.cellValue(c.col, c.subject, c.stored); got != c.want {
			t.Errorf("%s/%s subject %s: %q want %q", c.col.Table, c.col.Column, c.subject, got, c.want)
		}
	}
	for _, c := range []struct{ kind, in, want string }{
		{"email", "a@b@evil.test", "***@evil.test"},
		{"email", "no-at-sign", "****"},
		{"email", "trailing@", "****"},
		{"last4", "1234", "****"},
		{"last4", "12345", "****2345"},
		{"last4", "\xff\xfe\xfd\xfc\xfb", "****����"},
		{"full", "secret", "****"},
		{"", "secret", "****"},
		{"bogus", "secret", "****"},
	} {
		if got := policy.Mask(c.kind, c.in); got != c.want {
			t.Errorf("Mask(%q, %q) = %q want %q", c.kind, c.in, got, c.want)
		}
	}
}
