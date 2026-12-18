package wire

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

const mailPolicyYAML = `
backend: {dsn: "root:x@tcp(127.0.0.1:3306)/"}
users:
  app: {password: p, role: app}
  mailer: {password: p, role: mailer}
roles:
  app: {plaintext_budget: 10/min}
  mailer: {actions: [SEND_MAIL], plaintext_budget: 0}
tables:
  customers:
    subject: id
    sensitive:
      email: {normalize: email, mask: email}
smtp:
  templates:
    welcome: {subject: "Hi", body: "Hello {{name}}"}
`

type sent struct {
	to, tpl string
	vars    map[string]string
}

type fakeMailer struct {
	sent []sent
	fail bool
}

func (m *fakeMailer) Send(_ time.Time, to, tpl string, vars map[string]string) error {
	if m.fail {
		return errors.New("down")
	}
	m.sent = append(m.sent, sent{to, tpl, vars})
	return nil
}

func (m *fakeMailer) HasTemplate(name string) bool { return name == "welcome" }

type denyApprover struct{ reqs []policy.ApprovalRequest }

func (d *denyApprover) Approve(_ context.Context, req policy.ApprovalRequest) error {
	d.reqs = append(d.reqs, req)
	return errors.New("denied")
}

func mailEngine(t *testing.T, role string, m Mailer, ap policy.Approver) *hushEngine {
	t.Helper()
	pol, err := policy.Parse([]byte(mailPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}
	e := testEngine()
	e.sh.pol = pol
	e.sh.opt.Mailer = m
	e.sh.opt.Approver = ap
	e.role = role
	return e
}

func mailPlan(t *testing.T, q string) *sqlx.Plan {
	t.Helper()
	pol, err := policy.Parse([]byte(mailPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}
	p, err := sqlx.Classify(q, pol, func(string, string) ([]sqlx.Column, error) {
		return []sqlx.Column{{Name: "id", Type: "bigint"}, {Name: "email", Type: "varbinary(1065)"}, {Name: "email__bidx", Type: "binary(16)"}}, nil
	})
	if err != nil || p.Action != sqlx.ActionRewrite {
		t.Fatalf("%q: %v %+v", q, err, p)
	}
	return p
}

func rejectCode(err error) string {
	var r *sqlx.Reject
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

// The engine has no backend connection: any fetch would panic, so these
// prove the checks run before anything is fetched or sent.
func TestSendMailChecksBeforeFetch(t *testing.T) {
	q := "SELECT SEND_MAIL(email, 'welcome', ?) FROM customers WHERE id = ?"
	plan := mailPlan(t, q)
	args := []any{`{"name":"Ada"}`, int64(1)}

	m := &fakeMailer{}
	deny := &denyApprover{}
	e := mailEngine(t, "mailer", m, deny)
	if _, err := e.run(plan, args, false); rejectCode(err) != sqlx.CodeNotPermitted {
		t.Fatalf("denying approver: %v", err)
	}
	if len(deny.reqs) != 1 || len(m.sent) != 0 {
		t.Fatalf("approver calls %d, sent %d", len(deny.reqs), len(m.sent))
	}
	if r := deny.reqs[0]; r.Role != "mailer" || r.Action != policy.ActionSendMail || r.Table != "customers" ||
		r.Column != "email" || r.Shape != plan.Shape {
		t.Errorf("request %+v", r)
	}

	deny = &denyApprover{}
	e = mailEngine(t, "app", m, deny)
	if _, err := e.run(plan, args, false); rejectCode(err) != sqlx.CodeNotPermitted {
		t.Fatalf("role without action: %v", err)
	}
	if len(deny.reqs) != 0 {
		t.Error("approver asked before the role check")
	}
	e = mailEngine(t, "nosuchrole", m, nil)
	if _, err := e.run(plan, args, false); rejectCode(err) != sqlx.CodeNotPermitted {
		t.Fatalf("unknown role: %v", err)
	}

	e = mailEngine(t, "mailer", m, nil)
	if _, err := e.run(mailPlan(t, "SELECT SEND_MAIL(email, 'nosuch') FROM customers"), nil, true); rejectCode(err) != sqlx.CodeUnsupported {
		t.Fatalf("unknown template: %v", err)
	}
	for _, v := range []any{nil, int64(1), "", "[1]", "null", `"x"`, `{"a":null}`, `{"a":{"b":"c"}}`, `{"a":[1]}`, `{"a":"b"} x`, `{"a":"b"}{}`, `{`} {
		if _, err := e.run(plan, []any{v, int64(1)}, false); rejectCode(err) != sqlx.CodeUnsupported {
			t.Errorf("vars %v: %v", v, err)
		}
	}
	if len(m.sent) != 0 {
		t.Fatal("mail sent by a rejected statement")
	}
}

func TestMailVars(t *testing.T) {
	v := &sqlx.Value{Param: 0}
	got, err := mailVars(v, []any{mysql.TypedBytes{Type: mysql.MYSQL_TYPE_VAR_STRING, Bytes: []byte(` {"s":"x","n":1.50,"b":true} `)}})
	if err != nil || len(got) != 3 || got["s"] != "x" || got["n"] != "1.50" || got["b"] != "true" {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := mailVars(nil, nil); err != nil || len(got) != 0 {
		t.Fatalf("no vars: %v %v", got, err)
	}
}

func TestSendMailRows(t *testing.T) {
	plan := mailPlan(t, "SELECT SEND_MAIL(email, 'welcome', '{\"name\":\"Ada\"}') AS s, email FROM customers")
	res := plan.Stmt.Result
	m := &fakeMailer{}
	e := mailEngine(t, "mailer", m, nil)
	if err := e.startMail(plan, res, nil); err != nil {
		t.Fatal(err)
	}
	ct, err := e.sh.cr.Encrypt("customers", "email", "7", []byte("ada@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	fields := []*mysql.Field{
		field("s", mysql.MYSQL_TYPE_VAR_STRING, mysql.BINARY_FLAG, 63),
		field("email", mysql.MYSQL_TYPE_VAR_STRING, mysql.BINARY_FLAG, 63),
		field("__hush_subj", mysql.MYSQL_TYPE_VAR_STRING, 0, 255),
	}
	row := func(stored []byte, subj string) []byte {
		var b []byte
		for _, v := range [][]byte{stored, stored} {
			if v == nil {
				b = append(b, 0xfb)
			} else {
				b = append(b, mysql.PutLengthEncodedString(v)...)
			}
		}
		return append(b, mysql.PutLengthEncodedString([]byte(subj))...)
	}
	rows := []mysql.RowData{row(ct, "7"), row(nil, "8"), row([]byte("garbage"), "9"), row(ct, "8")}
	r := &mysql.Result{Resultset: &mysql.Resultset{Fields: fields, RowDatas: rows}}
	out, err := e.mask(r, res, false)
	if err != nil {
		t.Fatal(err)
	}
	if f := out.Fields[0]; string(f.Name) != "s" || f.Type != mysql.MYSQL_TYPE_VAR_STRING || f.Flag&mysql.BINARY_FLAG != 0 {
		t.Errorf("action field %+v", f)
	}
	want := []string{"queued", "failed", "failed", "failed"}
	for i, rd := range out.RowDatas {
		if strings.Contains(string(rd), "ada@example.com") {
			t.Fatal("plaintext in result")
		}
		cells, err := splitRow(rd, out.Fields, false)
		if err != nil {
			t.Fatal(err)
		}
		if string(cells[0].val) != want[i] {
			t.Errorf("row %d: %q want %q", i, cells[0].val, want[i])
		}
	}
	if len(m.sent) != 1 || m.sent[0].to != "ada@example.com" || m.sent[0].tpl != "welcome" || m.sent[0].vars["name"] != "Ada" {
		t.Fatalf("sent %+v", m.sent)
	}
	if !e.mail.failed {
		t.Error("failed rows not recorded")
	}

	e = mailEngine(t, "mailer", nil, nil)
	if err := e.startMail(plan, res, nil); err != nil {
		t.Fatal(err)
	}
	out, err = e.mask(&mysql.Result{Resultset: &mysql.Resultset{Fields: fields, RowDatas: rows[:1]}}, res, false)
	if err != nil {
		t.Fatal(err)
	}
	if cells, _ := splitRow(out.RowDatas[0], out.Fields, false); string(cells[0].val) != "failed" {
		t.Error("no mailer must fail every row")
	}
}
