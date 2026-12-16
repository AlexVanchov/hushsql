package wire

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/audit"
	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
	"github.com/AlexVanchov/hushsql/internal/subject"
)

type testKeys struct{}

func (testKeys) Current() (uint32, []byte, error) { return 1, bytes.Repeat([]byte{7}, 32), nil }
func (testKeys) Key(id uint32) ([]byte, error)    { return bytes.Repeat([]byte{7}, 32), nil }

func field(name string, tp uint8, flag uint16, charset uint16) *mysql.Field {
	f := &mysql.Field{Name: []byte(name), OrgName: []byte(name), Type: tp, Flag: flag, Charset: charset}
	f.Data = f.Dump()
	return f
}

func testEngine() *hushEngine {
	return &hushEngine{sh: &shared{pol: &policy.Policy{}, cr: crypt.NewEngine(testKeys{}), opt: Options{Now: time.Now}}}
}

func TestMaskBinaryAndText(t *testing.T) {
	e := testEngine()
	ct, err := e.sh.cr.Encrypt("customers", "email", "7", []byte("alice@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	fields := []*mysql.Field{
		field("id", mysql.MYSQL_TYPE_LONGLONG, mysql.NOT_NULL_FLAG|mysql.PRI_KEY_FLAG, 63),
		field("email", mysql.MYSQL_TYPE_VAR_STRING, mysql.BINARY_FLAG, 63),
		field("created_at", mysql.MYSQL_TYPE_DATETIME, mysql.BINARY_FLAG, 63),
		field("note", mysql.MYSQL_TYPE_BLOB, mysql.BLOB_FLAG, 255),
		field("phone", mysql.MYSQL_TYPE_VAR_STRING, mysql.BINARY_FLAG, 63),
		field("__hush_subj", mysql.MYSQL_TYPE_VAR_STRING, 0, 255),
	}
	email := &sqlx.Sensitive{Table: "customers", Column: "email", Mask: "email", Type: "varchar(255)"}
	phone := &sqlx.Sensitive{Table: "customers", Column: "phone", Mask: "last4", Type: "varchar(32)"}
	res := &sqlx.Result{Cols: []*sqlx.Sensitive{nil, email, nil, nil, phone}, Hidden: 5}

	date := []byte{7, 0xe8, 0x07, 1, 2, 3, 4, 5}
	// binary row: id=7, email=ct, created_at, note NULL, phone garbage, subject "7"
	bin := []byte{0}
	bitmap := make([]byte, (6+7+2)/8)
	bitmap[(3+2)/8] |= 1 << ((3 + 2) % 8)
	bin = append(bin, bitmap...)
	bin = append(bin, 7, 0, 0, 0, 0, 0, 0, 0)
	bin = append(bin, mysql.PutLengthEncodedString(ct)...)
	bin = append(bin, date...)
	bin = append(bin, mysql.PutLengthEncodedString([]byte("garbage-not-ciphertext"))...)
	bin = append(bin, mysql.PutLengthEncodedString([]byte("7"))...)

	r := &mysql.Result{Status: mysql.SERVER_STATUS_AUTOCOMMIT, Resultset: &mysql.Resultset{Fields: fields, RowDatas: []mysql.RowData{bin}}}
	out, err := e.mask(r, res, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Fields) != 5 || out.Fields[1].Type != mysql.MYSQL_TYPE_VAR_STRING || out.Fields[1].Charset != 255 ||
		out.Fields[1].Flag&mysql.BINARY_FLAG != 0 || out.Fields[1].ColumnLength != 1020 || out.Fields[0] != fields[0] {
		t.Fatalf("fields %+v", out.Fields)
	}
	cells, err := splitRow(out.RowDatas[0], out.Fields, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cells[0].raw, []byte{7, 0, 0, 0, 0, 0, 0, 0}) || string(cells[1].val) != "***@example.com" ||
		!bytes.Equal(cells[2].raw, date) || !cells[3].null || string(cells[4].val) != "****" {
		t.Fatalf("binary cells %+v", cells)
	}

	text := mysql.PutLengthEncodedString([]byte("7"))
	text = append(text, mysql.PutLengthEncodedString(ct)...)
	text = append(text, mysql.PutLengthEncodedString([]byte("2024-01-02 03:04:05"))...)
	text = append(text, 0xfb, 0xfb)
	text = append(text, mysql.PutLengthEncodedString([]byte("8"))...)
	r = &mysql.Result{Resultset: &mysql.Resultset{Fields: fields, RowDatas: []mysql.RowData{text}}}
	out, err = e.mask(r, res, false)
	if err != nil {
		t.Fatal(err)
	}
	cells, err = splitRow(out.RowDatas[0], out.Fields, false)
	if err != nil {
		t.Fatal(err)
	}
	// wrong subject: decryption fails, full mask; NULL stays NULL
	if string(cells[0].val) != "7" || string(cells[1].val) != "****" || string(cells[2].val) != "2024-01-02 03:04:05" ||
		!cells[3].null || !cells[4].null {
		t.Fatalf("text cells %+v", cells)
	}
	if out.RawPkg != nil {
		t.Fatal("raw packet must be cleared")
	}
}

func TestSplitRowRejectsMalformed(t *testing.T) {
	fields := []*mysql.Field{field("a", mysql.MYSQL_TYPE_LONG, 0, 63)}
	if _, err := splitRow([]byte{0, 0, 1, 2}, fields, true); err == nil {
		t.Error("short binary row accepted")
	}
	if _, err := splitRow([]byte{5, 'a'}, fields, false); err == nil {
		t.Error("short text row accepted")
	}
	if _, err := splitRow([]byte{1, 'a', 'b'}, fields, false); err == nil {
		t.Error("trailing bytes accepted")
	}
}

func TestCellValue(t *testing.T) {
	e := testEngine()
	col := &sqlx.Sensitive{Table: "customers", Column: "phone", Mask: "last4"}
	ct, _ := e.sh.cr.Encrypt("customers", "phone", "12", []byte("+1 555 000 1234"))
	for _, c := range []struct {
		subject string
		stored  []byte
		want    string
	}{
		{"12", ct, "****1234"}, {"13", ct, "****"}, {"", ct, "****"}, {"12", nil, "****"}, {"12", []byte{}, "****"},
	} {
		if got := e.cellValue(col, c.subject, c.stored); got != c.want {
			t.Errorf("subject %q: %q want %q", c.subject, got, c.want)
		}
	}
}

func TestFactoryPassThroughWithoutTables(t *testing.T) {
	f := NewEngineFactory(&policy.Policy{}, nil, Options{})
	if _, ok := any(f).(EngineFactory); !ok {
		t.Fatal("not a factory")
	}
}

func TestReveal(t *testing.T) {
	pol, err := policy.Parse([]byte("backend: {dsn: x@tcp(h)/}\nroles: {app: {plaintext_budget: 2/min}, zero: {plaintext_budget: 0}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_800_000_000, 0)
	now := func() time.Time { return clock }
	e := testEngine()
	e.role = "app"
	e.sh.opt = Options{Budgets: policy.NewBudgets(pol, now), Now: now}
	col := &sqlx.Sensitive{Table: "customers", Column: "phone", Mask: "last4"}
	ct12, _ := e.sh.cr.Encrypt("customers", "phone", "12", []byte("+1 555 000 1234"))
	ct13, _ := e.sh.cr.Encrypt("customers", "phone", "13", []byte("+1 555 000 9876"))

	if got := e.cellValue(col, "12", ct12); got != "****1234" {
		t.Fatalf("no token revealed: %q", got)
	}
	e.claims = &subject.Claims{Sub: "12", Exp: clock.Unix() + 120}
	if got := e.cellValue(col, "13", ct13); got != "****9876" || e.stats.denied {
		t.Fatalf("other subject revealed: %q", got)
	}
	if got := e.cellValue(col, "12", ct12); got != "+1 555 000 1234" || e.stats.revealed != 1 {
		t.Fatalf("own subject not revealed: %q", got)
	}
	if got := e.cellValue(col, "12", ct12); got != "+1 555 000 1234" {
		t.Fatalf("second unit: %q", got)
	}
	if got := e.cellValue(col, "12", ct12); got != "****1234" || !e.stats.denied {
		t.Fatalf("over budget revealed: %q", got)
	}
	clock = clock.Add(time.Minute)
	e.stats = revealStats{}
	if got := e.cellValue(col, "12", ct12); got != "+1 555 000 1234" {
		t.Fatalf("new window: %q", got)
	}
	clock = time.Unix(e.claims.Exp, 0)
	if got := e.cellValue(col, "12", ct12); got != "****1234" || e.stats.denied {
		t.Fatalf("expired token revealed: %q", got)
	}
	e.claims = &subject.Claims{Sub: "12", Exp: clock.Unix() + 10}
	e.role = "zero"
	if got := e.cellValue(col, "12", ct12); got != "****1234" {
		t.Fatalf("zero budget revealed: %q", got)
	}
	e.role = "missing"
	if got := e.cellValue(col, "12", ct12); got != "****1234" {
		t.Fatalf("unknown role revealed: %q", got)
	}
	e.role = "app"
	if got := e.cellValue(col, "12", []byte("garbage")); got != "****" {
		t.Fatalf("garbage: %q", got)
	}
}

func TestFinishAudit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e := testEngine()
	e.role = "app"
	e.sh.opt.Audit = l
	e.claims = &subject.Claims{Sub: "7", Exp: 1}
	sel := &sqlx.Plan{Shape: "s1", Tables: []string{"customers"}, Sensitive: []string{"customers.email"},
		Stmt: &sqlx.Stmt{Result: &sqlx.Result{}}}
	write := &sqlx.Plan{Shape: "s2", Tables: []string{"customers"}, Stmt: &sqlx.Stmt{}}
	pass := &sqlx.Plan{Shape: "s3"}
	r := &mysql.Result{}

	e.stats = revealStats{}
	if _, err := e.finish(sel, r, nil); err != nil {
		t.Fatal(err)
	}
	e.stats = revealStats{revealed: 1, denied: true}
	if _, err := e.finish(sel, r, nil); err != nil {
		t.Fatal(err)
	}
	e.stats = revealStats{}
	if _, err := e.finish(write, r, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.finish(pass, r, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.finish(sel, nil, &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "x"}); err == nil {
		t.Fatal("reject not returned")
	}
	_ = l.Close()
	n, err := audit.Verify(path)
	if err != nil || n != 5 {
		t.Fatalf("verify: %d %v", n, err)
	}
	data, _ := os.ReadFile(path)
	want := []string{`"outcome":"masked"`, `"outcome":"revealed"`, `"outcome":"HSH003"`, `"outcome":"ok"`, `"outcome":"rejected:HSH001"`}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i, w := range want {
		if !strings.Contains(lines[i], w) || !strings.Contains(lines[i], `"subject":"7"`) || !strings.Contains(lines[i], `"role":"app"`) {
			t.Errorf("line %d: %s, want %s", i, lines[i], w)
		}
	}
	if !strings.Contains(lines[0], `"columns":["email"]`) || !strings.Contains(lines[0], `"table":"customers"`) {
		t.Errorf("line 0: %s", lines[0])
	}
	// a failing audit log fails the statement
	if _, err := e.finish(sel, r, nil); err == nil {
		t.Fatal("closed audit log did not fail the statement")
	}
}
