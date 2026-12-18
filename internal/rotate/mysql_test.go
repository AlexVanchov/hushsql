package rotate

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

type call struct {
	sql  string
	args []any
}

type fakeDB struct {
	calls   []call
	results []*mysql.Result
	err     error
}

func (f *fakeDB) Execute(sql string, args ...any) (*mysql.Result, error) {
	f.calls = append(f.calls, call{sql, args})
	if f.err != nil {
		return nil, f.err
	}
	if len(f.results) == 0 {
		return &mysql.Result{}, nil
	}
	r := f.results[0]
	f.results = f.results[1:]
	return r, nil
}

func str(s string) mysql.FieldValue {
	return mysql.NewFieldValue(mysql.FieldValueTypeString, 0, []byte(s))
}

func num(n uint64) mysql.FieldValue {
	return mysql.NewFieldValue(mysql.FieldValueTypeSigned, n, nil)
}

func rows(cols int, vals ...[]mysql.FieldValue) *mysql.Result {
	return &mysql.Result{Resultset: &mysql.Resultset{Fields: make([]*mysql.Field, cols), Values: vals}}
}

var sqlTarget = Target{
	Schema: "shop", Table: "cust`omers", Policy: "customers", Subject: "id", SubjectInt: true,
	Columns: []Column{{Name: "Email", Policy: "email", Normalize: "email"}},
}

func TestMySQLStatements(t *testing.T) {
	col := sqlTarget.Columns[0]
	stored := append([]byte{1, 0, 0, 0, 1}, bytes.Repeat([]byte{9}, 40)...)
	db := &fakeDB{results: []*mysql.Result{
		rows(2, []mysql.FieldValue{str("42"), str(string(stored))}),
		rows(2),
		rows(2, []mysql.FieldValue{str("42"), str(string(stored))}),
		{AffectedRows: 1},
		{AffectedRows: 0},
	}}
	m := &MySQL{DB: db}

	cells, err := m.Pending(sqlTarget, col, 2, Cursor{}, 50)
	if err != nil || len(cells) != 1 || cells[0].Subject != "42" || !bytes.Equal(cells[0].Stored, stored) {
		t.Fatalf("pending: %+v, %v", cells, err)
	}
	want := "SELECT CAST(`id` AS CHAR),`Email` FROM `shop`.`cust``omers` WHERE `Email` IS NOT NULL AND `id` IS NOT NULL" +
		" AND (SUBSTRING(`Email`,1,5)<>? OR LENGTH(`Email`)<45) ORDER BY `id`,`Email` LIMIT 50"
	if c := db.calls[0]; c.sql != want || len(c.args) != 1 || !bytes.Equal(c.args[0].([]byte), []byte{1, 0, 0, 0, 2}) {
		t.Errorf("pending statement: %s %v", c.sql, c.args)
	}

	if _, err := m.Pending(sqlTarget, col, 2, Cursor{Set: true, Subject: "42", Stored: stored}, 50); err != nil {
		t.Fatal(err)
	}
	want = "SELECT CAST(`id` AS CHAR),`Email` FROM `shop`.`cust``omers` WHERE `Email` IS NOT NULL AND `id` IS NOT NULL" +
		" AND (SUBSTRING(`Email`,1,5)<>? OR LENGTH(`Email`)<45) AND (`id`>? OR (`id`=? AND `Email`>?))" +
		" ORDER BY `id`,`Email` LIMIT 50"
	c := db.calls[1]
	if c.sql != want || len(c.args) != 4 || c.args[1] != int64(42) || c.args[2] != int64(42) || !bytes.Equal(c.args[3].([]byte), stored) {
		t.Errorf("paged statement: %s %v", c.sql, c.args)
	}

	if _, err := m.Reload(sqlTarget, col, "42"); err != nil {
		t.Fatal(err)
	}
	if c := db.calls[2]; c.sql != "SELECT CAST(`id` AS CHAR),`Email` FROM `shop`.`cust``omers` WHERE `id`=? AND `Email` IS NOT NULL" || c.args[0] != int64(42) {
		t.Errorf("reload statement: %s %v", c.sql, c.args)
	}

	// One statement sets the value and its index, and only over the old value.
	ok, err := m.Swap(sqlTarget, col, "42", stored, []byte("new"), []byte("idx"))
	if err != nil || !ok {
		t.Fatalf("swap: %v, %v", ok, err)
	}
	c = db.calls[3]
	if c.sql != "UPDATE `shop`.`cust``omers` SET `Email`=?,`Email__bidx`=? WHERE `id`=? AND `Email`=?" ||
		string(c.args[0].([]byte)) != "new" || string(c.args[1].([]byte)) != "idx" || c.args[2] != int64(42) || !bytes.Equal(c.args[3].([]byte), stored) {
		t.Errorf("swap statement: %s %v", c.sql, c.args)
	}
	if ok, err := m.Swap(sqlTarget, col, "42", stored, []byte("new"), []byte("idx")); err != nil || ok {
		t.Fatalf("swap without a matching row: %v, %v", ok, err)
	}
}

func TestSubjectArg(t *testing.T) {
	text := sqlTarget
	text.SubjectInt = false
	for _, c := range []struct {
		t    Target
		in   string
		want any
	}{
		{sqlTarget, "42", int64(42)},
		{sqlTarget, "-7", int64(-7)},
		{sqlTarget, "18446744073709551615", uint64(18446744073709551615)},
		{sqlTarget, "abc", "abc"},
		{text, "42", "42"},
	} {
		if got := subjectArg(c.t, c.in); got != c.want {
			t.Errorf("%q: %#v, want %#v", c.in, got, c.want)
		}
	}
}

func TestMySQLErrorsCarryNoMessage(t *testing.T) {
	col := sqlTarget.Columns[0]
	db := &fakeDB{err: &mysql.MyError{Code: mysql.ER_DUP_ENTRY, State: "23000", Message: "Duplicate entry '\x8f\x01' for key 'customers.email__bidx'"}}
	m := &MySQL{DB: db}
	if _, err := m.Swap(sqlTarget, col, "1", nil, nil, nil); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	db.err = &mysql.MyError{Code: mysql.ER_LOCK_DEADLOCK, Message: "Deadlock found; value 'secret-bytes'"}
	_, err1 := m.Swap(sqlTarget, col, "1", nil, nil, nil)
	_, err2 := m.Pending(sqlTarget, col, 1, Cursor{}, 1)
	_, err3 := m.Counts(sqlTarget, col)
	_, _, err4 := Discover(db, &policy.Policy{}, Filter{})
	for _, err := range []error{err1, err2, err3, err4} {
		if err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(err.Error(), "1213") {
			t.Errorf("error %v", err)
		}
	}
}

func TestMySQLCounts(t *testing.T) {
	db := &fakeDB{results: []*mysql.Result{rows(4,
		[]mysql.FieldValue{str("\x01\x00\x00\x00\x01"), num(1), num(0), num(120)},
		[]mysql.FieldValue{str("\x01\x00\x00\x00\x02"), num(1), num(0), num(30)},
		[]mysql.FieldValue{str("\x01\x00\x00\x00\x02"), num(0), num(0), num(2)},
		[]mysql.FieldValue{str("\x02\x00\x00\x00\x02"), num(1), num(0), num(3)},
		[]mysql.FieldValue{str(""), num(0), num(0), num(4)},
		[]mysql.FieldValue{str("\x01\x00\x00\x00\x01"), num(1), num(1), num(5)},
	)}}
	n, err := (&MySQL{DB: db}).Counts(sqlTarget, sqlTarget.Columns[0])
	if err != nil {
		t.Fatal(err)
	}
	if n.ByKey[1] != 120 || n.ByKey[2] != 30 || len(n.ByKey) != 2 || n.Malformed != 9 || n.NoSubject != 5 {
		t.Fatalf("counts %+v", n)
	}
	want := "SELECT SUBSTRING(`Email`,1,5),LENGTH(`Email`)>=45,`id` IS NULL,COUNT(*) FROM `shop`.`cust``omers` WHERE `Email` IS NOT NULL GROUP BY 1,2,3"
	if db.calls[0].sql != want || len(db.calls[0].args) != 0 {
		t.Errorf("counts statement: %s", db.calls[0].sql)
	}
}

const discoverPolicy = `
backend: {dsn: "u:p@tcp(h:3306)/"}
tables:
  Customers:
    subject: ID
    sensitive:
      email: {normalize: email}
      phone: {normalize: digits}
  accounts:
    subject: ref
    sensitive:
      iban: {}
`

func TestDiscover(t *testing.T) {
	pol, err := policy.Parse([]byte(discoverPolicy))
	if err != nil {
		t.Fatal(err)
	}
	tables := rows(2,
		[]mysql.FieldValue{str("shop"), str("customers")},
		[]mysql.FieldValue{str("shop"), str("orders")},
		[]mysql.FieldValue{str("bank"), str("Accounts")},
		[]mysql.FieldValue{str("old"), str("customers")},
	)
	bank := rows(2, []mysql.FieldValue{str("ref"), str("varchar")}, []mysql.FieldValue{str("IBAN"), str("varbinary")}, []mysql.FieldValue{str("IBAN__bidx"), str("binary")})
	old := rows(2, []mysql.FieldValue{str("id"), str("int")}, []mysql.FieldValue{str("email"), str("varchar")})
	shop := rows(2,
		[]mysql.FieldValue{str("Id"), str("bigint")}, []mysql.FieldValue{str("email"), str("varbinary")},
		[]mysql.FieldValue{str("email__bidx"), str("binary")}, []mysql.FieldValue{str("phone"), str("varbinary")},
	)
	db := &fakeDB{results: []*mysql.Result{tables, bank, old, shop}}
	targets, notes, err := Discover(db, pol, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	// old.customers has no index column: it is counted, not rotated.
	if len(targets) != 3 || len(targets[1].Columns) != 0 || len(targets[1].Unrotated) != 1 {
		t.Fatalf("targets %+v", targets)
	}
	b, s := targets[0], targets[2]
	if b.String() != "bank.Accounts" || b.Policy != "accounts" || b.Subject != "ref" || b.SubjectInt ||
		len(b.Columns) != 1 || b.Columns[0] != (Column{Name: "IBAN", Policy: "iban", Normalize: "none"}) {
		t.Errorf("bank target %+v", b)
	}
	if s.String() != "shop.customers" || s.Policy != "customers" || s.Subject != "Id" || !s.SubjectInt ||
		len(s.Columns) != 1 || s.Columns[0] != (Column{Name: "email", Policy: "email", Normalize: "email"}) {
		t.Errorf("shop target %+v", s)
	}
	if len(notes) != 2 || !strings.Contains(notes[0], "old.customers") || !strings.Contains(notes[1], "shop.customers") || !strings.Contains(notes[1], "phone") {
		t.Errorf("notes %q", notes)
	}
	if c := db.calls[1]; len(c.args) != 2 || c.args[0] != "bank" || c.args[1] != "Accounts" {
		t.Errorf("column lookup args %v", c.args)
	}

	db = &fakeDB{results: []*mysql.Result{tables, shop}}
	targets, _, err = Discover(db, pol, Filter{Database: "SHOP", Table: "customers"})
	if err != nil || len(targets) != 1 || targets[0].Schema != "shop" {
		t.Fatalf("filtered: %+v, %v", targets, err)
	}
	if _, _, err := Discover(&fakeDB{}, pol, Filter{Table: "orders"}); err == nil {
		t.Fatal("unprotected table accepted")
	}
}
