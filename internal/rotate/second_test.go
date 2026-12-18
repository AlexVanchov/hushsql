package rotate

import (
	"bytes"
	"strings"
	"testing"

	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
)

// A sensitive column without its blind-index column is not rotated, but
// what it holds must still be counted: its values die with the old key.
func TestSecondDiscoverKeepsUnindexedColumns(t *testing.T) {
	pol, err := policy.Parse([]byte(discoverPolicy))
	if err != nil {
		t.Fatal(err)
	}
	tables := rows(2,
		[]mysql.FieldValue{str("shop"), str("customers")},
		[]mysql.FieldValue{str("old"), str("customers")},
		[]mysql.FieldValue{str("odd"), str("accounts")},
	)
	// Sorted by schema: odd, old, shop.
	odd := rows(2, []mysql.FieldValue{str("IBAN"), str("varbinary")}, []mysql.FieldValue{str("iban__bidx"), str("binary")})
	old := rows(2, []mysql.FieldValue{str("id"), str("int")}, []mysql.FieldValue{str("Email"), str("varbinary")})
	shop := rows(2,
		[]mysql.FieldValue{str("Id"), str("bigint")}, []mysql.FieldValue{str("email"), str("varbinary")},
		[]mysql.FieldValue{str("email__bidx"), str("binary")}, []mysql.FieldValue{str("phone"), str("varbinary")},
	)
	targets, notes, err := Discover(&fakeDB{results: []*mysql.Result{tables, odd, old, shop}}, pol, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 3 || len(notes) != 3 {
		t.Fatalf("targets %+v\nnotes %q", targets, notes)
	}
	o, l, s := targets[0], targets[1], targets[2]
	if o.String() != "odd.accounts" || o.Subject != "" || len(o.Columns) != 0 || len(o.Unrotated) != 1 || o.Unrotated[0].Name != "IBAN" || !o.Unrotated[0].NoIndex {
		t.Errorf("table without a subject column: %+v", o)
	}
	if l.String() != "old.customers" || len(l.Columns) != 0 || len(l.Unrotated) != 1 || l.Unrotated[0].Name != "Email" || !l.Unrotated[0].NoIndex {
		t.Errorf("table without index columns: %+v", l)
	}
	if len(s.Columns) != 1 || s.Columns[0].Name != "email" || s.Columns[0].NoIndex || len(s.Unrotated) != 1 || s.Unrotated[0].Name != "phone" {
		t.Errorf("table with one unindexed column: %+v", s)
	}
}

func TestSecondCountsOfUnindexedColumn(t *testing.T) {
	db := &fakeDB{results: []*mysql.Result{rows(4,
		[]mysql.FieldValue{str("\x01\x00\x00\x00\x01"), num(1), num(0), num(7)},
	), rows(4, []mysql.FieldValue{str("\x01\x00\x00\x00\x01"), num(1), num(0), num(2)})}}
	c := Column{Name: "Email", Policy: "email", NoIndex: true}
	n, err := (&MySQL{DB: db}).Counts(sqlTarget, c)
	if err != nil || n.ByKey[1] != 7 {
		t.Fatalf("counts %+v, %v", n, err)
	}
	// Only values that look like ciphertext are read: the column may hold plain text.
	want := "SELECT SUBSTRING(`Email`,1,5),LENGTH(`Email`)>=45,`id` IS NULL,COUNT(*) FROM `shop`.`cust``omers`" +
		" WHERE `Email` IS NOT NULL AND LENGTH(`Email`)>=45 AND SUBSTRING(`Email`,1,1)=? GROUP BY 1,2,3"
	if db.calls[0].sql != want || len(db.calls[0].args) != 1 || !bytes.Equal(db.calls[0].args[0].([]byte), []byte{crypt.FormatVersion}) {
		t.Errorf("counts statement: %s %v", db.calls[0].sql, db.calls[0].args)
	}
	noSubject := sqlTarget
	noSubject.Subject = ""
	if n, err = (&MySQL{DB: db}).Counts(noSubject, c); err != nil || n.ByKey[1] != 2 {
		t.Fatalf("counts without a subject column %+v, %v", n, err)
	}
	if !strings.Contains(db.calls[1].sql, ",0,COUNT(*)") || strings.Contains(db.calls[1].sql, "`` IS NULL") {
		t.Errorf("counts statement without a subject column: %s", db.calls[1].sql)
	}
}

func TestSecondUnindexedValuesBlockCompletion(t *testing.T) {
	e := engine(2, 1, 2)
	f := seed(t, e, 3)
	target := testTarget
	target.Columns = testTarget.Columns[:1]
	phone := testTarget.Columns[1]
	phone.NoIndex = true
	target.Unrotated = []Column{phone}
	before := make([][]byte, len(f.rows))
	for i, r := range f.rows {
		before[i] = bytes.Clone(r.cells["phone"].stored)
	}
	var out bytes.Buffer
	code, sum, err := ReportSummary(&out, f, e, []Target{target}, Options{}, false)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range f.rows {
		if !bytes.Equal(r.cells["phone"].stored, before[i]) {
			t.Fatal("a column without an index column was rewritten")
		}
		check(t, e, r, target.Columns[0], 2, "User"+string(rune('1'+i))+"@Example.com")
	}
	if code != 1 || sum.Rotated != 3 || sum.Remaining != 3 {
		t.Fatalf("code %d, summary %+v\n%s", code, sum, out.String())
	}
	for _, s := range []string{
		"shop.Customers.phone (no blind-index column, not rotated): key 1: 3",
		"key ids still in use besides the current one: [1] (3 values)",
		"rotation incomplete: 3 values under another key are in columns this tool does not rotate",
	} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("output lacks %q:\n%s", s, out.String())
		}
	}
	if strings.Contains(out.String(), "every value is under key id") || strings.Contains(out.String(), "rotation complete") {
		t.Errorf("the run reports completion:\n%s", out.String())
	}
	// Values already under the current key, or plain text, do not block.
	f2 := &fakeStore{}
	f2.put(t, e, 2, "1", "a@example.com", "1")
	f2.rows[0].cells["phone"].stored = []byte("+353 1 000 0001")
	out.Reset()
	if code, _, err := ReportSummary(&out, f2, e, []Target{target}, Options{}, false); err != nil || code != 0 {
		t.Fatalf("code %d, %v\n%s", code, err, out.String())
	}
}

// loopStore returns the same rows whatever the cursor says, as a subject
// column that does not compare the way it sorts would.
type loopStore struct {
	fakeStore
	calls int
}

func (l *loopStore) Pending(t Target, c Column, current uint32, after Cursor, limit int) ([]Cell, error) {
	if l.calls++; l.calls > 50 {
		panic("the scan does not end")
	}
	return l.fakeStore.Pending(t, c, current, Cursor{}, limit)
}

func TestSecondScanWithoutProgressStops(t *testing.T) {
	e := engine(2, 1, 2)
	l := &loopStore{}
	for _, s := range []string{"1", "2"} {
		r := l.put(t, e, 1, s, "a@example.com", "1")
		r.cells["Email"].stored = []byte("not a ciphertext")
	}
	_, err := Run(l, e, []Target{testTarget}, Options{Batch: 2})
	if err == nil || !strings.Contains(err.Error(), "no progress") {
		t.Fatalf("err = %v", err)
	}
}

// movingKeys changes its current key after the run has read it.
type movingKeys struct {
	memKeys
	calls *int
}

func (m movingKeys) Current() (uint32, []byte, error) {
	if *m.calls++; *m.calls > 1 {
		return 3, m.keys[3], nil
	}
	return 2, m.keys[2], nil
}

// Value and index must be under one key: a provider that moves on stops the run.
func TestSecondCurrentKeyChangeStopsTheRun(t *testing.T) {
	keys := map[uint32][]byte{}
	for _, id := range []uint32{1, 2, 3} {
		keys[id] = bytes.Repeat([]byte{byte(id)}, 32)
	}
	calls := 0
	e := crypt.NewEngine(movingKeys{memKeys{current: 2, keys: keys}, &calls})
	f := seed(t, engine(2, 1, 2), 1)
	snap := f.snapshot()
	_, err := Run(f, e, []Target{testTarget}, Options{})
	if err == nil || f.snapshot() != snap {
		t.Fatalf("err = %v, table changed: %v", err, f.snapshot() != snap)
	}
}
