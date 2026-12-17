package wire

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

// ringKeys is a key ring held in memory.
type ringKeys struct {
	current uint32
	keys    map[uint32][]byte
}

func (r ringKeys) Current() (uint32, []byte, error) { return r.current, r.keys[r.current], nil }

func (r ringKeys) Key(id uint32) ([]byte, error) {
	k, ok := r.keys[id]
	if !ok {
		return nil, errors.New("unknown key id")
	}
	return k, nil
}

func (r ringKeys) IDs() []uint32 {
	out := []uint32{r.current}
	for id := range r.keys {
		if id != r.current {
			out = append(out, id)
		}
	}
	return out
}

const ringPolicyYAML = `
backend: {dsn: "u:p@tcp(h:3306)/"}
tables:
  customers:
    subject: id
    sensitive:
      email: {normalize: email, mask: email}
`

func ringEngine(t *testing.T, keysYAML string, current uint32, ids ...uint32) *hushEngine {
	t.Helper()
	pol, err := policy.Parse([]byte(ringPolicyYAML + "keys: " + keysYAML + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	keys := map[uint32][]byte{}
	for _, id := range ids {
		keys[id] = bytes.Repeat([]byte{byte(id)}, 32)
	}
	cr := crypt.NewEngine(ringKeys{current: current, keys: keys})
	return &hushEngine{sh: &shared{pol: pol, cr: cr, opt: Options{Now: time.Now}}}
}

func ringSchema(schema, table string) ([]sqlx.Column, error) {
	return []sqlx.Column{
		{Name: "id", Type: "bigint", AutoIncrement: true},
		{Name: "email", Type: "varbinary(1065)"},
		{Name: "email__bidx", Type: "binary(16)"},
	}, nil
}

// lookup classifies and binds q and reports whether its blind-index
// arguments hold idx, as the backend's index comparison would.
func lookup(t *testing.T, e *hushEngine, q string, args []any, idx []byte) bool {
	t.Helper()
	plan, err := sqlx.Classify(q, e.sh.pol, ringSchema)
	if err != nil || plan.Action != sqlx.ActionRewrite || plan.Stmt == nil {
		t.Fatalf("%q: plan %+v, %v", q, plan, err)
	}
	bound, err := e.bind(plan.Stmt.Args, args, "")
	if err != nil {
		t.Fatalf("%q: bind: %v", q, err)
	}
	for i, a := range plan.Stmt.Args {
		if a.Kind != sqlx.ArgBidx {
			continue
		}
		if b, ok := bound[i].([]byte); ok && bytes.Equal(b, idx) {
			return true
		}
	}
	return false
}

func TestRotationWindow(t *testing.T) {
	col := &sqlx.Sensitive{Table: "customers", Column: "email", Normalize: "email", Mask: "email"}

	// Before the rotation: one key, the row is written under it.
	e1 := ringEngine(t, "{path: /k/1}", 1, 1)
	oldStored, err := e1.sh.cr.Encrypt("customers", "email", "7", []byte("Old@Example.com"))
	if err != nil {
		t.Fatal(err)
	}
	oldIdx, _ := e1.sh.cr.BlindIndex("customers", "email", []byte("old@example.com"))

	// Key 2 added and current.
	e2 := ringEngine(t, "{ring: {1: /k/1, 2: /k/2}, current: 2}", 2, 1, 2)
	if got := e2.cellValue(col, "7", oldStored); got != policy.Mask("email", "Old@Example.com") {
		t.Fatalf("old row after rotation = %q", got)
	}
	if pt, err := e2.sh.cr.Decrypt("customers", "email", "7", oldStored); err != nil || string(pt) != "Old@Example.com" {
		t.Fatalf("old row does not decrypt: %v", err)
	}
	plan, err := sqlx.Classify("INSERT INTO customers (id, email) VALUES (8, 'new@example.com')", e2.sh.pol, ringSchema)
	if err != nil || plan.Insert == nil {
		t.Fatalf("insert plan %+v, %v", plan, err)
	}
	bound, err := e2.bind(plan.Insert.Rows[0].Insert.Args, nil, "8")
	if err != nil {
		t.Fatal(err)
	}
	var newStored, newIdx []byte
	for i, a := range plan.Insert.Rows[0].Insert.Args {
		switch a.Kind {
		case sqlx.ArgCipher:
			newStored = bound[i].([]byte)
		case sqlx.ArgBidx:
			newIdx = bound[i].([]byte)
		}
	}
	if id, ok := crypt.StoredKeyID(newStored); !ok || id != 2 {
		t.Fatalf("new write under key id %d", id)
	}
	wantIdx, _ := e2.sh.cr.BlindIndexKey(2, "customers", "email", []byte("new@example.com"))
	if !bytes.Equal(newIdx, wantIdx) {
		t.Fatal("new write is not indexed under the current key")
	}

	// Lookups find rows under either key, in the text and the prepared form.
	for _, q := range []struct {
		sql  string
		args []any
		val  string
	}{
		{"SELECT id FROM customers WHERE email = 'OLD@example.com'", nil, "old"},
		{"SELECT id FROM customers WHERE email = ?", []any{"old@example.com"}, "old"},
		{"SELECT id FROM customers WHERE email IN ('x@example.com', ?)", []any{"old@example.com"}, "old"},
		{"DELETE FROM customers WHERE email = ?", []any{" old@example.com "}, "old"},
		{"SELECT id FROM customers WHERE email = 'new@example.com'", nil, "new"},
		{"SELECT id FROM customers WHERE email IN (?, ?)", []any{"a@example.com", "NEW@example.com"}, "new"},
	} {
		idx := oldIdx
		if q.val == "new" {
			idx = newIdx
		}
		if !lookup(t, e2, q.sql, q.args, idx) {
			t.Errorf("%q does not find the %s row", q.sql, q.val)
		}
	}
	if lookup(t, e2, "SELECT id FROM customers WHERE email = 'other@example.com'", nil, oldIdx) {
		t.Error("lookup of another value matches")
	}

	// Key 1 removed before the row was rotated: it masks and lookups miss it.
	e3 := ringEngine(t, "{ring: {2: /k/2}, current: 2}", 2, 2)
	if got := e3.cellValue(col, "7", oldStored); got != fullMask {
		t.Fatalf("un-rotated row after key removal = %q, want the full mask", got)
	}
	if got := e3.cellValue(col, "8", newStored); got == fullMask {
		t.Fatal("current-key row is masked in full")
	}
	for _, q := range []string{
		"SELECT id FROM customers WHERE email = 'old@example.com'",
		"SELECT id FROM customers WHERE email IN ('old@example.com')",
	} {
		if lookup(t, e3, q, nil, oldIdx) {
			t.Errorf("%q still finds a row indexed under the removed key", q)
		}
	}
}

// A ciphertext copied to another row stays unreadable under every key.
func TestRotationKeepsRowBinding(t *testing.T) {
	col := &sqlx.Sensitive{Table: "customers", Column: "email", Normalize: "email", Mask: "email"}
	e := ringEngine(t, "{ring: {1: /k/1, 2: /k/2}, current: 2}", 2, 1, 2)
	old, _ := ringEngine(t, "{path: /k/1}", 1, 1).sh.cr.Encrypt("customers", "email", "7", []byte("a@example.com"))
	cur, _ := e.sh.cr.Encrypt("customers", "email", "7", []byte("a@example.com"))
	for _, stored := range [][]byte{old, cur} {
		if got := e.cellValue(col, "7", stored); got == fullMask {
			t.Fatalf("own row masked in full")
		}
		if got := e.cellValue(col, "8", stored); got != fullMask {
			t.Fatalf("moved ciphertext = %q, want the full mask", got)
		}
		other := *col
		other.Column = "phone"
		if got := e.cellValue(&other, "7", stored); got != fullMask {
			t.Fatalf("ciphertext in another column = %q, want the full mask", got)
		}
	}
}

// A lookup slot naming a key the engine does not hold fails the statement.
func TestBindUnknownKeyID(t *testing.T) {
	e := ringEngine(t, "{ring: {1: /k/1, 2: /k/2}, current: 2}", 2, 2)
	plan, err := sqlx.Classify("SELECT id FROM customers WHERE email = 'a@example.com'", e.sh.pol, ringSchema)
	if err != nil || plan.Stmt == nil {
		t.Fatal(err)
	}
	if _, err := e.bind(plan.Stmt.Args, nil, ""); err != errCrypto {
		t.Fatalf("err = %v, want errCrypto", err)
	}
}
