package sqlx

import (
	"strings"
	"testing"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

func ringPolicy(t *testing.T, keys string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(testPolicyYAML + "keys: " + keys + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func classifyWith(t *testing.T, pol *policy.Policy, q string) *Plan {
	t.Helper()
	p, err := Classify(q, pol, testSchema)
	if err != nil {
		t.Fatalf("%q: %v", q, err)
	}
	if p.Action == ActionReject {
		t.Fatalf("%q: rejected %v", q, p.Reject)
	}
	return p
}

func keyIDs(args []Arg) []uint32 {
	var out []uint32
	for _, a := range args {
		if a.Kind == ArgBidx {
			out = append(out, a.KeyID)
		}
	}
	return out
}

func sameIDs(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRingLookupCoversEveryKey(t *testing.T) {
	pol := ringPolicy(t, "{ring: {1: /k/1, 2: /k/2}, current: 2}")
	cases := []struct {
		q    string
		has  string
		ids  []uint32
		vals []Value
	}{
		{"SELECT name FROM customers WHERE email = 'a@b.c'", "(`email__bidx` IN (?,?))", []uint32{2, 1},
			[]Value{{Param: -1, Lit: "a@b.c"}, {Param: -1, Lit: "a@b.c"}}},
		{"SELECT name FROM customers WHERE 'a@b.c' = email", "(`email__bidx` IN (?,?))", []uint32{2, 1}, nil},
		{"SELECT name FROM customers WHERE email = ?", "(`email__bidx` IN (?,?))", []uint32{2, 1},
			[]Value{{Param: 0}, {Param: 0}}},
		{"SELECT name FROM customers WHERE email IN ('a', ?)", "`email__bidx` IN (?,?,?,?)", []uint32{2, 1, 2, 1},
			[]Value{{Param: -1, Lit: "a"}, {Param: -1, Lit: "a"}, {Param: 0}, {Param: 0}}},
		{"SELECT name FROM customers WHERE email NOT IN ('a')", "`email__bidx` NOT IN (?,?)", []uint32{2, 1}, nil},
		{"SELECT name FROM customers WHERE NOT (email = 'a' AND id > 3)", "NOT ((`email__bidx` IN (?,?)) AND `id`>3)", []uint32{2, 1}, nil},
		{"DELETE FROM customers WHERE email = ?", "(`email__bidx` IN (?,?))", []uint32{2, 1}, nil},
		{"UPDATE customers SET name = 'x' WHERE phone IN (?, ?)", "`phone__bidx` IN (?,?,?,?)", []uint32{2, 1, 2, 1}, nil},
	}
	for _, c := range cases {
		p := classifyWith(t, pol, c.q)
		if p.Stmt == nil || !strings.Contains(p.Stmt.SQL, c.has) {
			t.Errorf("%q: sql %v", c.q, p.Stmt)
			continue
		}
		if got := keyIDs(p.Stmt.Args); !sameIDs(got, c.ids) {
			t.Errorf("%q: key ids %v, want %v", c.q, got, c.ids)
		}
		if strings.Count(p.Stmt.SQL, "?") != len(p.Stmt.Args) {
			t.Errorf("%q: %d markers, %d args", c.q, strings.Count(p.Stmt.SQL, "?"), len(p.Stmt.Args))
		}
		i := 0
		for _, a := range p.Stmt.Args {
			if a.Kind != ArgBidx || c.vals == nil {
				continue
			}
			if a.Value != c.vals[i] {
				t.Errorf("%q: value %d = %+v, want %+v", c.q, i, a.Value, c.vals[i])
			}
			i++
		}
	}
	if p := classifyWith(t, pol, "SELECT name FROM customers WHERE email = ? AND phone = ?"); p.Params != 2 {
		t.Errorf("client parameters %d, want 2", p.Params)
	}
}

// Writes carry one index, under the current key (KeyID 0).
func TestRingWritesUseCurrentKey(t *testing.T) {
	pol := ringPolicy(t, "{ring: {1: /k/1, 2: /k/2}, current: 2}")
	p := classifyWith(t, pol, "INSERT INTO customers (id, name, email) VALUES (5, 'a', 'a@b.c')")
	if ids := keyIDs(p.Insert.Rows[0].Insert.Args); !sameIDs(ids, []uint32{0}) {
		t.Errorf("insert key ids %v", ids)
	}
	p = classifyWith(t, pol, "UPDATE customers SET email = ? WHERE email = 'old' OR id = ?")
	u := p.Update
	if u == nil {
		t.Fatalf("plan %+v", p)
	}
	if ids := keyIDs(u.Select.Args); !sameIDs(ids, []uint32{2, 1}) {
		t.Errorf("select key ids %v in %s", ids, u.Select.SQL)
	}
	// SET index first, then the two lookups of the WHERE clause.
	if ids := keyIDs(u.Row.Args); !sameIDs(ids, []uint32{0, 2, 1}) {
		t.Errorf("row key ids %v in %s", ids, u.Row.SQL)
	}
	if !strings.Contains(u.Row.SQL, "`email__bidx`=?") || !strings.Contains(u.Row.SQL, "(`email__bidx` IN (?,?))") {
		t.Errorf("row %s", u.Row.SQL)
	}
}

// A learned shape must stay known after a key is added to the ring.
func TestShapeIndependentOfRing(t *testing.T) {
	pols := []*policy.Policy{
		testPolicy(t),
		ringPolicy(t, "{path: /k/1}"),
		ringPolicy(t, "{ring: {1: /k/1}, current: 1}"),
		ringPolicy(t, "{ring: {1: /k/1, 2: /k/2}, current: 2}"),
		ringPolicy(t, "{ring: {1: /k/1, 2: /k/2, 9: /k/9}, current: 1}"),
	}
	for _, q := range []string{
		"SELECT name, email FROM customers WHERE email = 'a@b.c'",
		"SELECT name FROM customers WHERE email IN ('a', 'b', ?)",
		"SELECT name FROM customers WHERE ? = phone",
		"UPDATE customers SET email = ? WHERE email = ?",
		"DELETE FROM customers WHERE phone NOT IN (?)",
		"INSERT INTO customers (name, email) VALUES ('a', ?)",
	} {
		base := classifyWith(t, pols[0], q)
		for i, pol := range pols[1:] {
			p := classifyWith(t, pol, q)
			if p.Shape != base.Shape || p.ShapeText != base.ShapeText || p.Params != base.Params {
				t.Errorf("%q: shape differs under policy %d", q, i+1)
			}
		}
	}
}

// One key, under any id, sends exactly the statement a policy without a
// ring sends.
func TestSingleKeySQLUnchanged(t *testing.T) {
	base := testPolicy(t)
	one := ringPolicy(t, "{ring: {5: /k/5}, current: 5}")
	for _, q := range []string{
		"SELECT name FROM customers WHERE email = 'a@b.c'",
		"SELECT name FROM customers WHERE email IN ('a', ?)",
		"DELETE FROM customers WHERE 'x' = phone",
	} {
		a, b := classifyWith(t, base, q), classifyWith(t, one, q)
		if a.Stmt.SQL != b.Stmt.SQL {
			t.Errorf("%q: %s != %s", q, a.Stmt.SQL, b.Stmt.SQL)
		}
		for _, id := range keyIDs(b.Stmt.Args) {
			if id != 0 {
				t.Errorf("%q: key id %d, want 0", q, id)
			}
		}
	}
}
