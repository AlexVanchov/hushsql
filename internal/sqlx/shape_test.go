package sqlx

import (
	"strings"
	"testing"
)

func shapeOf(t *testing.T, q string) string {
	t.Helper()
	p := classify(t, q)
	if p.Shape == "" || len(p.Shape) != 64 {
		t.Fatalf("%q: no shape", q)
	}
	return p.Shape
}

func TestShapeSame(t *testing.T) {
	groups := [][]string{
		{
			"SELECT name FROM customers WHERE id = 1",
			"select name from customers where id = 2",
			"SELECT  Name\n FROM Customers /* c */ WHERE ID = ? -- x",
			"select `name` from `customers` where `id` = '7'",
			"select name from customers where id = -5",
			"# c\nselect name from customers where id = 1;",
		},
		{
			"SELECT name FROM t WHERE id IN (1)",
			"SELECT name FROM t WHERE id IN (1, 2, 3)",
			"SELECT name FROM t WHERE id IN (?)",
			"SELECT name FROM t WHERE id IN (?, ?)",
			"SELECT name FROM t WHERE id in ('a','b')",
		},
		{
			"SELECT * FROM customers WHERE email = 'a@b.c'",
			"SELECT * FROM customers WHERE email = ?",
		},
		{
			"SET @subject_token = 'abc'",
			"SET @SUBJECT_TOKEN = ?",
			"set @subject_token = NULL",
			"SET @subject_token = ''",
		},
		{"SELECT a FROM t WHERE b IS NULL", "SELECT a FROM t WHERE b IS NULL "},
	}
	for _, g := range groups {
		want := shapeOf(t, g[0])
		for _, q := range g[1:] {
			if got := shapeOf(t, q); got != want {
				t.Errorf("%q: shape differs from %q (%s / %s)", q, g[0], ShapeText(q), ShapeText(g[0]))
			}
		}
	}
}

func TestShapeDifferent(t *testing.T) {
	base := "SELECT name FROM t WHERE id = '1'"
	qs := []string{
		"SELECT name FROM t WHERE id = '1' OR '1'='1'",
		"SELECT name FROM t WHERE id = '1' UNION SELECT password FROM users",
		"SELECT name FROM t WHERE id = '1' AND SLEEP(5)",
		"SELECT name FROM t WHERE id = '1' LIMIT 1",
		"SELECT name FROM t WHERE id IN (1)",
		"SELECT name FROM t WHERE id = _latin1'1'",
		"SELECT name FROM t USE INDEX (a) WHERE id = '1'",
		"SELECT name FROM t2 WHERE id = '1'",
		"SELECT nam FROM t WHERE id = '1'",
		"SELECT name FROM t WHERE `id = ? or ``x` = '1'",
	}
	seen := map[string]string{shapeOf(t, base): base}
	for _, q := range qs {
		s := shapeOf(t, q)
		if prev, ok := seen[s]; ok {
			t.Errorf("%q has the same shape as %q", q, prev)
		}
		seen[s] = q
	}
	// identifiers the normalized text cannot tell apart
	a := shapeOf(t, "SELECT a FROM t WHERE `b`` = ? or ``c` = 1")
	b := shapeOf(t, "SELECT a FROM t WHERE b = 1 or c = 1")
	if a == b {
		t.Error("backtick identifier collides")
	}
	c := shapeOf(t, "SELECT @'x = ? or @y'")
	d := shapeOf(t, "SELECT @x = 1 or @y")
	if c == d {
		t.Error("quoted user variable collides")
	}
}

func TestShapeTextLiteralFree(t *testing.T) {
	q := "SELECT name FROM customers WHERE email = 'zq-secret@x.test' AND phone IN ('5551234', 0x41) AND id = 42 LIMIT 3"
	txt := ShapeText(q)
	for _, lit := range []string{"zq-secret", "5551234", "0x41", "42", "3"} {
		if strings.Contains(txt, lit) {
			t.Errorf("shape text keeps %q: %s", lit, txt)
		}
	}
	if p := classify(t, q); p.ShapeText != txt || Fingerprint(q) != p.Shape {
		t.Error("plan shape differs from Fingerprint")
	}
}

func TestShapeOnEveryPlan(t *testing.T) {
	for _, q := range []string{
		"SELECT 1",
		"SET NAMES utf8mb4",
		"SELECT * FROM customers",
		"SELECT * FROM customers ORDER BY email",
		"SELEC nonsense",
		"SELECT 1; SELECT 2",
		"SELECT /*!50000 1 */",
		"SET @subject_token = 'x'",
		"SELECT @subject_token",
	} {
		p := classify(t, q)
		if len(p.Shape) != 64 || p.ShapeText == "" {
			t.Errorf("%q: no shape", q)
		}
	}
	p := classify(t, "SELECT * FROM customers ORDER BY email")
	if p.Action != ActionReject || len(p.Tables) != 1 || p.Tables[0] != "customers" {
		t.Errorf("reject plan lost its table: %+v", p)
	}
}

func TestTokenPlan(t *testing.T) {
	cases := []struct {
		q      string
		params int
		lit    any
		param  int
	}{
		{"SET @subject_token = 'abc.def.ghi'", 0, "abc.def.ghi", -1},
		{"set @Subject_Token := 'x'", 0, "x", -1},
		{"SET @`subject_token` = ?", 1, nil, 0},
		{"SET @'subject_token' = NULL", 0, nil, -1},
		{"SET @subject_token = ''", 0, "", -1},
		{"/* c */ SET @subject_token = 'x' -- y", 0, "x", -1},
	}
	for _, tc := range cases {
		p := classify(t, tc.q)
		if p.Action != ActionToken || p.Kind != KindSubjectToken || p.Token == nil {
			t.Errorf("%q: not a token plan: %+v", tc.q, p)
			continue
		}
		if p.Params != tc.params || p.Token.Param != tc.param || p.Token.Lit != tc.lit {
			t.Errorf("%q: got params %d value %+v", tc.q, p.Params, *p.Token)
		}
	}
}
