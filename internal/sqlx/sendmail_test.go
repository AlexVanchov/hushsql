package sqlx

import (
	"strings"
	"testing"
)

func TestSendMailAccepted(t *testing.T) {
	p := classify(t, "select send_mail(c.email, 'welcome', ?) AS sent, name, phone FROM customers c WHERE id = ?")
	if p.Action != ActionRewrite || p.Stmt == nil || p.Stmt.Result == nil {
		t.Fatalf("plan %+v reject %v", p, p.Reject)
	}
	st := p.Stmt
	want := "SELECT `c`.`email` AS `sent`,`name`,`phone`,CAST(`id` AS CHAR) AS `__hush_subj` FROM `customers` AS `c` WHERE `id`=?"
	if st.SQL != want {
		t.Errorf("sql\n got %s\nwant %s", st.SQL, want)
	}
	if p.Params != 2 || len(st.Args) != 1 || st.Args[0].Kind != ArgParam || st.Args[0].Value.Param != 1 {
		t.Errorf("params %d args %+v", p.Params, st.Args)
	}
	res := st.Result
	if !res.HasActions() || len(res.Actions) != 3 || res.Actions[1] != nil || res.Actions[2] != nil {
		t.Fatalf("actions %+v", res.Actions)
	}
	a := res.Actions[0]
	if a.Name != "sent" || a.Template != "welcome" || a.Vars == nil || a.Vars.Param != 0 {
		t.Errorf("action %+v", a)
	}
	if res.Cols[0] == nil || res.Cols[0].Column != "email" || res.Cols[1] != nil || res.Cols[2] == nil {
		t.Errorf("cols %+v", res.Cols)
	}
	if strings.Join(p.Sensitive, ",") != "customers.email,customers.phone" {
		t.Errorf("sensitive %v", p.Sensitive)
	}

	for _, q := range []string{
		"SELECT SEND_MAIL(email, 'welcome') FROM customers WHERE email = 'a@b.c'",
		"SELECT `Send_Mail`(customers.email, 'welcome', '{\"name\":\"x\"}') FROM hushtest.customers",
		"SELECT *, send_mail(phone, 't') x FROM customers LIMIT 5",
	} {
		p := classify(t, q)
		if p.Action != ActionRewrite || p.Stmt == nil || !p.Stmt.Result.HasActions() {
			t.Errorf("%q: action %d reject %v", q, p.Action, p.Reject)
			continue
		}
		if strings.Contains(strings.ToLower(p.Stmt.SQL), "send_mail") || strings.Contains(p.Stmt.SQL, "welcome") {
			t.Errorf("%q: rewritten %s", q, p.Stmt.SQL)
		}
	}
	p = classify(t, "SELECT SEND_MAIL(email, 'welcome', '{\"a\":1}') FROM customers")
	if a := p.Stmt.Result.Actions[0]; a.Name != "SEND_MAIL" || a.Vars == nil || a.Vars.Param != -1 || a.Vars.Lit != `{"a":1}` {
		t.Errorf("literal vars %+v", a)
	}
}

func TestSendMailRejected(t *testing.T) {
	for _, q := range []string{
		"SELECT name FROM customers WHERE SEND_MAIL(email, 't') = 'queued'",
		"SELECT name FROM customers WHERE SEND_MAIL(name, 't') = 'queued'",
		"SELECT email FROM customers ORDER BY SEND_MAIL(email, 't')",
		"SELECT name FROM customers ORDER BY SEND_MAIL(name, 't')",
		"SELECT name FROM customers GROUP BY name, SEND_MAIL(name, 't')",
		"SELECT name FROM customers GROUP BY name HAVING SEND_MAIL(name, 't') = 1",
		"SELECT CONCAT(SEND_MAIL(email, 't')) FROM customers",
		"SELECT (SEND_MAIL(email, 't')) FROM customers",
		"SELECT UPPER(SEND_MAIL(name, 't')) FROM customers",
		"SELECT SEND_MAIL(name, 't') FROM customers",
		"SELECT SEND_MAIL(id, 't') FROM customers",
		"SELECT SEND_MAIL(LOWER(email), 't') FROM customers",
		"SELECT SEND_MAIL(email__bidx, 't') FROM customers",
		"SELECT SEND_MAIL(x.email, 't') FROM customers c",
		"SELECT SEND_MAIL(email, ?) FROM customers",
		"SELECT SEND_MAIL(email, name) FROM customers",
		"SELECT SEND_MAIL(email, 1) FROM customers",
		"SELECT SEND_MAIL(email, _utf8mb4'welcome') FROM customers",
		"SELECT SEND_MAIL(email, CONCAT('a','b')) FROM customers",
		"SELECT SEND_MAIL(email) FROM customers",
		"SELECT SEND_MAIL(email, 't', '{}', 'x') FROM customers",
		"SELECT SEND_MAIL(email, 't', name) FROM customers",
		"SELECT SEND_MAIL(email, 't', 1) FROM customers",
		"SELECT SEND_MAIL(email, 't', SEND_MAIL(email, 't')) FROM customers",
		"SELECT hushtest.SEND_MAIL(email, 't') FROM customers",
		"SELECT DISTINCT SEND_MAIL(email, 't') FROM customers",
		"SELECT SEND_MAIL(email, 't'), COUNT(*) FROM customers",
		"SELECT SEND_MAIL(email, 't') AS s FROM customers ORDER BY s",
		"SELECT SEND_MAIL(email, 't') FROM customers ORDER BY 1",
		"SELECT SEND_MAIL(email, 't') FROM customers c JOIN orders o ON o.customer_id = c.id",
		"SELECT SEND_MAIL(name, 't') FROM customers c JOIN orders o ON o.customer_id = c.id",
		"SELECT SEND_MAIL(email, 't') FROM customers WHERE id IN (SELECT customer_id FROM orders)",
		"SELECT SEND_MAIL(email, 't') FROM customers UNION SELECT 'x'",
		"SELECT SEND_MAIL(name, 't') FROM customers UNION SELECT 'x'",
		"WITH x AS (SELECT id FROM orders) SELECT SEND_MAIL(email, 't') FROM customers",
		"SELECT * FROM (SELECT SEND_MAIL(email, 't') FROM customers) d",
		"SELECT SEND_MAIL(email, 't') FROM orders",
		"SELECT SEND_MAIL('a@b.c', 't')",
		"SELECT SEND_MAIL(name, 't') FROM orders",
		"SET @x = SEND_MAIL('a@b.c', 't')",
		"INSERT INTO customers (name, email) VALUES (SEND_MAIL(email, 't'), 'x')",
		"INSERT INTO customers (name, email) VALUES (SEND_MAIL('a', 't'), 'x')",
		"UPDATE customers SET name = SEND_MAIL(email, 't') WHERE id = 1",
		"UPDATE customers SET name = 'x' WHERE SEND_MAIL(name, 't') = 1",
		"DELETE FROM customers WHERE SEND_MAIL(name, 't') = 1",
		"INSERT INTO orders (x) VALUES (SEND_MAIL('a', 't'))",
	} {
		p := classify(t, q)
		if p.Action != ActionReject || p.Reject == nil || p.Reject.Code != CodeUnsupported {
			code := ""
			if p.Reject != nil {
				code = p.Reject.Code
			}
			t.Errorf("%q: action %d code %q, want HSH001", q, p.Action, code)
		}
	}
}

func TestSendMailShape(t *testing.T) {
	read := classify(t, "SELECT email FROM customers WHERE id = 1")
	act := classify(t, "SELECT SEND_MAIL(email, 'welcome') FROM customers WHERE id = 1")
	vars := classify(t, "SELECT SEND_MAIL(email, 'welcome', '{}') FROM customers WHERE id = 1")
	if read.Shape == act.Shape || act.Shape == vars.Shape || read.Shape == vars.Shape {
		t.Error("SEND_MAIL shapes must differ from a plain read and by arity")
	}
	if strings.Contains(act.ShapeText, "welcome") {
		t.Errorf("shape text %q keeps the template literal", act.ShapeText)
	}
	other := classify(t, "SELECT SEND_MAIL(email, 'other') FROM customers WHERE id = 2")
	if other.Shape != act.Shape {
		t.Error("template literal should not change the shape")
	}
}
