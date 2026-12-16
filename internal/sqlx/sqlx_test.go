package sqlx

import (
	"strings"
	"testing"

	"github.com/go-mysql-org/go-mysql/mysql"
)

func classify(t *testing.T, q string) *Plan {
	t.Helper()
	p, err := Classify(q, testPolicy(t), testSchema)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return p
}

func TestPassThrough(t *testing.T) {
	for _, q := range []string{
		"SELECT 1",
		"SELECT * FROM orders WHERE email = 'x'",
		"INSERT INTO users (email) VALUES ('a@b.c')",
		"select * from information_schema.tables where table_schema = ? and table_name = ?",
		"SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
		"SET session sql_mode='ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES'",
		"SET sql_mode = DEFAULT",
		"SET autocommit = 0",
		"SET @x = 1",
		"BEGIN", "COMMIT", "ROLLBACK",
		"CREATE TABLE users (id INT PRIMARY KEY, email VARCHAR(10))",
		"USE hushtest",
		"SELECT 1;",
	} {
		p := classify(t, q)
		if p.Action != ActionPass {
			t.Errorf("%q: action %d, reject %v", q, p.Action, p.Reject)
		}
	}
	if p := classify(t, "CREATE TABLE users (id INT)"); !p.DDL {
		t.Error("CREATE TABLE should be DDL")
	}
	if p := classify(t, "USE x"); p.Kind != KindUse {
		t.Error("USE kind")
	}
	if p := classify(t, "SELECT ?, ?"); p.Params != 2 {
		t.Errorf("params %d", p.Params)
	}
}

type want struct {
	sql    string   // exact rewritten SQL, if set
	has    []string // substrings of the rewritten SQL
	hasnt  []string
	args   []ArgKind
	params int
	outs   int // client-visible columns with a Result; -1 no Result
	sens   []int
	kind   Kind
}

func TestAccepted(t *testing.T) {
	cases := []struct {
		q string
		w want
	}{
		{"SELECT * FROM customers", want{
			sql:  "SELECT `id`,`name`,`email`,`phone`,`created_at`,CAST(`id` AS CHAR) AS `__hush_subj` FROM `customers`",
			outs: 5, sens: []int{2, 3}, kind: KindSelect}},
		{"select Email, NAME from CUSTOMERS where EMAIL = 'A@B.c'", want{
			has: []string{"`EMAIL__bidx`=?", "AS `__hush_subj`"}, hasnt: []string{"A@B.c"},
			args: []ArgKind{ArgBidx}, outs: 2, sens: []int{0}, kind: KindSelect}},
		{"SELECT c.email AS e FROM hushtest.customers AS c WHERE c.email IN ('a', ?) OR c.phone IS NULL", want{
			has:  []string{"`c`.`email__bidx` IN (?,?)", "`c`.`phone` IS NULL", "`c`.`email` AS `e`"},
			args: []ArgKind{ArgBidx, ArgBidx}, params: 1, outs: 1, sens: []int{0}, kind: KindSelect}},
		{"SELECT name FROM customers WHERE NOT (email = ? AND id > ?) LIMIT ?, ?", want{
			has:  []string{"NOT (`email__bidx`=? AND `id`>?)", "LIMIT ?,?"},
			args: []ArgKind{ArgBidx, ArgParam, ArgParam, ArgParam}, params: 4, outs: -1, kind: KindSelect}},
		{"SELECT name FROM customers WHERE 'x' = email", want{has: []string{"?=`email__bidx`"}, args: []ArgKind{ArgBidx}, outs: -1}},
		{"SELECT name FROM customers WHERE email NOT IN ('a')", want{has: []string{"`email__bidx` NOT IN (?)"}, args: []ArgKind{ArgBidx}, outs: -1}},
		{"SELECT name FROM customers WHERE email IS NOT NULL", want{has: []string{"`email` IS NOT NULL"}, outs: -1}},
		{"SELECT COUNT(*) FROM customers", want{sql: "SELECT COUNT(1) FROM `customers`", outs: -1}},
		{"SELECT name, COUNT(*) FROM customers GROUP BY name ORDER BY 2", want{outs: -1}},
		{"SELECT email, name FROM customers ORDER BY 2 DESC, name", want{outs: 2, sens: []int{0}}},
		{"SELECT *, name AS email FROM customers", want{outs: 6, sens: []int{2, 3}}},
		{"SELECT c.* FROM customers c FOR UPDATE", want{has: []string{"FOR UPDATE"}, outs: 5, sens: []int{2, 3}}},
		{"SELECT /* email */ name FROM customers -- email\n", want{sql: "SELECT `name` FROM `customers`", outs: -1}},
		{"SELECT o.id FROM orders o JOIN customers c ON c.id = o.customer_id WHERE c.name = ?", want{
			has: []string{"JOIN `customers` AS `c`"}, args: []ArgKind{ArgParam}, params: 1, outs: -1}},
		{"SELECT id FROM customers UNION SELECT id FROM orders", want{has: []string{"UNION"}, outs: -1}},
		{"SELECT name FROM customers WHERE id IN (SELECT customer_id FROM orders)", want{outs: -1}},
		{"DELETE FROM customers WHERE email = ? AND name = 'x' LIMIT 1", want{
			has: []string{"`email__bidx`=?"}, args: []ArgKind{ArgBidx}, params: 1, outs: -1, kind: KindDelete}},
		{"DELETE FROM customers WHERE id = 3", want{sql: "DELETE FROM `customers` WHERE `id`=3", outs: -1, kind: KindDelete}},
		{"UPDATE customers SET name = ? WHERE phone IN (?, '1')", want{
			has: []string{"`phone__bidx` IN (?,?)"}, args: []ArgKind{ArgParam, ArgBidx, ArgBidx}, params: 2, outs: -1, kind: KindUpdate}},
		{"DROP TABLE customers", want{sql: "DROP TABLE `customers`", outs: -1, kind: KindDDL}},
		{"TRUNCATE TABLE customers", want{outs: -1, kind: KindDDL}},
		{"ALTER TABLE customers ADD COLUMN age INT", want{outs: -1, kind: KindDDL}},
		{"CREATE INDEX ix_name ON customers (name)", want{outs: -1, kind: KindDDL}},
		{"SHOW CREATE TABLE customers", want{outs: -1}},
		{"DESCRIBE customers", want{outs: -1}},
	}
	for _, tc := range cases {
		p := classify(t, tc.q)
		if p.Action != ActionRewrite || p.Stmt == nil {
			t.Errorf("%q: action %d reject %v", tc.q, p.Action, p.Reject)
			continue
		}
		checkStmt(t, tc.q, p, *p.Stmt, tc.w)
		if tc.w.kind != KindOther && p.Kind != tc.w.kind {
			t.Errorf("%q: kind %d want %d", tc.q, p.Kind, tc.w.kind)
		}
		if p.Params != tc.w.params {
			t.Errorf("%q: params %d want %d", tc.q, p.Params, tc.w.params)
		}
		if len(p.Tables) != 1 || p.Tables[0] != "customers" {
			t.Errorf("%q: tables %v", tc.q, p.Tables)
		}
	}
}

func checkStmt(t *testing.T, q string, p *Plan, st Stmt, w want) {
	t.Helper()
	if w.sql != "" && st.SQL != w.sql {
		t.Errorf("%q:\n got %s\nwant %s", q, st.SQL, w.sql)
	}
	for _, h := range w.has {
		if !strings.Contains(st.SQL, h) {
			t.Errorf("%q: %s lacks %s", q, st.SQL, h)
		}
	}
	for _, h := range w.hasnt {
		if strings.Contains(st.SQL, h) {
			t.Errorf("%q: %s contains %s", q, st.SQL, h)
		}
	}
	if w.args != nil || len(st.Args) > 0 {
		if len(st.Args) != len(w.args) {
			t.Errorf("%q: %d args, want %d", q, len(st.Args), len(w.args))
		} else {
			for i, a := range st.Args {
				if a.Kind != w.args[i] {
					t.Errorf("%q: arg %d kind %d want %d", q, i, a.Kind, w.args[i])
				}
			}
		}
	}
	if len(st.Parts) != len(st.Args)+1 || strings.Join(st.Parts, "?") != st.SQL {
		t.Errorf("%q: parts do not match SQL", q)
	}
	if w.outs < 0 {
		if st.Result != nil {
			t.Errorf("%q: unexpected result transform", q)
		}
		return
	}
	if st.Result == nil {
		t.Errorf("%q: missing result transform", q)
		return
	}
	if len(st.Result.Cols) != w.outs || st.Result.Hidden != w.outs {
		t.Errorf("%q: outs %d hidden %d want %d", q, len(st.Result.Cols), st.Result.Hidden, w.outs)
	}
	var sens []int
	for i, c := range st.Result.Cols {
		if c != nil {
			sens = append(sens, i)
		}
	}
	if strings.Trim(strings.Join(strings.Fields(strings.Trim(fmtInts(sens), "[]")), ","), ",") !=
		strings.Trim(strings.Join(strings.Fields(strings.Trim(fmtInts(w.sens), "[]")), ","), ",") {
		t.Errorf("%q: sensitive outs %v want %v", q, sens, w.sens)
	}
}

func fmtInts(a []int) string {
	var sb strings.Builder
	for _, x := range a {
		sb.WriteString(" ")
		sb.WriteString(string(rune('0' + x)))
	}
	return sb.String()
}

func TestInsertPlan(t *testing.T) {
	p := classify(t, "INSERT INTO customers (name, email, phone) VALUES ('a', 'a@x.com', ?), (?, NULL, '555')")
	if p.Action != ActionRewrite || p.Insert == nil || len(p.Insert.Rows) != 2 || p.Params != 2 {
		t.Fatalf("plan %+v", p)
	}
	ip := p.Insert
	if ip.Subject.Kind != SubjectInt || !ip.Subject.AutoIncrement {
		t.Errorf("subject %+v", ip.Subject)
	}
	r0 := ip.Rows[0]
	if r0.Subject != nil || r0.Fill == nil {
		t.Fatal("row 0 must reserve then fill")
	}
	if r0.Insert.SQL != "INSERT INTO `customers` (`name`,`email`,`email__bidx`,`phone`,`phone__bidx`) VALUES ('a','',?,'',?)" {
		t.Errorf("row 0 insert %s", r0.Insert.SQL)
	}
	if strings.Contains(r0.Insert.SQL, "a@x.com") || strings.Contains(r0.Fill.SQL, "a@x.com") {
		t.Error("plaintext in SQL")
	}
	if r0.Fill.SQL != "UPDATE `customers` SET `email`=?,`phone`=? WHERE `id`=?" ||
		r0.Fill.Args[0].Kind != ArgCipher || r0.Fill.Args[2].Kind != ArgSubject {
		t.Errorf("row 0 fill %s %+v", r0.Fill.SQL, r0.Fill.Args)
	}
	if r0.Fill.Args[1].Value.Param != 0 {
		t.Error("phone value must come from param 0")
	}
	r1 := ip.Rows[1]
	if r1.Insert.SQL != "INSERT INTO `customers` (`name`,`email`,`email__bidx`,`phone`,`phone__bidx`) VALUES (?,NULL,NULL,'',?)" {
		t.Errorf("row 1 insert %s", r1.Insert.SQL)
	}
	if r1.Insert.Args[0].Kind != ArgParam || r1.Insert.Args[0].Value.Param != 1 {
		t.Errorf("row 1 args %+v", r1.Insert.Args)
	}

	p = classify(t, "INSERT INTO customers (id, name, email) VALUES (5, 'a', 'a@x.com'), (?, 'b', ?)")
	if p.Insert == nil || len(p.Insert.Rows) != 2 {
		t.Fatalf("plan %+v", p)
	}
	r0 = p.Insert.Rows[0]
	if r0.Fill != nil || r0.Subject == nil || r0.Subject.Lit != int64(5) {
		t.Errorf("row 0 %+v", r0)
	}
	if r0.Insert.SQL != "INSERT INTO `customers` (`id`,`name`,`email`,`email__bidx`) VALUES (5,'a',?,?)" ||
		r0.Insert.Args[0].Kind != ArgCipher || r0.Insert.Args[0].Subject == nil || r0.Insert.Args[1].Kind != ArgBidx {
		t.Errorf("row 0 insert %s %+v", r0.Insert.SQL, r0.Insert.Args)
	}
	r1 = p.Insert.Rows[1]
	if r1.Subject == nil || r1.Subject.Param != 0 || r1.Insert.Args[0].Kind != ArgParam || r1.Insert.Args[1].Value.Param != 1 {
		t.Errorf("row 1 %+v %+v", r1, r1.Insert.Args)
	}

	p = classify(t, "INSERT INTO customers (id, name) VALUES (NULL, 'a')")
	if p.Insert == nil || p.Insert.Rows[0].Subject != nil || p.Insert.Rows[0].Fill != nil {
		t.Errorf("NULL id must reserve without fill: %+v", p.Insert)
	}
}

func TestUpdatePlan(t *testing.T) {
	p := classify(t, "UPDATE customers c SET c.email = ?, name = 'x' WHERE c.email = 'old' OR id = ?")
	if p.Action != ActionRewrite || p.Update == nil || p.Params != 2 {
		t.Fatalf("plan %+v", p)
	}
	u := p.Update
	if u.Select.SQL != "SELECT CAST(`id` AS CHAR) FROM `customers` AS `c` WHERE `c`.`email__bidx`=? OR `id`=? FOR UPDATE" {
		t.Errorf("select %s", u.Select.SQL)
	}
	if len(u.Select.Args) != 2 || u.Select.Args[0].Kind != ArgBidx || u.Select.Args[1].Value.Param != 1 {
		t.Errorf("select args %+v", u.Select.Args)
	}
	if u.Row.SQL != "UPDATE `customers` AS `c` SET `c`.`email`=?,`c`.`email__bidx`=?,`name`='x' WHERE (`c`.`email__bidx`=? OR `id`=?) AND `id`=?" {
		t.Errorf("row %s", u.Row.SQL)
	}
	kinds := []ArgKind{ArgCipher, ArgBidx, ArgBidx, ArgParam, ArgSubject}
	for i, a := range u.Row.Args {
		if a.Kind != kinds[i] {
			t.Errorf("row arg %d kind %d", i, a.Kind)
		}
	}
	if u.Row.Args[0].Value.Param != 0 || u.Row.Args[0].Subject != nil {
		t.Error("cipher value must be param 0 with row subject")
	}

	p = classify(t, "UPDATE customers SET email = NULL")
	if p.Stmt == nil || p.Stmt.SQL != "UPDATE `customers` SET `email`=NULL, `email__bidx`=NULL" {
		t.Errorf("null update %+v", p.Stmt)
	}
}

func TestCreateTable(t *testing.T) {
	p := classify(t, "CREATE TABLE customers (id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100), email VARCHAR(255) NOT NULL UNIQUE, phone VARCHAR(32), created_at DATETIME, balance DECIMAL(10,2), note TEXT NULL)")
	if p.Action != ActionRewrite || !p.DDL {
		t.Fatalf("plan %+v", p)
	}
	want := "CREATE TABLE `customers` (`id` BIGINT AUTO_INCREMENT PRIMARY KEY,`name` VARCHAR(100),`email` VARBINARY(1065) NOT NULL,`email__bidx` BINARY(16) NULL,`phone` VARBINARY(173),`phone__bidx` BINARY(16) NULL,`created_at` DATETIME,`balance` DECIMAL(10,2),`note` TEXT NULL,UNIQUE(`email__bidx`),INDEX `phone__bidx`(`phone__bidx`))"
	if p.Stmt.SQL != want {
		t.Errorf("got  %s\nwant %s", p.Stmt.SQL, want)
	}
	p = classify(t, "create table if not exists `Customers` (id int primary key, email char(10), unique key uq_email (email))")
	if p.Stmt == nil || !strings.Contains(p.Stmt.SQL, "UNIQUE `uq_email`(`email__bidx`)") || strings.Contains(p.Stmt.SQL, "INDEX `email__bidx`") {
		t.Errorf("moved unique %+v", p.Stmt)
	}
}

func TestRejected(t *testing.T) {
	cases := []struct{ q, code string }{
		// select list
		{"SELECT UPPER(email) FROM customers", "HSH001"},
		{"SELECT CAST(email AS CHAR) FROM customers", "HSH001"},
		{"SELECT email || 'x' FROM customers", "HSH001"},
		{"SELECT CONCAT(name, phone) FROM customers", "HSH001"},
		{"SELECT (email) FROM customers", "HSH001"},
		{"SELECT email + 0 FROM customers", "HSH001"},
		{"SELECT LENGTH(email) FROM customers", "HSH001"},
		{"SELECT SEND_MAIL(email, 'welcome') FROM customers ORDER BY SEND_MAIL(email, 'welcome')", "HSH001"},
		{"SELECT email__bidx FROM customers", "HSH001"},
		{"SELECT name FROM customers WHERE email__bidx = 'x'", "HSH001"},
		{"SELECT name AS __hush_subj FROM customers", "HSH001"},
		{"SELECT __hush_subj FROM customers", "HSH001"},
		{"SELECT other.email FROM customers", "HSH001"},
		{"SELECT `e`.email FROM customers c", "HSH001"},
		{"SELECT x.* FROM customers c", "HSH001"},
		{"SELECT DISTINCT email FROM customers", "HSH001"},
		{"SELECT email FROM customers GROUP BY name", "HSH001"},
		{"SELECT email, COUNT(*) FROM customers", "HSH001"},
		{"SELECT * FROM customers HAVING id > 1", "HSH001"},
		// where
		{"SELECT name FROM customers WHERE email LIKE 'a%'", "HSH001"},
		{"SELECT name FROM customers WHERE email > 'a'", "HSH001"},
		{"SELECT name FROM customers WHERE email BETWEEN 'a' AND 'b'", "HSH001"},
		{"SELECT name FROM customers WHERE email <> 'a'", "HSH001"},
		{"SELECT name FROM customers WHERE email <=> 'a'", "HSH001"},
		{"SELECT name FROM customers WHERE email = phone", "HSH001"},
		{"SELECT name FROM customers WHERE email = name", "HSH001"},
		{"SELECT name FROM customers WHERE email = 5", "HSH001"},
		{"SELECT name FROM customers WHERE email = x'41'", "HSH001"},
		{"SELECT name FROM customers WHERE email = _latin1'a'", "HSH001"},
		{"SELECT name FROM customers WHERE email = 'a' COLLATE utf8mb4_bin", "HSH001"},
		{"SELECT name FROM customers WHERE LOWER(email) = 'a'", "HSH001"},
		{"SELECT name FROM customers WHERE email + 1 = 2", "HSH001"},
		{"SELECT name FROM customers WHERE email IN ('a', name)", "HSH001"},
		{"SELECT name FROM customers WHERE email IN (SELECT email FROM customers)", "HSH001"},
		{"SELECT name FROM customers WHERE email = 'a' XOR id = 1", "HSH001"},
		{"SELECT name FROM customers WHERE email REGEXP 'a'", "HSH001"},
		{"SELECT name FROM customers WHERE email", "HSH001"},
		{"SELECT name FROM customers WHERE MATCH(email) AGAINST ('a')", "HSH001"},
		// order/group/having, aliases, ordinals
		{"SELECT name FROM customers ORDER BY email", "HSH001"},
		{"SELECT name FROM customers ORDER BY c.email", "HSH001"},
		{"SELECT email AS name2 FROM customers ORDER BY name2", "HSH001"},
		{"SELECT name AS email FROM customers ORDER BY email", "HSH001"},
		{"SELECT name, email FROM customers ORDER BY 2", "HSH001"},
		{"SELECT * FROM customers ORDER BY 3", "HSH001"},
		{"SELECT * FROM customers ORDER BY 4", "HSH001"},
		{"SELECT name FROM customers GROUP BY email", "HSH001"},
		{"SELECT name FROM customers GROUP BY name HAVING MAX(email) > 'a'", "HSH001"},
		{"SELECT name, ROW_NUMBER() OVER (ORDER BY email) FROM customers", "HSH001"},
		// complex selects
		{"SELECT * FROM customers c JOIN orders o ON o.cid = c.id", "HSH001"},
		{"SELECT c.* FROM customers c JOIN orders o ON o.cid = c.id", "HSH001"},
		{"SELECT c.email FROM customers c JOIN orders o ON o.cid = c.id", "HSH001"},
		{"SELECT o.id FROM orders o JOIN customers c ON c.email = o.email", "HSH001"},
		{"SELECT o.id FROM orders o JOIN customers c USING (email)", "HSH001"},
		{"SELECT o.id FROM orders o NATURAL JOIN customers c", "HSH001"},
		{"SELECT * FROM (SELECT email FROM customers) d", "HSH001"},
		{"SELECT x FROM (SELECT email AS x FROM customers) d", "HSH001"},
		{"SELECT * FROM (SELECT * FROM customers) d", "HSH001"},
		{"SELECT d.e FROM (SELECT id FROM customers) d(email)", "HSH004"},
		{"WITH x AS (SELECT email FROM customers) SELECT * FROM x", "HSH001"},
		{"WITH x AS (SELECT id FROM customers) SELECT * FROM x", "HSH001"},
		{"SELECT email FROM customers UNION SELECT 'a'", "HSH001"},
		{"SELECT name FROM orders UNION SELECT email FROM customers", "HSH001"},
		{"SELECT name FROM orders UNION ALL SELECT * FROM customers", "HSH001"},
		{"SELECT (SELECT email FROM customers LIMIT 1)", "HSH001"},
		{"SELECT (SELECT email FROM customers LIMIT 1) FROM orders", "HSH001"},
		{"SELECT EXISTS (SELECT * FROM customers)", "HSH001"},
		{"SELECT email INTO @x FROM customers LIMIT 1", "HSH004"},
		{"SELECT email FROM customers INTO OUTFILE '/tmp/x'", "HSH001"},
		{"TABLE customers", "HSH001"},
		{"SELECT name FROM customers WHERE id = (SELECT MAX(id) FROM customers WHERE email = 'a')", "HSH001"},
		// insert
		{"INSERT INTO customers VALUES (1, 'a', 'b', 'c', NOW())", "HSH001"},
		{"INSERT INTO customers (name, email) SELECT name, email FROM other", "HSH001"},
		{"INSERT INTO customers (name, email) VALUES ('a', 'b') ON DUPLICATE KEY UPDATE email = 'c'", "HSH001"},
		{"INSERT INTO customers (name, email) VALUES ('a', 'b') ON DUPLICATE KEY UPDATE name = 'c'", "HSH001"},
		{"REPLACE INTO customers (name, email) VALUES ('a', 'b')", "HSH001"},
		{"INSERT INTO customers SET name = 'a', email = 'b'", "HSH001"},
		{"INSERT IGNORE INTO customers (name, email) VALUES ('a', 'b')", "HSH001"},
		{"INSERT INTO customers (name, email) VALUES ('a', CONCAT('b', 'c'))", "HSH001"},
		{"INSERT INTO customers (name, email) VALUES ('a', 5)", "HSH001"},
		{"INSERT INTO customers (name, email) VALUES ('a', _binary'b')", "HSH001"},
		{"INSERT INTO customers (name, email) VALUES ('a', DEFAULT)", "HSH001"},
		{"INSERT INTO customers (name, email) VALUES (email, 'b')", "HSH001"},
		{"INSERT INTO customers (name, email) VALUES ((SELECT email FROM customers c2 LIMIT 1), 'b')", "HSH001"},
		{"INSERT INTO customers (name, email__bidx) VALUES ('a', 'b')", "HSH001"},
		{"INSERT INTO customers (id, email) VALUES (1+1, 'b')", "HSH001"},
		{"INSERT INTO customers (id, email) VALUES (1.5, 'b')", "HSH001"},
		{"INSERT INTO other (name) SELECT name FROM customers", "HSH001"},
		{"INSERT INTO customers (name, email) VALUES ('a')", "HSH004"},
		// update / delete
		{"UPDATE customers SET id = 5 WHERE email = 'a'", "HSH001"},
		{"UPDATE customers SET email = UPPER('a')", "HSH001"},
		{"UPDATE customers SET email = phone", "HSH001"},
		{"UPDATE customers SET name = email", "HSH001"},
		{"UPDATE customers SET email__bidx = 'x'", "HSH001"},
		{"UPDATE customers SET email = 'x' ORDER BY id LIMIT 1", "HSH001"},
		{"UPDATE customers SET name = 'x' ORDER BY email", "HSH001"},
		{"UPDATE customers SET name = 'x' WHERE email LIKE '%a'", "HSH001"},
		{"UPDATE customers c JOIN orders o ON o.cid = c.id SET c.name = 'x'", "HSH001"},
		{"UPDATE customers, orders SET customers.name = 'x'", "HSH001"},
		{"UPDATE orders SET note = (SELECT email FROM customers LIMIT 1)", "HSH001"},
		{"UPDATE customers SET name = 'x' WHERE id IN (SELECT id FROM customers WHERE email = 'a')", "HSH001"},
		{"DELETE FROM customers WHERE email LIKE 'a%'", "HSH001"},
		{"DELETE c FROM customers c JOIN orders o ON o.cid = c.id", "HSH001"},
		{"DELETE FROM customers ORDER BY email LIMIT 1", "HSH001"},
		// DDL
		{"ALTER TABLE customers MODIFY email VARCHAR(10)", "HSH001"},
		{"ALTER TABLE customers DROP COLUMN email", "HSH001"},
		{"ALTER TABLE customers DROP COLUMN email__bidx", "HSH001"},
		{"ALTER TABLE customers CHANGE id idx BIGINT", "HSH001"},
		{"ALTER TABLE customers RENAME TO c2", "HSH001"},
		{"ALTER TABLE customers ADD COLUMN phone VARCHAR(10)", "HSH001"},
		{"ALTER TABLE customers ADD INDEX (email)", "HSH001"},
		{"ALTER TABLE other RENAME TO customers", "HSH001"},
		{"RENAME TABLE customers TO c2", "HSH001"},
		{"RENAME TABLE other TO customers", "HSH001"},
		{"CREATE INDEX ix ON customers (email)", "HSH001"},
		{"CREATE INDEX ix ON customers ((LOWER(name)))", "HSH001"},
		{"CREATE VIEW v AS SELECT name FROM customers", "HSH001"},
		{"CREATE TABLE c2 AS SELECT * FROM customers", "HSH001"},
		{"CREATE TABLE c2 LIKE customers", "HSH001"},
		{"CREATE TABLE customers LIKE other", "HSH001"},
		{"CREATE TABLE customers AS SELECT 1 AS id", "HSH001"},
		{"CREATE TABLE customers (id INT, email TEXT)", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARCHAR(10) DEFAULT 'x')", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARCHAR(10) CHARACTER SET latin1)", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARCHAR(10) COLLATE utf8mb4_bin)", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARCHAR(10) PRIMARY KEY)", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARBINARY(10))", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARCHAR(10), KEY (email, id))", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARCHAR(10), KEY (email(5)))", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARCHAR(10), FULLTEXT (email))", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARCHAR(10), x VARCHAR(10) AS (email))", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARCHAR(10), CHECK (email <> ''))", "HSH001"},
		{"CREATE TABLE customers (id INT, email VARCHAR(10) AS (UPPER(id)))", "HSH001"},
		{"CREATE TABLE customers (name VARCHAR(10), email VARCHAR(10))", "HSH001"},
		{"CREATE TABLE customers (id INT, email__bidx BINARY(16))", "HSH001"},
		{"CREATE TRIGGER t BEFORE INSERT ON customers FOR EACH ROW SET NEW.name = NEW.email", "HSH004"},
		{"EXPLAIN SELECT name FROM customers WHERE email LIKE 'a%'", "HSH001"},
		{"EXPLAIN ANALYZE SELECT * FROM customers", "HSH001"},
		{"LOAD DATA INFILE '/tmp/x' INTO TABLE customers", "HSH004"},
		{"HANDLER customers OPEN", "HSH004"},
		{"SET @x = (SELECT email FROM customers LIMIT 1)", "HSH001"},
		{"DO (SELECT email FROM customers LIMIT 1)", "HSH001"},
		{"CHECKSUM TABLE customers", "HSH004"},
		// generic
		{"PREPARE s FROM 'SELECT email FROM customers'", "HSH004"},
		{"EXECUTE s", "HSH004"},
		{"DEALLOCATE PREPARE s", "HSH004"},
		{"CALL p()", "HSH004"},
		{"SELECT 1; SELECT email FROM customers", "HSH004"},
		{"SELECT name FROM customers; DROP TABLE x", "HSH004"},
		{"SELECT /*!50000 email */ name FROM customers", "HSH004"},
		{"SELECT /*! 1 */", "HSH004"},
		{"SELECT /*M!100000 1 */", "HSH004"},
		{"SELECT name FROM /*T! t -- */ customers", "HSH004"},
		{"SELEC name FROM customers", "HSH004"},
		{"", "HSH004"},
		{"SET sql_mode = 'ANSI_QUOTES'", "HSH004"},
		{"SET SESSION sql_mode = 'STRICT_ALL_TABLES,ansi'", "HSH004"},
		{"SET GLOBAL sql_mode = 'NO_BACKSLASH_ESCAPES'", "HSH004"},
		{"SET @@sql_mode = 'PIPES_AS_CONCAT'", "HSH004"},
		{"SET sql_mode = 4", "HSH004"},
		{"SET sql_mode = CONCAT(@@sql_mode, ',ANSI_QUOTES')", "HSH004"},
		{"SET sql_mode = @x", "HSH004"},
		{"SET @a = 1, sql_mode = 'ANSI_QUOTES'", "HSH004"},
		{"SET PERSIST sql_mode = ''", "HSH004"},
		{"SET NAMES gbk", "HSH004"},
		{"SET NAMES 'sjis'", "HSH004"},
		{"SET CHARACTER SET big5", "HSH004"},
		{"SET character_set_client = 'gbk'", "HSH004"},
		{"SET character_set_client = @x", "HSH004"},
		{"SET collation_connection = 'gbk_chinese_ci'", "HSH004"},
		{"SET NAMES utf8mb4 COLLATE gbk_bin", "HSH004"},
		{"SELECT @subject_token", "HSH004"},
		{"SELECT name FROM customers WHERE name = @SUBJECT_TOKEN", "HSH004"},
		{"SELECT @subject_token := 'x'", "HSH004"},
		{"SELECT 1 INTO @subject_token", "HSH004"},
		{"SELECT name INTO @subject_token FROM t", "HSH004"},
		{"SET @a = 1, @subject_token = 'x'", "HSH004"},
		{"SET @subject_token = 'x', @a = 1", "HSH004"},
		{"SET @a = @subject_token", "HSH004"},
		{"SET @subject_token = @other", "HSH004"},
		{"SET @subject_token = @subject_token", "HSH004"},
		{"SET @subject_token = CONCAT('a', 'b')", "HSH004"},
		{"SET @subject_token = _utf8mb4'x'", "HSH004"},
		{"SET @subject_token = 0x41", "HSH004"},
		{"SET @subject_token = 1", "HSH004"},
		{"SET @subject_token = DEFAULT", "HSH004"},
		{"SET @`subject_token` = (SELECT 'x')", "HSH004"},
		{"DO @subject_token := 'x'", "HSH004"},
	}
	for _, tc := range cases {
		p := classify(t, tc.q)
		if p.Action != ActionReject {
			sql := ""
			if p.Stmt != nil {
				sql = p.Stmt.SQL
			}
			t.Errorf("%q: not rejected (action %d) %s", tc.q, p.Action, sql)
			continue
		}
		if p.Reject.Code != tc.code {
			t.Errorf("%q: code %s want %s (%s)", tc.q, p.Reject.Code, tc.code, p.Reject.Msg)
		}
		if strings.Contains(p.Reject.Msg, "'") {
			t.Errorf("%q: message may contain a literal", tc.q)
		}
	}
}

func TestSchemaError(t *testing.T) {
	boom := &mysql.MyError{Code: 1146, Message: "no table"}
	_, err := Classify("SELECT * FROM customers", testPolicy(t), func(string, string) ([]Column, error) { return nil, boom })
	if err != boom {
		t.Fatalf("err %v", err)
	}
}

func TestSensitiveBytes(t *testing.T) {
	ok := []struct {
		v    any
		want string
	}{
		{"a@b", "a@b"}, {[]byte("x"), "x"}, {int64(-5), "-5"}, {uint8(7), "7"}, {float64(1.5), "1.5"},
		{float32(2), "2"}, {1e21, "1000000000000000000000"},
		{mysql.TypedBytes{Type: mysql.MYSQL_TYPE_VAR_STRING, Bytes: []byte("s")}, "s"},
		{mysql.TypedBytes{Type: mysql.MYSQL_TYPE_BLOB, Bytes: []byte("b")}, "b"},
	}
	for _, c := range ok {
		b, null, err := SensitiveBytes(c.v)
		if err != nil || null || string(b) != c.want {
			t.Errorf("%v: %q %v %v", c.v, b, null, err)
		}
	}
	if _, null, err := SensitiveBytes(nil); !null || err != nil {
		t.Error("nil must be NULL")
	}
	for _, v := range []any{
		mysql.TypedBytes{Type: mysql.MYSQL_TYPE_DATETIME, Bytes: []byte{4, 1, 2, 3, 4}},
		mysql.TypedBytes{Type: mysql.MYSQL_TYPE_DATE, Bytes: []byte{4, 1, 2, 3, 4}},
		mysql.TypedBytes{Type: mysql.MYSQL_TYPE_TIME, Bytes: []byte{0}},
		mysql.TypedBytes{Type: mysql.MYSQL_TYPE_NEWDECIMAL, Bytes: []byte("1.0")},
		mysql.TypedBytes{Type: mysql.MYSQL_TYPE_GEOMETRY, Bytes: []byte{1}},
		float64(1) / zero(), true, struct{}{},
	} {
		if _, _, err := SensitiveBytes(v); err == nil {
			t.Errorf("%v accepted", v)
		}
	}
}

func zero() float64 { return 0 }

func TestCanonicalSubject(t *testing.T) {
	si := Subject{Kind: SubjectInt, AutoIncrement: true}
	su := Subject{Kind: SubjectUint}
	ss := Subject{Kind: SubjectString}
	ok := []struct {
		s    Subject
		v    any
		want string
	}{
		{si, int64(7), "7"}, {si, "7", "7"}, {si, "-3", "-3"}, {si, int32(9), "9"}, {si, uint64(12), "12"},
		{su, "18446744073709551615", "18446744073709551615"}, {su, uint64(0), "0"},
		{si, float64(3001), "3001"}, {su, float32(12), "12"}, {si, float64(-4), "-4"},
		{ss, "abc", "abc"}, {ss, int64(5), "5"}, {ss, []byte("x-1"), "x-1"},
	}
	for _, c := range ok {
		got, err := CanonicalSubject(c.s, c.v)
		if err != nil || got != c.want {
			t.Errorf("%+v %v: %q %v", c.s, c.v, got, err)
		}
	}
	bad := []struct {
		s Subject
		v any
	}{
		{si, "007"}, {si, " 7"}, {si, "7.0"}, {si, 7.5}, {si, float64(1 << 53)}, {si, float64(0)}, {su, float64(-1)}, {ss, float64(5)}, {si, "1e3"}, {si, int64(0)}, {si, "0"}, {si, nil},
		{si, "9223372036854775808"}, {su, "-1"}, {su, int64(-1)}, {ss, " a"}, {ss, "a "}, {ss, ""},
		{Subject{Kind: SubjectOther}, "1"},
		{si, mysql.TypedBytes{Type: mysql.MYSQL_TYPE_DATE, Bytes: []byte{0}}},
	}
	for _, c := range bad {
		if got, err := CanonicalSubject(c.s, c.v); err == nil {
			t.Errorf("%+v %v accepted as %q", c.s, c.v, got)
		}
	}
	if subjectKind("bigint unsigned") != SubjectUint || subjectKind("int") != SubjectInt ||
		subjectKind("varchar(36)") != SubjectString || subjectKind("int(5) unsigned zerofill") != SubjectOther ||
		subjectKind("decimal(10,0)") != SubjectOther {
		t.Error("subjectKind")
	}
}

func TestDeclaredLength(t *testing.T) {
	if n, ok := DeclaredLength("varchar(255)"); !ok || n != 255 {
		t.Error("varchar")
	}
	if n, ok := DeclaredLength("CHAR(10)"); !ok || n != 10 {
		t.Error("char")
	}
	if _, ok := DeclaredLength("text"); ok {
		t.Error("text")
	}
}

func TestNoPlaintextInRewrites(t *testing.T) {
	for _, q := range []string{
		"SELECT * FROM customers WHERE email = 'secret@x.com' OR phone IN ('5550001', '5550002')",
		"INSERT INTO customers (id, name, email, phone) VALUES (3, 'n', 'secret@x.com', '5550001')",
		"INSERT INTO customers (name, email, phone) VALUES ('n', 'secret@x.com', '5550001')",
		"UPDATE customers SET email = 'secret@x.com' WHERE phone = '5550001'",
		"UPDATE customers SET name = 'n' WHERE email = 'secret@x.com'",
		"DELETE FROM customers WHERE email = 'secret@x.com'",
	} {
		p := classify(t, q)
		var sqls []string
		if p.Stmt != nil {
			sqls = append(sqls, p.Stmt.SQL)
		}
		if p.Insert != nil {
			for _, r := range p.Insert.Rows {
				sqls = append(sqls, r.Insert.SQL)
				if r.Fill != nil {
					sqls = append(sqls, r.Fill.SQL)
				}
			}
		}
		if p.Update != nil {
			sqls = append(sqls, p.Update.Select.SQL, p.Update.Row.SQL)
		}
		if len(sqls) == 0 {
			t.Errorf("%q: no statements (%v)", q, p.Reject)
		}
		for _, s := range sqls {
			if strings.Contains(s, "secret") || strings.Contains(s, "555000") {
				t.Errorf("%q: plaintext in %s", q, s)
			}
		}
	}
}

func TestBypassVariants(t *testing.T) {
	accept := []string{
		"SELECT c.EMAIL FROM `CUSTOMERS` AS C WHERE C.email = 'x'",
		"select `email` from `hushtest`.`customers` where `hushtest`.`customers`.`email` = ?",
		"SELECT name FROM customers WHERE ((email = 'a') OR (phone = 'b'))",
		"SELECT name FROM customers WHERE NOT email IN ('a', 'b')",
	}
	for _, q := range accept {
		if p := classify(t, q); p.Action != ActionRewrite {
			t.Errorf("%q rejected: %v", q, p.Reject)
		}
	}
	reject := []string{
		"SELECT `EMAIL` FROM customers ORDER BY `Email`",
		"SELECT name FROM customers WHERE `E`.`EMAIL` = 'x'",
		"SELECT name FROM customers c WHERE customers.email = 'x'",
		"SELECT name FROM customers WHERE email /* x */ LIKE 'a'",
		"SELECT name FROM customers WHERE email IN ('a') IS TRUE",
		"SELECT name FROM customers WHERE (email = 'a') = 1",
		"SELECT name FROM customers WHERE email = 'a' + 0",
		"SELECT name FROM customers WHERE email = ? COLLATE utf8mb4_bin",
		"SELECT name FROM customers ORDER BY CASE WHEN email = 'a' THEN 1 END",
		"SELECT IF(email = 'a', 1, 0) FROM customers",
		"SELECT name FROM customers WHERE email = (SELECT 'a')",
		"SELECT name FROM customers WHERE email IN (SELECT 'a')",
		"SELECT name FROM customers WHERE EXISTS (SELECT 1 FROM customers c2 WHERE c2.email = 'a')",
		"SELECT name FROM customers WHERE email = 'a' INTO @x",
		"SELECT name FROM customers WHERE email = 'a' UNION SELECT 1",
		"SELECT name FROM customers c, orders o WHERE c.email = 'a'",
		"SELECT name FROM customers LEFT JOIN orders USING (id) WHERE email = 'a'",
		"SELECT name FROM customers WHERE email = 'a' AND id IN (SELECT id FROM orders)",
	}
	for _, q := range reject {
		if p := classify(t, q); p.Action != ActionReject {
			sql := ""
			if p.Stmt != nil {
				sql = p.Stmt.SQL
			}
			t.Errorf("%q accepted: %s", q, sql)
		}
	}
}
