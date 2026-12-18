package sqlx

import "testing"

func wantReject(t *testing.T, code string, qs ...string) {
	t.Helper()
	for _, q := range qs {
		p := classify(t, q)
		if p.Action != ActionReject || p.Reject.Code != code {
			r := ""
			if p.Reject != nil {
				r = p.Reject.Code
			}
			t.Errorf("%q: action %d %s, want reject %s", q, p.Action, r, code)
		}
	}
}

// Review finding 1: the session variables that carry blind indexes for
// text-protocol lookups cannot be named, preset or read by clients, nor can
// the table that lists every session's variables.
func TestReviewReservedVariables(t *testing.T) {
	wantReject(t, CodeUnparseable,
		"SELECT @__hush_p0",
		"SELECT @__HUSH_P0",
		"SELECT @`__hush_p0`",
		"SELECT @'__Hush_p1'",
		"SELECT @__hüsh_p0",
		"SELECT name, @__hush_p0 FROM customers WHERE email = 'x'",
		"SELECT name FROM customers WHERE email = 'x' AND (@__hush_p0 := 'y') IS NOT NULL",
		"SET @__hush_p0 = 'x'",
		"SET @a = 1, @__hush_p0 = 'x'",
		"SELECT @`subject_token`",
		"SELECT @`subject_token` := 'x'",
		"SELECT @subjéct_token := 'x'",
		"SET @subjéct_token = 'x'",
		"SELECT * FROM performance_schema.user_variables_by_thread",
		"SELECT VARIABLE_VALUE FROM PERFORMANCE_SCHEMA.USER_VARIABLES_BY_THREAD",
		"CREATE VIEW v AS SELECT * FROM performance_schema.user_variables_by_thread",
		"SELECT @'__hush_p0 '",
		"SELECT @`subject_token  ` := 'x'",
		"SELECT MESSAGE_TEXT FROM performance_schema.events_statements_history",
		"SELECT * FROM performance_schema.EVENTS_STATEMENTS_CURRENT",
		"SELECT * FROM events_statements_history_long",
		"SELECT LOCK_DATA FROM performance_schema.data_locks",
		"TABLE performance_schema.data_locks",
	)
	for _, q := range []string{"SET @x = 1", "SELECT @x", "SET @hush = 1", "SELECT @x_hush"} {
		if p := classify(t, q); p.Action != ActionPass {
			t.Errorf("%q: action %d", q, p.Action)
		}
	}
	for _, q := range []string{"SET @subject_token = 'x'", "SET @`Subject_Token` = ?", "SET @'subject_token' = NULL"} {
		if p := classify(t, q); p.Action != ActionToken {
			t.Errorf("%q: action %d", q, p.Action)
		}
	}
}

// Review finding 2: an explicit subject must be stored exactly as the id the
// ciphertexts are bound to, whatever the session's sql_mode.
func TestReviewSubjectFitsColumn(t *testing.T) {
	ai := Subject{Kind: SubjectInt, AutoIncrement: true, Type: "int"}
	tu := Subject{Kind: SubjectUint, Type: "tinyint unsigned"}
	iu := Subject{Kind: SubjectUint, Type: "int(10) unsigned"}
	sm := Subject{Kind: SubjectInt, Type: "smallint"}
	vs := Subject{Kind: SubjectString, Type: "varchar(3)"}
	ok := []struct {
		s    Subject
		v    any
		want string
	}{
		{ai, "2147483647", "2147483647"}, {ai, int64(-2147483648), "-2147483648"}, {tu, uint8(255), "255"},
		{iu, "4294967295", "4294967295"}, {sm, int16(-32768), "-32768"}, {vs, "abc", "abc"}, {vs, "äbc", "äbc"},
		{ai, float64(6), "6"},
	}
	for _, c := range ok {
		if got, err := CanonicalSubject(c.s, c.v); err != nil || got != c.want {
			t.Errorf("%+v %v: %q %v", c.s, c.v, got, err)
		}
	}
	bad := []struct {
		s Subject
		v any
	}{
		{ai, "2147483648"}, {ai, int64(-2147483649)}, {ai, uint64(3000000000)}, {ai, float64(3e9)},
		{tu, "256"}, {tu, int64(-1)}, {iu, "4294967296"}, {sm, int32(40000)},
		{vs, "abcd"}, {ai, "0"}, {ai, int8(0)}, {ai, float64(0)}, {ai, "5 "}, {ai, "5abc"}, {ai, "+5"},
		{ai, "05"}, {ai, "-0"}, {ai, 5.5}, {ai, true}, {ai, []byte("1e1")},
	}
	for _, c := range bad {
		if got, err := CanonicalSubject(c.s, c.v); err == nil {
			t.Errorf("%+v %v accepted as %q", c.s, c.v, got)
		}
	}
	wantReject(t, CodeUnsupported,
		"INSERT INTO customers (id, email) VALUES (true, 'a')",
		"INSERT INTO customers (id, email) VALUES (5.0, 'a')",
		"INSERT INTO customers (id, email) VALUES (5e0, 'a')",
		"INSERT INTO customers (id, email) VALUES (0x05, 'a')",
		"INSERT INTO customers (id, email) VALUES (b'101', 'a')",
		"INSERT INTO customers (id, email) VALUES (-0, 'a')",
		"INSERT INTO customers (id, email) VALUES ((5), 'a')",
		"INSERT INTO customers (id, email) VALUES (DEFAULT(id), 'a')",
		"INSERT INTO customers (id, email) VALUES (_utf8mb4'5', 'a')",
	)
}

// Probes from the SPEC §10 review that were already handled; kept as
// regression cases.
func TestReviewProbesRejected(t *testing.T) {
	wantReject(t, CodeUnsupported,
		"SELECT/**/email/**/FROM customers ORDER/**/BY email",
		"SELECT email FROM customers -- x\n ORDER BY email",
		"SELECT email FROM customers # x\n ORDER BY email",
		"SELECT 1 --email FROM customers",
		"SELECT 1 --\t\n, HEX(email) FROM customers",
		"SELECT `EMAİL__BİDX` FROM customers",
		"SELECT name, COUNT(*) FROM customers GROUP BY `EMAİL__BİDX`",
		"UPDATE customers SET `İD` = 7 WHERE id = 1",
		"SELECT name AS email FROM customers ORDER BY email",
		"SELECT email e FROM customers ORDER BY e",
		"SELECT email e FROM customers GROUP BY e",
		"SELECT email e FROM customers HAVING e = 'x'",
		"SELECT c.* FROM customers c ORDER BY 3",
		"SELECT email+0 FROM customers",
		"SELECT email|0 FROM customers",
		"SELECT BINARY email FROM customers",
		"SELECT CAST(email AS CHAR) FROM customers",
		"SELECT CONVERT(email USING utf8mb4) FROM customers",
		"SELECT HEX(email) FROM customers",
		"SELECT LENGTH(email) FROM customers",
		"SELECT name FROM customers WHERE email IS TRUE",
		"SELECT name FROM customers WHERE email <=> 'x'",
		"SELECT name FROM customers WHERE email = 'a' COLLATE utf8mb4_bin",
		"SELECT name FROM customers WHERE (email) = 'x'",
		"SELECT name FROM customers WHERE (email, name) = ('x', 'y')",
		"SELECT name FROM customers WHERE email IN (SELECT 'x')",
		"SELECT CASE WHEN email = 'x' THEN 1 END FROM customers",
		"SELECT COALESCE(email, 'x') FROM customers",
		"SELECT COUNT(email) FROM customers",
		"SELECT COUNT(DISTINCT email) FROM customers",
		"SELECT GROUP_CONCAT(email) FROM customers",
		"SELECT ROW_NUMBER() OVER (ORDER BY email) FROM customers",
		"SELECT DISTINCT email FROM customers",
		"SELECT name FROM customers WHERE MATCH(email) AGAINST ('x')",
		"SELECT name FROM customers WHERE email REGEXP 'x'",
		"SELECT JSON_OBJECT('e', email) FROM customers",
		"SELECT DEFAULT(email) FROM customers",
		"SELECT name FROM customers WHERE email = 'x' XOR id = 1",
		"SELECT name FROM customers WHERE email = _binary'x'",
		"SELECT name FROM customers WHERE email = 0x41",
		"SELECT name FROM customers WHERE email IN ('a', 5)",
		"SELECT (SELECT email FROM customers LIMIT 1)",
		"SELECT x FROM (SELECT email x FROM customers) t",
		"SELECT * FROM (SELECT * FROM customers) t",
		"WITH t(a,b) AS (SELECT id, email FROM customers) SELECT a FROM t",
		"WITH t AS (SELECT * FROM customers) SELECT id FROM t",
		"SELECT 1 UNION ALL SELECT email FROM customers",
		"SELECT id FROM customers UNION SELECT email FROM customers",
		"TABLE customers",
		"SELECT * FROM customers, LATERAL (SELECT 1) t",
		"SELECT a.name FROM customers a NATURAL JOIN customers b",
		"SELECT a.name FROM customers a JOIN customers b USING (email)",
		"SELECT email FROM customers PARTITION (p0)",
		"SELECT email FROM customers INTO OUTFILE '/tmp/x'",
		"CREATE TABLE x AS SELECT id FROM customers",
		"CREATE TABLE x LIKE customers",
		"CREATE VIEW v AS SELECT id FROM customers",
		"ALTER TABLE customers ADD COLUMN email2 VARCHAR(100) AS (email)",
		"ALTER TABLE customers DROP COLUMN email__bidx",
		"ALTER TABLE customers MODIFY COLUMN email VARCHAR(10)",
		"ALTER TABLE customers CHANGE COLUMN name email VARCHAR(10)",
		"ALTER TABLE customers RENAME COLUMN id TO i",
		"ALTER TABLE customers ADD INDEX (email)",
		"ALTER TABLE customers RENAME TO c2",
		"RENAME TABLE customers TO c2",
		"INSERT INTO other SELECT id FROM customers",
		"UPDATE other, customers SET other.x = customers.name",
		"DELETE FROM customers USING customers JOIN other",
		"EXPLAIN SELECT email FROM customers",
		"ANALYZE TABLE customers",
		"INSERT INTO customers (id, email) VALUES (1, DEFAULT)",
		"INSERT INTO customers (id, email) VALUES (1, CONCAT('a','b'))",
		"INSERT INTO customers (id, email) VALUES (1, 0x41)",
		"INSERT INTO customers (id, email) VALUES (1, _utf8mb4'x')",
		"UPDATE customers SET name = email",
		"UPDATE customers SET email = email",
		"UPDATE customers SET email = 'x' WHERE id = 1 ORDER BY id LIMIT 1",
		"SELECT hushtest.SEND_MAIL(email, 'welcome') FROM customers",
		"SELECT SEND_MAIL(email, ?) FROM customers",
		"SELECT SEND_MAIL(email__bidx, 'welcome') FROM customers",
	)
	wantReject(t, CodeUnparseable,
		"SELECT /*!50000 email */ FROM customers",
		"SELECT /*M!50000 email */ FROM customers",
		"SELECT 1 --\x01 HEX(email) FROM customers",
		"SELECT name FROM customers /* /* */ */",
		"SELECT 1 /* unterminated",
		"SELECT 'unterminated",
		"SELECT 1; SELECT email FROM customers",
		"LOAD DATA INFILE '/tmp/x' INTO TABLE customers",
		"HANDLER customers OPEN",
		"PREPARE s FROM 'SELECT email FROM customers'",
		"EXECUTE s",
		"CALL p()",
		"CREATE TRIGGER t BEFORE INSERT ON customers FOR EACH ROW SET NEW.name = NEW.email",
		"CREATE PROCEDURE p() SELECT email FROM customers",
		"CREATE EVENT e ON SCHEDULE EVERY 1 HOUR DO SELECT 1",
		"CHECKSUM TABLE customers",
		"SET @@sql_mode = CONCAT(@@sql_mode, ',ANSI_QUOTES')",
		"SET sql_mode = @x",
		"SET sql_mode = (SELECT 'ANSI_QUOTES')",
		"SET sql_mode = '', sql_mode = 'ANSI_QUOTES'",
		"SET sql_mode = 4",
		"SET GLOBAL sql_mode = 'ANSI_QUOTES'",
		"SET PERSIST sql_mode = 'ANSI_QUOTES'",
		"SET @@session.sql_mode = 'NO_BACKSLASH_ESCAPES'",
		"SET NAMES gbk",
		"SET CHARACTER SET big5",
		"SET collation_connection = 'gbk_chinese_ci'",
		"SET @@character_set_client = 'cp932'",
		"SET character_set_client = 28",
		"SET @subject_token = _utf8mb4'x'",
		"SET @subject_token = 0x41",
		"SET @subject_token = CONCAT('a', 'b')",
		"SET @subject_token = @x",
		"SET @subject_token = 'a', @y = 1",
		"SELECT @subject_token := 'x'",
		"SELECT name FROM customers WHERE id = @subject_token",
	)
	// Sensitive columns reached through a folded name are still recognised.
	for _, q := range []string{"SELECT `EMAİL` FROM customers", "SELECT name FROM customers WHERE `EMAİL` = 'x'"} {
		p := classify(t, q)
		if p.Action != ActionRewrite || len(p.Sensitive) != 1 {
			t.Errorf("%q: action %d sensitive %v", q, p.Action, p.Sensitive)
		}
	}
}
