package sqlx

import (
	"strings"
	"testing"
)

// A bare "@@" has the kind of the byte after it: the parser never saw it, MySQL would.
func TestFourthBareSystemVariableMarker(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{"SELECT 1@@-1", "SELECT 1@@+1", "SELECT @@!1", "SELECT @@~1", "SELECT 1 @@ -1", "SELECT 1@@*1", "SELECT (1)@@", "SELECT 1@@,2"} {
		if pass, r := Guard(q); r == nil || r.Code != CodeUnparseable {
			t.Errorf("Guard(%q) = %q, %v", q, pass, r)
		}
		if plan, err := Classify(q, pol, testSchema); err != nil || plan.Action != ActionReject {
			t.Errorf("Classify(%q): %v, %+v", q, err, plan)
		}
	}
	// Whatever follows it: no accepted text holds a "@@" that names nothing.
	for _, frame := range []string{"SELECT 1@@%s1", "SELECT @@%s1", "SELECT a@@%sb FROM t", "SELECT 1 @@ %s 1"} {
		for c := 0x20; c < 0x7f; c++ {
			q := strings.Replace(frame, "%s", string(rune(c)), 1)
			pass, r := Guard(q)
			if r != nil {
				continue
			}
			spans, ok := lexSpans(pass)
			if !ok {
				t.Errorf("%q: sent as %q, which does not scan", q, pass)
			}
			for _, sp := range spans {
				if pass[sp.start:sp.end] == "@@" {
					t.Errorf("%q: sent as %q with a bare @@", q, pass)
				}
			}
		}
	}
	for _, q := range []string{"SELECT @@sql_mode", "SELECT @@session.sql_mode, @@`sql_mode`, @@global.time_zone", "SELECT @a, @'a b', @`c`", "SELECT 1-1, !1, ~1, 2*3, 4/5, 6%7, (8), a.b FROM t"} {
		if pass, r := Guard(q); r != nil || pass != q {
			t.Errorf("Guard(%q) = %q, %v", q, pass, r)
		}
	}
}

// The shape is that of the text that runs (D184): one statement, one shape.
func TestFourthShapeIsOfTheTextThatRuns(t *testing.T) {
	pol := testPolicy(t)
	for sent, forms := range map[string][]string{
		"SELECT a b FROM t":                {"SELECT a/*+/**/b FROM t", "SELECT a/*+ x */b FROM t", "SELECT a /* c */ b FROM t", "SELECT a b FROM t -- c", "SELECT a b FROM t # c"},
		"SELECT name FROM customers":       {"SELECT name/**/FROM customers", "SELECT name FROM customers /*+ x */", "SELECT name\x0bFROM customers"},
		"SELECT 1; ":                       {"SELECT 1;\n", "SELECT 1;-- c", "SELECT 1; /* c */", "SELECT 1 /* c */;\t"},
		"SELECT 1;":                        {"SELECT 1 -- c\n;", "SELECT 1/**/;"},
		"SELECT 1 - 1":                     {"SELECT 1 --\n- 1"},
		"UPDATE t SET a = 1 WHERE b = 'x'": {"UPDATE t SET a = 1 /*+ y */ WHERE b = 'x'"},
	} {
		want, err := Classify(sent, pol, testSchema)
		if err != nil || want.Action == ActionReject {
			t.Fatalf("%q: %v, %+v", sent, err, want)
		}
		for _, q := range forms {
			plan, err := Classify(q, pol, testSchema)
			if err != nil || plan.Action == ActionReject {
				t.Errorf("%q: %v, %+v", q, err, plan)
				continue
			}
			if plan.Shape != want.Shape || plan.ShapeText != want.ShapeText {
				t.Errorf("%q has the shape %q, the statement that runs (%q) has %q", q, plan.ShapeText, sent, want.ShapeText)
			}
		}
	}
	// A rejected statement keeps the shape of what the client sent.
	q := "SELECT a /*! b */ FROM t"
	if plan, _ := Classify(q, pol, testSchema); plan.Action != ActionReject || plan.Shape != Fingerprint(q) {
		t.Errorf("%q: action %d, shape %q", q, plan.Action, plan.ShapeText)
	}
}

// ordinaryStatements: what clients and ORMs send, without comments or odd white space.
var ordinaryStatements = []string{
	"SELECT 1", "select 1", "SELECT 1;", "SELECT 1;\n", "SELECT 1; ", "SELECT id FROM customers WHERE id = 1;\r\n", "SELECT 1 ;", "SELECT 4--5", "SELECT 4-5", "SELECT a-1 FROM t", "SELECT @@version_comment LIMIT 1", "SELECT DATABASE()", "SELECT @@session.transaction_read_only",
	"SET NAMES utf8mb4", "SET NAMES 'utf8mb4' COLLATE 'utf8mb4_unicode_ci'", "SET autocommit=1", "SET SESSION sql_mode='STRICT_TRANS_TABLES'",
	"SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED", "START TRANSACTION", "START TRANSACTION WITH CONSISTENT SNAPSHOT", "BEGIN", "COMMIT", "ROLLBACK",
	"SAVEPOINT s1", "ROLLBACK TO SAVEPOINT s1", "RELEASE SAVEPOINT s1", "SHOW TABLES", "SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'", "SHOW WARNINGS",
	"SHOW COUNT(*) WARNINGS", "SHOW CREATE TABLE customers", "SHOW COLUMNS FROM customers", "DESCRIBE customers", "EXPLAIN SELECT id FROM customers WHERE id = 1",
	"SELECT * FROM customers", "SELECT id, name, email FROM customers WHERE id = 1", "SELECT id, name, email FROM customers WHERE id = ?",
	"SELECT `id`, `name` FROM `customers` WHERE `email` = ? LIMIT 1", "select * from `customers` where `customers`.`id` = ? limit 1",
	"SELECT c.id, c.name FROM customers c WHERE c.email = 'a@example.com'", "SELECT c.id, c.name FROM customers AS c WHERE c.id IN (1, 2, 3)",
	"SELECT id FROM customers WHERE id IN (?, ?, ?)", "SELECT id FROM customers WHERE id IN (?)", "SELECT COUNT(*) FROM customers", "select count(*) as aggregate from `customers`",
	"SELECT id FROM customers ORDER BY created_at DESC LIMIT 10 OFFSET 20", "SELECT id FROM customers ORDER BY id LIMIT ?, ?", "SELECT id FROM customers WHERE name LIKE 'a%'",
	"SELECT id FROM customers WHERE phone IS NULL AND created_at > '2026-01-01 00:00:00'", "SELECT id, name FROM customers WHERE id BETWEEN 1 AND 9 FOR UPDATE",
	"SELECT o.id, c.email FROM orders o JOIN customers c ON c.id = o.customer_id WHERE o.total > 10.5", "SELECT name, COUNT(*) AS n FROM customers GROUP BY name HAVING n > 1",
	"SELECT a b FROM t", "SELECT 'a' 'b'", "SELECT 'it''s', \"x\", 'a\\'b', 0x41, X'41', b'01', 1e3, .5, -3, NULL, TRUE", "SELECT 1+1, 2 - 1, 4-5, 3*4, 8/2, 7 % 3, 1 <=> 2, a != b, a <> b FROM t",
	"SELECT _utf8mb4'a', N'b', CAST(a AS CHAR CHARACTER SET utf8mb4) FROM t", "SELECT a->'$.b', a->>'$.c' FROM t", "SELECT JSON_EXTRACT(doc, '$.a') FROM t WHERE 1 MEMBER OF (doc)",
	"SELECT CASE WHEN a = 1 THEN 'x' ELSE 'y' END FROM t", "SELECT * FROM (SELECT 1 AS id UNION SELECT 2) t", "WITH c AS (SELECT 1 AS n) SELECT n FROM c",
	"SELECT /*+ BKA(t) */ a FROM t", "SELECT NOW(), CURRENT_TIMESTAMP, LAST_INSERT_ID(), ROW_COUNT(), FOUND_ROWS()", "SELECT @a, @a := 1, @`b c`",
	"INSERT INTO customers (name, email, phone) VALUES ('a', 'a@example.com', '555')", "INSERT INTO customers (name, email) VALUES (?, ?)",
	"insert into `customers` (`name`, `email`, `updated_at`, `created_at`) values (?, ?, ?, ?)", "INSERT INTO customers (name, email) VALUES ('a', 'b'), ('c', 'd')",
	"INSERT INTO t (a, b) VALUES (1, 'x') ON DUPLICATE KEY UPDATE b = VALUES(b)", "INSERT INTO t SET a = 1, b = 'x'", "REPLACE INTO t (a) VALUES (1)",
	"UPDATE customers SET name = 'b' WHERE id = 1", "UPDATE customers SET email = ?, phone = ? WHERE id = ?", "update `customers` set `name` = ?, `customers`.`updated_at` = ? where `id` = ?",
	"DELETE FROM customers WHERE id = 1", "DELETE FROM customers WHERE id = ?", "delete from `customers` where `id` = ?", "TRUNCATE TABLE t",
	"CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, name VARCHAR(100) NOT NULL DEFAULT '', created_at DATETIME NULL)", "CREATE INDEX t_name ON t (name)",
	"ALTER TABLE t ADD COLUMN c INT NULL", "ALTER TABLE t DROP COLUMN c", "DROP TABLE IF EXISTS t", "CREATE TABLE IF NOT EXISTS `migrations` (`id` int unsigned not null auto_increment primary key, `migration` varchar(255) not null) default character set utf8mb4 collate 'utf8mb4_unicode_ci'",
	"select table_name as `name` from information_schema.tables where table_schema = 'hushtest' and table_type in ('BASE TABLE', 'SYSTEM VERSIONED') order by table_name",
	"SELECT\n  id,\n  name\nFROM customers\nWHERE id = 1", "SELECT id,\tname FROM customers\r\nWHERE id = 1", "  SELECT id FROM customers  ",
	"SET @subject_token = 'abc.def.ghi'", "SET @subject_token = ?", "SET @subject_token = NULL", "USE hushtest", "KILL QUERY 1", "DO 1", "LOCK TABLES t READ", "UNLOCK TABLES",
}

// A registry learned before D197 must still match these.
func TestFourthOrdinaryStatementsKeepTheirShape(t *testing.T) {
	pol := testPolicy(t)
	accepted := 0
	for _, q := range ordinaryStatements {
		plan, err := Classify(q, pol, testSchema)
		if err != nil {
			t.Fatal(err)
		}
		// The shape as it was computed before: from the client's text.
		old := ShapeText(q)
		oldHash := shapeHash(old, nil)
		if st, perr := parseOne(q); perr == nil {
			if odd := oddNames(st); len(odd) > 0 {
				oldHash = shapeHash(old, odd)
			}
		}
		if plan.ShapeText != old || plan.Shape != oldHash {
			t.Errorf("%q: shape %q, was %q", q, plan.ShapeText, old)
		}
		if plan.Action != ActionReject {
			accepted++
		}
	}
	if accepted < len(ordinaryStatements)*3/4 {
		t.Errorf("only %d of %d statements accepted: the check proves little", accepted, len(ordinaryStatements))
	}
}

// The token is taken by the server or the statement refused, whatever stands between two tokens.
func TestFourthTokenIsNeverSentOn(t *testing.T) {
	pol := testPolicy(t)
	const tok = "eyJ0b2tlbiI6MX0.c2VjcmV0.c2ln"
	gaps := []string{" ", "/**/", " /* c */ ", " -- c\n", " # c\n", "\n", "\t", "/*+ x */", " /* @subject_token */ ", "\x0b"}
	stmts := [][]string{
		{"SET", "@subject_token", "=", "'" + tok + "'"},
		{"SET", "@subject_token", ":=", "'" + tok + "'"},
		{"SET", "@`subject_token`", "=", "'" + tok + "'"},
		{"SET", "@'subject_token'", "=", "\"" + tok + "\""},
		{"SET", "@Subject_Token", "=", "'" + tok + "'", ";"},
		{"SET", "@subject_token", "=", "'" + tok + "'", ",", "@a", "=", "1"},
		{"SET", "@a", "=", "1", ",", "@subject_token", "=", "'" + tok + "'"},
		{"SET", "@a", "=", "@subject_token"},
		{"SET", "@subject_token", "=", "_utf8mb4", "'" + tok + "'"},
		{"SET", "@subject_token", "=", "CONCAT", "(", "'" + tok + "'", ")"},
		{"SELECT", "@subject_token"},
		{"SELECT", "@subject_token", ":=", "'" + tok + "'"},
		{"SELECT", "name", "FROM", "customers", "WHERE", "id", "=", "@subject_token"},
		{"SELECT", "1", "INTO", "@subject_token"},
		{"DO", "@subject_token", ":=", "'" + tok + "'"},
	}
	taken := 0
	for _, parts := range stmts {
		for at := 1; at < len(parts); at++ {
			for _, gap := range gaps {
				q := strings.Join(parts[:at], " ") + gap + strings.Join(parts[at:], " ")
				plan, err := Classify(q, pol, testSchema)
				if err != nil {
					t.Fatal(err)
				}
				switch plan.Action {
				case ActionToken:
					taken++
					if plan.Token == nil || plan.Token.Lit != tok || len(parts) > 5 {
						t.Errorf("%q: taken as a token assignment: %+v", q, plan.Token)
					}
				case ActionReject:
				default:
					t.Errorf("%q: action %d, would be sent as %q", q, plan.Action, plan.Pass)
				}
				stmtSQL := ""
				if plan.Stmt != nil {
					stmtSQL = plan.Stmt.SQL
				}
				if strings.Contains(plan.Pass, tok) || strings.Contains(stmtSQL, tok) || strings.Contains(plan.ShapeText, tok) {
					t.Errorf("%q: the token is in the text to send or in the shape: %q %q %q", q, plan.Pass, stmtSQL, plan.ShapeText)
				}
				// The server without protected tables takes no assignment of it either.
				if pass, r := Guard(q); r == nil && parts[0] == "SET" && strings.Contains(pass, tok) {
					t.Errorf("Guard(%q) sends the token on: %q", q, pass)
				}
			}
		}
	}
	if taken < 40 {
		t.Errorf("only %d forms were taken as a token assignment: the check proves little", taken)
	}
}

// After a dot and a gap MySQL reads a keyword, the parser a name.
func TestFourthReservedWordAfterDotAndGap(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{
		"SELECT a./**/ FROM t", "SELECT a. FROM t", "SELECT a . FROM t", "SELECT a./**/FROM t", "SELECT a.\nFROM t", "SELECT a.\tfrom t", "SELECT a.-- c\nFROM t",
		"SELECT a. # c\nFROM t", "DELETE FROM a. WHERE x", "SELECT a. SELECT FROM t", "SELECT a. KEY FROM t", "SELECT customers. FROM customers",
		"SELECT a .\rFrOm t", "SELECT t . WHERE FROM t", "SELECT * FROM hushtest. WHERE", "UPDATE t SET a. SET = 1",
	} {
		if pass, r := Guard(q); r == nil || r.Code != CodeUnparseable {
			t.Errorf("Guard(%q) = %q, %v", q, pass, r)
		}
		if plan, err := Classify(q, pol, testSchema); err != nil || plan.Action != ActionReject || plan.Reject.Code != CodeUnparseable {
			t.Errorf("Classify(%q): %v, %+v", q, err, plan)
		}
	}
	// Without a gap MySQL reads a name too; a name after the gap is one for both.
	for q, want := range map[string]string{
		"SELECT a.FROM t":                    "SELECT a.FROM t",
		"SELECT a .FROM t":                   "SELECT a .FROM t",
		"SELECT a. b, a . b, a .b FROM t":    "SELECT a. b, a . b, a .b FROM t",
		"SELECT t. *, t . * FROM t":          "SELECT t. *, t . * FROM t",
		"SELECT a./**/b FROM t":              "SELECT a. b FROM t",
		"SELECT a. `from`, a . `key` FROM t": "SELECT a. `from`, a . `key` FROM t",
		"SELECT * FROM hushtest . t":         "SELECT * FROM hushtest . t",
		"SELECT a. status, a. name FROM t":   "SELECT a. status, a. name FROM t",
		"SELECT 'a. FROM', `a. FROM` FROM t": "SELECT 'a. FROM', `a. FROM` FROM t",
	} {
		if pass, r := Guard(q); r != nil || pass != want {
			t.Errorf("Guard(%q) = %q, %v; want %q", q, pass, r, want)
		}
	}
}

// One statement, at most one semicolon, and only at its end.
func TestFourthOneSemicolonAtTheEnd(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{"SELECT 1 ;;", "SELECT 1;;", "SELECT 1; ;", ";SELECT 1", "; SELECT 1;", ";", ";;", "SELECT 1;/**/;", "SELECT 1;\n;\n", ";;SELECT 1", "SELECT name FROM customers;;"} {
		if pass, r := Guard(q); r == nil || r.Code != CodeUnparseable {
			t.Errorf("Guard(%q) = %q, %v", q, pass, r)
		}
		if plan, err := Classify(q, pol, testSchema); err != nil || plan.Action != ActionReject || plan.Reject.Code != CodeUnparseable {
			t.Errorf("Classify(%q): %v, %+v", q, err, plan)
		}
	}
	for q, want := range map[string]string{
		"SELECT 1;": "SELECT 1;", "SELECT 1 ;": "SELECT 1 ;", "SELECT 1; ": "SELECT 1;", "SELECT 1;\n": "SELECT 1;", "SELECT 1; -- c": "SELECT 1;",
		"SELECT ';;', `;`;": "SELECT ';;', `;`;", "SELECT 1": "SELECT 1",
	} {
		if pass, r := Guard(q); r != nil || pass != want {
			t.Errorf("Guard(%q) = %q, %v; want %q", q, pass, r, want)
		}
	}
	if plan, err := Classify("SELECT name FROM customers WHERE id = 1;", pol, testSchema); err != nil || plan.Action == ActionReject {
		t.Errorf("a protected statement with its semicolon: %v, %+v", err, plan)
	}
}

// Only SET assigns the mode, and every way to write the variable holds its name.
func TestFourthSetsSQLMode(t *testing.T) {
	for q, want := range map[string]bool{
		"SET sql_mode = DEFAULT": true, "SET @@SESSION.SQL_MODE=default": true, "SET `Sql_Mode` = ''": true, "set autocommit=1, sql_mode=DEFAULT": true,
		"/* c */ SET sql_mode = DEFAULT": true, "-- c\nset\tSQL_MODE = ''": true, "# c\n SET NAMES utf8mb4, sql_mode = ''": true, "SET sql_mode = 'x": true,
		"SET @a = 'sql_mode'": true, "SELECT @@sql_mode": false, "INSERT INTO t (a) VALUES ('SET sql_mode = DEFAULT')": false, "sql_mode": false,
		"SET autocommit = 1": false, "SELECT 'sql mode', sql_mod, ql_mode": false, "": false, "SET SQL_MOD = 1": false,
	} {
		if got := SetsSQLMode(q); got != want {
			t.Errorf("SetsSQLMode(%q) = %v", q, got)
		}
	}
}
