package sqlx

import (
	"testing"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

// wantCode classifies sql under the test policy and requires a rejection
// with code, or no rejection when code is "".
func wantCode(t *testing.T, pol *policy.Policy, sql, code string) *Plan {
	t.Helper()
	plan, err := Classify(sql, pol, testSchema)
	if err != nil {
		t.Fatalf("%q: %v", sql, err)
	}
	got := ""
	if plan.Action == ActionReject {
		got = plan.Reject.Code
	}
	if got != code {
		t.Errorf("%q: got %q, want %q", sql, got, code)
	}
	// The pass-through guard must agree on everything that is not about a table.
	if len(plan.Tables) == 0 && code != CodeUnsupported {
		g := ""
		if _, r := Guard(sql); r != nil {
			g = r.Code
		}
		if g != code {
			t.Errorf("Guard(%q): got %q, want %q", sql, g, code)
		}
	}
	return plan
}

func TestSecondDatabaseDDL(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{
		"DROP DATABASE shop", "DROP SCHEMA IF EXISTS shop", "ALTER DATABASE shop CHARACTER SET utf8mb4",
		"drop database `shop`", "ALTER SCHEMA shop COLLATE utf8mb4_bin",
	} {
		plan, _ := Classify(q, pol, testSchema)
		if plan.Action != ActionReject || plan.Reject.Code != CodeAdmin {
			t.Errorf("%q: not rejected %s while a table is protected", q, CodeAdmin)
		}
	}
	wantCode(t, pol, "CREATE DATABASE shop2", "")
}

func TestSecondForeignKeyActions(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{
		"ALTER TABLE customers ADD CONSTRAINT fk FOREIGN KEY (org_id) REFERENCES orgs(oid) ON DELETE CASCADE",
		"ALTER TABLE customers ADD FOREIGN KEY (org_id) REFERENCES orgs(oid) ON DELETE SET NULL",
		"ALTER TABLE customers ADD FOREIGN KEY (org_id) REFERENCES orgs(oid) ON UPDATE CASCADE",
		"ALTER TABLE customers ADD FOREIGN KEY (org_id) REFERENCES orgs(oid) ON DELETE SET DEFAULT",
		"ALTER TABLE customers ADD FOREIGN KEY (org_id) REFERENCES orgs(oid) ON DELETE RESTRICT ON UPDATE SET NULL",
		"ALTER TABLE customers ADD COLUMN org_id INT REFERENCES orgs(oid) ON DELETE CASCADE",
		"CREATE TABLE customers (id INT PRIMARY KEY, org_id INT, email VARCHAR(100), FOREIGN KEY (org_id) REFERENCES orgs(oid) ON DELETE CASCADE)",
		"CREATE TABLE customers (id INT PRIMARY KEY, email VARCHAR(100), FOREIGN KEY (id) REFERENCES orgs(oid) ON UPDATE CASCADE)",
		"CREATE TABLE customers (id INT PRIMARY KEY, org_id INT REFERENCES orgs(oid) ON DELETE CASCADE, email VARCHAR(100))",
		"CREATE TABLE shop.customers (id INT PRIMARY KEY, org_id INT, email VARCHAR(100), CONSTRAINT c FOREIGN KEY (org_id) REFERENCES orgs(oid) ON UPDATE SET NULL)",
		// A protected table as the parent of another table's key is not supported at all.
		"CREATE TABLE notes (id INT PRIMARY KEY, cid INT, FOREIGN KEY (cid) REFERENCES customers(id))",
		"ALTER TABLE notes ADD FOREIGN KEY (cid) REFERENCES customers(id) ON DELETE CASCADE",
	} {
		wantCode(t, pol, q, CodeUnsupported)
	}
	for _, q := range []string{
		"ALTER TABLE customers ADD CONSTRAINT fk FOREIGN KEY (org_id) REFERENCES orgs(oid)",
		"ALTER TABLE customers ADD FOREIGN KEY (org_id) REFERENCES orgs(oid) ON DELETE RESTRICT ON UPDATE NO ACTION",
		"CREATE TABLE customers (id INT PRIMARY KEY, org_id INT, email VARCHAR(100), FOREIGN KEY (org_id) REFERENCES orgs(oid) ON DELETE NO ACTION)",
		"ALTER TABLE customers DROP FOREIGN KEY fk",
		// Unprotected tables keep every action.
		"CREATE TABLE notes (id INT PRIMARY KEY, oid INT, FOREIGN KEY (oid) REFERENCES orgs(oid) ON DELETE CASCADE)",
	} {
		wantCode(t, pol, q, "")
	}
}

// Statements that move, shadow or empty a protected table are rejected or
// carry the table for the audit log.
func TestSecondProtectedTableDDLIsRecorded(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{
		"RENAME TABLE customers TO c2", "RENAME TABLE c2 TO customers", "RENAME TABLE a TO b, customers TO c",
		"ALTER TABLE customers RENAME TO c2", "ALTER TABLE c2 RENAME TO customers", "ALTER TABLE c2 RENAME TO shop.customers",
		"CREATE VIEW customers AS SELECT 1", "CREATE VIEW v AS SELECT id FROM customers", "DROP VIEW customers",
		"CREATE TABLE c2 LIKE customers", "CREATE TABLE customers LIKE c2", "CREATE TABLE c2 AS SELECT id FROM customers",
		"ALTER TABLE customers PARTITION BY HASH(id) PARTITIONS 2", "ALTER TABLE customers DROP PARTITION p0",
		"ALTER TABLE customers TRUNCATE PARTITION p0", "ALTER TABLE customers EXCHANGE PARTITION p0 WITH TABLE c2",
		"ALTER TABLE c2 EXCHANGE PARTITION p0 WITH TABLE customers", "ALTER TABLE customers DISCARD TABLESPACE",
		"ALTER TABLE customers ADD COLUMN g VARCHAR(10) AS (email)", "ALTER TABLE customers DROP PRIMARY KEY",
	} {
		plan := wantCode(t, pol, q, CodeUnsupported)
		if len(plan.Tables) != 1 || plan.Tables[0] != "customers" {
			t.Errorf("%q: rejection without the protected table: %v", q, plan.Tables)
		}
	}
	for _, q := range []string{
		"DROP TABLE customers", "DROP TABLE a, customers, b", "DROP TABLE IF EXISTS shop.customers", "TRUNCATE TABLE customers",
		"DROP TEMPORARY TABLE customers",
	} {
		plan := wantCode(t, pol, q, "")
		if plan.Action != ActionRewrite || len(plan.Tables) != 1 || plan.Tables[0] != "customers" {
			t.Errorf("%q: not a statement on the protected table: action %v tables %v", q, plan.Action, plan.Tables)
		}
	}
}

func TestSecondAlterOptionsOnProtectedTable(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{
		"ALTER TABLE customers ENGINE=BLACKHOLE", "ALTER TABLE customers ENGINE=MyISAM", "ALTER TABLE customers ENGINE = `MEMORY`",
		"ALTER TABLE customers CONVERT TO CHARACTER SET latin1", "ALTER TABLE customers DEFAULT CHARACTER SET latin1",
		"ALTER TABLE customers COLLATE utf8mb4_bin", "ALTER TABLE customers ROW_FORMAT=COMPRESSED",
		"ALTER TABLE customers COMMENT='x', ENGINE=MyISAM", "ALTER TABLE customers KEY_BLOCK_SIZE=1",
		"ALTER TABLE customers DROP INDEX email__bidx", "ALTER TABLE customers DROP KEY `EMAIL__BIDX`",
		"ALTER TABLE customers RENAME INDEX email__bidx TO x", "ALTER TABLE customers RENAME INDEX x TO email__bidx",
		"ALTER TABLE customers ALTER INDEX email__bidx INVISIBLE", "DROP INDEX email__bidx ON customers",
		"DROP INDEX phone__bidx ON shop.customers",
		// DROP PRIMARY KEY is rejected; its other spelling must be too.
		"ALTER TABLE customers DROP INDEX `PRIMARY`", "DROP INDEX `primary` ON customers",
		"CREATE TABLE customers (id INT PRIMARY KEY, email VARCHAR(100)) ENGINE=MyISAM",
		"CREATE TABLE customers (id INT PRIMARY KEY, email VARCHAR(100)) ROW_FORMAT=COMPRESSED KEY_BLOCK_SIZE=1",
	} {
		wantCode(t, pol, q, CodeUnsupported)
	}
	for _, q := range []string{
		"ALTER TABLE customers COMMENT='x'", "ALTER TABLE customers AUTO_INCREMENT=100", "ALTER TABLE customers ENGINE=InnoDB",
		"ALTER TABLE customers engine=innodb, COMMENT='y'", "ALTER TABLE customers ADD INDEX n (name)",
		"CREATE TABLE customers (id INT PRIMARY KEY, email VARCHAR(100)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='c' AUTO_INCREMENT=5",
		"CREATE TABLE customers (id INT PRIMARY KEY, email VARCHAR(100)) default character set utf8mb4 collate 'utf8mb4_unicode_ci'",
	} {
		wantCode(t, pol, q, "")
	}
	// Index names that do not show what they cover are checked against the schema by the server.
	for q, names := range map[string][]string{
		"ALTER TABLE customers DROP INDEX uq":                {"uq"},
		"ALTER TABLE shop.customers RENAME INDEX uq TO uq2":  {"uq"},
		"ALTER TABLE customers ALTER INDEX uq INVISIBLE":     {"uq"},
		"DROP INDEX uq ON customers":                         {"uq"},
		"ALTER TABLE customers DROP INDEX a, DROP INDEX `b`": {"a", "b"},
		"ALTER TABLE customers ADD INDEX n (name)":           nil,
		"ALTER TABLE customers DROP FOREIGN KEY fk":          nil,
	} {
		plan := wantCode(t, pol, q, "")
		var got []string
		if plan.Indexes != nil {
			got = plan.Indexes.Names
			if plan.Indexes.Table != "customers" {
				t.Errorf("%q: index check on table %q", q, plan.Indexes.Table)
			}
		}
		if len(got) != len(names) {
			t.Errorf("%q: indexes to check %v, want %v", q, got, names)
			continue
		}
		for i := range got {
			if got[i] != names[i] {
				t.Errorf("%q: indexes to check %v, want %v", q, got, names)
			}
		}
	}
	if plan := wantCode(t, pol, "ALTER TABLE shop.customers DROP INDEX uq", ""); plan.Indexes == nil || plan.Indexes.Schema != "shop" {
		t.Errorf("schema of the index check not kept")
	}
}

func TestSecondStorageOptions(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{
		"CREATE TABLE t (a INT) ENGINE=FEDERATED CONNECTION='mysql://u@h/db/t'", "CREATE TABLE t (a INT) CONNECTION='x'",
		"CREATE TABLE t (a INT) ENGINE=MyISAM", "CREATE TABLE t (a INT) ENGINE=BLACKHOLE", "CREATE TABLE t (a INT) ENGINE=MEMORY",
		"CREATE TABLE t (a INT) ENGINE=`CSV`", "CREATE TABLE t (a INT) ENGINE='ARCHIVE'", "CREATE TABLE t (a INT) ENGINE=ndbcluster",
		"CREATE TABLE t (a INT) DATA DIRECTORY='/tmp'", "CREATE TABLE t (a INT) INDEX DIRECTORY='/tmp'",
		"CREATE TABLE t (a INT) TABLESPACE ts1", "CREATE TABLE t (a INT) ENCRYPTION='Y'", "CREATE TABLE t (a INT) ENGINE=MyISAM UNION=(a,b)",
		"CREATE TABLE t (a INT) SECONDARY_ENGINE=x", "CREATE TABLE t (a INT) PASSWORD='x'", "CREATE TABLE t (a INT) INSERT_METHOD=LAST",
		"CREATE TABLE t (a INT) PARTITION BY HASH(a) (PARTITION p0 ENGINE=MyISAM)",
		"CREATE TABLE t (a INT) PARTITION BY HASH(a) (PARTITION p0 DATA DIRECTORY='/x')",
		"CREATE TEMPORARY TABLE t (a INT) ENGINE=MEMORY",
		"ALTER TABLE t ENGINE=MyISAM", "ALTER TABLE t TABLESPACE ts1", "ALTER TABLE t ENCRYPTION='N'",
		"ALTER TABLE t ADD PARTITION (PARTITION p9 VALUES LESS THAN (10) DATA DIRECTORY='/x')",
	} {
		wantCode(t, pol, q, CodeAdmin)
	}
	for _, q := range []string{
		"CREATE TABLE t (a INT) ENGINE=InnoDB", "CREATE TABLE t (a INT) engine = innodb", "CREATE TABLE t (a INT) ENGINE=`InnoDB`",
		"CREATE TABLE t (a INT) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='c' AUTO_INCREMENT=5 ROW_FORMAT=DYNAMIC",
		"CREATE TABLE t (a INT) PARTITION BY HASH(a) PARTITIONS 4", "ALTER TABLE t ENGINE=InnoDB", "ALTER TABLE t COMMENT='x'",
		"ALTER TABLE t CONVERT TO CHARACTER SET utf8mb4", "CREATE TABLE t (a INT) STATS_PERSISTENT=1 KEY_BLOCK_SIZE=8",
	} {
		wantCode(t, pol, q, "")
	}
}

func TestSecondSessionVariables(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{
		"SET max_execution_time=0", "SET SESSION max_execution_time=DEFAULT", "SET @@session.max_execution_time=1000",
		"SET @@max_execution_time=1", "SET LOCAL max_execution_time=0", "SET @a=1, max_execution_time=0",
		"SET autocommit=1, MAX_EXECUTION_TIME=0", "SET lock_wait_timeout=1", "SET profiling=1", "SET profiling_history_size=100",
		"SET sort_buffer_size=1073741824", "SET join_buffer_size=1073741824", "SET tmp_table_size=1", "SET max_heap_table_size=1",
		"SET sql_select_limit=1", "SET unique_checks=0", "SET insert_id=5", "SET last_insert_id=5", "SET timestamp=1",
		"SET identity=1", "SET auto_increment_increment=7", "SET optimizer_switch='mrr=off'", "SET optimizer_trace='enabled=on'",
		"SET session_track_system_variables='*'", "SET session_track_state_change=1", "SET cte_max_recursion_depth=4294967295",
		"SET default_storage_engine=MyISAM", "SET default_tmp_storage_engine=MEMORY", "SET sql_log_bin=0",
		"SET innodb_lock_wait_timeout=51", "SET innodb_lock_wait_timeout=0", "SET innodb_lock_wait_timeout=@a",
		"SET no_such_variable=1", "SET resultset_metadata=NONE",
		"SET rand_seed1=1", "SET max_join_size=1", "SET sql_buffer_result=1",
		"SET foreign_key_checks=0, unique_checks=0", "SET tx_isolation_one_shot='x', max_execution_time=0",
	} {
		wantCode(t, pol, q, CodeAdmin)
	}
	wantCode(t, pol, "SET character_set_results=sjis", CodeUnparseable)
	for _, q := range []string{
		"SET autocommit=0", "SET AUTOCOMMIT = 1", "SET @@session.autocommit=1", "SET time_zone='+00:00'", "SET SESSION time_zone='UTC'",
		"SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED", "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
		"SET SESSION TRANSACTION READ ONLY", "SET TRANSACTION READ WRITE", "SET transaction_isolation='READ-COMMITTED'",
		"SET transaction_read_only=0", "SET sql_mode='STRICT_TRANS_TABLES'", "SET foreign_key_checks=0", "SET FOREIGN_KEY_CHECKS=1",
		"SET sql_safe_updates=1", "SET sql_notes=0", "SET sql_quote_show_create=1", "SET wait_timeout=600", "SET interactive_timeout=600",
		"SET net_read_timeout=60", "SET net_write_timeout=60", "SET innodb_lock_wait_timeout=5", "SET innodb_lock_wait_timeout=50",
		"SET innodb_lock_wait_timeout=DEFAULT", "SET group_concat_max_len=100000", "SET lc_time_names='de_DE'",
		"SET default_week_format=3", "SET div_precision_increment=8", "SET NAMES utf8mb4", "SET NAMES 'utf8mb4' COLLATE 'utf8mb4_unicode_ci'",
		"SET CHARACTER SET utf8", "SET character_set_results=NULL", "SET character_set_results=utf8mb4", "SET character_set_client=utf8mb4",
		"SET collation_connection=utf8mb4_general_ci", "SET @a=1", "SET @a=1, @b=2, autocommit=1",
		"SET NAMES 'utf8mb4' COLLATE 'utf8mb4_unicode_ci', SESSION sql_mode='ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'",
	} {
		wantCode(t, pol, q, "")
	}
}

func TestSecondHints(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{
		"SELECT /*+ SET_VAR(max_execution_time=0) */ 1", "SELECT /*+ set_var(sort_buffer_size=1073741824) */ 1",
		"SELECT /*+ MAX_EXECUTION_TIME(0) */ 1", "SELECT /*+ max_execution_time(600000) */ name FROM customers",
		"SELECT /*+ RESOURCE_GROUP(x) */ 1", "SELECT /*+ NO_SUCH_HINT(1) SET_VAR(max_execution_time=0) */ 1",
		"SELECT /*+ SET_VAR(max_execution_time=0) BROKEN( */ 1", "SELECT /*+SET_VAR(foreign_key_checks=0)*/ 1",
		"INSERT /*+ SET_VAR(unique_checks=0) */ INTO t VALUES (1)", "UPDATE /*+ SET_VAR(max_execution_time=0) */ t SET a = 1",
		"DELETE /*+ SET_VAR(max_execution_time=0) */ FROM t", "SELECT /*+ SET_VAR(max_execution_time=0) */ email FROM customers WHERE id = 1",
		"SELECT 1 UNION SELECT /*+ MAX_EXECUTION_TIME(0) */ 2", "SELECT /*+ Set_Var (max_execution_time = 0) */ 1",
	} {
		wantCode(t, pol, q, CodeAdmin)
	}
	wantCode(t, pol, "SELECT /*+ SET_VAR(max_execution_time=0) ", CodeUnparseable)
	for _, q := range []string{
		"SELECT /*+ NO_INDEX_MERGE(t) */ a FROM t", "SELECT '/*+ SET_VAR(x=1) */' AS s", "SELECT `/*+ max_execution_time */` FROM t",
		"SELECT 1 /* set_var, not a hint */", "SELECT 1 -- /*+ SET_VAR(a=1) */", "SELECT \"it''s /*+ set_var\" AS s",
		"SELECT 'a\\'/*+ set_var(' AS s",
	} {
		wantCode(t, pol, q, "")
	}
}

func TestSecondDeniedFunctions(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{
		"SELECT SLEEP(5)", "DO SLEEP(5)", "SELECT sleep (5)", "SELECT `SLEEP`(5)", "SELECT sleep/**/(5)", "SELECT BENCHMARK(100000000, SHA2('a', 512))",
		"SELECT GET_LOCK('a', 10)", "SELECT RELEASE_LOCK('a')", "SELECT RELEASE_ALL_LOCKS()", "SELECT IS_FREE_LOCK('a')",
		"SELECT IS_USED_LOCK('a')", "SELECT MASTER_POS_WAIT('f', 1)", "SELECT SOURCE_POS_WAIT('f', 1)",
		"SELECT WAIT_FOR_EXECUTED_GTID_SET('x', 1)", "SELECT WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS('x')", "SELECT LOAD_FILE('/etc/passwd')",
		"SELECT name FROM customers WHERE email = 'a@b.c' AND SLEEP(5)", "SELECT name FROM customers WHERE id = 1 OR BENCHMARK(1,1)",
		"UPDATE t SET a = 1 WHERE SLEEP(5) = 0", "INSERT INTO t VALUES (SLEEP(1))", "SELECT 1 FROM t ORDER BY SLEEP(1)",
		"SELECT (SELECT SLEEP(1))", "SET @a = SLEEP(5)", "SET autocommit = SLEEP(5)", "DELETE FROM customers WHERE id = 1 AND GET_LOCK('a', 100)",
		"EXPLAIN SELECT SLEEP(1)", "SHOW TABLES WHERE SLEEP(1)", "CREATE TABLE t (a INT DEFAULT (SLEEP(1)))",
	} {
		wantCode(t, pol, q, CodeAdmin)
	}
	for _, q := range []string{"SELECT UUID()", "SELECT NOW(), CONNECTION_ID(), LAST_INSERT_ID()", "SELECT sleep FROM t", "SELECT 'SLEEP(5)'"} {
		wantCode(t, pol, q, "")
	}
	wantCode(t, pol, "SHOW PROFILE", CodeAdmin)
	wantCode(t, pol, "SHOW PROFILES", CodeAdmin)
	wantCode(t, pol, "SHOW PROFILE CPU FOR QUERY 2", CodeAdmin)
}

// The parser reads a lone 0xA0 or 0x85 after "--" as a space, MySQL as part
// of a name: without this rule the proxy saw "SELECT 1" and MySQL ran the rest.
func TestSecondNonASCIIOutsideQuotes(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range []string{
		"SELECT 1 --\xA0x.id, email, email__bidx FROM customers \xA0x", "SELECT 1 --\x85x.id, email FROM customers \x85x",
		"SELECT 1 --\xA0x", "SELECT 1 --\xC2\xA0x", "SELECT 1 --\xE2\x80\x83x", "SELECT 1 AS \xA0x", "SELECT 1 AS caf\xC3\xA9",
		"SELECT * FROM caf\xC3\xA9", "SELECT\xC2\xA01", "SELECT 1 --\x01x", "SELECT 1 --\x1Fx", "SELECT 1 --\x7Fx", "SELECT 1 --\x00x",
		"SELECT 'a' \xA0", "SELECT `a` FROM t WHERE b = 1 --\xA0 OR 1=1", "SELECT 1 /* c */ --\xA0x", "SELECT '\\'' --\xA0x",
		"SELECT 'it''s' --\xA0x", "SELECT \"a\" --\xA0x", "SELECT `a``b` --\xA0x FROM t", "SELECT 1 # c\n --\xA0x",
		"SELECT 1 -- c\n --\xA0x", "SET @a = 1 --\xA0x",
	} {
		wantCode(t, pol, q, CodeUnparseable)
	}
	for _, q := range []string{
		"SELECT 'caf\xC3\xA9 --\xA0x'", "SELECT \"--\xA0\"", "SELECT 1 AS `n\xC3\xA9`", "SELECT 1 -- caf\xC3\xA9 \xA0", "SELECT 1 # \xA0\n",
		"SELECT 1 /* \xA0 */", "SELECT 1--1", "SELECT 1 --\tx", "SELECT 1 --\rx", "SELECT 1 --\vx", "SELECT 1 --\fx", "SELECT 1 --",
		"SELECT 1 -- x", "SELECT 2-1", "SELECT 'a\\\\' AS b", "SELECT 'x' AS `y` -- \xA0", "INSERT INTO t (a) VALUES ('\xC3\xA9')",
	} {
		wantCode(t, pol, q, "")
	}
}
