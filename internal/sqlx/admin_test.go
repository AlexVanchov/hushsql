package sqlx

import (
	"testing"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

var adminDenied = []string{
	// system schemas, any statement kind
	"SELECT * FROM mysql.user",
	"SELECT * FROM MySQL . user",
	"SELECT * FROM `mysql`.`user`",
	"SELECT * FROM mysql/**/./**/user",
	"SELECT * FROM mysql.general_log",
	"SELECT 1 FROM t WHERE id IN (SELECT 1 FROM mysql.db)",
	"SELECT * FROM t JOIN mysql.user u ON 1=1",
	"WITH x AS (SELECT * FROM mysql.user) SELECT * FROM x",
	"SELECT * FROM (SELECT * FROM sys.processlist) d",
	"SELECT 1 UNION SELECT user FROM mysql.user",
	"TABLE mysql.user",
	"INSERT INTO t SELECT user FROM mysql.user",
	"INSERT INTO mysql.user (host) VALUES ('x')",
	"UPDATE mysql.user SET host = 'x'",
	"UPDATE t, mysql.user u SET t.a = u.host",
	"DELETE FROM mysql.user",
	"CREATE TABLE t2 AS SELECT * FROM mysql.user",
	"CREATE TABLE t2 LIKE mysql.user",
	"CREATE VIEW v AS SELECT * FROM mysql.user",
	"CREATE TABLE mysql.x (a INT)",
	"ALTER TABLE mysql.user ADD COLUMN x INT",
	"DROP TABLE mysql.user",
	"TRUNCATE TABLE mysql.general_log",
	"RENAME TABLE t TO mysql.t",
	"LOCK TABLES mysql.user READ",
	"ANALYZE TABLE mysql.user",
	"EXPLAIN SELECT * FROM mysql.user",
	"DESCRIBE mysql.user",
	"SHOW COLUMNS FROM mysql.user",
	"SHOW COLUMNS FROM user FROM mysql",
	"SHOW COLUMNS FROM user IN mysql",
	"SHOW CREATE TABLE mysql.user",
	"SHOW TABLES FROM mysql",
	"SHOW TABLES IN performance_schema",
	"SHOW FULL TABLES FROM sys",
	"SHOW TABLE STATUS FROM mysql",
	"SHOW INDEX FROM user FROM mysql",
	"SHOW TRIGGERS FROM sys",
	"SHOW CREATE DATABASE mysql",
	"SELECT * FROM performance_schema.threads",
	"SELECT * FROM `performance_schema`.`threads`",
	"SELECT * FROM PERFORMANCE_SCHEMA.THREADS",
	"SELECT * FROM performance_schema.processlist",
	"SELECT * FROM performance_schema.metadata_locks",
	"SELECT * FROM performance_schema.session_variables",
	"SELECT * FROM sys.session",
	"SELECT * FROM SYS.`x$processlist`",
	"SELECT sys.ps_thread_id(1)",
	"SELECT mysql.user.host FROM t",
	"SELECT sys.format_statement('x')",
	"DO sys.ps_setup_enable_thread(1)",
	"USE mysql",
	"USE `performance_schema`",
	"USE sys",
	"USE information_schema",
	"USE INFORMATION_SCHEMA",
	"CREATE DATABASE mysql",
	"DROP DATABASE sys",
	"DROP DATABASE information_schema",
	"ALTER DATABASE mysql CHARACTER SET utf8mb4",
	// information_schema: only the metadata list
	"SELECT * FROM information_schema.processlist",
	"SELECT * FROM INFORMATION_SCHEMA.PROCESSLIST",
	"SELECT * FROM `information_schema` . `ProcessList`",
	"SELECT * FROM İNFORMATİON_SCHEMA.processlist",
	"SELECT * FROM information_schema.PROCESSLİST",
	"SELECT * FROM information_schema.innodb_trx",
	"SELECT * FROM information_schema.INNODB_METRICS",
	"SELECT * FROM information_schema.innodb_buffer_page",
	"SELECT * FROM information_schema.column_statistics",
	"SELECT * FROM information_schema.files",
	"SELECT * FROM information_schema.optimizer_trace",
	"SELECT * FROM information_schema.some_plugin_table",
	"SELECT * FROM processlist",
	"SELECT * FROM `PROCESSLIST`",
	"SHOW COLUMNS FROM information_schema.processlist",
	// global state
	"SET GLOBAL general_log = ON",
	"SET GLOBAL general_log = ON, log_output = 'TABLE'",
	"SET @@global.general_log = 1",
	"SET @@GLOBAL.general_log := 1",
	"SET @a = 1, GLOBAL max_connections = 5",
	"SET SESSION sort_buffer_size = 1, @@global.init_connect = 'x'",
	"SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED",
	"SET PERSIST max_connections = 5",
	"SET PERSIST_ONLY max_connections = 5",
	"SET @@persist.max_connections = 5",
	"SET @@persist_only.max_connections = 5",
	"RESET PERSIST",
	"SET hot.key_buffer_size = 1",
	"SET PASSWORD = 'x'",
	"SET PASSWORD FOR 'u'@'%' = 'x'",
	"SET ROLE ALL",
	"SET ROLE NONE",
	"SET DEFAULT ROLE ALL TO 'u'@'%'",
	"SET RESOURCE GROUP rg",
	// sessions
	"SHOW PROCESSLIST",
	"SHOW FULL PROCESSLIST",
	"show  full\n processlist",
	"KILL 5",
	"KILL QUERY 5",
	"KILL CONNECTION 5",
	"EXPLAIN FOR CONNECTION 5",
	"EXPLAIN FORMAT=JSON FOR CONNECTION 5",
	"SHOW ENGINE INNODB STATUS",
	"SHOW ENGINE INNODB MUTEX",
	"SHOW ENGINE PERFORMANCE_SCHEMA STATUS",
	"SHOW OPEN TABLES",
	"SHOW MASTER STATUS",
	"SHOW BINARY LOG STATUS",
	"SHOW BINARY LOGS",
	"SHOW REPLICA STATUS",
	"SHOW BINLOG EVENTS",
	"SHOW PLUGINS",
	"SHOW CREATE USER root",
	"SHOW GRANTS FOR root",
	"SHOW GRANTS FOR 'root'@'%' USING 'r'",
	// server administration
	"SHUTDOWN",
	"RESTART",
	"FLUSH TABLES",
	"FLUSH PRIVILEGES",
	"FLUSH LOGS",
	"FLUSH TABLES WITH READ LOCK",
	"RESET MASTER",
	"RESET BINARY LOGS AND GTIDS",
	"RESET REPLICA",
	"PURGE BINARY LOGS TO 'x'",
	"PURGE BINARY LOGS BEFORE '2026-01-01'",
	"CHANGE REPLICATION SOURCE TO SOURCE_HOST = 'x'",
	"CHANGE MASTER TO MASTER_HOST = 'x'",
	"CHANGE REPLICATION FILTER REPLICATE_DO_DB = (d)",
	"START REPLICA",
	"STOP REPLICA",
	"START GROUP_REPLICATION",
	"INSTALL PLUGIN p SONAME 'p.so'",
	"UNINSTALL PLUGIN p",
	"INSTALL COMPONENT 'file://c'",
	"UNINSTALL COMPONENT 'file://c'",
	"CREATE USER 'u'@'%' IDENTIFIED BY 'x'",
	"ALTER USER 'u'@'%' IDENTIFIED BY 'x'",
	"ALTER USER USER() IDENTIFIED BY 'x'",
	"DROP USER 'u'@'%'",
	"RENAME USER 'u'@'%' TO 'v'@'%'",
	"CREATE ROLE r",
	"DROP ROLE r",
	"GRANT ALL ON *.* TO 'u'@'%'",
	"GRANT SELECT ON t TO 'u'@'%'",
	"GRANT r TO 'u'@'%'",
	"GRANT PROXY ON 'a'@'%' TO 'u'@'%'",
	"REVOKE ALL ON *.* FROM 'u'@'%'",
	"REVOKE r FROM 'u'@'%'",
	"CREATE SERVER s FOREIGN DATA WRAPPER mysql OPTIONS (USER 'x')",
	"ALTER SERVER s OPTIONS (USER 'x')",
	"DROP SERVER s",
	"CREATE TABLESPACE ts ADD DATAFILE 'ts.ibd'",
	"ALTER TABLESPACE ts RENAME TO ts2",
	"DROP TABLESPACE ts",
	"CREATE LOGFILE GROUP lg ADD UNDOFILE 'u.dat'",
	"DROP LOGFILE GROUP lg ENGINE = NDB",
	"CREATE UNDO TABLESPACE u ADD DATAFILE 'u.ibu'",
	"ALTER INSTANCE ROTATE INNODB MASTER KEY",
	"ALTER INSTANCE RELOAD TLS",
	"BINLOG 'AAAA'",
	"CLONE LOCAL DATA DIRECTORY = '/tmp/x'",
	"CLONE INSTANCE FROM 'u'@'h':3306 IDENTIFIED BY 'x'",
	"HANDLER t OPEN",
	"HANDLER t READ FIRST",
	"HANDLER t CLOSE",
	"CACHE INDEX t IN hot",
	"LOAD INDEX INTO CACHE t",
	"HELP 'contents'",
	"XA START 'x'",
	"XA RECOVER",
	"LOCK INSTANCE FOR BACKUP",
	"UNLOCK INSTANCE",
	"CREATE RESOURCE GROUP rg TYPE = USER",
	"CREATE SPATIAL REFERENCE SYSTEM 4120 NAME 'x' DEFINITION 'x'",
	"IMPORT TABLE FROM '/tmp/x.sdi'",
	"CHECK TABLE t",
	"CHECKSUM TABLE t",
	"REPAIR TABLE t",
	// files
	"SELECT * FROM t INTO OUTFILE '/tmp/x'",
	"SELECT * INTO OUTFILE '/tmp/x' FROM t",
	"SELECT * FROM t INTO DUMPFILE '/tmp/x'",
	"SELECT a FROM t UNION SELECT a FROM t INTO OUTFILE '/tmp/x'",
	"TABLE t INTO OUTFILE '/tmp/x'",
	"(SELECT * FROM t) INTO OUTFILE '/tmp/x'",
	"SELECT * FROM t LIMIT 1 INTO OUTFILE '/tmp/x' FIELDS TERMINATED BY ','",
	"SELECT * FROM (SELECT 1 INTO OUTFILE '/tmp/x') d",
	"CREATE TABLE t2 AS SELECT * FROM t INTO OUTFILE '/tmp/x'",
	"SHOW CREATE TABLE information_schema.processlist",
	"SHOW COLUMNS FROM processlist FROM information_schema",
	"SELECT * FROM t WHERE a = (SELECT COUNT(*) FROM information_schema.processlist)",
	"SHOW VARIABLES WHERE value IN (SELECT user FROM mysql.user)",
	"EXPLAIN ANALYZE SELECT * FROM performance_schema.threads",
	"EXPLAIN EXPLAIN SELECT 1",
	"SELECT LOAD_FILE('/etc/passwd')",
	"SELECT load_file ('/etc/passwd')",
	"INSERT INTO t (a) VALUES (LOAD_FILE('/etc/passwd'))",
	"LOAD DATA INFILE '/tmp/x' INTO TABLE t",
	"LOAD DATA LOCAL INFILE '/tmp/x' INTO TABLE t",
	"LOAD XML INFILE '/tmp/x' INTO TABLE t",
	// dynamic SQL and server-side code
	"PREPARE s FROM 'SET GLOBAL general_log = 1'",
	"PREPARE s FROM @q",
	"EXECUTE s",
	"DEALLOCATE PREPARE s",
	"CALL p()",
	"CALL sys.ps_setup_reset_to_default(0)",
	"CREATE PROCEDURE p() SELECT 1",
	"CREATE PROCEDURE p() BEGIN SELECT * FROM mysql.user; END",
	"CREATE FUNCTION f() RETURNS INT RETURN 1",
	"CREATE FUNCTION f RETURNS STRING SONAME 'x.so'",
	"CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SET @a = 1",
	"CREATE EVENT e ON SCHEDULE EVERY 1 SECOND DO SELECT 1",
	"ALTER EVENT e DISABLE",
	"DROP PROCEDURE p",
	// not one parseable statement
	"SELECT 1; SET GLOBAL general_log = 1",
	"/*!50000 SET GLOBAL general_log = 1 */",
	"SELECT 1 /*!99999 , (SELECT 1 FROM mysql.user) */",
	"/*M! SET GLOBAL general_log = 1 */",
	"SET GLOBAL",
	"FROB THE SERVER",
	"",
	"SELECT * FROM \"mysql\".\"user\"",
}

var adminAllowed = []string{
	"SELECT 1",
	"SELECT * FROM t WHERE a = 1",
	"SELECT mysql, sys, performance_schema FROM t",
	"SELECT 'mysql.user', 'SET GLOBAL general_log = ON'",
	"SELECT * FROM t AS mysql",
	"SELECT @@global.max_connections, @@version, @@session.sql_mode",
	"SELECT DATABASE(), CONNECTION_ID(), CURRENT_USER(), LAST_INSERT_ID()",
	"SELECT * FROM shop.orders o JOIN shop.items i ON i.order_id = o.id",
	"SELECT * FROM app.processlist",
	"INSERT INTO t (a) VALUES (1)",
	"UPDATE t SET a = 2 WHERE a = 1",
	"DELETE FROM t WHERE a = 1",
	"REPLACE INTO t (a) VALUES (1)",
	"CREATE TABLE t (a INT PRIMARY KEY)",
	"CREATE TEMPORARY TABLE tt (a INT)",
	"ALTER TABLE t ADD COLUMN b INT",
	"DROP TABLE IF EXISTS t",
	"TRUNCATE TABLE t",
	"RENAME TABLE t TO t2",
	"CREATE INDEX i ON t (a)",
	"DROP INDEX i ON t",
	"CREATE VIEW v AS SELECT a FROM t",
	"DROP VIEW v",
	"CREATE DATABASE IF NOT EXISTS app",
	"DROP DATABASE app",
	"ALTER DATABASE app CHARACTER SET utf8mb4",
	"USE app",
	"BEGIN",
	"START TRANSACTION",
	"START TRANSACTION READ ONLY",
	"COMMIT",
	"ROLLBACK",
	"SAVEPOINT s",
	"ROLLBACK TO SAVEPOINT s",
	"RELEASE SAVEPOINT s",
	"SET NAMES utf8mb4",
	"SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
	"SET autocommit = 0",
	"SET SESSION sql_mode = 'STRICT_TRANS_TABLES'",
	"SET @@session.time_zone = '+00:00'",
	"SET @a = 1",
	"SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
	"SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
	"SHOW DATABASES",
	"SHOW TABLES",
	"SHOW FULL TABLES FROM app",
	"SHOW TABLES FROM information_schema",
	"SHOW TABLE STATUS",
	"SHOW COLUMNS FROM t",
	"SHOW FULL COLUMNS FROM t FROM app",
	"SHOW CREATE TABLE t",
	"SHOW INDEX FROM t",
	"SHOW VARIABLES LIKE 'sql_mode'",
	"SHOW GLOBAL VARIABLES",
	"SHOW SESSION STATUS",
	"SHOW WARNINGS",
	"SHOW ERRORS",
	"SHOW COLLATION",
	"SHOW CHARACTER SET",
	"SHOW ENGINES",
	"SHOW GRANTS",
	"SHOW GRANTS FOR CURRENT_USER",
	"DESCRIBE t",
	"EXPLAIN SELECT * FROM t",
	"ANALYZE TABLE t",
	"OPTIMIZE TABLE t",
	"LOCK TABLES t WRITE",
	"UNLOCK TABLES",
	"DO 1",
	"SELECT table_name FROM information_schema.tables WHERE table_schema = 'app'",
	"SELECT * FROM INFORMATION_SCHEMA.COLUMNS",
	"SELECT * FROM information_schema.statistics",
	"SELECT * FROM information_schema.key_column_usage k JOIN information_schema.referential_constraints r ON 1=1",
	"SELECT * FROM information_schema.schemata",
	"SELECT * FROM information_schema.views",
	"SELECT * FROM information_schema.user_privileges",
}

func TestAdminDenyList(t *testing.T) {
	empty := &policy.Policy{}
	for _, q := range adminDenied {
		_, r := Guard(q)
		if r == nil {
			t.Errorf("Guard passed %q", q)
			continue
		}
		if r.Code != CodeAdmin && r.Code != CodeUnparseable {
			t.Errorf("Guard(%q) = %s", q, r.Code)
		}
		for name, pol := range map[string]*policy.Policy{"empty": empty, "protected": testPolicy(t)} {
			p, err := Classify(q, pol, nil)
			if err != nil || p.Action != ActionReject {
				t.Errorf("Classify(%s) passed %q (%v)", name, q, err)
			} else if p.Reject.Code != r.Code {
				t.Errorf("Classify(%s, %q) = %s, Guard = %s", name, q, p.Reject.Code, r.Code)
			}
		}
	}
	for _, q := range adminAllowed {
		if _, r := Guard(q); r != nil {
			t.Errorf("Guard rejected %q: %v", q, r)
		}
		if p, err := Classify(q, empty, nil); err != nil || p.Action != ActionPass {
			t.Errorf("Classify rejected %q: %+v %v", q, p, err)
		}
	}
}

// The codes of the listed attacks are part of the client contract.
func TestAdminCodes(t *testing.T) {
	for _, q := range []string{
		"SET GLOBAL general_log = ON, log_output = 'TABLE'",
		"SELECT * FROM mysql.general_log",
		"SHOW FULL PROCESSLIST",
		"SELECT * FROM information_schema.processlist",
		"SELECT * FROM performance_schema.threads",
		"SELECT * FROM sys.session",
		"KILL 7",
		"USE mysql",
		"SELECT * FROM t INTO OUTFILE '/tmp/x'",
		"SELECT * FROM `performance_schema`.`threads`",
		"SELECT * FROM MySQL . user",
		"SELECT * FROM mysql /* x */ . /* y */ user",
		"SELECT/**/*/**/FROM/**/mysql.user",
	} {
		if _, r := Guard(q); r == nil || r.Code != CodeAdmin {
			t.Errorf("Guard(%q) = %v, want %s", q, r, CodeAdmin)
		}
	}
	// Kept from the final review (D54): these stay HSH004.
	for _, q := range []string{
		"SELECT * FROM performance_schema.user_variables_by_thread",
		"SELECT * FROM performance_schema.events_statements_current",
		"SELECT * FROM performance_schema.events_statements_history",
		"SELECT * FROM performance_schema.events_statements_history_long",
		"SELECT * FROM performance_schema.data_locks",
		"LOAD DATA INFILE '/tmp/x' INTO TABLE t",
	} {
		p, err := Classify(q, testPolicy(t), nil)
		if err != nil || p.Action != ActionReject || p.Reject.Code != CodeUnparseable {
			t.Errorf("Classify(%q) = %+v %v, want %s", q, p, err, CodeUnparseable)
		}
	}
}

func TestReservedDatabase(t *testing.T) {
	for _, n := range []string{"mysql", "MySQL", "performance_schema", "Performance_Schema", "sys", "SYS",
		"information_schema", "INFORMATION_SCHEMA", "İnformation_schema", "mysql "} {
		if !ReservedDatabase(n) {
			t.Errorf("%q not reserved", n)
		}
	}
	for _, n := range []string{"", "app", "mysql2", "my_sql", "system", "hushtest"} {
		if ReservedDatabase(n) {
			t.Errorf("%q reserved", n)
		}
	}
}
