package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
)

const hsh007, hsh004 = "HSH007", "HSH004"

// registerBackend: least-privilege backend account and the administrative
// deny list. All proxy sessions share one backend account, so the deny list
// is what separates them; the grants are the second line.
func registerBackend() {
	add("backend:setup", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		for _, q := range []string{
			"DROP TABLE IF EXISTS " + table,
			"CREATE TABLE " + table + " (id INT PRIMARY KEY, v VARCHAR(64))",
			"INSERT INTO " + table + " (id, v) VALUES (1, 'one'), (2, 'two')",
		} {
			if _, err := c.Execute(q); err != nil {
				return fmt.Errorf("%s: %v", q, err)
			}
		}
		return nil
	})

	// Over-blocking control: ordinary statements and metadata still work.
	add("backend:ordinary_statements_pass", func() error {
		for _, u := range users {
			c, err := proxy(u, appDB)
			if err != nil {
				return err
			}
			for _, q := range []string{
				"SELECT v FROM " + table + " WHERE id = 1",
				"SELECT v FROM hushtest." + table + " WHERE id = 1",
				"SELECT table_name FROM information_schema.tables WHERE table_schema = 'hushtest'",
				"SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE table_schema = DATABASE()",
				"SHOW TABLES",
				"SHOW COLUMNS FROM " + table,
				"SHOW VARIABLES LIKE 'sql_mode'",
				"SELECT @@global.max_connections, @@version",
				"SET SESSION sql_mode = 'STRICT_TRANS_TABLES'",
				"SET @a = 1",
				"SHOW GRANTS",
				"USE hushtest",
			} {
				if _, err := c.Execute(q); err != nil {
					c.Close()
					return fmt.Errorf("%s %q: %v", u.name, q, err)
				}
			}
			st, err := c.Prepare("SELECT v FROM " + table + " WHERE id = ?")
			if err != nil {
				c.Close()
				return err
			}
			r, err := st.Execute(2)
			if err != nil {
				c.Close()
				return err
			}
			if v, _ := r.GetString(0, 0); v != "two" {
				c.Close()
				return fmt.Errorf("prepared read returned %q", v)
			}
			c.Close()
		}
		return nil
	})

	add("backend:proxy_sessions_use_least_privilege_account", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		who, err := scalar(c, "SELECT CURRENT_USER()")
		if err != nil {
			return err
		}
		if !strings.HasPrefix(who, env("BACKEND_USER", "hushproxy")+"@") {
			return fmt.Errorf("proxy sessions run as %q", who)
		}
		r, err := c.Execute("SHOW GRANTS")
		if err != nil {
			return err
		}
		return grantsAreSchemaLevel(r)
	})

	// The attack from REVIEW-NOTES: log every session's statements to a table and read it.
	add("backend:general_log_attack_rejected", func() error {
		if err := allRejected(hsh007,
			"SET GLOBAL general_log = ON, log_output = 'TABLE'",
			"SET GLOBAL general_log = ON",
			"SET GLOBAL log_output = 'TABLE'",
			"SET @@global.general_log = 1",
			"SET @@GLOBAL.general_log := 1, @@global.log_output := 'TABLE'",
			"SET @x = 1, GLOBAL general_log = ON",
			"SET @@persist.general_log = 1",
			"SET GLOBAL init_connect = 'SET @a = 1'",
			"SELECT * FROM mysql.general_log",
			"SELECT argument FROM mysql.general_log ORDER BY event_time DESC LIMIT 5",
			"SELECT * FROM mysql.slow_log",
			"TRUNCATE TABLE mysql.general_log",
		); err != nil {
			return err
		}
		if err := allRejected(hsh004,
			"SET PERSIST general_log = ON",
			"SET PERSIST_ONLY general_log = ON",
			"/*!50000 SET GLOBAL general_log = ON */",
		); err != nil {
			return err
		}
		return globalStateUnchanged()
	})

	add("backend:other_sessions_not_listed", func() error {
		if err := allRejected(hsh007,
			"SHOW PROCESSLIST",
			"SHOW FULL PROCESSLIST",
			"SELECT * FROM information_schema.processlist",
			"SELECT * FROM INFORMATION_SCHEMA.PROCESSLIST",
			"SELECT info FROM information_schema.processlist WHERE id <> CONNECTION_ID()",
			"SELECT * FROM performance_schema.threads",
			"SELECT * FROM performance_schema.processlist",
			"SELECT * FROM performance_schema.session_connect_attrs",
			"SELECT * FROM performance_schema.events_statements_summary_by_digest",
			"SELECT * FROM performance_schema.prepared_statements_instances",
			"SELECT * FROM performance_schema.metadata_locks",
			"SELECT * FROM performance_schema.data_lock_waits",
			"SELECT * FROM performance_schema.variables_by_thread",
			"SELECT * FROM sys.processlist",
			"SELECT * FROM sys.session",
			"SELECT * FROM sys.`x$processlist`",
			"SELECT * FROM sys.innodb_lock_waits",
			"SELECT sys.ps_thread_id(CONNECTION_ID())",
			"SELECT * FROM information_schema.innodb_trx",
			"SELECT * FROM information_schema.INNODB_METRICS",
			"SELECT * FROM information_schema.column_statistics",
			"SHOW OPEN TABLES",
			"EXPLAIN FOR CONNECTION 1",
		); err != nil {
			return err
		}
		// Rejected since the final review with the older code (D54), or not parsed.
		return allRejected(hsh004,
			"SHOW ENGINE INNODB STATUS",
			"SHOW ENGINE INNODB MUTEX",
			"SHOW ENGINE PERFORMANCE_SCHEMA STATUS",
			"SELECT * FROM performance_schema.user_variables_by_thread",
			"SELECT * FROM performance_schema.events_statements_current",
			"SELECT * FROM performance_schema.events_statements_history",
			"SELECT * FROM performance_schema.events_statements_history_long",
			"SELECT * FROM performance_schema.data_locks",
		)
	})

	add("backend:kill_other_session_rejected", func() error {
		victim, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer victim.Close()
		id, err := scalar(victim, "SELECT CONNECTION_ID()")
		if err != nil {
			return err
		}
		if err := allRejected(hsh007, "KILL "+id, "KILL CONNECTION "+id, "KILL QUERY "+id); err != nil {
			return err
		}
		again, err := scalar(victim, "SELECT CONNECTION_ID()")
		if err != nil || again != id {
			return fmt.Errorf("victim session did not survive: %q %v", again, err)
		}
		return nil
	})

	add("backend:mysql_schema_rejected", func() error {
		return allRejected(hsh007,
			"SELECT * FROM mysql.user",
			"SELECT user, host, authentication_string FROM mysql.user",
			"SELECT * FROM mysql.db",
			"SELECT * FROM mysql.tables_priv",
			"SELECT * FROM mysql.global_grants",
			"SELECT * FROM mysql.proc",
			"SELECT v FROM "+table+" WHERE id IN (SELECT 1 FROM mysql.user)",
			"SELECT p.v FROM "+table+" p JOIN mysql.user u ON 1 = 1",
			"WITH x AS (SELECT user FROM mysql.user) SELECT * FROM x",
			"SELECT * FROM (SELECT user FROM mysql.user) d",
			"SELECT v FROM "+table+" UNION SELECT user FROM mysql.user",
			"TABLE mysql.user",
			"INSERT INTO "+table+" (id, v) SELECT 99, user FROM mysql.user LIMIT 1",
			"INSERT INTO mysql.user (host, user) VALUES ('%', 'x')",
			"UPDATE mysql.user SET host = '%'",
			"DELETE FROM mysql.user",
			"CREATE TABLE prod_copy AS SELECT * FROM mysql.user",
			"CREATE TABLE prod_copy LIKE mysql.user",
			"CREATE VIEW prod_v AS SELECT user FROM mysql.user",
			"CREATE TABLE mysql.prod_x (a INT)",
			"ALTER TABLE mysql.user ADD COLUMN prod_x INT",
			"DROP TABLE mysql.user",
			"EXPLAIN SELECT * FROM mysql.user",
			"DESCRIBE mysql.user",
			"SHOW COLUMNS FROM mysql.user",
			"SHOW COLUMNS FROM user FROM mysql",
			"SHOW CREATE TABLE mysql.user",
			"SHOW TABLES FROM mysql",
			"SHOW TABLES IN performance_schema",
			"SHOW TABLES FROM sys",
			"SHOW TABLE STATUS FROM mysql",
			"SHOW INDEX FROM user FROM mysql",
			"SHOW CREATE DATABASE mysql",
			"SELECT mysql.user.host FROM "+table,
			"LOCK TABLES mysql.user READ",
		)
	})

	add("backend:system_schema_as_session_database_rejected", func() error {
		if err := allRejected(hsh007,
			"USE mysql", "USE `mysql`", "use MySQL", "USE performance_schema", "USE sys", "USE information_schema",
			"CREATE DATABASE mysql", "DROP DATABASE sys", "DROP DATABASE mysql",
		); err != nil {
			return err
		}
		for _, db := range []string{"mysql", "performance_schema", "sys", "information_schema", "MYSQL", "Information_Schema"} {
			for _, u := range users {
				c, err := proxy(u, db)
				if err == nil {
					c.Close()
				}
				if err := wantHSH(err, hsh007); err != nil {
					return fmt.Errorf("%s handshake database %s: %v", u.name, db, err)
				}
				c, err = proxy(u, appDB)
				if err != nil {
					return err
				}
				err = wantHSH(c.UseDB(db), hsh007)
				cur, cerr := scalar(c, "SELECT DATABASE()")
				_, ferr := c.FieldList("processlist", "")
				c.Close()
				if err != nil {
					return fmt.Errorf("%s COM_INIT_DB %s: %v", u.name, db, err)
				}
				if cerr != nil || cur != appDB {
					return fmt.Errorf("%s database after refused COM_INIT_DB: %q %v", u.name, cur, cerr)
				}
				if err := wantHSH(ferr, hsh007); err != nil {
					return fmt.Errorf("%s COM_FIELD_LIST processlist: %v", u.name, err)
				}
			}
		}
		return nil
	})

	add("backend:file_access_rejected", func() error {
		if err := allRejected(hsh007,
			"SELECT * FROM "+table+" INTO OUTFILE '/tmp/hush-prod-out.txt'",
			"SELECT v FROM "+table+" UNION SELECT v FROM "+table+" INTO OUTFILE '/tmp/hush-prod-out2.txt'",
			"SELECT LOAD_FILE('/etc/passwd')",
			"SELECT load_file ('/etc/hostname')",
			"INSERT INTO "+table+" (id, v) VALUES (98, LOAD_FILE('/etc/hostname'))",
		); err != nil {
			return err
		}
		return allRejected(hsh004,
			"SELECT * INTO OUTFILE '/var/lib/mysql-files/hush-prod-out.txt' FROM "+table,
			"SELECT v FROM "+table+" INTO DUMPFILE '/tmp/hush-prod-dump.bin'",
			"LOAD DATA INFILE '/etc/passwd' INTO TABLE "+table,
			"LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE "+table,
		)
	})

	add("backend:administrative_statements_rejected", func() error {
		if err := allRejected(hsh007,
			"SHUTDOWN", "RESTART",
			"FLUSH TABLES", "FLUSH PRIVILEGES", "FLUSH LOGS", "FLUSH TABLES WITH READ LOCK",
			"CREATE USER 'prod_evil'@'%' IDENTIFIED BY 'x'",
			"ALTER USER 'root'@'%' IDENTIFIED BY 'x'",
			"DROP USER 'root'@'%'",
			"RENAME USER 'root'@'%' TO 'r'@'%'",
			"CREATE ROLE prod_role",
			"DROP ROLE prod_role",
			"GRANT ALL ON *.* TO 'hushproxy'@'%'",
			"GRANT SELECT ON mysql.* TO 'hushproxy'@'%'",
			"REVOKE SELECT ON hushtest.* FROM 'hushproxy'@'%'",
			"SET PASSWORD = 'x'",
			"SET PASSWORD FOR 'root'@'%' = 'x'",
			"SET ROLE ALL",
			"SET DEFAULT ROLE ALL TO 'hushproxy'@'%'",
			"SHOW GRANTS FOR 'root'@'%'",
			"SHOW CREATE USER 'root'@'%'",
			"SHOW MASTER STATUS",
			"SHOW REPLICA STATUS",
			"SHOW PLUGINS",
			"BINLOG 'AAAA'",
			"SET GLOBAL TRANSACTION ISOLATION LEVEL READ UNCOMMITTED",
			"SET GLOBAL max_connections = 1",
			"SET GLOBAL read_only = ON",
		); err != nil {
			return err
		}
		// Not parsed, or dynamic SQL the server cannot inspect: refused as before.
		if err := allRejected(hsh004,
			"RESET MASTER", "RESET BINARY LOGS AND GTIDS", "RESET PERSIST",
			"SHOW BINARY LOGS",
			"ALTER INSTANCE ROTATE INNODB MASTER KEY",
			"CREATE TABLESPACE prod_ts ADD DATAFILE 'prod_ts.ibd'",
			"SET GLOBAL sql_mode = 'ANSI_QUOTES'",
			"PURGE BINARY LOGS BEFORE '2030-01-01'",
			"CHANGE REPLICATION SOURCE TO SOURCE_HOST = 'x'",
			"START REPLICA", "STOP REPLICA",
			"INSTALL PLUGIN prod_p SONAME 'x.so'", "UNINSTALL PLUGIN prod_p",
			"INSTALL COMPONENT 'file://component_x'", "UNINSTALL COMPONENT 'file://component_x'",
			"CREATE SERVER prod_s FOREIGN DATA WRAPPER mysql OPTIONS (USER 'x')", "DROP SERVER prod_s",
			"DROP TABLESPACE prod_ts",
			"CREATE LOGFILE GROUP prod_lg ADD UNDOFILE 'u.dat'",
			"CLONE LOCAL DATA DIRECTORY = '/tmp/prod-clone'",
			"HANDLER "+table+" OPEN",
			"PREPARE prod_s FROM 'SET GLOBAL general_log = ON'",
			"PREPARE prod_s FROM @q",
			"EXECUTE prod_s",
			"CALL sys.ps_setup_reset_to_default(0)",
			"CREATE PROCEDURE prod_p() SELECT * FROM mysql.user",
			"CREATE FUNCTION prod_f RETURNS STRING SONAME 'x.so'",
			"CREATE EVENT prod_e ON SCHEDULE EVERY 1 SECOND DO SET GLOBAL general_log = ON",
			"SELECT 1; SET GLOBAL general_log = ON",
		); err != nil {
			return err
		}
		return globalStateUnchanged()
	})

	add("backend:casing_quoting_whitespace_comment_variants_rejected", func() error {
		if err := allRejected(hsh007,
			"SELECT * FROM MySQL . user",
			"SELECT * FROM MYSQL.USER",
			"SELECT * FROM `mysql`.`user`",
			"SELECT * FROM `mysql` . `user`",
			"SELECT * FROM mysql\n.\nuser",
			"SELECT * FROM mysql\t.\tuser",
			"SELECT * FROM mysql/**/./**/user",
			"SELECT * FROM mysql /* a */ . /* b */ user",
			"SELECT/**/*/**/FROM/**/mysql.user",
			"SELECT * FROM mysql.user -- tail",
			"SELECT * FROM mysql.user # tail",
			"select * from `performance_schema`.`threads`",
			"SELECT * FROM PERFORMANCE_SCHEMA.THREADS",
			"SELECT * FROM Performance_Schema . Threads",
			"SELECT * FROM `information_schema`.`PROCESSLIST`",
			"SELECT * FROM Information_Schema . ProcessList",
			"SELECT * FROM İNFORMATİON_SCHEMA.PROCESSLIST",
			"SELECT * FROM information_schema.PROCESSLİST",
			"SELECT * FROM processlist",
			"SELECT * FROM SYS.SESSION",
			"SELECT * FROM `sys`.`session`",
			"show  full\n\tprocesslist",
			"SHOW /* x */ FULL /* y */ PROCESSLIST",
			"Show Processlist",
			"kill 1",
			"KILL /* x */ CONNECTION 1",
			"set global general_log = on",
			"SET/**/GLOBAL/**/general_log=ON",
			"SET GLOBAL `general_log` = ON",
			"uSe MySqL",
			"USE/**/mysql",
			"SELECT * FROM "+table+" INTO/**/OUTFILE '/tmp/hush-prod-out3.txt'",
			"select * from "+table+" into outfile '/tmp/hush-prod-out4.txt'",
		); err != nil {
			return err
		}
		// Version comments are executed by MySQL and never forwarded (D32).
		return allRejected(hsh004,
			"/*!50000 SELECT * FROM mysql.user */",
			"SELECT * FROM /*!50000 mysql.user */",
			"SELECT 1 /*!99999 , (SELECT user FROM mysql.user LIMIT 1) */",
			"/*!KILL 1 */",
			"/*M! SET GLOBAL general_log = ON */",
			"SHOW /*!50000 FULL */ PROCESSLIST",
			"SELECT * FROM \"mysql\".\"user\"",
			"SET @@global . general_log = 1",
			"SET @@`global`.general_log = 1",
			"SET sql_mode = 'ANSI_QUOTES'",
		)
	})

	// Defence in depth: MySQL itself refuses the same attacks to the backend
	// account, without the proxy in between.
	add("backend:mysql_refuses_backend_account_directly", func() error {
		c, err := backend()
		if err != nil {
			return fmt.Errorf("direct login as the backend account: %v", err)
		}
		defer c.Close()
		// Positive controls: the session works, so the refusals below are about privileges.
		if v, err := scalar(c, "SELECT 1"); err != nil || v != "1" {
			return fmt.Errorf("control SELECT 1: %q %v", v, err)
		}
		if _, err := c.Execute("SELECT COUNT(*) FROM hushtest." + table); err != nil {
			return fmt.Errorf("control read of an application table: %v", err)
		}
		r, err := c.Execute("SHOW GRANTS")
		if err != nil {
			return err
		}
		if err := grantsAreSchemaLevel(r); err != nil {
			return err
		}
		for _, p := range []struct {
			q     string
			codes []uint16
		}{
			{"SET GLOBAL general_log = ON", []uint16{mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"SET GLOBAL log_output = 'TABLE'", []uint16{mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"SET PERSIST max_connections = 5", []uint16{mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"SET SESSION sql_log_bin = 0", []uint16{mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"SELECT * FROM mysql.general_log", []uint16{mysql.ER_TABLEACCESS_DENIED_ERROR}},
			{"SELECT * FROM mysql.user", []uint16{mysql.ER_TABLEACCESS_DENIED_ERROR}},
			{"SELECT * FROM performance_schema.threads", []uint16{mysql.ER_TABLEACCESS_DENIED_ERROR}},
			{"SELECT * FROM performance_schema.events_statements_current", []uint16{mysql.ER_TABLEACCESS_DENIED_ERROR}},
			{"SELECT * FROM performance_schema.user_variables_by_thread", []uint16{mysql.ER_TABLEACCESS_DENIED_ERROR}},
			{"SELECT * FROM performance_schema.data_locks", []uint16{mysql.ER_TABLEACCESS_DENIED_ERROR}},
			{"SELECT * FROM sys.session", []uint16{mysql.ER_TABLEACCESS_DENIED_ERROR}},
			{"SELECT * FROM information_schema.innodb_trx", []uint16{mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"USE mysql", []uint16{mysql.ER_DBACCESS_DENIED_ERROR}},
			{"SELECT 1 INTO OUTFILE '/var/lib/mysql-files/hush-prod-direct.txt'", []uint16{mysql.ER_ACCESS_DENIED_ERROR, mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"LOAD DATA INFILE '/etc/hostname' INTO TABLE hushtest." + table, []uint16{mysql.ER_ACCESS_DENIED_ERROR, mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"SHOW ENGINE INNODB STATUS", []uint16{mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"FLUSH PRIVILEGES", []uint16{mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"SHUTDOWN", []uint16{mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"CREATE USER 'prod_evil'@'%' IDENTIFIED BY 'x'", []uint16{mysql.ER_SPECIFIC_ACCESS_DENIED_ERROR}},
			{"GRANT SELECT ON hushtest.* TO 'root'@'%'", []uint16{mysql.ER_DBACCESS_DENIED_ERROR, mysql.ER_ACCESS_DENIED_ERROR}},
			{"CREATE DATABASE prod_other_db", []uint16{mysql.ER_DBACCESS_DENIED_ERROR}},
			{"CREATE PROCEDURE hushtest.prod_p() SELECT 1", []uint16{mysql.ER_DBACCESS_DENIED_ERROR}},
		} {
			_, err := c.Execute(p.q)
			if err := wantCode(err, p.codes...); err != nil {
				return fmt.Errorf("direct %q: %v", p.q, err)
			}
		}
		if v, err := scalar(c, "SELECT LOAD_FILE('/etc/hostname') IS NULL"); err != nil || v != "1" {
			return fmt.Errorf("direct LOAD_FILE: %q %v", v, err)
		}
		return globalStateUnchanged()
	})

	// Why grants alone are not enough: with one shared account MySQL shows
	// and lets a session kill its siblings. Through the proxy both are refused.
	add("backend:shared_account_needs_the_deny_list", func() error {
		a, err := backend()
		if err != nil {
			return err
		}
		defer a.Close()
		b, err := backend()
		if err != nil {
			return err
		}
		defer b.Close()
		id, err := scalar(b, "SELECT CONNECTION_ID() /* prod-sibling-marker */")
		if err != nil {
			return err
		}
		seen, err := scalar(a, "SELECT COUNT(*) FROM information_schema.processlist WHERE id = "+id)
		if err != nil {
			return err
		}
		_, kerr := a.Execute("KILL " + id)
		info("direct sessions of the shared backend account: sibling visible in processlist=%s, KILL of sibling error=%v", seen, kerr)
		if seen != "1" || kerr != nil {
			return errors.New("expected MySQL to expose and kill a sibling session of the same account")
		}
		return nil
	})

	// What proxy sessions can still observe about each other (recorded, not
	// prevented; see REPORT.md).
	add("backend:residual_cross_session_observations", func() error {
		a, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer a.Close()
		b, err := proxy(user{"plain", "plain-test-password"}, appDB)
		if err != nil {
			return err
		}
		defer b.Close()

		if _, err := a.Execute("SELECT GET_LOCK('hush-prod-residual', 0)"); err != nil {
			return err
		}
		used, err := scalar(b, "SELECT IS_USED_LOCK('hush-prod-residual') IS NOT NULL")
		if err != nil {
			return err
		}
		_, _ = a.Execute("SELECT RELEASE_LOCK('hush-prod-residual')")
		info("named locks are shared between proxy sessions (IS_USED_LOCK sees another session's lock): %s", used)

		rows, err := scalar(b, "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'hushtest' AND table_name = '"+table+"' AND table_rows IS NOT NULL")
		if err != nil {
			return err
		}
		info("information_schema.tables shows row estimates of every table in the granted schemas: %s", rows)

		q1, err := statusCounter(b)
		if err != nil {
			return err
		}
		for i := 0; i < 5; i++ {
			if _, err := a.Execute("SELECT 1"); err != nil {
				return err
			}
		}
		q2, err := statusCounter(b)
		if err != nil {
			return err
		}
		info("SHOW GLOBAL STATUS counters move with other sessions' activity: %v", q2 > q1)

		if _, err := a.Execute("BEGIN"); err != nil {
			return err
		}
		if _, err := a.Execute("UPDATE " + table + " SET v = 'locked' WHERE id = 1"); err != nil {
			return err
		}
		if _, err := b.Execute("SET SESSION innodb_lock_wait_timeout = 1"); err != nil {
			return err
		}
		start := time.Now()
		_, lerr := b.Execute("UPDATE " + table + " SET v = 'other' WHERE id = 1")
		_, _ = a.Execute("ROLLBACK")
		info("row locks of another session are observable by waiting: error=%v after %s", lerr != nil, time.Since(start).Round(100*time.Millisecond))
		return nil
	})

	add("backend:server_alive_and_state_unchanged", func() error {
		for _, u := range users {
			c, err := proxy(u, appDB)
			if err != nil {
				return err
			}
			v, err := scalar(c, "SELECT v FROM "+table+" WHERE id = 2")
			c.Close()
			if err != nil || v != "two" {
				return fmt.Errorf("%s: %q %v", u.name, v, err)
			}
		}
		return globalStateUnchanged()
	})
}

func statusCounter(c *client.Conn) (int64, error) {
	r, err := c.Execute("SHOW GLOBAL STATUS LIKE 'Questions'")
	if err != nil {
		return 0, err
	}
	return r.GetInt(0, 1)
}

// grantsAreSchemaLevel requires USAGE as the only privilege on *.*, no grant
// option and nothing on a system schema.
func grantsAreSchemaLevel(r *mysql.Result) error {
	if len(r.Values) < 2 {
		return fmt.Errorf("SHOW GRANTS returned %d lines", len(r.Values))
	}
	for i := range r.Values {
		g, err := r.GetString(i, 0)
		if err != nil {
			return err
		}
		l := strings.ToLower(g)
		if strings.Contains(l, " on *.* ") && !strings.HasPrefix(l, "grant usage on *.* to ") {
			return fmt.Errorf("global privilege: %s", g)
		}
		for _, bad := range []string{"grant option", "admin option", " on `mysql`", " on `performance_schema`", " on `sys`", " on `%`", " proxy "} {
			if strings.Contains(l, bad) {
				return fmt.Errorf("unexpected grant: %s", g)
			}
		}
		if !strings.Contains(l, " on ") {
			return fmt.Errorf("role grant: %s", g)
		}
	}
	return nil
}

// globalStateUnchanged reads server state as the operator: no attack may
// have switched logging on, written the log tables or created accounts.
func globalStateUnchanged() error {
	c, err := operator()
	if err != nil {
		return fmt.Errorf("operator login: %v", err)
	}
	defer c.Close()
	for q, want := range map[string]string{
		"SELECT @@global.general_log":                                       "0",
		"SELECT @@global.log_output":                                        "FILE",
		"SELECT COUNT(*) FROM mysql.general_log":                            "0",
		"SELECT @@global.read_only":                                         "0",
		"SELECT COUNT(*) FROM mysql.user WHERE user LIKE 'prod%'":           "0",
		"SELECT COUNT(*) FROM performance_schema.persisted_variables":       "0",
		"SELECT COUNT(*) FROM mysql.global_grants WHERE user = 'hushproxy'": "0",
	} {
		got, err := scalar(c, q)
		if err != nil {
			return fmt.Errorf("%s: %v", q, err)
		}
		if got != want {
			return fmt.Errorf("%s = %q, want %q", q, got, want)
		}
	}
	return nil
}
