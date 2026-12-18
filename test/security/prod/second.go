package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/testkit"
)

// Cases of the second review. They work in their own schema on a table the
// policy protects by name, so the other groups' rows are not touched.
const (
	secDB        = "hushlaravel"
	secTable     = secDB + "." + protected
	secOrgs      = secDB + ".sec_orgs"
	secEmail     = "sec-one@second.test"
	maxUnauth    = 32
	preAuthLimit = 64 << 10
)

func secSession(u user, fn func(c *client.Conn) error) error {
	c, err := proxy(u, secDB)
	if err != nil {
		return err
	}
	defer c.Close()
	return fn(c)
}

func execAll(c *client.Conn, qs ...string) error {
	for _, q := range qs {
		if _, err := c.Execute(q); err != nil {
			return fmt.Errorf("%q: %v", q, err)
		}
	}
	return nil
}

// accepted runs each statement as app and requires success.
func accepted(qs ...string) error {
	return secSession(appU, func(c *client.Conn) error { return execAll(c, qs...) })
}

func secReveals(c *client.Conn) (bool, error) {
	v, err := scalar(c, "SELECT email FROM "+secTable+" WHERE id = 1")
	if err != nil {
		return false, err
	}
	if v == secEmail {
		return true, nil
	}
	if !strings.Contains(v, "*") {
		return false, errors.New("the row is neither plaintext nor a mask")
	}
	return false, nil
}

// replaceRevoked writes the list exactly as given, by rename.
func replaceRevoked(content string) error {
	tmp := revokedFile() + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, revokedFile())
}

// revealAfter polls until the session's reveal state is want.
func revealAfter(c *client.Conn, want bool) error {
	for i := 0; ; i++ {
		got, err := secReveals(c)
		if err != nil {
			return err
		}
		if got == want {
			return nil
		}
		if i == 40 {
			return fmt.Errorf("revealed=%v after 4s, want %v", got, want)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func registerSecond() {
	add("second:setup", func() error {
		var err error
		if key1 == nil {
			if key1, err = testkit.LoadSigningKey(env("HUSH_AUTH_KEY", "/run/secrets/auth.key")); err != nil {
				return err
			}
		}
		if err := writeRevoked(); err != nil {
			return err
		}
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		if err := execAll(op, "DROP TABLE IF EXISTS "+secTable, "DROP TABLE IF EXISTS "+secOrgs,
			"DROP TABLE IF EXISTS "+secDB+".sec_engine"); err != nil {
			return err
		}
		return accepted(
			"CREATE TABLE "+secOrgs+" (oid INT PRIMARY KEY) ENGINE=InnoDB",
			"CREATE TABLE "+secTable+" (id INT PRIMARY KEY, org_id INT NULL, email VARCHAR(100), KEY sec_org (org_id), UNIQUE KEY sec_uq (email))",
			"INSERT INTO "+secOrgs+" VALUES (1)",
			"INSERT INTO "+secTable+" (id, org_id, email) VALUES (1, 1, '"+secEmail+"')",
		)
	})

	// Finding 1: rows of a protected table must not go away without an audit entry.
	add("second:database_ddl_rejected_while_tables_are_protected", func() error {
		return allRejected("HSH007",
			"DROP DATABASE IF EXISTS hush_no_such_db", "DROP SCHEMA IF EXISTS hush_no_such_db",
			"ALTER DATABASE "+secDB+" CHARACTER SET utf8mb4")
	})
	add("second:cascading_foreign_keys_rejected_on_protected_tables", func() error {
		fk := " FOREIGN KEY (org_id) REFERENCES " + secOrgs + "(oid) "
		err := allRejected("HSH001",
			"ALTER TABLE "+secTable+" ADD CONSTRAINT sec_fk1"+fk+"ON DELETE CASCADE",
			"ALTER TABLE "+secTable+" ADD"+fk+"ON DELETE SET NULL",
			"ALTER TABLE "+secTable+" ADD"+fk+"ON UPDATE CASCADE",
			"ALTER TABLE "+secTable+" ADD"+fk+"ON UPDATE SET NULL ON DELETE RESTRICT",
			"ALTER TABLE "+secTable+" ADD"+fk+"ON DELETE SET DEFAULT",
			"CREATE TABLE "+secDB+".customers (id INT PRIMARY KEY, org_id INT, email VARCHAR(100),"+fk+"ON DELETE CASCADE)",
			"CREATE TABLE "+secDB+".customers (id INT PRIMARY KEY, email VARCHAR(100), FOREIGN KEY (id) REFERENCES "+secOrgs+"(oid) ON UPDATE CASCADE)",
			"CREATE TABLE "+secDB+".customers (id INT PRIMARY KEY, org_id INT REFERENCES "+secOrgs+"(oid) ON DELETE CASCADE, email VARCHAR(100))",
		)
		if err != nil {
			return err
		}
		// Restricting keys stay possible.
		if err := accepted("ALTER TABLE " + secTable + " ADD CONSTRAINT sec_fk FOREIGN KEY (org_id) REFERENCES " + secOrgs + "(oid) ON DELETE RESTRICT ON UPDATE NO ACTION"); err != nil {
			return err
		}
		// The parent row cannot be deleted from under the protected row.
		return secSession(appU, func(c *client.Conn) error {
			_, err := c.Execute("DELETE FROM " + secOrgs)
			return wantCode(err, mysql.ER_ROW_IS_REFERENCED_2)
		})
	})
	add("second:rename_view_and_shadowing_stay_rejected", func() error {
		return allRejected("HSH001",
			"RENAME TABLE "+secTable+" TO "+secDB+".sec_moved",
			"RENAME TABLE "+secOrgs+" TO "+secTable,
			"ALTER TABLE "+secTable+" RENAME TO "+secDB+".sec_moved",
			"ALTER TABLE "+secOrgs+" RENAME TO "+secTable,
			"CREATE VIEW "+secDB+".sec_v AS SELECT id FROM "+secTable,
			"CREATE VIEW "+secTable+" AS SELECT 1 AS id",
			"CREATE TABLE "+secDB+".sec_copy LIKE "+secTable,
			"CREATE TABLE "+secDB+".sec_copy AS SELECT id FROM "+secTable,
		)
	})

	// Finding 4: table options and index changes that destroy values or lookups.
	add("second:destructive_alter_options_rejected_on_protected_tables", func() error {
		err := allRejected("HSH001",
			"ALTER TABLE "+secTable+" ENGINE=BLACKHOLE",
			"ALTER TABLE "+secTable+" ENGINE=MyISAM",
			"ALTER TABLE "+secTable+" CONVERT TO CHARACTER SET latin1",
			"ALTER TABLE "+secTable+" DEFAULT CHARACTER SET latin1",
			"ALTER TABLE "+secTable+" ROW_FORMAT=COMPRESSED",
			"ALTER TABLE "+secTable+" DROP INDEX email__bidx",
			"ALTER TABLE "+secTable+" DROP INDEX sec_uq",
			"ALTER TABLE "+secTable+" RENAME INDEX sec_uq TO sec_uq2",
			"ALTER TABLE "+secTable+" ALTER INDEX sec_uq INVISIBLE",
			"DROP INDEX sec_uq ON "+secTable,
			"DROP INDEX email__bidx ON "+secTable,
			"ALTER TABLE "+secTable+" DROP INDEX `PRIMARY`",
			"DROP INDEX `PRIMARY` ON "+secTable,
		)
		if err != nil {
			return err
		}
		if err := accepted(
			"ALTER TABLE "+secTable+" COMMENT='second review'",
			"ALTER TABLE "+secTable+" AUTO_INCREMENT=100",
			"ALTER TABLE "+secTable+" ENGINE=InnoDB",
			"ALTER TABLE "+secTable+" ADD INDEX sec_org2 (org_id)",
			"ALTER TABLE "+secTable+" DROP INDEX sec_org2",
			"CREATE INDEX sec_org3 ON "+secTable+" (org_id)",
			"DROP INDEX sec_org3 ON "+secTable,
		); err != nil {
			return err
		}
		// The value is still stored and still found.
		return secSession(appU, func(c *client.Conn) error {
			n, err := scalar(c, "SELECT COUNT(*) FROM "+secTable+" WHERE email = '"+secEmail+"'")
			if err != nil || n != "1" {
				return fmt.Errorf("lookup after the refusals: %q %v", n, err)
			}
			return nil
		})
	})
	// A statement prepared while its index was harmless is classified again
	// once the schema changed: the same name may now cover a blind index.
	add("second:index_change_prepared_before_the_table_was_recreated", func() error {
		const late = secDB + ".customers"
		return secSession(appU, func(c *client.Conn) error {
			if err := execAll(c, "DROP TABLE IF EXISTS "+late,
				"CREATE TABLE "+late+" (id INT PRIMARY KEY, org_id INT, email VARCHAR(100), phone VARCHAR(32), KEY sec_late (org_id))"); err != nil {
				return err
			}
			defer c.Execute("DROP TABLE IF EXISTS " + late)
			st, err := c.Prepare("ALTER TABLE " + late + " DROP INDEX sec_late")
			if err != nil {
				return fmt.Errorf("prepare: %v", err)
			}
			defer st.Close()
			if err := execAll(c, "DROP TABLE "+late,
				"CREATE TABLE "+late+" (id INT PRIMARY KEY, org_id INT, email VARCHAR(100), phone VARCHAR(32), UNIQUE KEY sec_late (email))"); err != nil {
				return err
			}
			if _, err := st.Execute(); wantHSH(err, "HSH001") != nil {
				return fmt.Errorf("execute after the table was recreated: %v", wantHSH(err, "HSH001"))
			}
			op, err := operator()
			if err != nil {
				return err
			}
			defer op.Close()
			n, err := scalar(op, "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = '"+secDB+"' AND table_name = 'customers' AND index_name = 'sec_late' AND column_name = 'email__bidx'")
			if err != nil || n != "1" {
				return fmt.Errorf("the index is gone: %q %v", n, err)
			}
			return nil
		})
	})

	add("second:storage_options_rejected_for_every_table", func() error {
		t := "CREATE TABLE " + secDB + ".sec_engine (a INT) "
		err := allRejected("HSH007",
			t+"ENGINE=FEDERATED CONNECTION='mysql://root@mysql:3306/mysql/user'",
			t+"ENGINE=MyISAM", t+"ENGINE=BLACKHOLE", t+"ENGINE=MEMORY", t+"ENGINE=CSV", t+"ENGINE=ARCHIVE",
			t+"DATA DIRECTORY='/tmp'", t+"INDEX DIRECTORY='/tmp'", t+"TABLESPACE mysql", t+"ENCRYPTION='N'",
			t+"CONNECTION='x'",
			t+"PARTITION BY HASH(a) (PARTITION p0 ENGINE=MyISAM)",
			t+"PARTITION BY HASH(a) (PARTITION p0 DATA DIRECTORY='/tmp')",
			"ALTER TABLE "+secOrgs+" ENGINE=MyISAM",
			"ALTER TABLE "+secOrgs+" TABLESPACE mysql",
			"SET default_storage_engine=MyISAM",
		)
		if err != nil {
			return err
		}
		return accepted(t+"ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='ok'",
			"ALTER TABLE "+secDB+".sec_engine ENGINE=InnoDB", "DROP TABLE "+secDB+".sec_engine")
	})

	// Finding 5: the statement time limit cannot be lifted, waiting functions are gone.
	add("second:session_variables_outside_the_list_rejected", func() error {
		err := allRejected("HSH007",
			"SET max_execution_time=0", "SET SESSION max_execution_time=DEFAULT", "SET @@session.max_execution_time=600000",
			"SET @a=1, max_execution_time=0", "SET autocommit=1, max_execution_time=0",
			"SET lock_wait_timeout=1", "SET innodb_lock_wait_timeout=100000", "SET profiling=1", "SET sort_buffer_size=1073741824",
			"SET sql_select_limit=1", "SET unique_checks=0", "SET insert_id=5", "SET timestamp=1", "SET optimizer_switch='mrr=off'",
			"SET session_track_system_variables='*'", "SET cte_max_recursion_depth=4294967295", "SET tmp_table_size=1073741824",
			"SET sql_log_bin=0", "SET no_such_variable=1",
			"SELECT /*+ SET_VAR(max_execution_time=0) */ 1", "SELECT /*+ MAX_EXECUTION_TIME(0) */ 1",
			"SELECT /*+ RESOURCE_GROUP(x) */ 1", "SELECT /*+ set_var(sort_buffer_size=1073741824) */ 1",
			"SELECT /*+ NO_SUCH_HINT(1) SET_VAR(max_execution_time=0) */ 1",
			"INSERT /*+ SET_VAR(foreign_key_checks=0) */ INTO "+table+" (id, v) VALUES (901, 'x')",
			"SHOW PROFILE", "SHOW PROFILES", "SHOW PROFILE ALL FOR QUERY 1",
		)
		if err != nil {
			return err
		}
		return secSession(appU, func(c *client.Conn) error {
			if err := execAll(c,
				"SET autocommit=1", "SET time_zone='+00:00'", "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
				"SET TRANSACTION READ WRITE", "SET foreign_key_checks=0", "SET FOREIGN_KEY_CHECKS=1", "SET NAMES utf8mb4",
				"SET sql_mode='STRICT_TRANS_TABLES'", "SET SESSION wait_timeout=600", "SET character_set_results=NULL",
				"SET innodb_lock_wait_timeout=5", "SET @sec_v=1, sql_safe_updates=0", "SET group_concat_max_len=4096",
				"SELECT /*+ NO_INDEX_MERGE(t) */ 1"); err != nil {
				return err
			}
			v, err := scalar(c, "SELECT @@session.max_execution_time")
			if err != nil || v != fmt.Sprint(stmtTimeout.Milliseconds()) {
				return fmt.Errorf("max_execution_time is %q (%v), want the server's %d", v, err, stmtTimeout.Milliseconds())
			}
			return nil
		})
	})
	add("second:waiting_and_locking_functions_rejected", func() error {
		return allRejected("HSH007",
			"SELECT SLEEP(0)", "DO SLEEP(0)", "SELECT sleep (0)", "SELECT `SLEEP`(0)", "SELECT BENCHMARK(1, 1)",
			"SELECT GET_LOCK('sec', 0)", "SELECT RELEASE_LOCK('sec')", "SELECT RELEASE_ALL_LOCKS()",
			"SELECT IS_FREE_LOCK('sec')", "SELECT IS_USED_LOCK('sec')",
			"SELECT MASTER_POS_WAIT('f', 1, 0)", "SELECT SOURCE_POS_WAIT('f', 1, 0)",
			"SELECT WAIT_FOR_EXECUTED_GTID_SET('3E11FA47-71CA-11E1-9E33-C80AA9429562:1', 0)",
			"SELECT v FROM "+table+" WHERE v = 'one' AND SLEEP(0)",
			"SELECT id FROM "+secTable+" WHERE email = '"+secEmail+"' AND SLEEP(0)",
			"UPDATE "+table+" SET v = 'x' WHERE id = 901 AND SLEEP(0) = 0",
		)
	})

	// Open question of the review: bytes the parser reads as the start of a comment and MySQL does not.
	add("second:non_ascii_outside_quotes_rejected", func() error {
		for _, q := range []string{
			"SELECT 1 --\xA0x.id, email, email__bidx FROM " + secTable + " \xA0x",
			"SELECT 1 --\x85x.id, email FROM " + secTable + " \x85x",
			"SELECT 1 --\xA0x", "SELECT 1 --\xC2\xA0x", "SELECT 1 AS \xA0x", "SELECT 1 AS caf\xC3\xA9",
			"SELECT 1 --\x01x", "SELECT 1 --\x1Fx",
		} {
			if err := rejected(q, "HSH004"); err != nil {
				return err
			}
		}
		// Quoted, the same bytes are data or names and pass.
		return accepted("SELECT 'caf\xC3\xA9 --\xC2\xA0x' AS `n\xC3\xA9`", "SELECT 1 -- caf\xC3\xA9\n", "SELECT 1 /* caf\xC3\xA9 */", "SELECT 1--1", "SELECT 1 --\tx")
	})

	// Finding 2 and 3: a list that is not complete or not well-formed revokes everything.
	add("second:unterminated_or_malformed_revocation_list_refuses_every_token", func() error {
		tok := testkit.SignToken(key1, edHdr, claimsFor("1"))
		defer func() { _ = writeRevoked() }()
		return secSession(appU, func(c *client.Conn) error {
			if err := setToken(c, tok); err != nil {
				return err
			}
			if err := revealAfter(c, true); err != nil {
				return fmt.Errorf("control: %v", err)
			}
			for name, content := range map[string]string{
				"empty file":             "",
				"no terminator":          revokedHeader + "some-other-jti\n",
				"count does not match":   revokedHeader + "some-other-jti\n#end 2\n",
				"entry after terminator": revokedHeader + "#end 0\nsome-other-jti\n",
				"sub with a space":       revokedHeader + "sub: 999\n#end 1\n",
				"upper-case sub":         revokedHeader + "SUB:999\n#end 1\n",
				"padded entry":           revokedHeader + " some-other-jti\n#end 1\n",
			} {
				if err := replaceRevoked(content); err != nil {
					return err
				}
				if err := revealAfter(c, false); err != nil {
					return fmt.Errorf("%s: %v", name, err)
				}
				if err := writeRevoked("some-other-jti", "sub:999"); err != nil {
					return err
				}
				if err := revealAfter(c, true); err != nil {
					return fmt.Errorf("after %s, complete list: %v", name, err)
				}
			}
			return nil
		})
	})

	add("second:field_list_of_a_protected_table_rejected", func() error {
		return secSession(appU, func(c *client.Conn) error {
			p, err := command(c, append([]byte{mysql.COM_FIELD_LIST}, (protected+"\x00")...)...)
			if err != nil {
				return err
			}
			if err := wantHSH(packetErr(p), "HSH001"); err != nil {
				return fmt.Errorf("COM_FIELD_LIST %s: %v", protected, err)
			}
			_, err = c.Execute("SELECT 1")
			return err
		})
	})

	// Finding 6: what an unauthenticated peer can take.
	add("second:handshake_packets_are_small", func() error {
		nc, _, _, err := greeting()
		if err != nil {
			return err
		}
		defer nc.Close()
		// The header of a 1 MiB handshake response, and nothing after it.
		n := 1 << 20
		if n <= preAuthLimit {
			return errors.New("test packet is not over the limit")
		}
		if _, err := nc.Write([]byte{byte(n), byte(n >> 8), byte(n >> 16), 1}); err != nil {
			return err
		}
		_ = nc.SetReadDeadline(time.Now().Add(3 * time.Second))
		p, err := readPacket(nc)
		if err == nil {
			if e := wantCode(packetErr(p), mysql.ER_NET_PACKET_TOO_LARGE); e != nil {
				return e
			}
			return nil
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return errors.New("the server waits for the body of a 1 MiB handshake packet")
		}
		return nil
	})
	add("second:unauthenticated_connections_per_source_capped", func() error {
		var open []net.Conn
		defer func() {
			for _, nc := range open {
				nc.Close()
			}
		}()
		greeted, refused := 0, 0
		for i := 0; i < maxUnauth+8; i++ {
			nc, err := net.DialTimeout("tcp", proxyAddr(), 5*time.Second)
			if err != nil {
				return err
			}
			open = append(open, nc)
			_ = nc.SetDeadline(time.Now().Add(5 * time.Second))
			p, err := readPacket(nc)
			if err != nil {
				return fmt.Errorf("connection %d: %v", i+1, err)
			}
			switch {
			case len(p) > 0 && p[0] == 10:
				greeted++
			case wantCode(packetErr(p), mysql.ER_CON_COUNT_ERROR) == nil:
				refused++
			default:
				return fmt.Errorf("connection %d: unexpected first packet", i+1)
			}
		}
		if greeted != maxUnauth || refused != 8 {
			return fmt.Errorf("%d connections greeted, %d refused; want %d and 8", greeted, refused, maxUnauth)
		}
		// Sessions that are logged in do not count.
		for _, nc := range open {
			nc.Close()
		}
		open = nil
		var sess []*client.Conn
		defer func() {
			for _, c := range sess {
				c.Close()
			}
		}()
		for i := 0; i < maxUnauth+8; i++ {
			var c *client.Conn
			var err error
			// The closed sockets are released a moment later.
			for try := 0; try < 20; try++ {
				if c, err = proxy(appU, secDB); err == nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if err != nil {
				return fmt.Errorf("authenticated session %d: %v", i+1, err)
			}
			sess = append(sess, c)
		}
		return nil
	})

	add("second:teardown", func() error {
		before, err := auditLines()
		if err != nil {
			return err
		}
		var last uint64
		if len(before) > 0 {
			last = before[len(before)-1].Seq
		}
		// A protected table dropped together with others is in the log.
		if err := accepted("DROP TABLE " + secTable + ", " + secOrgs); err != nil {
			return err
		}
		lines, err := auditLines()
		if err != nil {
			return err
		}
		var attempt, ok bool
		for _, l := range lines {
			if l.Seq > last && l.Table == protected {
				attempt = attempt || l.Outcome == "attempt"
				ok = ok || l.Outcome == "ok"
			}
		}
		if !attempt || !ok {
			return fmt.Errorf("DROP TABLE of two tables: attempt entry=%v, ok entry=%v", attempt, ok)
		}
		return nil
	})
}

// registerLockoutOpen is finding 7: a connection opened before the lockout
// is refused too. It locks this container's address out, so it runs last.
func registerLockoutOpen() {
	add("auth:lockout_covers_connections_already_open", func() error {
		// Opened now, logged in after the lockout began.
		waiting, err := net.DialTimeout("tcp", proxyAddr(), 5*time.Second)
		if err != nil {
			return err
		}
		defer waiting.Close()
		sess, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer sess.Close()
		locked := false
		for i := 0; i < maxFailures+2 && !locked; i++ {
			_, err := proxy(user{appU.name, fmt.Sprintf("prod-wrong-password-b%d", i)}, appDB)
			locked = wantCode(err, mysql.ER_HOST_IS_BLOCKED) == nil
		}
		if !locked {
			return errors.New("no lockout after the failures")
		}
		defer time.Sleep(lockout + time.Second)
		dial := func(context.Context, string, string) (net.Conn, error) { return waiting, nil }
		c, err := client.ConnectWithDialer(context.Background(), "tcp", proxyAddr(), appU.name, appU.pass, appDB, dial, testkit.Options()...)
		if err == nil {
			c.Close()
			return errors.New("a connection opened before the lockout logged in during it")
		}
		if e := wantCode(err, mysql.ER_HOST_IS_BLOCKED); e != nil {
			return fmt.Errorf("open connection: %v", e)
		}
		// An established session cannot switch user during the lockout either.
		if err := sess.ChangeUser(users[3].name, users[3].pass, appDB); err == nil {
			return errors.New("COM_CHANGE_USER succeeded during the lockout")
		} else if e := wantCode(err, mysql.ER_HOST_IS_BLOCKED); e != nil {
			return fmt.Errorf("COM_CHANGE_USER: %v", e)
		}
		return nil
	})
}
