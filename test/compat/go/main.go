package main

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/go-sql-driver/mysql"

	"github.com/AlexVanchov/hushsql/internal/testkit"
)

type mysqlError = mysql.MySQLError

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

var db *sql.DB

func must(name string, err error) {
	if err != nil {
		fmt.Printf("FAIL %s: %v\n", name, err)
		os.Exit(1)
	}
	fmt.Printf("PASS %s\n", name)
}

func count(q string, args ...any) (int, error) {
	var n int
	err := db.QueryRow(q, args...).Scan(&n)
	return n, err
}

func main() {
	dsn := fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?interpolateParams=false&maxAllowedPacket=0",
		env("HUSH_USER", "app"), env("HUSH_PASSWORD", "app-test-password"),
		env("HUSH_HOST", "hushsql"), env("HUSH_PORT", "3306"), env("HUSH_DB", "hushtest")) + testkit.DSNParam()
	var err error
	db, err = sql.Open("mysql", dsn)
	must("connect", err)
	must("ping", db.Ping())
	if os.Getenv("HUSH_TLS_CA") != "" {
		refused := func(dsn string) error {
			d, err := sql.Open("mysql", dsn)
			if err != nil {
				return err
			}
			defer d.Close()
			if d.Ping() == nil {
				return fmt.Errorf("connected")
			}
			return nil
		}
		plain := strings.Replace(dsn, testkit.DSNParam(), "", 1)
		must("tls_plaintext_refused", refused(plain))
		wrong, err := testkit.CAConfig(env("HUSH_TLS_WRONG_CA", "/run/secrets/wrong-ca.pem"), env("HUSH_HOST", "hushsql"))
		must("tls_wrong_ca_setup", err)
		must("tls_wrong_ca_register", mysql.RegisterTLSConfig("hushsql-wrong-ca", wrong))
		must("tls_wrong_ca_refused", refused(plain+"&tls=hushsql-wrong-ca"))
		named := testkit.ClientTLS()
		named.ServerName = "not-the-server.test"
		must("tls_wrong_name_register", mysql.RegisterTLSConfig("hushsql-wrong-name", named))
		must("tls_wrong_host_name_refused", refused(plain+"&tls=hushsql-wrong-name"))
	}

	_, err = db.Exec("DROP TABLE IF EXISTS cg_items")
	must("drop", err)
	_, err = db.Exec("CREATE TABLE cg_items (id INT PRIMARY KEY, name VARCHAR(100) NULL, note TEXT NULL, data LONGBLOB NULL) ENGINE=InnoDB")
	must("create", err)

	must("text_crud", func() error {
		if _, err := db.Exec("INSERT INTO cg_items (id, name) VALUES (1, 'alpha')"); err != nil {
			return err
		}
		rows, err := db.Query("SELECT name FROM cg_items WHERE id = 1")
		if err != nil {
			return err
		}
		var name string
		if !rows.Next() {
			rows.Close()
			return errors.New("no row")
		}
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if name != "alpha" {
			return fmt.Errorf("got %q", name)
		}
		if _, err := db.Exec("UPDATE cg_items SET name = 'beta' WHERE id = 1"); err != nil {
			return err
		}
		if err := db.QueryRow("SELECT name FROM cg_items WHERE id = 1").Scan(&name); err != nil || name != "beta" {
			return fmt.Errorf("after update got %q %v", name, err)
		}
		if _, err := db.Exec("DELETE FROM cg_items WHERE id = 1"); err != nil {
			return err
		}
		n, err := count("SELECT COUNT(*) FROM cg_items")
		if err != nil || n != 0 {
			return fmt.Errorf("after delete count %d %v", n, err)
		}
		return nil
	}())

	must("prepared", func() error {
		st, err := db.Prepare("INSERT INTO cg_items (id, name, note) VALUES (?, ?, ?)")
		if err != nil {
			return err
		}
		defer st.Close()
		if _, err := st.Exec(10, "ünï", "n10"); err != nil {
			return err
		}
		if _, err := st.Exec(11, nil, nil); err != nil {
			return err
		}
		var name, note sql.NullString
		if err := db.QueryRow("SELECT name, note FROM cg_items WHERE id = ?", 10).Scan(&name, &note); err != nil {
			return err
		}
		if name.String != "ünï" || note.String != "n10" {
			return fmt.Errorf("got %v %v", name, note)
		}
		if err := db.QueryRow("SELECT name, note FROM cg_items WHERE id = ? AND name IS NULL", 11).Scan(&name, &note); err != nil {
			return err
		}
		if name.Valid || note.Valid {
			return errors.New("expected NULLs")
		}
		var id int64
		if err := db.QueryRow("SELECT id FROM cg_items WHERE name = ?", "ünï").Scan(&id); err != nil || id != 10 {
			return fmt.Errorf("string param lookup %d %v", id, err)
		}
		return nil
	}())

	must("tx_commit", func() error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO cg_items (id, name) VALUES (?, ?)", 20, "committed"); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		n, err := count("SELECT COUNT(*) FROM cg_items WHERE id = ?", 20)
		if err != nil || n != 1 {
			return fmt.Errorf("count %d %v", n, err)
		}
		return nil
	}())

	must("tx_rollback", func() error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO cg_items (id, name) VALUES (?, ?)", 21, "rolled"); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow("SELECT COUNT(*) FROM cg_items WHERE id = 21").Scan(&n); err != nil || n != 1 {
			return fmt.Errorf("in-tx count %d %v", n, err)
		}
		if err := tx.Rollback(); err != nil {
			return err
		}
		n2, err := count("SELECT COUNT(*) FROM cg_items WHERE id = ?", 21)
		if err != nil || n2 != 0 {
			return fmt.Errorf("count after rollback %d %v", n2, err)
		}
		return nil
	}())

	must("null_roundtrip", func() error {
		if _, err := db.Exec("INSERT INTO cg_items (id, name, note, data) VALUES (30, NULL, NULL, NULL)"); err != nil {
			return err
		}
		var name, note sql.NullString
		var data []byte
		if err := db.QueryRow("SELECT name, note, data FROM cg_items WHERE id = 30").Scan(&name, &note, &data); err != nil {
			return err
		}
		if name.Valid || note.Valid || data != nil {
			return errors.New("expected NULLs (text)")
		}
		if err := db.QueryRow("SELECT name, note, data FROM cg_items WHERE id = ?", 30).Scan(&name, &note, &data); err != nil {
			return err
		}
		if name.Valid || note.Valid || data != nil {
			return errors.New("expected NULLs (binary)")
		}
		return nil
	}())

	must("multi_row", func() error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		st, err := tx.Prepare("INSERT INTO cg_items (id, name) VALUES (?, ?)")
		if err != nil {
			return err
		}
		for i := 0; i < 600; i++ {
			if _, err := st.Exec(1000+i, fmt.Sprintf("row-%d", i)); err != nil {
				return err
			}
		}
		st.Close()
		if err := tx.Commit(); err != nil {
			return err
		}
		check := func(rows *sql.Rows, err error) error {
			if err != nil {
				return err
			}
			defer rows.Close()
			n := 0
			for rows.Next() {
				var id int
				var name string
				if err := rows.Scan(&id, &name); err != nil {
					return err
				}
				if id != 1000+n || name != fmt.Sprintf("row-%d", n) {
					return fmt.Errorf("row %d: %d %q", n, id, name)
				}
				n++
			}
			if err := rows.Err(); err != nil {
				return err
			}
			if n != 600 {
				return fmt.Errorf("got %d rows", n)
			}
			return nil
		}
		if err := check(db.Query("SELECT id, name FROM cg_items WHERE id >= 1000 ORDER BY id")); err != nil {
			return fmt.Errorf("text: %w", err)
		}
		if err := check(db.Query("SELECT id, name FROM cg_items WHERE id >= ? ORDER BY id", 1000)); err != nil {
			return fmt.Errorf("binary: %w", err)
		}
		return nil
	}())

	must("large_value_1mb", func() error {
		blob := make([]byte, 1<<20)
		for i := range blob {
			blob[i] = byte((i*31 + i>>8) % 251)
		}
		if _, err := db.Exec("INSERT INTO cg_items (id, data) VALUES (?, ?)", 40, blob); err != nil {
			return err
		}
		var got []byte
		if err := db.QueryRow("SELECT data FROM cg_items WHERE id = ?", 40).Scan(&got); err != nil {
			return err
		}
		if !bytes.Equal(got, blob) {
			return fmt.Errorf("mismatch: len %d want %d", len(got), len(blob))
		}
		return nil
	}())

	must("dup_key_1062", func() error {
		_, err := db.Exec("INSERT INTO cg_items (id, name) VALUES (?, ?)", 20, "dup")
		var me *mysql.MySQLError
		if !errors.As(err, &me) {
			return fmt.Errorf("want MySQLError, got %v", err)
		}
		if me.Number != 1062 {
			return fmt.Errorf("code %d: %s", me.Number, me.Message)
		}
		return nil
	}())

	if os.Getenv("HUSH_SENSITIVE") == "1" {
		sensitive()
	}
}
