package main

import (
	"database/sql"
	"errors"
	"fmt"
)

// Round trip against the protected `customers` table; runs only with HUSH_SENSITIVE=1.
func sensitive() {
	const (
		email1 = "zq7m-drvgo@hushmark-drv.test"
		email2 = "zq7m-drvgo2@hushmark-drv.test"
		phone1 = "+1 (555) 908-1001"
		phone2 = "+1 (555) 908-1002"
	)
	exec := func(q string, args ...any) (int64, error) {
		r, err := db.Exec(q, args...)
		if err != nil {
			return 0, err
		}
		return r.RowsAffected()
	}
	ids := func(q string, args ...any) ([]int64, error) {
		rows, err := db.Query(q, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			out = append(out, id)
		}
		return out, rows.Err()
	}
	only := func(got []int64, err error) func(...int64) error {
		return func(want ...int64) error {
			if err != nil {
				return err
			}
			if len(got) != len(want) {
				return fmt.Errorf("got ids %v, want %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					return fmt.Errorf("got ids %v, want %v", got, want)
				}
			}
			return nil
		}
	}

	must("sens_create", func() error {
		if _, err := db.Exec("DROP TABLE IF EXISTS customers"); err != nil {
			return err
		}
		_, err := db.Exec("CREATE TABLE customers (id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100), email VARCHAR(255), phone VARCHAR(32), created_at DATETIME, balance DECIMAL(10,2), note TEXT NULL)")
		return err
	}())

	must("sens_insert_prepared", func() error {
		st, err := db.Prepare("INSERT INTO customers (id, name, email, phone, created_at, balance, note) VALUES (?, ?, ?, ?, ?, ?, ?)")
		if err != nil {
			return err
		}
		defer st.Close()
		if n, err := func() (int64, error) {
			r, err := st.Exec(1001, "Drv Go", email1, phone1, "2026-02-03 04:05:06", "7.25", nil)
			if err != nil {
				return 0, err
			}
			return r.RowsAffected()
		}(); err != nil || n != 1 {
			return fmt.Errorf("first insert: %d %v", n, err)
		}
		if _, err := st.Exec(1002, "Drv Go Null", nil, nil, "2026-02-03 04:05:07", "0.00", "n"); err != nil {
			return fmt.Errorf("null insert: %w", err)
		}
		return nil
	}())

	must("sens_lookup_by_email", func() error {
		if err := only(ids("SELECT id FROM customers WHERE email = ?", email1))(1001); err != nil {
			return fmt.Errorf("prepared: %w", err)
		}
		if err := only(ids("SELECT id FROM customers WHERE email = '" + email1 + "'"))(1001); err != nil {
			return fmt.Errorf("text: %w", err)
		}
		if err := only(ids("SELECT id FROM customers WHERE phone = ?", "1-555-908-1001"))(1001); err != nil {
			return fmt.Errorf("phone format: %w", err)
		}
		if err := only(ids("SELECT id FROM customers WHERE email = ?", email2))(); err != nil {
			return fmt.Errorf("absent: %w", err)
		}
		return nil
	}())

	must("sens_mask_on_read", func() error {
		check := func(label string, rows *sql.Rows, err error) error {
			if err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
			defer rows.Close()
			cols, _ := rows.Columns()
			if len(cols) != 7 {
				return fmt.Errorf("%s: %d columns %v", label, len(cols), cols)
			}
			if !rows.Next() {
				return fmt.Errorf("%s: no row", label)
			}
			var id int64
			var name, email, phone, created, balance string
			var note sql.NullString
			if err := rows.Scan(&id, &name, &email, &phone, &created, &balance, &note); err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
			if id != 1001 || name != "Drv Go" || email != "***@hushmark-drv.test" || phone != "****1001" ||
				created != "2026-02-03 04:05:06" || balance != "7.25" || note.Valid {
				return fmt.Errorf("%s: got %v %q %q %q %q %q %v", label, id, name, email, phone, created, balance, note)
			}
			return nil
		}
		rows, err := db.Query("SELECT * FROM customers WHERE id = 1001")
		if err := check("text", rows, err); err != nil {
			return err
		}
		rows, err = db.Query("SELECT * FROM customers WHERE id = ?", 1001)
		if err := check("binary", rows, err); err != nil {
			return err
		}
		var e sql.NullString
		if err := db.QueryRow("SELECT email FROM customers WHERE id = ?", 1002).Scan(&e); err != nil || e.Valid {
			return fmt.Errorf("NULL email read back as %v %v", e, err)
		}
		return nil
	}())

	must("sens_update_and_lookup", func() error {
		if n, err := exec("UPDATE customers SET email = ? WHERE id = ?", email2, 1001); err != nil || n != 1 {
			return fmt.Errorf("update: %d %v", n, err)
		}
		if err := only(ids("SELECT id FROM customers WHERE email = ?", email1))(); err != nil {
			return fmt.Errorf("old value: %w", err)
		}
		if err := only(ids("SELECT id FROM customers WHERE email = ?", email2))(1001); err != nil {
			return fmt.Errorf("new value: %w", err)
		}
		if n, err := exec("UPDATE customers SET phone = ? WHERE email = ?", phone2, email2); err != nil || n != 1 {
			return fmt.Errorf("update by email: %d %v", n, err)
		}
		var p string
		if err := db.QueryRow("SELECT phone FROM customers WHERE id = ?", 1001).Scan(&p); err != nil || p != "****1002" {
			return fmt.Errorf("phone mask %q %v", p, err)
		}
		return nil
	}())

	must("sens_reject_order_by", func() error {
		_, err := db.Query("SELECT id FROM customers ORDER BY email")
		var me *mysqlError
		if !errors.As(err, &me) || me.Number != 1105 || len(me.Message) < 7 || me.Message[:7] != "HSH001:" {
			return fmt.Errorf("want 1105 HSH001, got %v", err)
		}
		return nil
	}())

	must("sens_delete_by_email", func() error {
		if n, err := exec("DELETE FROM customers WHERE email = ?", email2); err != nil || n != 1 {
			return fmt.Errorf("delete: %d %v", n, err)
		}
		if err := only(ids("SELECT id FROM customers WHERE email = ?", email2))(); err != nil {
			return err
		}
		if err := only(ids("SELECT id FROM customers WHERE id >= 1000 AND id < 2000"))(1002); err != nil {
			return fmt.Errorf("remaining rows: %w", err)
		}
		return nil
	}())
}
