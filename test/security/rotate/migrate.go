package main

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/go-mysql-org/go-mysql/client"
)

// migrate keeps docs/OPERATIONS.md, "Migrating an existing table", tested; the policy must protect customers.
func migrate(c, op *client.Conn) error {
	type row struct {
		id                 int
		name, email, phone string
	}
	rows := []row{
		{1, "mig-ann", "mig-ann@migrate.test", "+1 (555) 660-0101"},
		{2, "mig-bob", "mig-bob@migrate.test", "+1 (555) 660-0102"},
		{3, "mig-cyd", "mig-cyd@migrate.test", "+1 (555) 660-0103"},
	}
	cols := "(id BIGINT PRIMARY KEY, name VARCHAR(100), email VARCHAR(255), phone VARCHAR(32), UNIQUE KEY uq_email (email))"

	// The starting point: a table with plaintext, written on MySQL directly.
	if _, err := op.Execute("DROP TABLE IF EXISTS customers, customers_plain"); err != nil {
		return err
	}
	if _, err := op.Execute("CREATE TABLE customers " + cols); err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := op.Execute("INSERT INTO customers (id, name, email, phone) VALUES (?, ?, ?, ?)", r.id, r.name, r.email, r.phone); err != nil {
			return err
		}
	}
	// Step 2, as the MySQL administrator.
	if _, err := op.Execute("RENAME TABLE customers TO customers_plain"); err != nil {
		return err
	}
	// Step 4, through the proxy.
	if _, err := c.Execute("CREATE TABLE customers " + cols); err != nil {
		return fmt.Errorf("create through the proxy: %v", err)
	}
	// Step 5: read the old table and insert through the proxy, original subject ids.
	src, err := c.Execute("SELECT id, name, email, phone FROM customers_plain ORDER BY id")
	if err != nil {
		return fmt.Errorf("read the plaintext table through the proxy: %v", err)
	}
	ins, err := c.Prepare("INSERT INTO customers (id, name, email, phone) VALUES (?, ?, ?, ?)")
	if err != nil {
		return err
	}
	defer ins.Close()
	for i := range src.Values {
		id, _ := src.GetInt(i, 0)
		name, _ := src.GetString(i, 1)
		em, _ := src.GetString(i, 2)
		ph, _ := src.GetString(i, 3)
		if _, err := ins.Execute(id, name, em, ph); err != nil {
			return fmt.Errorf("copy row %d: %v", id, err)
		}
	}
	// Step 6: counts, bytes at rest, lookups, masks and reveals.
	r, err := c.Execute("SELECT COUNT(*) FROM customers")
	if err != nil {
		return err
	}
	if n, _ := r.GetInt(0, 0); int(n) != len(rows) {
		return fmt.Errorf("%d rows copied, want %d", n, len(rows))
	}
	rest, err := op.Execute("SELECT id, email, phone, email__bidx, phone__bidx FROM customers ORDER BY id")
	if err != nil {
		return fmt.Errorf("stored columns: %v", err)
	}
	if len(rest.Values) != len(rows) {
		return fmt.Errorf("%d rows stored", len(rest.Values))
	}
	for i, want := range rows {
		for col, plain := range map[int]string{1: want.email, 2: want.phone} {
			stored := rest.Values[i][col].AsString()
			if len(stored) < minStoredLen || bytes.Contains(bytes.ToLower(stored), []byte(strings.ToLower(plain))) || bytes.Contains(stored, []byte("@migrate.test")) {
				return fmt.Errorf("row %d: column %d is not ciphertext at rest", want.id, col)
			}
		}
		for _, col := range []int{3, 4} {
			if len(rest.Values[i][col].AsString()) != 16 {
				return fmt.Errorf("row %d: blind index is not 16 bytes", want.id)
			}
		}
	}
	for _, want := range rows {
		if _, err := c.Execute("SET @subject_token = NULL"); err != nil {
			return err
		}
		found, err := run(c, want.id%2 == 0, "SELECT id FROM customers WHERE email = ?", want.email)
		if err != nil {
			return fmt.Errorf("lookup: %v", err)
		}
		if id, _ := found.GetInt(0, 0); len(found.Values) != 1 || int(id) != want.id {
			return fmt.Errorf("lookup by email does not find row %d", want.id)
		}
		q := "SELECT email, phone FROM customers WHERE id = ?"
		masked, err := run(c, false, q, want.id)
		if err != nil {
			return err
		}
		if m, _ := masked.GetString(0, 0); m == want.email || !strings.Contains(m, "*") {
			return fmt.Errorf("row %d is not masked without a token", want.id)
		}
		if err := setToken(c, fmt.Sprint(want.id), "customers"); err != nil {
			return err
		}
		clear, err := run(c, false, q, want.id)
		if err != nil {
			return err
		}
		em, _ := clear.GetString(0, 0)
		ph, _ := clear.GetString(0, 1)
		if em != want.email || ph != want.phone {
			return fmt.Errorf("row %d: the token does not reveal the copied values", want.id)
		}
	}
	// Step 8.
	_, err = op.Execute("DROP TABLE customers_plain")
	return err
}

// minStoredLen is the stored length of an empty value: version, key id, nonce, tag.
const minStoredLen = 1 + 4 + 24 + 16
