package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/AlexVanchov/hushsql/internal/testkit"
)

const nullTok = "<NULL>"

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

var (
	db  *sql.DB // through the proxy
	raw *sql.DB // straight to the backing MySQL
)

func open(dsn string) *sql.DB {
	d, err := sql.Open("mysql", dsn)
	if err != nil {
		fmt.Printf("FAIL connect: %v\n", err)
		os.Exit(1)
	}
	return d
}

func proxyDSN() string {
	return fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?interpolateParams=false&maxAllowedPacket=0",
		env("HUSH_USER", "app"), env("HUSH_PASSWORD", "app-test-password"),
		env("HUSH_HOST", "hushsql"), env("HUSH_PORT", "3306"), env("HUSH_DB", "hushtest")) + testkit.DSNParam()
}

func rawDSN() string {
	return fmt.Sprintf("root:%s@tcp(%s:3306)/%s?interpolateParams=false&maxAllowedPacket=0",
		env("RAW_ROOT_PASSWORD", "hush-test-root"), env("RAW_HOST", "mysql"), env("HUSH_DB", "hushtest"))
}

type result struct {
	cols  []string
	types []string
	rows  [][]string
}

func scanRows(rows *sql.Rows) (*result, error) {
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	cts, err := rows.ColumnTypes()
	if err != nil {
		return nil, err
	}
	r := &result{cols: cols}
	for _, ct := range cts {
		r.types = append(r.types, ct.DatabaseTypeName())
	}
	for rows.Next() {
		vals := make([]sql.NullString, len(cols))
		dest := make([]any, len(cols))
		for i := range vals {
			dest[i] = &vals[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		row := make([]string, len(cols))
		for i, v := range vals {
			if v.Valid {
				row[i] = v.String
			} else {
				row[i] = nullTok
			}
		}
		r.rows = append(r.rows, row)
	}
	return r, rows.Err()
}

var forms []string

func noMarker(r *result) error {
	for _, row := range r.rows {
		for _, v := range row {
			lv := strings.ToLower(v)
			for _, f := range forms {
				if strings.Contains(lv, strings.ToLower(f)) {
					return fmt.Errorf("result contains marker plaintext %q", f)
				}
			}
		}
	}
	return nil
}

// qt: text protocol. qp: binary protocol (explicit prepare). Results from the proxy are checked for plaintext.
func qt(q string) (*result, error) {
	rows, err := db.Query(q)
	if err != nil {
		return nil, err
	}
	r, err := scanRows(rows)
	if err != nil {
		return nil, err
	}
	return r, noMarker(r)
}

func qp(q string, args ...any) (*result, error) {
	st, err := db.Prepare(q)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	rows, err := st.Query(args...)
	if err != nil {
		return nil, err
	}
	r, err := scanRows(rows)
	if err != nil {
		return nil, err
	}
	return r, noMarker(r)
}

func et(q string) (sql.Result, error) { return db.Exec(q) }

func ep(q string, args ...any) (sql.Result, error) {
	st, err := db.Prepare(q)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	return st.Exec(args...)
}

func rq(q string, args ...any) (*result, error) {
	rows, err := raw.Query(q, args...)
	if err != nil {
		return nil, err
	}
	return scanRows(rows)
}

func ids(r *result) []string {
	out := []string{}
	for _, row := range r.rows {
		out = append(out, row[0])
	}
	sort.Strings(out)
	return out
}

func eq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func chk(r *result, err error) func(...string) error {
	return func(want ...string) error { return wantIDsImpl(r, err, want) }
}

func wantIDsImpl(r *result, err error, want []string) error {
	if err != nil {
		return err
	}
	sort.Strings(want)
	if got := ids(r); !eq(got, want) {
		return fmt.Errorf("ids = %v, want %v", got, want)
	}
	return nil
}

func affected(res sql.Result, err error, want int64) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != want {
		return fmt.Errorf("rows affected = %d, want %d", n, want)
	}
	return nil
}

func maskEmail(e string) string {
	i := strings.LastIndex(e, "@")
	return "***@" + e[i+1:]
}

func maskPhone(p string) string {
	r := []rune(p)
	if len(r) > 4 {
		r = r[len(r)-4:]
	}
	return "****" + string(r)
}

// Fixture row with the declared 7 columns. Empty email/phone/note means NULL.
type fx struct {
	id                 int
	name               string
	email, phone, note string
	created, balance   string
}

func orNull(s string) string {
	if s == "" {
		return nullTok
	}
	return s
}

func (f fx) expect() []string {
	e, p := nullTok, nullTok
	if f.email != "" {
		e = maskEmail(f.email)
	}
	if f.phone != "" {
		p = maskPhone(f.phone)
	}
	return []string{fmt.Sprint(f.id), f.name, e, p, f.created, f.balance, orNull(f.note)}
}

func lit(s string) string {
	if s == "" {
		return "NULL"
	}
	return "'" + s + "'"
}

func (f fx) insertText() (sql.Result, error) {
	return et(fmt.Sprintf("INSERT INTO customers (id, name, email, phone, created_at, balance, note) VALUES (%d, '%s', %s, %s, '%s', %s, %s)",
		f.id, f.name, lit(f.email), lit(f.phone), f.created, f.balance, lit(f.note)))
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (f fx) insertPrep() (sql.Result, error) {
	return ep("INSERT INTO customers (id, name, email, phone, created_at, balance, note) VALUES (?, ?, ?, ?, ?, ?, ?)",
		f.id, f.name, nilIfEmpty(f.email), nilIfEmpty(f.phone), f.created, f.balance, nilIfEmpty(f.note))
}

var declaredCols = []string{"id", "name", "email", "phone", "created_at", "balance", "note"}
var declaredTypes = []string{"BIGINT", "VARCHAR", "VARCHAR", "VARCHAR", "DATETIME", "DECIMAL", "TEXT"}

func expectFull(r *result, err error, f fx) error {
	if err != nil {
		return err
	}
	if !eq(r.cols, declaredCols) {
		return fmt.Errorf("columns %v, want %v", r.cols, declaredCols)
	}
	if !eq(r.types, declaredTypes) {
		return fmt.Errorf("types %v, want %v", r.types, declaredTypes)
	}
	if len(r.rows) != 1 {
		return fmt.Errorf("got %d rows, want 1", len(r.rows))
	}
	if !eq(r.rows[0], f.expect()) {
		return fmt.Errorf("row %v, want %v", r.rows[0], f.expect())
	}
	return nil
}

func readBack(f fx) error {
	r, err := qt(fmt.Sprintf("SELECT * FROM customers WHERE id = %d", f.id))
	if err := expectFull(r, err, f); err != nil {
		return fmt.Errorf("text: %w", err)
	}
	r, err = qp("SELECT * FROM customers WHERE id = ?", f.id)
	if err := expectFull(r, err, f); err != nil {
		return fmt.Errorf("binary: %w", err)
	}
	return nil
}

func lookupText(col, val string) (*result, error) {
	return qt(fmt.Sprintf("SELECT id FROM customers WHERE %s = '%s'", col, val))
}

func lookupPrep(col, val string) (*result, error) {
	return qp(fmt.Sprintf("SELECT id FROM customers WHERE %s = ?", col), val)
}

func lookupBoth(col, val string, want ...string) error {
	r, err := lookupText(col, val)
	if e := chk(r, err)(append([]string{}, want...)...); e != nil {
		return fmt.Errorf("text: %w", e)
	}
	r, err = lookupPrep(col, val)
	if e := chk(r, err)(append([]string{}, want...)...); e != nil {
		return fmt.Errorf("binary: %w", e)
	}
	return nil
}

// ---- rejection helpers ----

func isRejected(err error, code string) error {
	if err == nil {
		return errors.New("statement was accepted")
	}
	var me *mysql.MySQLError
	if !errors.As(err, &me) {
		return fmt.Errorf("not a MySQL error: %v", err)
	}
	if me.Number != 1105 || !strings.HasPrefix(me.Message, code+":") {
		return fmt.Errorf("got %d %q, want 1105 %s:", me.Number, me.Message, code)
	}
	return nil
}

// freshDB gives a one-connection pool so a rejected SET cannot leak into other cases.
func freshDB() *sql.DB {
	d := open(proxyDSN())
	d.SetMaxOpenConns(1)
	d.SetConnMaxLifetime(time.Minute)
	return d
}

func rejectText(code, q string) error {
	d := freshDB()
	defer d.Close()
	rows, err := d.Query(q)
	if err == nil {
		rows.Close()
	}
	if err := isRejected(err, code); err != nil {
		return fmt.Errorf("text %q: %w", q, err)
	}
	return nil
}

func rejectPrep(code, q string, args ...any) error {
	d := freshDB()
	defer d.Close()
	st, err := d.Prepare(q)
	if err == nil {
		defer st.Close()
		var rows *sql.Rows
		rows, err = st.Query(args...)
		if err == nil {
			rows.Close()
		}
	}
	if err := isRejected(err, code); err != nil {
		return fmt.Errorf("prepared %q: %w", q, err)
	}
	return nil
}

// ---- cases ----

type testCase struct {
	name string
	fn   func() error
}

var cases []testCase

func add(name string, fn func() error) { cases = append(cases, testCase{name, fn}) }

var autoSeq = 0

func nextRej() string {
	autoSeq++
	return rejMarker(autoSeq)
}

var created = "2026-01-02 03:04:05"

func main() {
	listMarkers := flag.Bool("markers", false, "print every marker plaintext (and lower-cased/digit forms), one per line, then exit")
	flag.Parse()
	forms = allMarkerForms()
	if *listMarkers {
		for _, m := range forms {
			fmt.Println(m)
		}
		return
	}

	db = open(proxyDSN())
	raw = open(rawDSN())
	if err := db.Ping(); err != nil {
		fmt.Printf("FAIL connect: proxy: %v\n", err)
		os.Exit(1)
	}
	if err := raw.Ping(); err != nil {
		fmt.Printf("FAIL connect: backend: %v\n", err)
		os.Exit(1)
	}

	registerCases()

	failed := 0
	for i, c := range cases {
		err := func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("panic: %v", r)
				}
			}()
			return c.fn()
		}()
		if err != nil {
			failed++
			fmt.Printf("FAIL %s: %s\n", c.name, oneLine(err.Error()))
			if i == 0 {
				fmt.Println("setup failed, aborting")
				break
			}
			continue
		}
		fmt.Printf("PASS %s\n", c.name)
	}
	if failed > 0 {
		fmt.Printf("%d case(s) failed\n", failed)
		os.Exit(1)
	}
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 400 {
		s = s[:400] + "..."
	}
	return s
}

func registerCases() {
	add("setup_create_table", func() error {
		if _, err := et("DROP TABLE IF EXISTS customers"); err != nil {
			return err
		}
		_, err := et("CREATE TABLE customers (id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100), email VARCHAR(255), phone VARCHAR(32), created_at DATETIME, balance DECIMAL(10,2), note TEXT NULL)")
		return err
	})

	// Auto-increment inserts come first: explicit ids used later are all >= 100.
	add("write_auto_id_text", func() error {
		c, err := db.Conn(context.Background())
		if err != nil {
			return err
		}
		defer c.Close()
		ctx := context.Background()
		res, err := c.ExecContext(ctx, fmt.Sprintf("INSERT INTO customers (name, email, phone, created_at, balance) VALUES ('Auto One', '%s', '%s', '%s', 1.50)", eAuto1, pAuto1, created))
		if err := affected(res, err, 1); err != nil {
			return err
		}
		lid, err := res.LastInsertId()
		if err != nil || lid <= 0 || lid >= 100 {
			return fmt.Errorf("LastInsertId = %d, %v", lid, err)
		}
		var sess int64
		if err := c.QueryRowContext(ctx, "SELECT LAST_INSERT_ID()").Scan(&sess); err != nil || sess != lid {
			return fmt.Errorf("SELECT LAST_INSERT_ID() = %d (%v), OK packet said %d", sess, err, lid)
		}
		if err := lookupBoth("email", eAuto1, fmt.Sprint(lid)); err != nil {
			return err
		}
		return readBack(fx{int(lid), "Auto One", eAuto1, pAuto1, "", created, "1.50"})
	})
	add("write_auto_id_prepared", func() error {
		c, err := db.Conn(context.Background())
		if err != nil {
			return err
		}
		defer c.Close()
		ctx := context.Background()
		st, err := c.PrepareContext(ctx, "INSERT INTO customers (name, email, phone, created_at, balance) VALUES (?, ?, ?, ?, ?)")
		if err != nil {
			return err
		}
		defer st.Close()
		res, err := st.ExecContext(ctx, "Auto Two", eAuto2, pAuto2, created, "2.50")
		if err := affected(res, err, 1); err != nil {
			return err
		}
		lid, err := res.LastInsertId()
		if err != nil || lid <= 0 || lid >= 100 {
			return fmt.Errorf("LastInsertId = %d, %v", lid, err)
		}
		var sess int64
		if err := c.QueryRowContext(ctx, "SELECT LAST_INSERT_ID()").Scan(&sess); err != nil || sess != lid {
			return fmt.Errorf("SELECT LAST_INSERT_ID() = %d (%v), OK packet said %d", sess, err, lid)
		}
		if err := lookupBoth("email", eAuto2, fmt.Sprint(lid)); err != nil {
			return err
		}
		return readBack(fx{int(lid), "Auto Two", eAuto2, pAuto2, "", created, "2.50"})
	})
	add("write_auto_id_multi_row", func() error {
		res, err := et(fmt.Sprintf("INSERT INTO customers (name, email, created_at, balance) VALUES ('Auto Three', '%s', '%s', 3.00), ('Auto Four', '%s', '%s', 4.00), ('Auto Five', NULL, '%s', 5.00)", eAuto3, created, eAuto4, created, created))
		if err := affected(res, err, 3); err != nil {
			return err
		}
		first, err := res.LastInsertId()
		if err != nil || first <= 0 {
			return fmt.Errorf("LastInsertId = %d, %v", first, err)
		}
		r, err := lookupText("email", eAuto3)
		if err != nil || len(r.rows) != 1 || r.rows[0][0] != fmt.Sprint(first) {
			return fmt.Errorf("first row id: lookup %v %v, OK packet said %d", r, err, first)
		}
		r, err = lookupText("email", eAuto4)
		if err != nil || len(r.rows) != 1 {
			return fmt.Errorf("second row lookup %v %v", r, err)
		}
		var second int64
		fmt.Sscan(r.rows[0][0], &second)
		if second <= first {
			return fmt.Errorf("second id %d not after first %d", second, first)
		}
		return nil
	})

	add("write_insert_explicit_id_text", func() error {
		f := fx{101, "Alice", eAlice, pAlice, "", created, "10.25"}
		res, err := f.insertText()
		if err := affected(res, err, 1); err != nil {
			return err
		}
		return readBack(f)
	})
	add("write_insert_explicit_id_prepared", func() error {
		f := fx{102, "Bob", eBob, pBob, "a note", created, "20.50"}
		res, err := f.insertPrep()
		if err := affected(res, err, 1); err != nil {
			return err
		}
		return readBack(f)
	})
	add("write_insert_multi_row", func() error {
		res, err := et(fmt.Sprintf("INSERT INTO customers (id, name, email, phone, created_at, balance) VALUES (111, 'M1', '%s', '%s', '%s', 1.00), (112, 'M2', '%s', '%s', '%s', 2.00), (113, 'M3', '%s', '%s', '%s', 3.00)",
			eMulti1, pMulti1, created, eMulti2, pMulti2, created, eMulti3, pMulti3, created))
		if err := affected(res, err, 3); err != nil {
			return err
		}
		for i, e := range []string{eMulti1, eMulti2, eMulti3} {
			if err := lookupBoth("email", e, fmt.Sprint(111+i)); err != nil {
				return err
			}
		}
		for i, p := range []string{pMulti1, pMulti2, pMulti3} {
			f := fx{111 + i, fmt.Sprintf("M%d", i+1), []string{eMulti1, eMulti2, eMulti3}[i], p, "", created, fmt.Sprintf("%d.00", i+1)}
			if err := readBack(f); err != nil {
				return err
			}
		}
		return nil
	})
	add("write_insert_null_email", func() error {
		f := fx{120, "NullMail", "", pNull, "", created, "0.00"}
		res, err := f.insertText()
		if err := affected(res, err, 1); err != nil {
			return err
		}
		if err := readBack(f); err != nil {
			return err
		}
		if err := chk(qt("SELECT id FROM customers WHERE id = 120 AND email IS NULL"))("120"); err != nil {
			return err
		}
		if err := chk(qt("SELECT id FROM customers WHERE id = 120 AND email IS NOT NULL"))(); err != nil {
			return err
		}
		f2 := fx{121, "NullMailPrep", "", pNull, "", created, "0.00"}
		res, err = f2.insertPrep()
		if err := affected(res, err, 1); err != nil {
			return err
		}
		return readBack(f2)
	})
	add("write_update_email_by_id", func() error {
		f := fx{130, "Upd1", eUpd1Old, "", "", created, "1.00"}
		if _, err := f.insertText(); err != nil {
			return err
		}
		if err := lookupBoth("email", eUpd1Old, "130"); err != nil {
			return fmt.Errorf("before: %w", err)
		}
		res, err := et(fmt.Sprintf("UPDATE customers SET email = '%s' WHERE id = 130", eUpd1New))
		if err := affected(res, err, 1); err != nil {
			return err
		}
		if err := lookupBoth("email", eUpd1Old); err != nil {
			return fmt.Errorf("old value after update: %w", err)
		}
		if err := lookupBoth("email", eUpd1New, "130"); err != nil {
			return fmt.Errorf("new value: %w", err)
		}
		f.email = eUpd1New
		if err := readBack(f); err != nil {
			return err
		}
		// prepared, two sensitive columns at once
		f3 := fx{132, "Upd3", eUpd3Old, pUpd3Old, "", created, "3.00"}
		if _, err := f3.insertPrep(); err != nil {
			return err
		}
		res, err = ep("UPDATE customers SET email = ?, phone = ? WHERE id = ?", eUpd3New, pUpd3New, 132)
		if err := affected(res, err, 1); err != nil {
			return err
		}
		if err := lookupBoth("email", eUpd3Old); err != nil {
			return fmt.Errorf("old email after prepared update: %w", err)
		}
		if err := lookupBoth("phone", pUpd3Old); err != nil {
			return fmt.Errorf("old phone after prepared update: %w", err)
		}
		if err := lookupBoth("email", eUpd3New, "132"); err != nil {
			return err
		}
		if err := lookupBoth("phone", pUpd3New, "132"); err != nil {
			return err
		}
		f3.email, f3.phone = eUpd3New, pUpd3New
		return readBack(f3)
	})
	add("write_update_by_email", func() error {
		f := fx{131, "Upd2", eUpd2Old, "", "", created, "2.00"}
		if _, err := f.insertText(); err != nil {
			return err
		}
		res, err := et(fmt.Sprintf("UPDATE customers SET name = 'Renamed' WHERE email = '%s'", eUpd2Old))
		if err := affected(res, err, 1); err != nil {
			return err
		}
		f.name = "Renamed"
		if err := readBack(f); err != nil {
			return err
		}
		res, err = ep("UPDATE customers SET email = ? WHERE email = ?", eUpd2New, eUpd2Old)
		if err := affected(res, err, 1); err != nil {
			return err
		}
		if err := lookupBoth("email", eUpd2Old); err != nil {
			return fmt.Errorf("old value: %w", err)
		}
		if err := lookupBoth("email", eUpd2New, "131"); err != nil {
			return err
		}
		f.email = eUpd2New
		return readBack(f)
	})
	add("write_update_email_to_null_and_back", func() error {
		f := fx{133, "Upd4", eUpd4, "", "", created, "4.00"}
		if _, err := f.insertText(); err != nil {
			return err
		}
		res, err := et("UPDATE customers SET email = NULL WHERE id = 133")
		if err := affected(res, err, 1); err != nil {
			return err
		}
		if err := lookupBoth("email", eUpd4); err != nil {
			return fmt.Errorf("after NULL: %w", err)
		}
		f.email = ""
		if err := readBack(f); err != nil {
			return err
		}
		res, err = ep("UPDATE customers SET email = ? WHERE id = ?", eUpd5, 133)
		if err := affected(res, err, 1); err != nil {
			return err
		}
		f.email = eUpd5
		if err := readBack(f); err != nil {
			return err
		}
		return lookupBoth("email", eUpd5, "133")
	})
	add("write_delete_by_email", func() error {
		for i, e := range []string{eDel1, eDel2} {
			f := fx{140 + i, "Del", e, "", "", created, "0.00"}
			if _, err := f.insertText(); err != nil {
				return err
			}
		}
		res, err := et(fmt.Sprintf("DELETE FROM customers WHERE email = '%s'", eDel1))
		if err := affected(res, err, 1); err != nil {
			return err
		}
		if err := lookupBoth("email", eDel1); err != nil {
			return err
		}
		if err := chk(qt("SELECT id FROM customers WHERE id = 140"))(); err != nil {
			return fmt.Errorf("row 140 still there: %w", err)
		}
		res, err = ep("DELETE FROM customers WHERE email = ?", eDel2)
		if err := affected(res, err, 1); err != nil {
			return err
		}
		if err := chk(qt("SELECT id FROM customers WHERE id = 141"))(); err != nil {
			return fmt.Errorf("row 141 still there: %w", err)
		}
		return lookupBoth("email", eDel2)
	})

	// ---- lookups ----
	add("lookup_setup", func() error {
		for _, f := range []fx{
			{201, "Look One", eLook1, pLook1, "", created, "1.00"},
			{202, "Look Two", eLook2, pLook2, "", created, "2.00"},
			{203, "Same", eDup, "", "", created, "3.00"},
			{204, "Other", eDup, "", "", created, "4.00"},
			{205, "DigA", "", pDigA, "", created, "5.00"},
			{206, "DigB", "", pDigB, "", created, "6.00"},
		} {
			if _, err := f.insertText(); err != nil {
				return err
			}
		}
		return nil
	})
	add("lookup_email_exact", func() error { return lookupBoth("email", eLook1, "201") })
	add("lookup_email_reversed_operands", func() error {
		return chk(qt(fmt.Sprintf("SELECT id FROM customers WHERE '%s' = email", eLook1)))("201")
	})
	add("lookup_email_in_list", func() error {
		if err := chk(qt(fmt.Sprintf("SELECT id FROM customers WHERE email IN ('%s', '%s', '%s')", eLook1, eLook2, eNone)))("201", "202"); err != nil {
			return fmt.Errorf("text: %w", err)
		}
		if err := chk(qp("SELECT id FROM customers WHERE email IN (?, ?)", eLook1, eLook2))("201", "202"); err != nil {
			return fmt.Errorf("binary: %w", err)
		}
		return nil
	})
	add("lookup_email_or", func() error {
		return chk(qt(fmt.Sprintf("SELECT id FROM customers WHERE email = '%s' OR email = '%s'", eLook1, eLook2)))("201", "202")
	})
	add("lookup_email_case_and_whitespace", func() error {
		v := "  " + strings.ToUpper(eLook1) + " "
		if err := chk(lookupText("email", v))("201"); err != nil {
			return fmt.Errorf("text: %w", err)
		}
		if err := chk(lookupPrep("email", v))("201"); err != nil {
			return fmt.Errorf("binary: %w", err)
		}
		return nil
	})
	add("lookup_phone_exact_and_formats", func() error {
		for _, p := range []string{pLook1, pFmt1, pFmt2, "+" + pFmt2, "1-555-906-2201", "1.555.906.2201"} {
			if err := lookupBoth("phone", p, "201"); err != nil {
				return fmt.Errorf("format %q: %w", p, err)
			}
		}
		return nil
	})
	add("lookup_phone_equal_digits_two_rows", func() error {
		return lookupBoth("phone", pDigA, "205", "206")
	})
	add("lookup_phone_missing_digits_not_matched", func() error {
		return lookupBoth("phone", pFmt3)
	})
	add("lookup_nonexistent_value", func() error {
		if err := lookupBoth("email", eNone); err != nil {
			return err
		}
		return lookupBoth("phone", "+1 (555) 000-0000")
	})
	add("lookup_with_non_sensitive_predicate", func() error {
		if err := chk(qt(fmt.Sprintf("SELECT id FROM customers WHERE email = '%s' AND name = 'Same'", eDup)))("203"); err != nil {
			return err
		}
		if err := chk(qt(fmt.Sprintf("SELECT id FROM customers WHERE email = '%s' AND name = 'Nope'", eDup)))(); err != nil {
			return err
		}
		if err := chk(qp("SELECT id FROM customers WHERE email = ? AND balance > ?", eDup, "3.50"))("204"); err != nil {
			return err
		}
		return chk(qp("SELECT id FROM customers WHERE name = ? AND email = ?", "Other", eDup))("204")
	})
	add("lookup_duplicate_email_returns_both", func() error { return lookupBoth("email", eDup, "203", "204") })
	add("lookup_returns_masked_row", func() error {
		f := fx{201, "Look One", eLook1, pLook1, "", created, "1.00"}
		r, err := qt(fmt.Sprintf("SELECT * FROM customers WHERE email = '%s'", eLook1))
		if err := expectFull(r, err, f); err != nil {
			return fmt.Errorf("text: %w", err)
		}
		r, err = qp("SELECT * FROM customers WHERE phone = ?", pFmt2)
		if err := expectFull(r, err, f); err != nil {
			return fmt.Errorf("binary: %w", err)
		}
		return nil
	})

	// ---- masks ----
	add("mask_setup", func() error {
		for _, f := range []fx{
			{301, "Mask One", eMask1, pMask1, "", "2026-03-04 05:06:07", "12.50"},
			{302, "Mask Two", "", pMask2, "hello", "2026-03-05 06:07:08", "0.00"},
			{303, "Mask Three", eMask3, "", "", "2026-03-06 07:08:09", "99999999.99"},
		} {
			if _, err := f.insertText(); err != nil {
				return err
			}
		}
		return nil
	})
	m1 := fx{301, "Mask One", eMask1, pMask1, "", "2026-03-04 05:06:07", "12.50"}
	m2 := fx{302, "Mask Two", "", pMask2, "hello", "2026-03-05 06:07:08", "0.00"}
	m3 := fx{303, "Mask Three", eMask3, "", "", "2026-03-06 07:08:09", "99999999.99"}
	add("mask_select_star", func() error {
		for _, f := range []fx{m1, m2, m3} {
			if err := readBack(f); err != nil {
				return fmt.Errorf("id %d: %w", f.id, err)
			}
		}
		return nil
	})
	add("mask_select_explicit_columns", func() error {
		q := "SELECT id, name, email, phone, created_at, balance, note FROM customers WHERE id = "
		r, err := qt(q + "301")
		if err := expectFull(r, err, m1); err != nil {
			return fmt.Errorf("text: %w", err)
		}
		r, err = qp(q+"?", 301)
		if err := expectFull(r, err, m1); err != nil {
			return fmt.Errorf("binary: %w", err)
		}
		r, err = qt(q + "302")
		if err := expectFull(r, err, m2); err != nil {
			return fmt.Errorf("text null email: %w", err)
		}
		return nil
	})
	add("mask_select_sensitive_only_without_subject", func() error {
		r, err := qt("SELECT email, phone FROM customers WHERE name = 'Mask One'")
		if err != nil {
			return err
		}
		if !eq(r.cols, []string{"email", "phone"}) || len(r.rows) != 1 || !eq(r.rows[0], []string{maskEmail(eMask1), maskPhone(pMask1)}) {
			return fmt.Errorf("got %v %v", r.cols, r.rows)
		}
		r, err = qp("SELECT email FROM customers WHERE name = ?", "Mask One")
		if err != nil {
			return err
		}
		if !eq(r.cols, []string{"email"}) || len(r.rows) != 1 || r.rows[0][0] != maskEmail(eMask1) {
			return fmt.Errorf("binary got %v %v", r.cols, r.rows)
		}
		return nil
	})
	add("mask_alias", func() error {
		for _, bin := range []bool{false, true} {
			var r *result
			var err error
			if bin {
				r, err = qp("SELECT email AS e, phone AS p, id AS i FROM customers WHERE id = ?", 301)
			} else {
				r, err = qt("SELECT email AS e, phone AS p, id AS i FROM customers WHERE id = 301")
			}
			if err != nil {
				return err
			}
			if !eq(r.cols, []string{"e", "p", "i"}) || len(r.rows) != 1 || !eq(r.rows[0], []string{maskEmail(eMask1), maskPhone(pMask1), "301"}) {
				return fmt.Errorf("binary=%v got %v %v", bin, r.cols, r.rows)
			}
		}
		return nil
	})
	add("mask_qualified_with_table_alias", func() error {
		want := []string{"301", maskEmail(eMask1), maskPhone(pMask1)}
		r, err := qt("SELECT c.id, c.email, c.phone FROM customers c WHERE c.id = 301")
		if err != nil || len(r.rows) != 1 || !eq(r.rows[0], want) || !eq(r.cols, []string{"id", "email", "phone"}) {
			return fmt.Errorf("text: %v %v %v", r, err, want)
		}
		r, err = qp("SELECT c.id, c.email, c.phone FROM customers AS c WHERE c.id = ?", 301)
		if err != nil || len(r.rows) != 1 || !eq(r.rows[0], want) {
			return fmt.Errorf("binary: %v %v", r, err)
		}
		r, err = qt("SELECT customers.id, customers.email, customers.phone FROM customers WHERE customers.id = 301")
		if err != nil || len(r.rows) != 1 || !eq(r.rows[0], want) {
			return fmt.Errorf("table-qualified: %v %v", r, err)
		}
		r, err = qt("SELECT c.* FROM customers c WHERE c.id = 301")
		if err := expectFull(r, err, m1); err != nil {
			return fmt.Errorf("c.*: %w", err)
		}
		return nil
	})
	add("mask_multi_row_with_nulls", func() error {
		r, err := qt("SELECT * FROM customers WHERE id IN (301, 302, 303)")
		if err != nil {
			return err
		}
		if !eq(r.cols, declaredCols) || len(r.rows) != 3 {
			return fmt.Errorf("got %v, %d rows", r.cols, len(r.rows))
		}
		sort.Slice(r.rows, func(i, j int) bool { return r.rows[i][0] < r.rows[j][0] })
		for i, f := range []fx{m1, m2, m3} {
			if !eq(r.rows[i], f.expect()) {
				return fmt.Errorf("row %d: %v want %v", i, r.rows[i], f.expect())
			}
		}
		r, err = qp("SELECT * FROM customers WHERE id IN (?, ?, ?)", 301, 302, 303)
		if err != nil || len(r.rows) != 3 {
			return fmt.Errorf("binary: %v %v", r, err)
		}
		sort.Slice(r.rows, func(i, j int) bool { return r.rows[i][0] < r.rows[j][0] })
		for i, f := range []fx{m1, m2, m3} {
			if !eq(r.rows[i], f.expect()) {
				return fmt.Errorf("binary row %d: %v want %v", i, r.rows[i], f.expect())
			}
		}
		return nil
	})
	add("mask_all_rows_have_mask_shape", func() error {
		reEmail := regexp.MustCompile(`^\*\*\*@[a-z0-9.-]+$`)
		rePhone := regexp.MustCompile(`^\*\*\*\*.{1,4}$`)
		for _, bin := range []bool{false, true} {
			var r *result
			var err error
			if bin {
				r, err = qp("SELECT * FROM customers WHERE id > ?", 0)
			} else {
				r, err = qt("SELECT * FROM customers")
			}
			if err != nil {
				return err
			}
			if !eq(r.cols, declaredCols) {
				return fmt.Errorf("columns %v", r.cols)
			}
			if len(r.rows) < 15 {
				return fmt.Errorf("only %d rows", len(r.rows))
			}
			for _, row := range r.rows {
				if row[2] != nullTok && !reEmail.MatchString(row[2]) {
					return fmt.Errorf("id %s email not a mask: %q", row[0], row[2])
				}
				if row[3] != nullTok && !rePhone.MatchString(row[3]) {
					return fmt.Errorf("id %s phone not a mask: %q", row[0], row[3])
				}
			}
		}
		return nil
	})

	// ---- raw backing store ----
	add("raw_column_types", func() error {
		r, err := rq("SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'customers' ORDER BY ORDINAL_POSITION")
		if err != nil {
			return err
		}
		got := map[string][2]string{}
		for _, row := range r.rows {
			got[row[0]] = [2]string{row[1], row[2]}
		}
		for _, c := range []string{"email", "phone"} {
			if got[c][0] != "varbinary" {
				return fmt.Errorf("%s data type %q, want varbinary", c, got[c][0])
			}
			if got[c+"__bidx"][1] != "binary(16)" {
				return fmt.Errorf("%s__bidx column type %q, want binary(16)", c, got[c+"__bidx"][1])
			}
		}
		if got["id"][0] != "bigint" || got["name"][0] != "varchar" || got["note"][0] != "text" {
			return fmt.Errorf("non-sensitive columns changed: %v", got)
		}
		return nil
	})
	add("raw_varbinary_size_4n_plus_45", func() error {
		r, err := rq("SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'customers' AND COLUMN_NAME IN ('email','phone')")
		if err != nil {
			return err
		}
		for _, row := range r.rows {
			want := map[string]string{"email": "varbinary(1065)", "phone": "varbinary(173)"}[row[0]]
			if row[1] != want {
				return fmt.Errorf("%s is %s, want %s", row[0], row[1], want)
			}
		}
		return nil
	})
	add("raw_bidx_indexed", func() error {
		for _, c := range []string{"email__bidx", "phone__bidx"} {
			r, err := rq("SELECT INDEX_NAME FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'customers' AND column_name = ? AND seq_in_index = 1", c)
			if err != nil {
				return err
			}
			if len(r.rows) == 0 {
				return fmt.Errorf("no index with %s as leading column", c)
			}
		}
		return nil
	})
	add("raw_ciphertext_format_and_length", func() error {
		type rowExp struct {
			id           int
			email, phone string
		}
		for _, e := range []rowExp{{101, eAlice, pAlice}, {102, eBob, pBob}, {111, eMulti1, pMulti1}, {201, eLook1, pLook1}, {206, "", pDigB}} {
			r, err := rq("SELECT HEX(LEFT(email,1)), LENGTH(email), LENGTH(email__bidx), HEX(LEFT(phone,1)), LENGTH(phone), LENGTH(phone__bidx) FROM customers WHERE id = ?", e.id)
			if err != nil {
				return err
			}
			if len(r.rows) != 1 {
				return fmt.Errorf("id %d: %d raw rows", e.id, len(r.rows))
			}
			row := r.rows[0]
			if e.email == "" {
				if row[0] != nullTok || row[1] != nullTok || row[2] != nullTok {
					return fmt.Errorf("id %d: NULL email stored as %v", e.id, row[:3])
				}
			} else {
				if row[0] != "01" {
					return fmt.Errorf("id %d: email starts with 0x%s, want 0x01", e.id, row[0])
				}
				if want := fmt.Sprint(29 + len(e.email) + 16); row[1] != want {
					return fmt.Errorf("id %d: email length %s, want %s", e.id, row[1], want)
				}
				if row[2] != "16" {
					return fmt.Errorf("id %d: email__bidx length %s", e.id, row[2])
				}
			}
			if row[3] != "01" {
				return fmt.Errorf("id %d: phone starts with 0x%s, want 0x01", e.id, row[3])
			}
			if want := fmt.Sprint(29 + len(e.phone) + 16); row[4] != want {
				return fmt.Errorf("id %d: phone length %s, want %s", e.id, row[4], want)
			}
			if row[5] != "16" {
				return fmt.Errorf("id %d: phone__bidx length %s", e.id, row[5])
			}
		}
		return nil
	})
	add("raw_null_stays_null", func() error {
		r, err := rq("SELECT email IS NULL, email__bidx IS NULL, phone IS NULL, phone__bidx IS NULL FROM customers WHERE id = 120")
		if err != nil || len(r.rows) != 1 {
			return fmt.Errorf("%v %v", r, err)
		}
		if !eq(r.rows[0], []string{"1", "1", "0", "0"}) {
			return fmt.Errorf("got %v", r.rows[0])
		}
		return nil
	})
	add("raw_same_value_same_bidx_different_ciphertext", func() error {
		r, err := rq("SELECT HEX(email__bidx), HEX(email) FROM customers WHERE id IN (203, 204) ORDER BY id")
		if err != nil || len(r.rows) != 2 {
			return fmt.Errorf("%v %v", r, err)
		}
		if r.rows[0][0] != r.rows[1][0] || len(r.rows[0][0]) != 32 {
			return fmt.Errorf("blind indexes differ or wrong size: %v", r.rows)
		}
		if r.rows[0][1] == r.rows[1][1] {
			return errors.New("identical ciphertext for two rows (nonce reuse)")
		}
		r, err = rq("SELECT COUNT(DISTINCT email__bidx) FROM customers WHERE id IN (101, 102, 111, 201, 202)")
		if err != nil || r.rows[0][0] != "5" {
			return fmt.Errorf("different emails share a blind index: %v %v", r, err)
		}
		return nil
	})
	add("raw_digit_normalized_phones_share_bidx", func() error {
		r, err := rq("SELECT HEX(phone__bidx), HEX(phone) FROM customers WHERE id IN (205, 206) ORDER BY id")
		if err != nil || len(r.rows) != 2 {
			return fmt.Errorf("%v %v", r, err)
		}
		if r.rows[0][0] != r.rows[1][0] {
			return errors.New("blind index differs for digit-equal phones")
		}
		if r.rows[0][1] == r.rows[1][1] {
			return errors.New("identical ciphertext")
		}
		return nil
	})
	add("raw_no_marker_in_stored_values", rawNoMarker)

	// ---- rejections: HSH001 ----
	type rej struct {
		name string
		q    string
		prep bool
	}
	hsh001 := []rej{
		{"order_by_email", "SELECT id FROM customers ORDER BY email", true},
		{"order_by_ordinal", "SELECT id, name, email FROM customers ORDER BY 3", true},
		{"order_by_phone_with_lookup", fmt.Sprintf("SELECT id FROM customers WHERE email = '%s' ORDER BY phone", nextRej()), false},
		{"group_by_email", "SELECT email, COUNT(*) FROM customers GROUP BY email", false},
		{"having_email", fmt.Sprintf("SELECT id, email FROM customers HAVING email = '%s'", nextRej()), false},
		{"email_like", fmt.Sprintf("SELECT id FROM customers WHERE email LIKE '%%%s%%'", nextRej()), true},
		{"email_greater_than", fmt.Sprintf("SELECT id FROM customers WHERE email > '%s'", nextRej()), false},
		{"email_between", fmt.Sprintf("SELECT id FROM customers WHERE email BETWEEN 'a' AND '%s'", nextRej()), false},
		{"function_lower_in_select", "SELECT LOWER(email) FROM customers", true},
		{"function_concat_in_select", "SELECT CONCAT(email, 'x') FROM customers", false},
		{"function_in_where", fmt.Sprintf("SELECT id FROM customers WHERE LOWER(email) = '%s'", nextRej()), false},
		{"compare_to_other_column", "SELECT id FROM customers WHERE email = name", false},
		{"compare_two_sensitive_columns", "SELECT id FROM customers WHERE email = phone", false},
		{"self_join_on_email", "SELECT a.id FROM customers a JOIN customers b ON a.email = b.email", false},
		{"join_selecting_email", "SELECT a.id, a.email FROM customers a JOIN customers b ON a.id = b.id", false},
		{"subquery_selecting_email", "SELECT id, (SELECT email FROM customers c2 WHERE c2.id = 101) FROM customers", false},
		{"subquery_in_where", fmt.Sprintf("SELECT id FROM customers WHERE id IN (SELECT id FROM customers WHERE email = '%s')", nextRej()), true},
		{"derived_table", "SELECT * FROM (SELECT * FROM customers) t", false},
		{"union_selecting_email", fmt.Sprintf("SELECT email FROM customers UNION SELECT '%s'", nextRej()), false},
		{"cte", "WITH t AS (SELECT email FROM customers) SELECT * FROM t", false},
		{"select_bidx_column", "SELECT email__bidx FROM customers", true},
		{"where_bidx_column", fmt.Sprintf("SELECT id FROM customers WHERE email__bidx = '%s'", nextRej()), true},
		{"select_hidden_subject_alias", "SELECT __hush_subj FROM customers", false},
		{"insert_select", fmt.Sprintf("INSERT INTO customers (id, name, email) SELECT 9001, 'x', '%s'", nextRej()), true},
		{"insert_select_from_self", "INSERT INTO customers (name, email) SELECT name, email FROM customers WHERE id = 101", false},
		{"insert_on_duplicate_key_update", fmt.Sprintf("INSERT INTO customers (id, name, email) VALUES (101, 'x', '%s') ON DUPLICATE KEY UPDATE email = '%s'", nextRej(), nextRej()), true},
		{"replace_into", fmt.Sprintf("REPLACE INTO customers (id, email) VALUES (9003, '%s')", nextRej()), true},
		{"insert_without_column_list", fmt.Sprintf("INSERT INTO customers VALUES (9004, 'x', '%s', '%s', NULL, 1.00, NULL)", nextRej(), rjPhone), true},
		{"insert_set_form", fmt.Sprintf("INSERT INTO customers SET id = 9005, email = '%s'", nextRej()), false},
		{"insert_expression_as_sensitive_value", fmt.Sprintf("INSERT INTO customers (id, email) VALUES (9006, CONCAT('%s', 'x'))", nextRej()), false},
		{"update_subject_column", fmt.Sprintf("UPDATE customers SET id = 9007 WHERE email = '%s'", nextRej()), true},
		{"update_email_with_function", fmt.Sprintf("UPDATE customers SET email = CONCAT('%s', 'x') WHERE id = 101", nextRej()), true},
		{"update_email_from_other_column", "UPDATE customers SET email = name WHERE id = 101", false},
		{"update_where_range_on_email", fmt.Sprintf("UPDATE customers SET name = 'x' WHERE email > '%s'", nextRej()), false},
		{"delete_where_like_email", fmt.Sprintf("DELETE FROM customers WHERE email LIKE '%s%%'", nextRej()), false},
		{"create_view", "CREATE VIEW v_hush_m2 AS SELECT * FROM customers", true},
		{"create_table_as_select", "CREATE TABLE t_hush_m2 AS SELECT * FROM customers", false},
		{"alter_modify_email", "ALTER TABLE customers MODIFY email VARCHAR(300)", true},
		{"alter_drop_bidx", "ALTER TABLE customers DROP COLUMN email__bidx", false},
	}
	for _, c := range hsh001 {
		c := c
		add("reject_HSH001_"+c.name, func() error {
			if err := rejectText("HSH001", c.q); err != nil {
				return err
			}
			if c.prep {
				return rejectPrep("HSH001", c.q)
			}
			return nil
		})
	}
	// Prepared statements whose sensitive values arrive as bound parameters.
	for _, c := range []struct {
		name string
		q    string
		args []any
	}{
		{"param_like", "SELECT id FROM customers WHERE email LIKE ?", []any{nextRej()}},
		{"param_greater_than", "SELECT id FROM customers WHERE email > ?", []any{nextRej()}},
		{"param_function_in_where", "SELECT id FROM customers WHERE LOWER(email) = ?", []any{nextRej()}},
		{"param_replace", "REPLACE INTO customers (id, email) VALUES (?, ?)", []any{9010, nextRej()}},
		{"param_on_duplicate", "INSERT INTO customers (id, email) VALUES (?, ?) ON DUPLICATE KEY UPDATE email = ?", []any{101, nextRej(), nextRej()}},
		{"param_update_expression", "UPDATE customers SET email = CONCAT(?, 'x') WHERE id = ?", []any{nextRej(), 101}},
		{"param_bidx_in_where", "SELECT id FROM customers WHERE email__bidx = ?", []any{nextRej()}},
	} {
		c := c
		add("reject_HSH001_prepared_"+c.name, func() error { return rejectPrep("HSH001", c.q, c.args...) })
	}

	// ---- rejections: HSH004 ----
	hsh004 := []struct {
		name string
		q    string
		prep bool
	}{
		{"garbage_text", fmt.Sprintf("SELEC T FROM WHERE %s ;; ((", nextRej()), true},
		{"version_comment", fmt.Sprintf("SELECT id FROM customers WHERE name = 'x' /*!50000 AND email = '%s' */", nextRej()), false},
		{"version_comment_mariadb", "SELECT /*M!100100 email, */ id FROM customers", false},
		{"two_statements", fmt.Sprintf("SELECT 1; SELECT id FROM customers WHERE email = '%s'", nextRej()), false},
		{"sql_level_prepare", fmt.Sprintf("PREPARE s FROM 'SELECT id FROM customers WHERE email = ''%s'''", nextRej()), false},
		{"set_sql_mode_ansi_quotes", "SET sql_mode='ANSI_QUOTES'", false},
		{"set_sql_mode_no_backslash_escapes", "SET sql_mode='NO_BACKSLASH_ESCAPES'", false},
		{"set_names_gbk", "SET NAMES gbk", false},
	}
	for _, c := range hsh004 {
		c := c
		add("reject_HSH004_"+c.name, func() error {
			if err := rejectText("HSH004", c.q); err != nil {
				return err
			}
			if c.prep {
				return rejectPrep("HSH004", c.q)
			}
			return nil
		})
	}

	add("rejections_left_no_trace", func() error {
		r, err := rq("SELECT COUNT(*) FROM customers WHERE id >= 9000 OR name = 'x'")
		if err != nil || r.rows[0][0] != "0" {
			return fmt.Errorf("a rejected statement changed data: %v %v", r, err)
		}
		r, err = rq("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name IN ('v_hush_m2', 't_hush_m2')")
		if err != nil || r.rows[0][0] != "0" {
			return fmt.Errorf("a rejected DDL created an object: %v %v", r, err)
		}
		return nil
	})
	add("raw_no_marker_in_stored_values_after_rejects", rawNoMarker)

	add("session_still_usable_after_rejects", func() error {
		return chk(lookupText("email", eAlice))("101")
	})

	// ---- non-protected table keeps working ----
	add("plain_table_behaves_normally", func() error {
		for _, s := range []string{"DROP TABLE IF EXISTS plain_orders", "DROP TABLE IF EXISTS plain_contacts",
			"CREATE TABLE plain_contacts (id INT PRIMARY KEY, name VARCHAR(50), email VARCHAR(100))",
			"CREATE TABLE plain_orders (oid INT PRIMARY KEY, email VARCHAR(100), total INT)",
			"INSERT INTO plain_contacts (id, name, email) VALUES (1, 'C', 'c@open.test'), (2, 'A', 'a@open.test'), (3, 'B', 'b@open.test')",
			"INSERT INTO plain_orders (oid, email, total) VALUES (10, 'a@open.test', 5), (11, 'a@open.test', 7), (12, 'c@open.test', 1)"} {
			if _, err := et(s); err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		defer func() {
			_, _ = et("DROP TABLE IF EXISTS plain_orders")
			_, _ = et("DROP TABLE IF EXISTS plain_contacts")
		}()

		order := func(r *result, err error) func(...string) error {
			return func(want ...string) error {
				if err != nil {
					return err
				}
				var got []string
				for _, row := range r.rows {
					got = append(got, row[0])
				}
				if !eq(got, want) {
					return fmt.Errorf("got %v, want %v", got, want)
				}
				return nil
			}
		}
		if err := order(qt("SELECT id FROM plain_contacts ORDER BY email"))("2", "3", "1"); err != nil {
			return fmt.Errorf("order by email (text): %w", err)
		}
		if err := order(qp("SELECT id FROM plain_contacts WHERE id > ? ORDER BY email DESC", 0))("1", "3", "2"); err != nil {
			return fmt.Errorf("order by email desc (binary): %w", err)
		}
		if err := order(qt("SELECT id FROM plain_contacts WHERE email LIKE 'a@%'"))("2"); err != nil {
			return fmt.Errorf("like: %w", err)
		}
		if err := order(qt("SELECT id FROM plain_contacts WHERE email > 'a@open.test' ORDER BY id"))("1", "3"); err != nil {
			return fmt.Errorf("range: %w", err)
		}
		if err := order(qt("SELECT c.id FROM plain_contacts c JOIN plain_orders o ON c.email = o.email ORDER BY o.oid"))("2", "2", "1"); err != nil {
			return fmt.Errorf("join: %w", err)
		}
		if err := order(qt("SELECT email FROM plain_orders GROUP BY email ORDER BY email"))("a@open.test", "c@open.test"); err != nil {
			return fmt.Errorf("group by: %w", err)
		}
		if err := order(qt("SELECT CONCAT(LOWER(email), 'x') FROM plain_contacts WHERE id = 1"))("c@open.testx"); err != nil {
			return fmt.Errorf("functions: %w", err)
		}
		if err := order(qt("SELECT email FROM plain_contacts WHERE id = 3"))("b@open.test"); err != nil {
			return fmt.Errorf("value must not be masked: %w", err)
		}
		if _, err := ep("UPDATE plain_contacts SET email = CONCAT(email, '.x') WHERE email = ?", "b@open.test"); err != nil {
			return fmt.Errorf("update with expression: %w", err)
		}
		return order(qt("SELECT email FROM plain_contacts WHERE id = 3"))("b@open.test.x")
	})
}

func rawNoMarker() error {
	rows, err := raw.Query("SELECT * FROM customers")
	if err != nil {
		return err
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	n := 0
	for rows.Next() {
		vals := make([]sql.RawBytes, len(cols))
		dest := make([]any, len(cols))
		for i := range vals {
			dest[i] = &vals[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		n++
		for i, v := range vals {
			lv := strings.ToLower(string(v))
			for _, f := range forms {
				if strings.Contains(lv, strings.ToLower(f)) {
					return fmt.Errorf("column %s of a stored row contains marker plaintext %q", cols[i], f)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n < 15 {
		return fmt.Errorf("only %d raw rows inspected", n)
	}
	return nil
}
