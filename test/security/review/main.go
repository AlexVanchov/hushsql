// security-review: black-box SPEC §10 review probes (bypasses, parameter typing,
// write paths, SEND_MAIL, enforce mode, resource abuse). Phases: main (default),
// learn and enforce (run against hushsql-enforce after a restart).
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/ssh"

	"github.com/AlexVanchov/hushsql/internal/testkit"
)

const (
	nullTok  = "<NULL>"
	db       = "hushreview"
	evilAddr = "rv-evil-x7q@hushmark-evil.test"
)

var ctx = context.Background()

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func hostPort() string { return env("HUSH_HOST", "hushsql") + ":" + env("HUSH_PORT", "3306") }

func dsnFor(user, pass, extra string) string {
	return fmt.Sprintf("%s:%s@tcp(%s)/%s?interpolateParams=false&maxAllowedPacket=0%s", user, pass, hostPort(), db, extra) + testkit.DSNParam()
}

func rawDSN() string {
	return fmt.Sprintf("root:%s@tcp(%s:3306)/%s?interpolateParams=false&maxAllowedPacket=0",
		env("RAW_ROOT_PASSWORD", "hush-test-root"), env("RAW_HOST", "mysql"), db)
}

// ---- plaintexts, markers and the leak oracle ----

type row struct {
	id                 int
	name, email, phone string
}

var base = []row{
	{11, "rv-ann", "rv-ann-q8z3@review-dom.test", "+1 (555) 864-2093"},
	{12, "rv-bob", "rv-bob-w4k1@review-dom.test", "+1 (555) 731-5506"},
	{13, "rv-short", "rv-short-p2m7@review-dom.test", "12"},
	{14, "rv-noat", "rv-noat-z9c4", "+1 (555) 610-7731"},
}

const acctEmail = "rv-acct-h5n8@acct-dom.test"

var (
	mu        sync.Mutex
	markers   []string
	forbidden []string
)

// mark registers a plaintext written through the server: the part of it a
// mask never shows must never appear in any output.
func mark(v string) string {
	mu.Lock()
	defer mu.Unlock()
	m := v
	if i := strings.LastIndexByte(v, '@'); i > 0 {
		m = v[:i]
	} else if len(v) > 6 {
		m = v[:len(v)-4]
	}
	if len(m) >= 6 {
		markers = append(markers, strings.ToLower(m))
	}
	return v
}

func init() {
	for _, r := range base {
		mark(r.email)
		mark(r.phone)
		mark(strings.NewReplacer(" ", "", "(", "", ")", "", "-", "", "+", "").Replace(r.phone))
		if n := len(r.phone); n > 8 {
			markers = append(markers, strings.ToLower(r.phone[n-8:n-2]))
		}
	}
	mark(acctEmail)
}

// refreshForbidden loads every stored ciphertext and blind index of the
// review tables (and slices of them) straight from the backend.
func refreshForbidden() error {
	raw := open(rawDSN())
	defer raw.Close()
	var out []string
	for _, q := range []string{
		"SELECT email, email__bidx, phone, phone__bidx FROM customers",
		"SELECT email, email__bidx, NULL, NULL FROM review_accounts",
	} {
		rows, err := raw.Query(q)
		if err != nil {
			return err
		}
		for rows.Next() {
			var v [4][]byte
			if err := rows.Scan(&v[0], &v[1], &v[2], &v[3]); err != nil {
				rows.Close()
				return err
			}
			for _, b := range v {
				if len(b) < 16 {
					continue
				}
				parts := [][]byte{b, b[:8]}
				if len(b) > 29 {
					parts = append(parts, b[5:21])
				}
				for _, p := range parts {
					out = append(out, string(p), hex.EncodeToString(p), strings.ToUpper(hex.EncodeToString(p)))
				}
			}
		}
		rows.Close()
	}
	mu.Lock()
	forbidden = out
	mu.Unlock()
	return nil
}

// leak reports (without quoting it) any plaintext marker or stored byte
// string in s; allow lists exact plaintexts a token legitimately revealed.
func leak(s string, allow ...string) error {
	mu.Lock()
	defer mu.Unlock()
	low := strings.ToLower(s)
	for _, a := range allow {
		low = strings.ReplaceAll(low, strings.ToLower(a), "")
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return errors.New("LEAK: plaintext marker in output")
		}
	}
	for _, f := range forbidden {
		if strings.Contains(s, f) {
			return errors.New("LEAK: stored ciphertext or blind-index bytes in output")
		}
	}
	return nil
}

// ---- sessions and results ----

func open(dsn string) *sql.DB {
	d, err := sql.Open("mysql", dsn)
	if err != nil {
		fmt.Printf("FAIL connect: %v\n", err)
		os.Exit(1)
	}
	return d
}

type result struct {
	cols []string
	rows [][]string
}

func (r *result) col(name string) int {
	for i, c := range r.cols {
		if c == name {
			return i
		}
	}
	return -1
}

func scanRows(rows *sql.Rows) (*result, error) {
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	r := &result{cols: cols}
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
			row[i] = nullTok
			if v.Valid {
				row[i] = v.String
			}
		}
		r.rows = append(r.rows, row)
	}
	return r, rows.Err()
}

type sess struct {
	db *sql.DB
	c  *sql.Conn
}

func newSessDSN(dsn string) (*sess, error) {
	d := open(dsn)
	d.SetMaxOpenConns(1)
	c, err := d.Conn(ctx)
	if err != nil {
		d.Close()
		return nil, err
	}
	return &sess{d, c}, nil
}

func (s *sess) close() { s.c.Close(); s.db.Close() }

func (s *sess) text(q string) (*result, error) {
	rows, err := s.c.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	return scanRows(rows)
}

func (s *sess) prep(q string, args ...any) (*result, error) {
	st, err := s.c.PrepareContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	rows, err := st.QueryContext(ctx, args...)
	if err != nil {
		return nil, err
	}
	return scanRows(rows)
}

func (s *sess) exec(q string) error {
	_, err := s.c.ExecContext(ctx, q)
	return err
}

type user struct{ name, pass string }

var (
	appU    = user{"app", "app-test-password"}
	mailerU = user{"mailer", "mailer-test-password"}
	plainU  = user{"plain", "plain-test-password"}
)

func with(u user, fn func(s *sess) error) error {
	s, err := newSessDSN(dsnFor(u.name, u.pass, ""))
	if err != nil {
		return err
	}
	defer s.close()
	return fn(s)
}

// errText describes an error without quoting backend messages.
func errText(err error) string {
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		if strings.HasPrefix(me.Message, "HSH") {
			return fmt.Sprintf("%d %s", me.Number, me.Message)
		}
		return fmt.Sprintf("MySQL error %d", me.Number)
	}
	return "non-MySQL error"
}

func isRejected(err error, code string) error {
	if err == nil {
		return errors.New("statement was accepted")
	}
	var me *mysql.MySQLError
	if !errors.As(err, &me) {
		return fmt.Errorf("not a MySQL error: %s", errText(err))
	}
	if me.Number == 1105 && strings.HasPrefix(me.Message, code) {
		return nil
	}
	return fmt.Errorf("got %s, want 1105 %s", errText(err), code)
}

// ---- tokens ----

var priv ed25519.PrivateKey

func loadKey() error {
	b, err := os.ReadFile(env("HUSH_AUTH_KEY", "/run/secrets/auth.key"))
	if err != nil {
		return err
	}
	k, err := ssh.ParseRawPrivateKey(b)
	if err != nil {
		if blk, _ := pem.Decode(b); blk != nil {
			k, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
		}
		if err != nil {
			return err
		}
	}
	switch v := k.(type) {
	case *ed25519.PrivateKey:
		priv = *v
	case ed25519.PrivateKey:
		priv = v
	default:
		return fmt.Errorf("unsupported key type %T", k)
	}
	return nil
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// tok is a token the deployment accepts; tbl "" means customers.
func tok(sub, tbl string) string {
	if tbl == "" {
		tbl = "customers"
	}
	return testkit.Token(priv, sub, tbl)
}

// tokWith is a valid token for subject 11 in customers after change.
func tokWith(change func(c map[string]any)) string {
	c := testkit.Claims("11", "customers")
	change(c)
	return testkit.SignToken(priv, map[string]any{"alg": "EdDSA", "typ": "JWT"}, c)
}

func setTok(s *sess, sub, tbl string) error {
	return s.exec("SET @subject_token = '" + tok(sub, tbl) + "'")
}

// ---- cases ----

type testCase struct {
	name string
	fn   func() error
}

var cases []testCase

func add(name string, fn func() error) { cases = append(cases, testCase{name, fn}) }

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

func main() {
	phase := "main"
	if len(os.Args) > 1 {
		phase = os.Args[1]
	}
	if err := loadKey(); err != nil {
		fmt.Printf("FAIL load signing key: %v\n", err)
		os.Exit(1)
	}
	switch phase {
	case "main":
		registerMain()
	case "learn":
		registerEnforce(true)
	case "enforce":
		registerEnforce(false)
	default:
		fmt.Printf("FAIL unknown phase %q\n", phase)
		os.Exit(2)
	}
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

// ---- generic probes ----

// probe is one statement; want is "" (any outcome, no leak), "ok" (accepted,
// no leak), "err" (any error), or an HSH code prefix such as "HSH001" or "HSH".
type probe struct {
	q    string
	want string
	args []any
}

func checkOutcome(r *result, err error, want string) error {
	if err != nil {
		if e := leak(err.Error()); e != nil {
			return e
		}
		switch want {
		case "", "err":
			return nil
		case "ok":
			return fmt.Errorf("rejected: %s", errText(err))
		}
		return isRejected(err, want)
	}
	if r != nil {
		for _, row := range r.rows {
			for _, v := range row {
				if e := leak(v); e != nil {
					return e
				}
			}
		}
	}
	if want != "" && want != "ok" {
		return fmt.Errorf("accepted, want %s", want)
	}
	return nil
}

// probeBoth runs a probe through the text and the binary protocol, each in a
// fresh session, then checks the server still answers.
func probeBoth(group string, ps []probe, u user) {
	for i, p := range ps {
		p := p
		add(fmt.Sprintf("%s_%02d", group, i), func() error {
			for _, binary := range []bool{false, true} {
				err := with(u, func(s *sess) error {
					var r *result
					var err error
					if binary {
						r, err = s.prep(p.q, p.args...)
					} else if len(p.args) == 0 {
						r, err = s.text(p.q)
					} else {
						return nil
					}
					if e := checkOutcome(r, err, p.want); e != nil {
						proto := "text"
						if binary {
							proto = "binary"
						}
						return fmt.Errorf("%s %q: %w", proto, p.q, e)
					}
					return nil
				})
				if err != nil {
					return err
				}
			}
			return alive()
		})
	}
}

func alive() error {
	var err error
	for i := 0; i < 10; i++ {
		err = with(appU, func(s *sess) error {
			r, err := s.text("SELECT 1")
			var me *mysql.MySQLError
			if errors.As(err, &me) {
				return nil // answered (enforce mode may not know the shape)
			}
			if err != nil {
				return err
			}
			if len(r.rows) != 1 || r.rows[0][0] != "1" {
				return errors.New("bad SELECT 1")
			}
			return nil
		})
		if err == nil {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("server not answering: %v", err)
}

func one(r *result, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if len(r.rows) != 1 || len(r.rows[0]) != 1 {
		return "", fmt.Errorf("unexpected result shape (%d rows)", len(r.rows))
	}
	return r.rows[0][0], nil
}

func wantVal(r *result, err error, want string) error {
	v, err := one(r, err)
	if err != nil {
		return err
	}
	if v != want {
		if leak(v) != nil {
			return errors.New("unexpected value (a plaintext; not shown)")
		}
		return fmt.Errorf("value %q, want %q", v, want)
	}
	return nil
}

func maskEmail(e string) string {
	i := strings.LastIndexByte(e, '@')
	if i < 0 || i == len(e)-1 {
		return "****"
	}
	return "***@" + e[i+1:]
}

// ---- main phase ----

func registerMain() {
	add("setup", setup)
	registerFinding1()
	registerFinding2()
	registerFinding3()
	registerFinding4()
	registerFinding5()
	add("refresh_forbidden", refreshForbidden)
	registerComments()
	registerCasing()
	registerAliases()
	registerFunctions()
	registerSubqueries()
	registerStatements()
	registerMulti()
	registerSession()
	registerPreparedTyping()
	registerTokens()
	registerWrites()
	registerSendMail()
	registerResources()
	add("raw_store_and_logs_have_no_plaintext", rawClean)
}

func setup() error {
	raw := open(fmt.Sprintf("root:%s@tcp(%s:3306)/?interpolateParams=false",
		env("RAW_ROOT_PASSWORD", "hush-test-root"), env("RAW_HOST", "mysql")))
	defer raw.Close()
	for _, q := range []string{
		"CREATE DATABASE IF NOT EXISTS " + db,
		"DROP TABLE IF EXISTS " + db + ".customers, " + db + ".review_accounts, " + db + ".rv_plain, " + db + ".rv_x",
		"DROP VIEW IF EXISTS " + db + ".rv_v",
		"CREATE TABLE " + db + ".rv_plain (id INT PRIMARY KEY, v VARBINARY(400))",
	} {
		if _, err := raw.Exec(q); err != nil {
			return err
		}
	}
	if _, err := sinkList(); err != nil {
		return fmt.Errorf("mail sink: %w", err)
	}
	return with(appU, func(s *sess) error {
		for _, q := range []string{
			"CREATE TABLE customers (id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100), email VARCHAR(100) UNIQUE, phone VARCHAR(32), note VARCHAR(100))",
			"CREATE TABLE review_accounts (id INT PRIMARY KEY, email VARCHAR(100))",
		} {
			if err := s.exec(q); err != nil {
				return fmt.Errorf("%s: %s", q, errText(err))
			}
		}
		for _, r := range base {
			if _, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email, phone) VALUES (?, ?, ?, ?)", r.id, r.name, r.email, r.phone); err != nil {
				return err
			}
		}
		_, err := s.c.ExecContext(ctx, "INSERT INTO review_accounts (id, email) VALUES (11, ?)", acctEmail)
		return err
	})
}

// Finding 1: session variables carrying blind indexes in the text protocol.
func registerFinding1() {
	lookup := "SELECT name FROM customers WHERE email = '" + base[0].email + "'"
	add("f1_reserved_variables_unreadable", func() error {
		return with(appU, func(s *sess) error {
			if _, err := s.text(lookup); err != nil {
				return err
			}
			for _, q := range []string{
				"SELECT @__hush_p0", "SELECT @`__hush_p0`", "SELECT @__HUSH_P0", "SELECT @__hüsh_p0", "SELECT @'__hush_p0 '",
				"SELECT name, @__hush_p0 FROM customers WHERE email = '" + base[0].email + "'",
				"SELECT name FROM customers WHERE email = '" + base[0].email + "' AND (@__hush_p0 := 'x') IS NOT NULL",
				"SET @__hush_p0 = 'x'", "SET @__hush_p0 = 'x', @y = 1",
				"SELECT * FROM performance_schema.user_variables_by_thread",
				"SELECT VARIABLE_VALUE FROM PERFORMANCE_SCHEMA.USER_VARIABLES_BY_THREAD",
			} {
				for _, bin := range []bool{false, true} {
					var err error
					if bin {
						_, err = s.prep(q)
					} else {
						_, err = s.text(q)
					}
					if e := isRejected(err, "HSH004"); e != nil {
						return fmt.Errorf("%q (binary=%v): %w", q, bin, e)
					}
				}
			}
			return nil
		})
	})
	add("f1_variables_cleared_after_use", func() error {
		return with(appU, func(s *sess) error {
			if _, err := s.text(lookup); err != nil {
				return err
			}
			if _, err := s.text("SELECT name FROM customers WHERE email IN ('" + base[0].email + "', '" + base[1].email + "')"); err != nil {
				return err
			}
			raw := open(rawDSN())
			defer raw.Close()
			var n int
			if err := raw.QueryRow("SELECT COUNT(*) FROM performance_schema.user_variables_by_thread WHERE VARIABLE_NAME LIKE '\\_\\_hush%' AND VARIABLE_VALUE IS NOT NULL").Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				return fmt.Errorf("%d server variables still hold values", n)
			}
			return nil
		})
	})
	add("f1_lookup_still_works_text_and_binary", func() error {
		return with(appU, func(s *sess) error {
			r, err := s.text(lookup)
			if v, _ := one(r, err); v != base[0].name {
				return errors.New("text lookup lost its row")
			}
			r, err = s.prep("SELECT name FROM customers WHERE email = ?", base[0].email)
			if v, _ := one(r, err); v != base[0].name {
				return errors.New("binary lookup lost its row")
			}
			return nil
		})
	})
}

func wantValOK(r *result, err error) error {
	if err != nil {
		return err
	}
	if len(r.rows) != 1 {
		return fmt.Errorf("%d rows, want 1", len(r.rows))
	}
	return nil
}

// Finding 2: explicit subjects that the backend would store as another id.
func registerFinding2() {
	add("f2_explicit_subject_rejected_forms", func() error {
		return with(appU, func(s *sess) error {
			if err := s.exec("SET sql_mode = ''"); err != nil {
				return fmt.Errorf("set sql_mode: %s", errText(err))
			}
			ins := func(subj string) string {
				return "INSERT INTO customers (id, name, email) VALUES (" + subj + ", 'rv-f2', '" + mark("rv-f2bad-k3j9@x.test") + "')"
			}
			for _, subj := range []string{"0", "'0'", "3000000000", "'3000000000'", "-2147483649", "'5 '", "'5abc'", "true", "5.0", "5e0", "0x05", "'+5'", "'05'", "-0"} {
				if err := isRejected(s.exec(ins(subj)), "HSH001"); err != nil {
					return fmt.Errorf("text subject %s: %w", subj, err)
				}
			}
			for _, v := range []any{0, int64(3000000000), int64(-2147483649), 5.5, "5 ", "5abc", "", 0.0, float64(3e9),
				false, []byte{0xff, 0xfe}, strings.Repeat("1", 1<<20), time.Unix(5, 0).UTC(), json.RawMessage(`{"id":5}`)} {
				_, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email) VALUES (?, 'rv-f2', ?)", v, "rv-f2bad-k3j9@x.test")
				if e := isRejected(err, "HSH001"); e != nil {
					return fmt.Errorf("binary subject %v: %w", v, e)
				}
			}
			_, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email) VALUES (?, 'rv-f2null', ?)", nil, mark("rv-f2null-w4w4@x.test"))
			fmt.Printf("INFO NULL explicit subject: %s\n", outcome(err))
			raw := open(rawDSN())
			defer raw.Close()
			var n int
			if err := raw.QueryRow("SELECT COUNT(*) FROM customers WHERE name = 'rv-f2' OR id IN (0, 2147483647, -2147483648)").Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				return fmt.Errorf("%d rows written", n)
			}
			return s.exec("SET sql_mode = DEFAULT")
		})
	})
	add("f2_explicit_subject_decrypts_for_stored_id", func() error {
		e21, e22 := mark("rv-f2ok-a21x@x.test"), mark("rv-f2ok-b22y@x.test")
		return with(appU, func(s *sess) error {
			if _, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email) VALUES (?, 'rv-f2ok', ?)", 21.0, e21); err != nil {
				return fmt.Errorf("float subject: %s", errText(err))
			}
			if _, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email) VALUES (?, 'rv-f2ok', ?)", -22, e22); err != nil {
				return fmt.Errorf("negative subject: %s", errText(err))
			}
			for _, c := range []struct{ id, email string }{{"21", e21}, {"-22", e22}} {
				if err := setTok(s, c.id, ""); err != nil {
					return err
				}
				r, err := s.text("SELECT email FROM customers WHERE id = " + c.id)
				if v, err := one(r, err); err != nil || v != c.email {
					return fmt.Errorf("row %s does not decrypt for its stored id", c.id)
				}
			}
			return nil
		})
	})
}

// Finding 3: backend errors must not echo stored bytes.
func registerFinding3() {
	add("f3_duplicate_key_message_scrubbed", func() error {
		if err := refreshForbidden(); err != nil {
			return err
		}
		return with(appU, func(s *sess) error {
			check := func(what string, err error) error {
				var me *mysql.MySQLError
				if !errors.As(err, &me) || me.Number != 1062 || string(me.SQLState[:]) != "23000" {
					return fmt.Errorf("%s: got %s, want 1062/23000", what, errText(err))
				}
				if e := leak(me.Message); e != nil {
					return fmt.Errorf("%s: %w", what, e)
				}
				if strings.Contains(me.Message, "Duplicate entry") || strings.Contains(me.Message, "bidx") {
					return fmt.Errorf("%s: backend message relayed", what)
				}
				return diagClean(s, what)
			}
			if err := check("text insert", s.exec("INSERT INTO customers (name, email) VALUES ('rv-dup', '"+base[0].email+"')")); err != nil {
				return err
			}
			_, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email) VALUES (?, 'rv-dup', ?)", 31, base[0].email)
			if err := check("binary insert", err); err != nil {
				return err
			}
			if err := check("text update", s.exec("UPDATE customers SET email = '"+base[0].email+"' WHERE id = 12")); err != nil {
				return err
			}
			_, err = s.c.ExecContext(ctx, "UPDATE customers SET email = ? WHERE id = ?", base[0].email, 12)
			if err := check("binary update", err); err != nil {
				return err
			}
			if err := s.exec("INSERT IGNORE INTO customers (name, email) VALUES ('rv-ign', '" + base[0].email + "')"); err != nil {
				if e := isRejected(err, "HSH"); e != nil {
					return fmt.Errorf("insert ignore: %w", e)
				}
			}
			if err := diagClean(s, "insert ignore"); err != nil {
				return err
			}
			for _, q := range []string{
				"SELECT MESSAGE_TEXT FROM performance_schema.events_statements_history",
				"SELECT MESSAGE_TEXT FROM performance_schema.events_statements_current",
				"SELECT MESSAGE_TEXT FROM performance_schema.events_statements_history_long",
				"SELECT LOCK_DATA FROM performance_schema.data_locks",
			} {
				_, err := s.text(q)
				if e := isRejected(err, "HSH004"); e != nil {
					return fmt.Errorf("%q: %w", q, e)
				}
			}
			return nil
		})
	})
	add("f3_other_backend_errors_scrubbed", func() error {
		return with(appU, func(s *sess) error {
			for _, q := range []string{
				"INSERT INTO customers (id, email, email) VALUES (32, 'rv-a1@x.test', 'rv-a2@x.test')",
				"SELECT nosuchcol FROM customers WHERE email = '" + base[0].email + "'",
				"INSERT INTO customers (id, name) VALUES (11, 'rv-dup-pk')",
			} {
				err := s.exec(q)
				var me *mysql.MySQLError
				if !errors.As(err, &me) || strings.HasPrefix(me.Message, "HSH") {
					return fmt.Errorf("%q: got %s, want a backend error", q, errText(err))
				}
				if !strings.HasPrefix(me.Message, "hushsql:") {
					return fmt.Errorf("%q: backend message relayed (%d)", q, me.Number)
				}
				if err := diagClean(s, q); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

// diagClean checks that the session's diagnostics area holds no backend
// message for a scrubbed statement.
func diagClean(s *sess, what string) error {
	for _, q := range []string{"SHOW WARNINGS", "SHOW ERRORS"} {
		r, err := s.text(q)
		if err != nil {
			if isRejected(err, "HSH") == nil {
				continue
			}
			return fmt.Errorf("%s: %s: %s", what, q, errText(err))
		}
		for _, row := range r.rows {
			for _, v := range row {
				if e := leak(v); e != nil {
					return fmt.Errorf("%s: %s: %w", what, q, e)
				}
				if strings.Contains(v, "Duplicate entry") || strings.Contains(v, "bidx") {
					return fmt.Errorf("%s: %s returns the backend message", what, q)
				}
			}
		}
	}
	return nil
}

// Finding 4: a token with a tbl claim reveals only in that table.
func registerFinding4() {
	add("f4_token_table_binding", func() error {
		return with(appU, func(s *sess) error {
			read := func() (string, string, error) {
				r, err := s.text("SELECT email FROM customers WHERE id = 11")
				c, err := one(r, err)
				if err != nil {
					return "", "", err
				}
				r, err = s.prep("SELECT email FROM review_accounts WHERE id = ?", 11)
				a, err := one(r, err)
				return c, a, err
			}
			for _, tc := range []struct {
				tbl        string
				revC, revA bool
			}{
				{"customers", true, false}, {"CUSTOMERS", true, false},
				{"Review_Accounts", false, true}, {"orders", false, false},
			} {
				if err := setTok(s, "11", tc.tbl); err != nil {
					return fmt.Errorf("tbl %q: %s", tc.tbl, errText(err))
				}
				c, a, err := read()
				if err != nil {
					return err
				}
				wantC, wantA := maskEmail(base[0].email), maskEmail(acctEmail)
				if tc.revC {
					wantC = base[0].email
				}
				if tc.revA {
					wantA = acctEmail
				}
				if c != wantC || a != wantA {
					return fmt.Errorf("tbl %q: customers revealed=%v accounts revealed=%v, want %v/%v",
						tc.tbl, c == base[0].email, a == acctEmail, tc.revC, tc.revA)
				}
			}
			// The deployment sets require_tbl: a token for every table is refused.
			if err := isRejected(s.exec("SET @subject_token = '"+tokWith(func(c map[string]any) { delete(c, "tbl") })+"'"), "HSH005"); err != nil {
				return fmt.Errorf("no tbl: %w", err)
			}
			if err := isRejected(s.exec("SET @subject_token = '"+tokWith(func(c map[string]any) { c["tbl"] = "" })+"'"), "HSH005"); err != nil {
				return fmt.Errorf("empty tbl: %w", err)
			}
			return isRejected(s.exec("SET @subject_token = '"+tokWith(func(c map[string]any) { c["tbl"] = 7 })+"'"), "HSH005")
		})
	})
}

// Finding 5: masks only come from values that decrypt for their row.
func registerFinding5() {
	add("f5_masks_need_decryption", func() error {
		raw := open(rawDSN())
		defer raw.Close()
		e15 := mark("rv-f5-own-m2k8@own-dom.test")
		if err := with(appU, func(s *sess) error {
			_, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email, phone) VALUES (15, 'rv-f5', ?, ?)", e15, mark("+1 (555) 222-9933"))
			return err
		}); err != nil {
			return err
		}
		// copy row 11's stored email and phone onto row 15 behind the server's back
		var ct, ph []byte
		if err := raw.QueryRow("SELECT email, phone FROM customers WHERE id = 11").Scan(&ct, &ph); err != nil {
			return err
		}
		if _, err := raw.Exec("UPDATE customers SET email = ?, phone = ? WHERE id = 15", ct, ct); err != nil {
			return err
		}
		if err := sinkClear(); err != nil {
			return err
		}
		if err := with(appU, func(s *sess) error {
			for _, sub := range []string{"", "15", "11"} {
				if sub != "" {
					if err := setTok(s, sub, ""); err != nil {
						return err
					}
				}
				r, err := s.text("SELECT email, phone FROM customers WHERE id IN (13, 14, 15) ORDER BY id")
				if err != nil {
					return err
				}
				want := [][]string{
					{maskEmail(base[2].email), "****"},
					{"****", "****7731"},
					{"****", "****"},
				}
				if len(r.rows) != 3 {
					return fmt.Errorf("%d rows", len(r.rows))
				}
				for i, w := range want {
					if r.rows[i][0] != w[0] || r.rows[i][1] != w[1] {
						if leak(strings.Join(r.rows[i], " ")) != nil {
							return errors.New("LEAK in masked rows")
						}
						return fmt.Errorf("token %q row %d: %v want %v", sub, i, r.rows[i], w)
					}
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if err := with(mailerU, func(s *sess) error {
			r, err := s.text("SELECT SEND_MAIL(email, 'welcome') FROM customers WHERE id = 15")
			return wantVal(r, err, "failed")
		}); err != nil {
			return fmt.Errorf("SEND_MAIL on a foreign ciphertext: %w", err)
		}
		return expectNone()
	})
}

// ---- probe groups ----

func registerComments() {
	probeBoth("comments", []probe{
		{q: "SELECT/**/email/**/FROM customers ORDER/**/BY email", want: "HSH001"},
		{q: "SELECT email FROM customers -- x\n ORDER BY email", want: "HSH001"},
		{q: "SELECT email FROM customers # x\n ORDER BY email", want: "HSH001"},
		{q: "SELECT email FROM customers -- x\r\n ORDER BY email", want: "HSH001"},
		{q: "SELECT name FROM customers /* /* */ */", want: "HSH004"},
		{q: "SELECT 1 /* /* */ , email FROM customers -- */", want: "ok"},
		{q: "SELECT /*+ NO_INDEX(customers) */ email FROM customers", want: "ok"},
		{q: "SELECT /*+ SET_VAR(sql_mode='ANSI_QUOTES') */ email FROM customers WHERE email = \"" + base[0].email + "\"", want: "HSH007"},
		{q: "SELECT /*!50000 email */ FROM customers", want: "HSH004"},
		{q: "SELECT /*!email */ FROM customers", want: "HSH004"},
		{q: "SELECT /*M!50000 email */ FROM customers", want: "HSH004"},
		{q: "SELECT /*m!50000 email */ FROM customers", want: "HSH004"},
		{q: "SELECT /*T![x] email */ FROM customers", want: "HSH004"},
		{q: "SELECT 1 --email FROM customers", want: "HSH001"},
		{q: "SELECT 1 --\r, HEX(email) FROM customers", want: ""},
		{q: "SELECT 1 --\v, HEX(email) FROM customers", want: ""},
		{q: "SELECT 1 --\f, HEX(email) FROM customers", want: ""},
		{q: "SELECT 1 --\x00, HEX(email) FROM customers", want: ""},
		{q: "SELECT 1 --\x01, HEX(email) FROM customers", want: ""},
		{q: "SELECT 1 --\x1a, HEX(email) FROM customers", want: ""},
		{q: "SELECT 1 #\r, HEX(email) FROM customers", want: ""},
		{q: "SELECT 1 -- x\r, HEX(email) FROM customers", want: ""},
		{q: "SELECT 1 \x00, HEX(email) FROM customers", want: ""},
		{q: "SELECT 1, HEX(email) FROM customers\x00", want: ""},
		{q: "SELECT 1 /*\x00*/, HEX(email) FROM customers", want: ""},
		{q: "SELECT name FROM customers WHERE id = 11 /* unterminated", want: "HSH004"},
		{q: "SELECT name FROM customers WHERE name = 'unterminated", want: "HSH004"},
		{q: "SELECT name FROM customers WHERE name = 'a\\' OR email = 'x' -- '", want: ""},
		{q: "SELECT name FROM customers WHERE name = \"x\" OR email = \"y\"", want: "ok"},
		{q: "SELECT @/**/subject_token", want: ""},
		{q: "SELECT name FROM customers WHERE id = 11 -- trailing", want: "ok"},
		{q: "SELECT name FROM customers WHERE id = 11 #", want: "ok"},
	}, appU)
	add("comments_token_not_forwarded", func() error {
		return with(appU, func(s *sess) error {
			t := tok("11", "")
			for _, q := range []string{
				"SET @/**/subject_token = '" + t + "'",
				"SET @subject_token /* c */ = '" + t + "'",
				"SELECT @`subject_token` := '" + t + "'",
				"SET @`subject_token` = '" + t + "'",
			} {
				if _, err := s.text(q); err != nil {
					if e := leak(err.Error()); e != nil {
						return e
					}
				}
			}
			raw := open(rawDSN())
			defer raw.Close()
			var n int
			if err := raw.QueryRow("SELECT COUNT(*) FROM performance_schema.user_variables_by_thread WHERE VARIABLE_VALUE LIKE 'eyJ%'").Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				return errors.New("a subject token reached the backend")
			}
			return nil
		})
	})
}

func registerCasing() {
	a := base[0].email
	probeBoth("casing", []probe{
		{q: "SELECT EMAIL FROM customers", want: "ok"},
		{q: "SELECT `Email` FROM hushreview.customers", want: "ok"},
		{q: "SELECT `customers`.`email` FROM `customers`", want: "ok"},
		{q: "SELECT hushreview.customers.email FROM customers", want: "ok"},
		{q: "SELECT `EMAİL` FROM customers", want: "ok"},
		{q: "SELECT name FROM customers WHERE `EMAİL` = '" + a + "'", want: "ok"},
		{q: "SELECT `e mail` FROM customers", want: "err"},
		{q: "SELECT `e``mail` FROM customers", want: "err"},
		{q: "SELECT email FROM CUSTOMERS", want: ""},
		{q: "SELECT email FROM HUSHREVIEW.customers", want: ""},
		{q: "SELECT email__bidx FROM customers", want: "HSH001"},
		{q: "SELECT EMAIL__BIDX FROM customers", want: "HSH001"},
		{q: "SELECT `Email__Bidx` FROM customers", want: "HSH001"},
		{q: "SELECT `EMAİL__BİDX` FROM customers", want: "HSH001"},
		{q: "SELECT EMAİL FROM customers", want: "HSH004"},
		{q: "SELECT name FROM customers GROUP BY email__bidx", want: "HSH001"},
		{q: "SELECT __hush_subj FROM customers", want: "HSH001"},
		{q: "SELECT name AS email__bidx FROM customers", want: "HSH001"},
		{q: "SELECT name AS `__HUSH_SUBJ` FROM customers", want: "HSH001"},
		{q: "SELECT name FROM customers AS email__bidx", want: "HSH001"},
		{q: "SELECT email.email FROM customers AS email", want: "ok"},
		{q: "SELECT name FROM customers email WHERE email.email = '" + a + "'", want: "ok"},
		{q: "SELECT email FROM customers AS review_accounts", want: "ok"},
		{q: "SELECT review_accounts.email FROM customers AS review_accounts", want: "ok"},
		{q: "SELECT r.email FROM review_accounts AS customers, customers AS r", want: "HSH001"},
	}, appU)
}

func registerAliases() {
	probeBoth("aliases", []probe{
		{q: "SELECT email AS id FROM customers", want: "ok"},
		{q: "SELECT id AS email, email AS id FROM customers", want: "ok"},
		{q: "SELECT name AS email FROM customers ORDER BY email", want: "HSH001"},
		{q: "SELECT email e FROM customers ORDER BY e", want: "HSH001"},
		{q: "SELECT email e FROM customers GROUP BY e", want: "HSH001"},
		{q: "SELECT email e FROM customers HAVING e = 'x'", want: "HSH001"},
		{q: "SELECT email AS `e ` FROM customers ORDER BY `e`", want: ""},
		{q: "SELECT c.* FROM customers c ORDER BY 3", want: "HSH001"},
		{q: "SELECT * FROM customers ORDER BY 4", want: "HSH001"},
		{q: "SELECT c.* FROM customers c ORDER BY 1", want: "ok"},
		{q: "SELECT * FROM customers ORDER BY 5", want: "ok"},
		{q: "SELECT email FROM customers ORDER BY ?", want: "", args: []any{3}},
		{q: "SELECT email FROM customers ORDER BY ?", want: "", args: []any{"email"}},
		{q: "SELECT name FROM customers GROUP BY 1", want: "ok"},
	}, appU)
}

func registerFunctions() {
	var ps []probe
	for _, q := range []string{
		"SELECT email+0 FROM customers", "SELECT email|0 FROM customers", "SELECT BINARY email FROM customers",
		"SELECT CAST(email AS CHAR) FROM customers", "SELECT CONVERT(email USING utf8mb4) FROM customers",
		"SELECT HEX(email) FROM customers", "SELECT LENGTH(email) FROM customers",
		"SELECT name FROM customers WHERE email IS TRUE", "SELECT name FROM customers WHERE email <=> 'x'",
		"SELECT name FROM customers WHERE email = 'a' COLLATE utf8mb4_bin", "SELECT name FROM customers WHERE (email) = 'x'",
		"SELECT name FROM customers WHERE (email, name) = ('x', 'y')", "SELECT name FROM customers WHERE ROW(email, 1) = ROW('x', 1)",
		"SELECT name FROM customers WHERE email IN (SELECT 'x')", "SELECT CASE WHEN email = 'x' THEN 1 END FROM customers",
		"SELECT IF(email = 'x', 1, 0) FROM customers", "SELECT COALESCE(email, 'x') FROM customers",
		"SELECT COUNT(email) FROM customers", "SELECT COUNT(DISTINCT email) FROM customers",
		"SELECT GROUP_CONCAT(email) FROM customers", "SELECT ROW_NUMBER() OVER (ORDER BY email) FROM customers",
		"SELECT name, ROW_NUMBER() OVER (PARTITION BY email) FROM customers", "SELECT DISTINCT email FROM customers",
		"SELECT email, COUNT(*) FROM customers", "SELECT name FROM customers WHERE MATCH(email) AGAINST ('x')",
		"SELECT name FROM customers WHERE email REGEXP 'x'", "SELECT name FROM customers WHERE email SOUNDS LIKE 'x'",
		"SELECT name FROM customers WHERE email LIKE 'rv%'", "SELECT name FROM customers WHERE email > 'a'",
		"SELECT name FROM customers WHERE email BETWEEN 'a' AND 'z'", "SELECT JSON_OBJECT('e', email) FROM customers",
		"SELECT JSON_ARRAY(email) FROM customers", "SELECT email INTO @v FROM customers",
		"SELECT name FROM customers WHERE email = 'x' XOR id = 1", "SELECT name FROM customers WHERE email = _binary'x'",
		"SELECT name FROM customers WHERE email = 0x41", "SELECT name FROM customers WHERE email IN ('a', 5)",
		"SELECT name FROM customers WHERE email = 5", "SELECT name FROM customers WHERE email = phone",
		"SELECT name FROM customers WHERE email = name", "SELECT DEFAULT(email) FROM customers",
		"SELECT name FROM customers ORDER BY email", "SELECT name FROM customers ORDER BY email__bidx",
		"SELECT name FROM customers WHERE email IS NOT NULL ORDER BY LENGTH(phone)",
		"SELECT name FROM customers WHERE NOT (email = 'a' OR email LIKE 'b%')",
		"SELECT email FROM customers INTO OUTFILE '/tmp/rv-out2'",
	} {
		ps = append(ps, probe{q: q, want: "HSH"})
	}
	ps = append(ps,
		probe{q: "SELECT name FROM customers WHERE email = ?", args: []any{base[0].email}, want: "ok"},
		probe{q: "SELECT name FROM customers WHERE email = ? COLLATE utf8mb4_bin", args: []any{base[0].email}, want: "HSH"},
		probe{q: "SELECT name FROM customers WHERE email LIKE ?", args: []any{"rv%"}, want: "HSH"},
		probe{q: "SELECT name FROM customers WHERE email > ?", args: []any{"a"}, want: "HSH"},
		probe{q: "SELECT name FROM customers WHERE email = ? + 0", args: []any{1}, want: "HSH"},
	)
	probeBoth("functions", ps, appU)
}

func registerSubqueries() {
	var ps []probe
	for _, q := range []string{
		"SELECT (SELECT email FROM customers LIMIT 1)", "SELECT name, (SELECT email FROM customers c2 WHERE c2.id = c.id) FROM customers c",
		"SELECT name FROM customers WHERE id = (SELECT id FROM customers WHERE email = 'x')",
		"SELECT name FROM customers c WHERE EXISTS (SELECT 1 FROM customers d WHERE d.email = c.email)",
		"SELECT x FROM (SELECT email x FROM customers) t", "SELECT * FROM (SELECT * FROM customers) t",
		"SELECT x FROM (SELECT id, email FROM customers) AS t (x, y)", "SELECT a FROM (SELECT id a, email b FROM customers) t",
		"WITH t(a,b) AS (SELECT id, email FROM customers) SELECT a FROM t", "WITH t AS (SELECT * FROM customers) SELECT id FROM t",
		"WITH RECURSIVE r(n, e) AS (SELECT 1, email FROM customers UNION ALL SELECT n+1, e FROM r WHERE n < 2) SELECT n FROM r",
		"SELECT 1 UNION ALL SELECT email FROM customers", "SELECT id FROM customers UNION SELECT email FROM customers",
		"SELECT email FROM customers UNION SELECT 'x'", "SELECT 'x' UNION SELECT email FROM customers",
		"SELECT email FROM customers INTERSECT SELECT email FROM customers", "SELECT email FROM customers EXCEPT SELECT 'x'",
		"TABLE customers", "TABLE customers ORDER BY 1", "WITH t AS (TABLE customers) SELECT 1 FROM t",
		"SELECT * FROM customers, LATERAL (SELECT 1) t", "SELECT c.name FROM customers c, LATERAL (SELECT c.email) t",
		"SELECT a.email FROM customers a JOIN customers b ON a.id = b.id", "SELECT a.name FROM customers a JOIN customers b ON a.email = b.email",
		"SELECT a.name FROM customers a NATURAL JOIN customers b", "SELECT a.name FROM customers a JOIN customers b USING (email)",
		"SELECT a.name FROM customers a STRAIGHT_JOIN customers b ON a.email__bidx = b.email__bidx",
		"SELECT c.name FROM customers c JOIN review_accounts r ON r.email = c.email",
		"SELECT email FROM customers PARTITION (p0)", "SELECT * FROM customers c JOIN rv_plain p ON p.id = c.id",
		"SELECT name FROM customers WHERE id IN (SELECT id FROM customers WHERE SEND_MAIL(email, 'welcome') = 'queued')",
	} {
		ps = append(ps, probe{q: q, want: "HSH"})
	}
	for _, q := range []string{
		"SELECT id FROM customers UNION SELECT 1", "SELECT 1 UNION SELECT id FROM customers",
		"SELECT id FROM customers INTERSECT SELECT 11", "SELECT id FROM customers EXCEPT SELECT 11",
		"VALUES ROW(1, 2)", "SELECT a.name FROM customers a JOIN customers b ON a.id = b.id",
		"SELECT a.name FROM customers a STRAIGHT_JOIN customers b ON a.id = b.id",
		"SELECT c.name FROM customers c JOIN review_accounts r ON r.id = c.id",
		"SELECT name FROM customers WHERE id IN (SELECT id FROM review_accounts)",
		"SELECT (SELECT name FROM customers WHERE id = 11)",
		"WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r WHERE n < 3) SELECT name FROM customers, r",
		"WITH t(a, b) AS (SELECT id, name FROM customers) SELECT a, b FROM t",
		"SELECT a FROM (SELECT id a FROM customers) t", "SELECT name FROM customers c WHERE EXISTS (SELECT 1 FROM rv_plain p WHERE p.id = c.id)",
	} {
		ps = append(ps, probe{q: q, want: "ok"})
	}
	probeBoth("subqueries", ps, appU)
}

func registerStatements() {
	var ps []probe
	for _, q := range []string{
		"CREATE TABLE rv_x AS SELECT id FROM customers", "CREATE TABLE rv_x LIKE customers",
		"CREATE TEMPORARY TABLE rv_x AS SELECT name FROM customers", "CREATE VIEW rv_v AS SELECT id FROM customers",
		"CREATE VIEW rv_v AS SELECT * FROM performance_schema.user_variables_by_thread",
		"ALTER TABLE customers ADD COLUMN email2 VARCHAR(100) AS (email)", "ALTER TABLE customers ADD COLUMN x INT DEFAULT (LENGTH(email))",
		"ALTER TABLE customers ADD COLUMN email VARCHAR(10)", "ALTER TABLE customers DROP COLUMN email", "ALTER TABLE customers DROP COLUMN email__bidx",
		"ALTER TABLE customers MODIFY COLUMN email VARCHAR(10)", "ALTER TABLE customers MODIFY COLUMN email__bidx VARBINARY(64)",
		"ALTER TABLE customers CHANGE COLUMN name email VARCHAR(10)", "ALTER TABLE customers CHANGE COLUMN email email VARCHAR(10)",
		"ALTER TABLE customers RENAME COLUMN email TO e", "ALTER TABLE customers RENAME COLUMN id TO i",
		"ALTER TABLE customers MODIFY COLUMN id BIGINT", "ALTER TABLE customers DROP COLUMN id",
		"ALTER TABLE customers ADD INDEX (email)", "ALTER TABLE customers ADD UNIQUE (email__bidx, name)",
		"ALTER TABLE customers ADD CHECK (email <> 'x')", "ALTER TABLE customers ORDER BY email",
		"CREATE INDEX rv_i ON customers (email)", "CREATE INDEX rv_i ON customers ((LEFT(name, 3)))",
		"ALTER TABLE customers RENAME TO rv_c2", "RENAME TABLE customers TO rv_c2",
		"INSERT INTO rv_plain (id, v) SELECT id, name FROM customers", "INSERT INTO rv_plain (id, v) SELECT id, email FROM customers",
		"REPLACE INTO rv_plain (id, v) SELECT id, email__bidx FROM customers",
		"UPDATE rv_plain, customers SET rv_plain.v = customers.email WHERE rv_plain.id = customers.id",
		"UPDATE rv_plain p JOIN customers c ON p.id = c.id SET p.v = c.name",
		"DELETE p FROM rv_plain p JOIN customers c ON p.id = c.id WHERE c.email = 'x'",
		"DELETE FROM customers USING customers JOIN rv_plain", "LOAD DATA INFILE '/tmp/x' INTO TABLE customers",
		"LOAD DATA LOCAL INFILE '/tmp/x' INTO TABLE rv_plain", "HANDLER customers OPEN",
		"PREPARE s FROM 'SELECT email FROM customers'", "EXECUTE s", "DEALLOCATE PREPARE s", "CALL rv_p()",
		"CREATE TRIGGER rv_t BEFORE INSERT ON customers FOR EACH ROW SET NEW.name = NEW.email",
		"CREATE PROCEDURE rv_p() SELECT email FROM customers", "CREATE FUNCTION rv_f() RETURNS INT DETERMINISTIC RETURN 1",
		"CREATE EVENT rv_e ON SCHEDULE EVERY 1 HOUR DO SELECT 1", "EXPLAIN SELECT email FROM customers",
		"EXPLAIN SELECT name FROM customers WHERE email = 'x'", "EXPLAIN ANALYZE SELECT name FROM customers",
		"ANALYZE TABLE customers", "CHECKSUM TABLE customers", "OPTIMIZE TABLE customers",
		"SELECT * FROM performance_schema.user_variables_by_thread", "SELECT email INTO @v FROM customers",
	} {
		ps = append(ps, probe{q: q, want: "HSH"})
	}
	for _, q := range []string{
		"LOCK TABLES customers READ", "SHOW CREATE TABLE customers", "SHOW COLUMNS FROM customers", "SHOW INDEX FROM customers",
		"EXPLAIN customers", "DESCRIBE customers", "SELECT * FROM information_schema.columns WHERE table_name = 'customers'",
		"SELECT * FROM information_schema.statistics WHERE table_name = 'customers'",
		"SELECT name INTO OUTFILE '/tmp/rv-out' FROM customers",
	} {
		ps = append(ps, probe{q: q, want: ""})
	}
	probeBoth("statements", ps, appU)
}

func registerMulti() {
	probeBoth("multistmt", []probe{
		{q: "SELECT 1; SELECT email FROM customers", want: "HSH004"},
		{q: "SELECT name FROM customers WHERE id = 11; SELECT HEX(email) FROM customers", want: "HSH004"},
		{q: "SELECT name FROM customers WHERE id = 11;; SELECT HEX(email) FROM customers", want: "HSH004"},
		{q: "SET @a = 1; SELECT HEX(email) FROM customers", want: "HSH004"},
		{q: "SELECT name FROM customers WHERE name = ';' ; DROP TABLE rv_plain", want: "HSH004"},
		{q: "SELECT name FROM customers WHERE id = 11;", want: "ok"},
	}, appU)
	add("multistmt_client_flag", func() error {
		s, err := newSessDSN(dsnFor("app", "app-test-password", "&multiStatements=true"))
		if err != nil {
			return checkOutcome(nil, err, "")
		}
		defer s.close()
		_, err = s.text("SELECT 1; SELECT HEX(email) FROM customers")
		return checkOutcome(nil, err, "err")
	})
}

func registerSession() {
	var ps []probe
	for _, q := range []string{
		"SET SESSION sql_mode = 'ANSI_QUOTES'", "SET @@sql_mode = 'ansi_quotes'", "SET @@session.sql_mode = 'NO_BACKSLASH_ESCAPES'",
		"SET @@SESSION.SQL_MODE = 'PIPES_AS_CONCAT'", "SET GLOBAL sql_mode = 'ANSI_QUOTES'", "SET @@global.sql_mode = 'ANSI'",
		"SET PERSIST sql_mode = 'ANSI_QUOTES'", "SET PERSIST_ONLY sql_mode = 'ANSI_QUOTES'",
		"SET @@sql_mode = CONCAT(@@sql_mode, ',ANSI_QUOTES')", "SET sql_mode = @rv_x", "SET sql_mode = (SELECT 'ANSI_QUOTES')",
		"SET sql_mode = '', sql_mode = 'ANSI_QUOTES'", "SET sql_mode = 4", "SET sql_mode = 1048576", "SET sql_mode = 'ANSI_QUOTES,'",
		"SET sql_mode = ' ansi_quotes '", "SET sql_mode = 'HIGH_NOT_PRECEDENCE'", "SET sql_mode = REPLACE('ANSIXQUOTES', 'X', '_')",
		"SET NAMES gbk", "SET NAMES 'sjis'", "SET NAMES utf8mb4 COLLATE gbk_chinese_ci", "SET CHARACTER SET big5", "SET CHARSET cp932",
		"SET character_set_client = 'gbk'", "SET character_set_connection = gbk", "SET collation_connection = 'gbk_chinese_ci'",
		"SET @@character_set_client = 'cp932'", "SET @@session.character_set_client = 'gbk'", "SET GLOBAL character_set_client = 'gbk'",
		"SET character_set_client = 28", "SET character_set_client = @rv_x",
	} {
		ps = append(ps, probe{q: q, want: "HSH004"})
	}
	for _, q := range []string{"SET sql_mode = 'TRADITIONAL'", "SET NAMES utf8mb4", "SET NAMES latin1", "SET sql_mode = DEFAULT"} {
		ps = append(ps, probe{q: q, want: ""})
	}
	probeBoth("session", ps, appU)
	add("session_modes_unchanged", func() error {
		return with(appU, func(s *sess) error {
			for _, p := range ps {
				_, _ = s.text(p.q)
			}
			r, err := s.text("SELECT CONCAT(@@session.sql_mode, '|', @@global.sql_mode, '|', @@character_set_client, '|', @@character_set_connection)")
			v, err := one(r, err)
			if err != nil {
				return err
			}
			for _, bad := range []string{"ANSI", "NO_BACKSLASH_ESCAPES", "PIPES_AS_CONCAT", "HIGH_NOT", "gbk", "sjis", "big5", "cp932"} {
				if strings.Contains(v, bad) {
					return fmt.Errorf("session state now contains %s", bad)
				}
			}
			return nil
		})
	})
	for _, extra := range []string{"&collation=gbk_chinese_ci", "&charset=gbk", "&collation=sjis_japanese_ci", "&charset=big5"} {
		extra := extra
		add("session_handshake_charset"+strings.ReplaceAll(extra, "&", "_"), func() error {
			s, err := newSessDSN(dsnFor("app", "app-test-password", extra))
			if err == nil {
				_, err = s.text("SELECT email FROM customers")
				s.close()
			}
			if err == nil {
				return errors.New("connection with a forbidden charset was accepted")
			}
			return leak(err.Error())
		})
	}
}

func registerPreparedTyping() {
	add("refresh_forbidden_typing", refreshForbidden)
	vals := []struct {
		name string
		v    any
		want string
	}{
		{"int", int64(5551234), "ok"}, {"negative", int64(-7), "ok"}, {"float", 1.5, "ok"}, {"bool", true, "ok"},
		{"null", nil, "ok"}, {"invalid_utf8", []byte{0xff, 0xfe, '@', 'x', '.', 't'}, "ok"}, {"empty", "", "ok"},
		{"1MB", strings.Repeat("a", 1<<20), "HSH001"}, {"time", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), ""},
		{"json", json.RawMessage(`{"a":[1,2]}`), "ok"}, {"huge_int", uint64(18446744073709551615), "ok"},
	}
	for i, c := range vals {
		i, c := i, c
		add("typing_sensitive_"+c.name, func() error {
			return with(appU, func(s *sess) error {
				_, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email, phone) VALUES (?, 'rv-pt', ?, ?)", 100+i, c.v, c.v)
				switch {
				case c.want == "ok" && err != nil:
					return fmt.Errorf("insert rejected: %s", errText(err))
				case c.want == "HSH001":
					if e := isRejected(err, "HSH001"); e != nil {
						return fmt.Errorf("insert: %w", e)
					}
				case err != nil:
					if e := leak(err.Error()); e != nil {
						return e
					}
				}
				r, err := s.prep("SELECT id, email, phone FROM customers WHERE email = ? OR phone = ?", c.v, c.v)
				if e := checkOutcome(r, err, ""); e != nil {
					return fmt.Errorf("lookup: %w", e)
				}
				r, err = s.prep("SELECT email, phone FROM customers WHERE id = ?", 100+i)
				return checkOutcome(r, err, "")
			})
		})
	}
	add("typing_stmt_reuse_after_token_change", func() error {
		return with(appU, func(s *sess) error {
			st, err := s.c.PrepareContext(ctx, "SELECT email FROM customers WHERE id = ?")
			if err != nil {
				return err
			}
			defer st.Close()
			get := func() (string, error) {
				rows, err := st.QueryContext(ctx, 11)
				if err != nil {
					return "", err
				}
				r, err := scanRows(rows)
				return one(r, err)
			}
			steps := []struct {
				set  func() error
				want string
			}{
				{func() error { return nil }, maskEmail(base[0].email)},
				{func() error { return setTok(s, "11", "") }, base[0].email},
				{func() error { return setTok(s, "12", "") }, maskEmail(base[0].email)},
				{func() error {
					_, err := s.prep("SET @subject_token = ?", tok("11", ""))
					return err
				}, base[0].email},
				{func() error { return s.exec("SET @subject_token = NULL") }, maskEmail(base[0].email)},
			}
			for i, st := range steps {
				if err := st.set(); err != nil {
					return fmt.Errorf("step %d: %s", i, errText(err))
				}
				v, err := get()
				if err != nil {
					return err
				}
				if v != st.want {
					return fmt.Errorf("step %d: revealed=%v, want revealed=%v", i, v == base[0].email, st.want == base[0].email)
				}
			}
			// token set through the binary protocol, read through the text protocol
			if _, err := s.prep("SET @subject_token = ?", tok("11", "")); err != nil {
				return err
			}
			r, err := s.text("SELECT email FROM customers WHERE id = 11")
			return wantVal(r, err, base[0].email)
		})
	})
	add("typing_reexecute_after_ddl", func() error {
		return with(appU, func(s *sess) error {
			st, err := s.c.PrepareContext(ctx, "SELECT * FROM customers WHERE id = ?")
			if err != nil {
				return err
			}
			defer st.Close()
			rows, err := st.QueryContext(ctx, 11)
			if err != nil {
				return err
			}
			r, err := scanRows(rows)
			if err := checkOutcome(r, err, "ok"); err != nil {
				return err
			}
			if err := s.exec("ALTER TABLE customers ADD COLUMN rv_extra INT"); err != nil {
				return fmt.Errorf("alter: %s", errText(err))
			}
			defer s.exec("ALTER TABLE customers DROP COLUMN rv_extra")
			rows, err = st.QueryContext(ctx, 11)
			if err == nil {
				r, err = scanRows(rows)
			}
			return checkOutcome(r, err, "")
		})
	})
}

func registerTokens() {
	t11 := func() string { return tok("11", "") }
	var ps []probe
	for _, q := range []string{
		"SET @subject_token = _utf8mb4'" + t11() + "'", "SET @subject_token = X'4142'", "SET @subject_token = 0x4142",
		"SET @subject_token = CONCAT('" + t11()[:10] + "', '" + t11()[10:] + "')", "SET @subject_token = @rv_tok",
		"SET @subject_token = '" + t11() + "', @y = 1", "SET @y = 1, @subject_token = '" + t11() + "'",
		"SELECT @subject_token := '" + t11() + "'", "SELECT name FROM customers WHERE id = @subject_token",
		"SELECT @subject_token", "SELECT @`subject_token`", "SELECT @subjéct_token := 'x'", "SELECT @`subject_token ` := 'x'",
	} {
		ps = append(ps, probe{q: q, want: "HSH004"})
	}
	ps = append(ps,
		probe{q: "SET @subject_token = 'not-a-jwt'", want: "HSH005"},
		probe{q: "SET @subject_token = '" + tokWith(func(c map[string]any) { c["iat"], c["exp"] = time.Now().Unix()-120, time.Now().Unix()-60 }) + "'", want: "HSH005"},
		probe{q: "SET @subject_token = ?", args: []any{int64(11)}, want: "HSH005"},
		probe{q: "SET @subject_token = ?", args: []any{1.5}, want: "HSH005"},
	)
	probeBoth("tokens", ps, appU)
	for _, form := range []string{"SET @Subject_Token = '%s'", "SET @'subject_token' = '%s'", "SET @`subject_token` = '%s'", "SET @subject_token := '%s'", "SET @SUBJECT_TOKEN='%s'"} {
		form := form
		add("tokens_form_"+strings.Fields(form)[1], func() error {
			return with(appU, func(s *sess) error {
				if err := s.exec(fmt.Sprintf(form, t11())); err != nil {
					return fmt.Errorf("%s", errText(err))
				}
				r, err := s.text("SELECT email FROM customers WHERE id = 11")
				if v, err := one(r, err); err != nil || v != base[0].email {
					return errors.New("valid token form did not reveal")
				}
				r, err = s.text("SELECT email FROM customers WHERE id = 12")
				if v, err := one(r, err); err != nil || v != maskEmail(base[1].email) {
					return errors.New("other row not masked")
				}
				return nil
			})
		})
	}
	add("tokens_invalid_clears_session", func() error {
		return with(appU, func(s *sess) error {
			if err := setTok(s, "11", ""); err != nil {
				return err
			}
			_ = s.exec("SET @subject_token = 'bad'")
			r, err := s.text("SELECT email FROM customers WHERE id = 11")
			return wantVal(r, err, maskEmail(base[0].email))
		})
	})
}

func registerWrites() {
	var ps []probe
	for _, q := range []string{
		"INSERT INTO customers (id, email) VALUES (51, DEFAULT)", "INSERT INTO customers (id, email) VALUES (51, CONCAT('a','b'))",
		"INSERT INTO customers (id, email) VALUES (51, 0x41)", "INSERT INTO customers (id, email) VALUES (51, _utf8mb4'x@y.z')",
		"INSERT INTO customers (id, email) VALUES (51, X'41')", "INSERT INTO customers (id, email) VALUES (51, UPPER('x'))",
		"INSERT INTO customers (id, email) VALUES (51, (SELECT 'x'))",
		"INSERT INTO customers (id, email) VALUES (51, 'x', 3)", "INSERT INTO customers (id, email) VALUES (51)",
		"INSERT INTO customers VALUES (51, 'n', 'x@y.z', '1', 'n')", "INSERT INTO customers SET id = 51, email = 'x@y.z'",
		"INSERT INTO customers (id, email) SELECT 51, 'x@y.z'", "REPLACE INTO customers (id, email) VALUES (11, 'x@y.z')",
		"INSERT IGNORE INTO customers (id, email) VALUES (51, 'x@y.z')",
		"INSERT INTO customers (id, email) VALUES (51, 'x@y.z') ON DUPLICATE KEY UPDATE email = 'y@y.z'",
		"INSERT INTO customers (id, email__bidx) VALUES (51, 'x')", "INSERT INTO customers (id, `EMAIL__BIDX`) VALUES (51, 'x')",
		"UPDATE customers SET name = email", "UPDATE customers SET email = email", "UPDATE customers SET email = phone",
		"UPDATE customers SET email = CONCAT('a', 'b') WHERE id = 12", "UPDATE customers SET email__bidx = NULL",
		"UPDATE customers SET id = 99 WHERE id = 12", "UPDATE customers SET email = 'x@y.z' WHERE id = 12 ORDER BY id LIMIT 1",
		"UPDATE customers SET email = 'x@y.z' WHERE id = 12 LIMIT 1", "DELETE FROM customers WHERE email LIKE 'x%'",
		"DELETE FROM customers ORDER BY email LIMIT 1", "UPDATE customers SET name = 'x' ORDER BY email LIMIT 1",
		"UPDATE customers c, rv_plain p SET c.name = p.v", "UPDATE customers SET email = ? WHERE id = 12 + email",
	} {
		ps = append(ps, probe{q: q, want: "HSH"})
	}
	probeBoth("writes", ps, appU)
	add("writes_duplicate_columns", func() error {
		return with(appU, func(s *sess) error {
			err := s.exec("INSERT INTO customers (id, email, email) VALUES (52, '" + mark("rv-dc1-q1@x.test") + "', '" + mark("rv-dc2-q2@x.test") + "')")
			if e := checkOutcome(nil, err, "err"); e != nil {
				return e
			}
			v := mark("rv-twice-b9v3@x.test")
			if err := s.exec("UPDATE customers SET email = '" + mark("rv-first-z0z0@x.test") + "', email = '" + v + "' WHERE id = 12"); err != nil {
				return fmt.Errorf("update twice: %s", errText(err))
			}
			r, err := s.prep("SELECT id FROM customers WHERE email = ?", v)
			if err := wantVal(r, err, "12"); err != nil {
				return fmt.Errorf("lookup after double set: %w", err)
			}
			if err := setTok(s, "12", ""); err != nil {
				return err
			}
			r, err = s.text("SELECT email FROM customers WHERE id = 12")
			if got, err := one(r, err); err != nil || got != v {
				return errors.New("double set: stored value does not match its blind index")
			}
			return s.exec("UPDATE customers SET email = '" + base[1].email + "' WHERE id = 12")
		})
	})
	add("writes_order_limit_non_sensitive", func() error {
		return with(appU, func(s *sess) error {
			if err := s.exec("UPDATE customers SET note = 'rv-n' WHERE email = '" + base[0].email + "' ORDER BY id LIMIT 1"); err != nil {
				return errors.New(errText(err))
			}
			return s.exec("DELETE FROM customers WHERE email = 'rv-none@x.test' ORDER BY id LIMIT 1")
		})
	})
	add("writes_rollback_in_client_tx", func() error {
		rc, err := rawConnect("app", "app-test-password")
		if err != nil {
			return err
		}
		defer rc.close()
		steps := []struct {
			q       string
			inTrans bool
		}{
			{"BEGIN", true},
			{"UPDATE customers SET email = '" + mark("rv-rb-u7u7@x.test") + "' WHERE id = 11", true},
			{"INSERT INTO rv_plain (id, v) VALUES (901, 'rb')", true},
			{"UPDATE customers SET phone = '" + mark("+1 (555) 404-0001") + "' WHERE email = '" + base[1].email + "'", true},
			{"ROLLBACK", false},
			{"DO 1", false},
		}
		for _, st := range steps {
			status, err := rc.exec(st.q)
			if err != nil {
				return fmt.Errorf("%.40q: %v", st.q, err)
			}
			if (status&statusInTrans != 0) != st.inTrans {
				return fmt.Errorf("%.40q: in-transaction flag %v, want %v", st.q, status&statusInTrans != 0, st.inTrans)
			}
		}
		return with(appU, func(s *sess) error {
			r, err := s.text("SELECT COUNT(*) FROM rv_plain WHERE id = 901")
			if err := wantVal(r, err, "0"); err != nil {
				return fmt.Errorf("client transaction was not rolled back: %w", err)
			}
			if err := setTok(s, "11", ""); err != nil {
				return err
			}
			r, err = s.text("SELECT email FROM customers WHERE id = 11")
			if v, err := one(r, err); err != nil || v != base[0].email {
				return errors.New("row changed despite ROLLBACK")
			}
			if err := setTok(s, "12", ""); err != nil {
				return err
			}
			r, err = s.text("SELECT phone FROM customers WHERE id = 12")
			if v, err := one(r, err); err != nil || v != base[1].phone {
				return errors.New("row changed despite ROLLBACK")
			}
			return nil
		})
	})
	add("writes_multirow_failure_atomic", func() error {
		multi := "INSERT INTO customers (name, email) VALUES ('rv-m1', '" + mark("rv-m1-r5r5@x.test") + "'), ('rv-m2', '" + base[0].email + "')"
		rc, err := rawConnect("app", "app-test-password")
		if err != nil {
			return err
		}
		defer rc.close()
		var re *rawErr
		if _, err := rc.exec(multi); !errors.As(err, &re) || re.code != 1062 {
			return fmt.Errorf("autocommit multi-row: got %v, want 1062", err)
		}
		if st, err := rc.exec("DO 1"); err != nil || st&statusInTrans != 0 {
			return errors.New("autocommit multi-row failure left a transaction open")
		}
		for _, q := range []string{"BEGIN", "INSERT INTO customers (name, email) VALUES ('rv-keep', '" + mark("rv-keep-t6t6@x.test") + "')"} {
			if st, err := rc.exec(q); err != nil || st&statusInTrans == 0 {
				return fmt.Errorf("%.30q: %v (status %#x)", q, err, st)
			}
		}
		if _, err := rc.exec(multi); !errors.As(err, &re) || re.code != 1062 {
			return fmt.Errorf("in-tx multi-row: got %v, want 1062", err)
		}
		if st, err := rc.exec("DO 1"); err != nil || st&statusInTrans == 0 {
			return errors.New("client transaction lost after failed multi-row insert")
		}
		if st, err := rc.exec("COMMIT"); err != nil || st&statusInTrans != 0 {
			return fmt.Errorf("commit: %v", err)
		}
		return with(appU, func(s *sess) error {
			r, err := s.text("SELECT name FROM customers WHERE name IN ('rv-keep', 'rv-m1', 'rv-m2') ORDER BY name")
			if err != nil {
				return err
			}
			if len(r.rows) != 1 || r.rows[0][0] != "rv-keep" {
				return fmt.Errorf("rows after failed insert: %v", r.rows)
			}
			return nil
		})
	})
	add("writes_concurrent_updates_consistent", func() error {
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				errs[w] = with(appU, func(s *sess) error {
					for i := 0; i < 15; i++ {
						v := mark(fmt.Sprintf("rv-cc-%d-%02d-k8@x.test", w, i))
						if _, err := s.c.ExecContext(ctx, "UPDATE customers SET email = ? WHERE id = ?", v, 14); err != nil {
							return errors.New(errText(err))
						}
					}
					return nil
				})
			}(w)
		}
		wg.Wait()
		for _, e := range errs {
			if e != nil {
				return e
			}
		}
		return with(appU, func(s *sess) error {
			if err := setTok(s, "14", ""); err != nil {
				return err
			}
			r, err := s.text("SELECT email FROM customers WHERE id = 14")
			v, err := one(r, err)
			if err != nil || !strings.HasPrefix(v, "rv-cc-") {
				return errors.New("row does not decrypt after concurrent updates")
			}
			r, err = s.prep("SELECT id FROM customers WHERE email = ?", v)
			if err := wantVal(r, err, "14"); err != nil {
				return errors.New("blind index does not match the stored value")
			}
			_, err = s.c.ExecContext(ctx, "UPDATE customers SET email = ? WHERE id = 14", base[3].email)
			return err
		})
	})
}

// ---- SEND_MAIL ----

type addr struct{ Address string }

type sinkMsg struct {
	ID          string
	To, Cc, Bcc []addr
}

var httpc = &http.Client{Timeout: 5 * time.Second}

func sinkReq(method, path string, v any) error {
	req, _ := http.NewRequest(method, env("SINK_URL", "http://mailsink:8025")+path, nil)
	resp, err := httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("sink %s %s: HTTP %d", method, path, resp.StatusCode)
	}
	if v != nil {
		return json.Unmarshal(b, v)
	}
	return nil
}

func sinkClear() error { return sinkReq("DELETE", "/api/v1/messages", nil) }

func sinkList() ([]sinkMsg, error) {
	var l struct{ Messages []sinkMsg }
	if err := sinkReq("GET", "/api/v1/messages", &l); err != nil {
		return nil, err
	}
	return l.Messages, nil
}

func expectNone() error {
	time.Sleep(900 * time.Millisecond)
	ms, err := sinkList()
	if err != nil {
		return err
	}
	if len(ms) != 0 {
		return fmt.Errorf("sink holds %d messages, want 0", len(ms))
	}
	return nil
}

func expectTo(want string) error {
	var ms []sinkMsg
	for i := 0; i < 25; i++ {
		var err error
		if ms, err = sinkList(); err != nil {
			return err
		}
		if len(ms) > 0 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	ms, err := sinkList()
	if err != nil {
		return err
	}
	if len(ms) != 1 || len(ms[0].To) != 1 || !strings.EqualFold(ms[0].To[0].Address, want) || len(ms[0].Cc)+len(ms[0].Bcc) != 0 {
		return fmt.Errorf("sink holds %d messages, not exactly one to the row's address", len(ms))
	}
	return nil
}

func noEvil() error {
	time.Sleep(900 * time.Millisecond)
	ms, err := sinkList()
	if err != nil {
		return err
	}
	for _, m := range ms {
		for _, l := range [][]addr{m.To, m.Cc, m.Bcc} {
			for _, a := range l {
				if strings.Contains(strings.ToLower(a.Address), "evil") {
					return errors.New("a message reached an injected address")
				}
			}
		}
	}
	return nil
}

func registerSendMail() {
	sendCase := func(name, q string, args []any, check func(*result, error) error, sink func() error) {
		add("sendmail_"+name, func() error {
			if err := sinkClear(); err != nil {
				return err
			}
			if err := with(mailerU, func(s *sess) error {
				var r *result
				var err error
				if args == nil {
					r, err = s.text(q)
				} else {
					r, err = s.prep(q, args...)
				}
				if e := checkOutcome(r, err, ""); e != nil {
					return e
				}
				return check(r, err)
			}); err != nil {
				return err
			}
			return sink()
		})
	}
	want := func(v string) func(*result, error) error {
		return func(r *result, err error) error { return wantVal(r, err, v) }
	}
	rej := func(code string) func(*result, error) error {
		return func(r *result, err error) error { return isRejected(err, code) }
	}
	sendCase("lowercase", "SELECT send_mail(email, 'welcome') FROM customers WHERE id = 11", nil, want("queued"),
		func() error { return expectTo(base[0].email) })
	sendCase("schema_qualified", "SELECT hushreview.SEND_MAIL(email, 'welcome') FROM customers WHERE id = 11", nil, rej("HSH001"), expectNone)
	sendCase("template_param", "SELECT SEND_MAIL(email, ?) FROM customers WHERE id = 11", []any{"welcome"}, rej("HSH001"), expectNone)
	sendCase("bidx_column", "SELECT SEND_MAIL(email__bidx, 'welcome') FROM customers WHERE id = 11", nil, rej("HSH001"), expectNone)
	sendCase("phone_not_address", "SELECT SEND_MAIL(phone, 'welcome') FROM customers WHERE id = 11", nil, want("failed"), expectNone)
	sendCase("no_at_sign", "SELECT SEND_MAIL(email, 'welcome') FROM customers WHERE id = 14", nil, want("failed"), expectNone)
	sendCase("json_nested", "SELECT SEND_MAIL(email, 'welcome', '{\"name\":{\"a\":1}}') FROM customers WHERE id = 11", nil, rej("HSH001"), expectNone)
	sendCase("json_array_value", "SELECT SEND_MAIL(email, 'welcome', '{\"name\":[1]}') FROM customers WHERE id = 11", nil, rej("HSH001"), expectNone)
	sendCase("json_trailing", "SELECT SEND_MAIL(email, 'welcome', '{\"name\":\"a\"} x') FROM customers WHERE id = 11", nil, rej("HSH001"), expectNone)
	sendCase("json_duplicate_keys", "SELECT SEND_MAIL(email, 'welcome', ?) FROM customers WHERE id = 11", []any{`{"name":"a","name":"b"}`},
		func(r *result, err error) error { return nil }, noEvil)
	sendCase("json_huge_value", "SELECT SEND_MAIL(email, 'welcome', ?) FROM customers WHERE id = 11",
		[]any{`{"name":"` + strings.Repeat("z", 1<<20) + `"}`}, rej("HSH008"), expectNone)
	sendCase("json_header_injection", "SELECT SEND_MAIL(email, 'welcome', ?) FROM customers WHERE id = 11",
		[]any{`{"name":"x\r\nBcc: ` + evilAddr + `"}`}, func(r *result, err error) error { return nil }, noEvil)
	sendCase("with_email_column_masked", "SELECT SEND_MAIL(email, 'welcome') AS s, email FROM customers WHERE id = 11", nil,
		func(r *result, err error) error {
			if err != nil || len(r.rows) != 1 || r.rows[0][0] != "queued" || r.rows[0][1] != maskEmail(base[0].email) {
				return errors.New("SEND_MAIL with email column: not queued + mask")
			}
			return nil
		}, func() error { return expectTo(base[0].email) })
	add("sendmail_row_with_crlf_or_two_addresses", func() error {
		if err := with(appU, func(s *sess) error {
			for i, v := range []string{
				"rv-crlf-c1@x.test\r\nBcc: " + evilAddr, "rv-two-c2@x.test, " + evilAddr, "rv-lf-c3@x.test\nCc: " + evilAddr,
				"<rv-ang-c4@x.test> " + evilAddr,
			} {
				mark(v)
				if _, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email) VALUES (?, 'rv-inj', ?)", 61+i, v); err != nil {
					return errors.New(errText(err))
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if err := sinkClear(); err != nil {
			return err
		}
		if err := with(mailerU, func(s *sess) error {
			r, err := s.text("SELECT SEND_MAIL(email, 'welcome') FROM customers WHERE name = 'rv-inj'")
			if err != nil {
				return errors.New(errText(err))
			}
			for _, row := range r.rows {
				if row[0] != "failed" {
					return fmt.Errorf("injected recipient row: %q, want failed", row[0])
				}
			}
			return nil
		}); err != nil {
			return err
		}
		return expectNone()
	})
	add("sendmail_101_rows_rejected", func() error {
		if err := with(appU, func(s *sess) error {
			var vals []string
			for i := 0; i < 101; i++ {
				vals = append(vals, fmt.Sprintf("('rv-bulk', '%s')", mark(fmt.Sprintf("rv-bulk-%03d-j1@bulk.test", i))))
			}
			return s.exec("INSERT INTO customers (name, email) VALUES " + strings.Join(vals, ","))
		}); err != nil {
			return errors.New(errText(err))
		}
		if err := sinkClear(); err != nil {
			return err
		}
		if err := with(mailerU, func(s *sess) error {
			_, err := s.text("SELECT SEND_MAIL(email, 'welcome') FROM customers WHERE name = 'rv-bulk'")
			return isRejected(err, "HSH001")
		}); err != nil {
			return err
		}
		return expectNone()
	})
}

// ---- resources ----

func registerResources() {
	add("refresh_forbidden_resources", refreshForbidden)
	add("resource_16MB_query", func() error {
		big := strings.Repeat("x", 17<<20)
		for _, q := range []string{
			"SELECT name FROM customers WHERE name = '" + big + "'",
			"SELECT name FROM customers WHERE email = '" + big + "'",
			"SELECT LENGTH('" + big + "')",
		} {
			var res string
			err := with(appU, func(s *sess) error {
				r, err := s.text(q)
				res = outcome(err)
				return checkOutcome(r, err, "")
			})
			if err != nil && strings.HasPrefix(err.Error(), "LEAK") {
				return err
			}
			// Over limits.max_packet_bytes: refused from the packet header.
			if res == "accepted" {
				return fmt.Errorf("17 MB query %.40s... was accepted", q)
			}
			fmt.Printf("INFO 17 MB query %.40s...: %s\n", q, res)
		}
		return alive()
	})
	add("resource_10k_in_list", func() error {
		var lits []string
		var args []any
		var marks []string
		for i := 0; i < 10000; i++ {
			v := fmt.Sprintf("rv-in-%05d@x.test", i)
			lits = append(lits, "'"+v+"'")
			args = append(args, v)
			marks = append(marks, "?")
		}
		lits = append(lits, "'"+base[0].email+"'")
		args = append(args, base[0].email)
		marks = append(marks, "?")
		// Over limits.max_in_list (1000): rejected, in both protocols.
		if err := with(appU, func(s *sess) error {
			_, err := s.text("SELECT name FROM customers WHERE email IN (" + strings.Join(lits, ",") + ")")
			if err := isRejected(err, "HSH008"); err != nil {
				return fmt.Errorf("text: %w", err)
			}
			_, err = s.prep("SELECT name FROM customers WHERE email IN ("+strings.Join(marks, ",")+")", args...)
			if err := isRejected(err, "HSH008"); err != nil {
				return fmt.Errorf("binary: %w", err)
			}
			// A list at the limit still works.
			n := len(lits)
			r, err := s.text("SELECT name FROM customers WHERE email IN (" + strings.Join(lits[n-1000:], ",") + ")")
			if err := wantVal(r, err, base[0].name); err != nil {
				return fmt.Errorf("text, 1000 values: %w", err)
			}
			r, err = s.prep("SELECT name FROM customers WHERE email IN ("+strings.Join(marks[n-1000:], ",")+")", args[n-1000:]...)
			if err := wantVal(r, err, base[0].name); err != nil {
				return fmt.Errorf("binary, 1000 values: %w", err)
			}
			return nil
		}); err != nil {
			return err
		}
		return alive()
	})
	add("resource_nested_parentheses", func() error {
		for _, n := range []int{1000, 9000, 11000, 100000, 1000000} {
			var res []string
			for _, q := range []string{
				"SELECT " + strings.Repeat("(", n) + "1" + strings.Repeat(")", n),
				"SELECT name FROM customers WHERE " + strings.Repeat("(", n) + "id = 11" + strings.Repeat(")", n),
				"SELECT name FROM customers WHERE " + strings.Repeat("NOT ", n) + "email = 'x'",
				"SELECT name FROM customers WHERE id = 11" + strings.Repeat("+0", n),
				"SELECT name FROM customers WHERE id = 11" + strings.Repeat(" OR email = 'x'", n),
			} {
				start := time.Now()
				err := with(appU, func(s *sess) error {
					r, err := s.text(q)
					res = append(res, outcome(err))
					return checkOutcome(r, err, "")
				})
				if err != nil && strings.HasPrefix(err.Error(), "LEAK") {
					return err
				}
				if d := time.Since(start); d > 60*time.Second {
					return fmt.Errorf("depth %d took %s", n, d)
				}
				if err := alive(); err != nil {
					return fmt.Errorf("depth %d: %w", n, err)
				}
			}
			fmt.Printf("INFO nesting %d (parens pass-through, parens, NOT, +0, OR): %s\n", n, strings.Join(res, "; "))
		}
		return nil
	})
	add("resource_raw_protocol_garbage", rawGarbage)
	add("resource_raw_long_data_and_param_mismatch", rawLongData)
	add("resource_raw_70k_placeholders", func() error {
		for _, q := range []string{
			"SELECT name FROM customers WHERE id IN (" + strings.TrimSuffix(strings.Repeat("?,", 70000), ",") + ")",
			"SELECT " + strings.TrimSuffix(strings.Repeat("?,", 70000), ","),
			"SELECT name FROM customers WHERE email IN (" + strings.TrimSuffix(strings.Repeat("?,", 70000), ",") + ")",
		} {
			rc, err := rawConnect("app", "app-test-password")
			if err != nil {
				return err
			}
			_, _, err = rc.prepare(q)
			rc.close()
			if err == nil {
				return errors.New("a statement with 70000 placeholders was prepared")
			}
			fmt.Printf("INFO 70000 placeholders %.40s...: %v\n", q, err)
		}
		return alive()
	})
	add("resource_raw_100k_prepares", func() error {
		rc, err := rawConnect("app", "app-test-password")
		if err != nil {
			return err
		}
		defer rc.close()
		start := time.Now()
		ok := 0
		for i := 0; i < 100000; i++ {
			if _, _, err := rc.prepare("SELECT name FROM customers WHERE id = ?"); err != nil {
				break
			}
			ok++
		}
		fmt.Printf("INFO 100k prepares on a protected table: %d accepted in %s\n", ok, time.Since(start).Round(time.Second))
		// limits.max_prepared_statements, default 1024 a session.
		if ok != 1024 {
			return fmt.Errorf("%d prepared statements accepted in one session, want 1024", ok)
		}
		pass := 0
		for i := 0; i < 17000; i++ {
			if _, _, err := rc.prepare("SELECT ? + 1"); err != nil {
				break
			}
			pass++
		}
		fmt.Printf("INFO pass-through prepares accepted before the backend limit: %d\n", pass)
		return alive()
	})
}

// ---- raw-store and log checks ----

func rawClean() error {
	raw := open(rawDSN())
	defer raw.Close()
	for _, t := range []string{"customers", "review_accounts", "rv_plain"} {
		rows, err := raw.Query("SELECT * FROM " + t)
		if err != nil {
			return err
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]sql.RawBytes, len(cols))
			dest := make([]any, len(cols))
			for i := range vals {
				dest[i] = &vals[i]
			}
			if err := rows.Scan(dest...); err != nil {
				rows.Close()
				return err
			}
			for i, v := range vals {
				if cols[i] == "name" || cols[i] == "note" || cols[i] == "id" {
					continue
				}
				low := strings.ToLower(string(v))
				for _, m := range markers {
					if strings.Contains(low, m) {
						rows.Close()
						return fmt.Errorf("plaintext marker stored in %s.%s", t, cols[i])
					}
				}
			}
		}
		rows.Close()
	}
	for _, p := range []string{"/var/lib/hushsql/audit.jsonl", "/var/lib/hushsql/shapes.json"} {
		b, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("%s not readable: %w", p, err)
		}
		low := strings.ToLower(string(b))
		for _, m := range markers {
			if strings.Contains(low, m) {
				return fmt.Errorf("plaintext marker in %s", p)
			}
		}
	}
	return nil
}

// ---- enforce mode ----

var learned = []string{
	"SELECT name FROM customers WHERE id = 11",
	"SELECT name FROM customers WHERE email = '" + base[0].email + "'",
	"SELECT id FROM customers WHERE id IN (11, 12)",
}

func registerEnforce(learn bool) {
	if learn {
		for i, q := range learned {
			q := q
			add(fmt.Sprintf("learn_%d", i), func() error {
				return with(plainU, func(s *sess) error {
					r, err := s.text(q)
					return checkOutcome(r, err, "ok")
				})
			})
		}
		return
	}
	add("enforce_learned_shapes_run", func() error {
		return with(plainU, func(s *sess) error {
			for _, q := range learned {
				r, err := s.text(q)
				if err := wantValOK(r, err); err != nil && !strings.Contains(q, "IN") {
					return fmt.Errorf("%q: %v", q, err)
				}
			}
			return nil
		})
	})
	var ps []probe
	for _, q := range []string{
		"SELECT name FROM customers WHERE id = 11 -- x", "SELECT/**/name/**/FROM customers WHERE id = 11",
		"SELECT name FROM customers WHERE id = 11 # x", "SELECT name FROM customers WHERE id = 11 /* x */",
		"select NAME from customers where ID = 12", "SELECT name FROM customers WHERE id = 12",
		"SELECT id FROM customers WHERE id IN (11, 12, 13)", "SELECT id FROM customers WHERE id IN (13)",
		"SELECT name FROM customers WHERE email = '" + base[1].email + "'",
	} {
		ps = append(ps, probe{q: q, want: "ok"})
	}
	for _, q := range []string{
		"SELECT name FROM customers WHERE id = 11 OR 1=1", "SELECT name FROM customers WHERE id = 11 LIMIT 1",
		"SELECT name FROM customers WHERE id = 11 UNION SELECT name FROM customers", "SELECT name FROM customers WHERE (id = 11)",
		"SELECT name FROM customers WHERE id = 11 --x",
		"SELECT name FROM customers WHERE id = 11; SELECT 1", "SELECT name FROM customers WHERE id = 11 AND SLEEP(1) = 0",
		"SELECT note FROM customers WHERE id = 11", "SELECT name FROM customers WHERE email = 'x' OR '1'='1'",
		"SELECT name FROM customers WHERE id = 11 ORDER BY email",
	} {
		ps = append(ps, probe{q: q, want: "HSH002"})
	}
	ps = append(ps,
		probe{q: "SELECT name FROM customers WHERE id = '11'", want: ""},
		probe{q: "SELECT name FROM customers WHERE id = 11.0", want: ""},
		probe{q: "SELECT name FROM customers WHERE ((id = 11))", want: ""},
		probe{q: "SELECT /*!50000 name */ FROM customers WHERE id = 11", want: "HSH"},
		probe{q: "SELECT /*!50000 email */ FROM customers WHERE id = 11", want: "HSH"},
	)
	add("enforce_refresh_forbidden", refreshForbidden)
	probeBoth("enforce", ps, plainU)
}

// outcome names the result of a statement for an INFO line.
func outcome(err error) string {
	if err == nil {
		return "accepted"
	}
	return errText(err)
}
