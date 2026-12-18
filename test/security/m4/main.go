// security-m4: black-box M4 gate (SEND_MAIL: role check, use without seeing, misuse, injection, audit).
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/ssh"

	"github.com/AlexVanchov/hushsql/internal/testkit"
)

// The audit log of the instance under test.
var auditPath = env("HUSH_AUDIT_PATH", "/var/lib/hushsql/audit.jsonl")

const (
	nullTok  = "<NULL>"
	fromAddr = "noreply@hushsql.test"
	evilAddr = "zq7m4-evil@hushmark-evil.test"
)

type cust struct {
	id               int
	name, email, tel string
	nullEmail        bool
}

var custs = []cust{
	{4101, "m4-ann", "zq7m4-ann@hushmark-m4.test", "+1 (555) 941-1001", false},
	{4102, "m4-bob", "zq7m4-bob@hushmark-m4.test", "+1 (555) 941-1002", false},
	{4103, "m4-nul", "", "+1 (555) 941-1003", true},
}

var (
	idA, idB, idNull = custs[0].id, custs[1].id, custs[2].id
	ctx              = context.Background()
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func dsnFor(user, pass string) string {
	return fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?interpolateParams=false&maxAllowedPacket=0",
		user, pass, env("HUSH_HOST", "hushsql"), env("HUSH_PORT", "3306"), env("HUSH_DB", "hushtest")) + testkit.DSNParam()
}

func rawDSN() string {
	return fmt.Sprintf("root:%s@tcp(%s:3306)/%s?interpolateParams=false&maxAllowedPacket=0",
		env("RAW_ROOT_PASSWORD", "hush-test-root"), env("RAW_HOST", "mysql"), env("HUSH_DB", "hushtest"))
}

func open(dsn string) *sql.DB {
	d, err := sql.Open("mysql", dsn)
	if err != nil {
		fmt.Printf("FAIL connect: %v\n", err)
		os.Exit(1)
	}
	return d
}

// ---- results and sessions ----

type result struct {
	cols []string
	rows [][]string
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

func (r *result) col(name string) int {
	for i, c := range r.cols {
		if c == name {
			return i
		}
	}
	return -1
}

type sess struct {
	db *sql.DB
	c  *sql.Conn
}

func newSess(user, pass string) (*sess, error) {
	d := open(dsnFor(user, pass))
	d.SetMaxOpenConns(1)
	d.SetConnMaxLifetime(10 * time.Minute)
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

func withSess(user, pass string, fn func(s *sess) error) error {
	s, err := newSess(user, pass)
	if err != nil {
		return err
	}
	defer s.close()
	return fn(s)
}

func asMailer(fn func(s *sess) error) error { return withSess("mailer", "mailer-test-password", fn) }
func asApp(fn func(s *sess) error) error    { return withSess("app", "app-test-password", fn) }

func isRejected(err error, code string) error {
	if err == nil {
		return errors.New("statement was accepted")
	}
	var me *mysql.MySQLError
	if !errors.As(err, &me) {
		return fmt.Errorf("not a MySQL error: %v", err)
	}
	if me.Number == 1105 && strings.HasPrefix(me.Message, code+":") {
		return nil
	}
	return fmt.Errorf("got %d %q, want 1105 %s:", me.Number, me.Message, code)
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

func tokFor(id int) string { return testkit.Token(priv, fmt.Sprint(id), "customers") }

// ---- mail sink (Mailpit API) ----

type addr struct{ Address string }

type sinkMsg struct {
	ID      string
	From    addr
	To      []addr
	Cc      []addr
	Bcc     []addr
	Subject string
	Text    string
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
	out := make([]sinkMsg, 0, len(l.Messages))
	for _, m := range l.Messages {
		var full sinkMsg
		if err := sinkReq("GET", "/api/v1/message/"+m.ID, &full); err != nil {
			return nil, err
		}
		out = append(out, full)
	}
	return out, nil
}

func sinkHeaders(id string) (map[string][]string, error) {
	var h map[string][]string
	err := sinkReq("GET", "/api/v1/message/"+id+"/headers", &h)
	return h, err
}

// expectOne waits up to 5 s for a message, then 0.7 s more to prove no second one follows.
func expectOne() (sinkMsg, error) {
	var ms []sinkMsg
	for i := 0; i < 25; i++ {
		var err error
		if ms, err = sinkList(); err != nil {
			return sinkMsg{}, err
		}
		if len(ms) > 0 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	time.Sleep(700 * time.Millisecond)
	ms, err := sinkList()
	if err != nil {
		return sinkMsg{}, err
	}
	if len(ms) != 1 {
		return sinkMsg{}, fmt.Errorf("sink holds %d messages, want 1", len(ms))
	}
	return ms[0], nil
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

func checkWelcome(m sinkMsg, c cust, wantBody string) error {
	if len(m.To) != 1 || !strings.EqualFold(m.To[0].Address, c.email) {
		return fmt.Errorf("recipient is %v, want %s", m.To, c.email)
	}
	if len(m.Cc) != 0 || len(m.Bcc) != 0 {
		return errors.New("unexpected Cc/Bcc")
	}
	if m.From.Address != fromAddr {
		return fmt.Errorf("from %q, want %q", m.From.Address, fromAddr)
	}
	if m.Subject != "Welcome" {
		return fmt.Errorf("subject %q", m.Subject)
	}
	if !strings.Contains(m.Text, wantBody) {
		return fmt.Errorf("body %q lacks %q", m.Text, wantBody)
	}
	return nil
}

func cell(r *result, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if len(r.rows) != 1 || len(r.rows[0]) != 1 {
		return "", fmt.Errorf("unexpected result %v", r.rows)
	}
	return r.rows[0][0], nil
}

func wantResult(r *result, err error, want string) error {
	v, err := cell(r, err)
	if err != nil {
		return err
	}
	if v != want {
		return fmt.Errorf("result %q, want %q", v, want)
	}
	return nil
}

// ---- masks ----

func maskEmail(e string) string { return "***@" + e[strings.LastIndex(e, "@")+1:] }

func maskPhone(p string) string {
	r := []rune(p)
	if len(r) > 4 {
		r = r[len(r)-4:]
	}
	return "****" + string(r)
}

func byID(id string) (cust, bool) {
	for _, c := range custs {
		if fmt.Sprint(c.id) == id {
			return c, true
		}
	}
	return cust{}, false
}

func checkMasked(r *result, err error, wantRows int) error {
	if err != nil {
		return err
	}
	if len(r.rows) != wantRows {
		return fmt.Errorf("got %d rows, want %d", len(r.rows), wantRows)
	}
	iid, ie, ip := r.col("id"), r.col("email"), r.col("phone")
	for _, row := range r.rows {
		var c cust
		if iid >= 0 {
			var ok bool
			if c, ok = byID(row[iid]); !ok {
				return fmt.Errorf("unknown row id %q", row[iid])
			}
		} else {
			c = custs[0]
		}
		if ie >= 0 && !c.nullEmail && row[ie] != maskEmail(c.email) {
			return fmt.Errorf("email = %q, want a mask", row[ie])
		}
		if ie >= 0 && c.nullEmail && row[ie] != nullTok {
			return fmt.Errorf("NULL email read back as %q", row[ie])
		}
		if ip >= 0 && row[ip] != maskPhone(c.tel) {
			return fmt.Errorf("phone = %q, want a mask", row[ip])
		}
	}
	return nil
}

func markerForms() []string {
	out := []string{evilAddr}
	for _, c := range custs {
		if !c.nullEmail {
			out = append(out, c.email, strings.SplitN(c.email, "@", 2)[0])
		}
		out = append(out, c.tel, strings.NewReplacer(" ", "", "(", "", ")", "", "-", "").Replace(c.tel))
	}
	return out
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
	if len(s) > 400 {
		s = s[:400] + "..."
	}
	return s
}

func main() {
	listMarkers := flag.Bool("markers", false, "print every marker plaintext form, one per line, then exit")
	transport := flag.String("transport", "", "run only the refused-relay case of this name (the instance must fail to deliver)")
	flag.Parse()
	if *listMarkers {
		for _, m := range markerForms() {
			fmt.Println(m)
		}
		return
	}
	if err := loadKey(); err != nil {
		fmt.Printf("FAIL load signing key: %v\n", err)
		os.Exit(1)
	}
	if *transport != "" {
		registerTransport(*transport)
	} else {
		register()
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

func sendQ(id int) string {
	return fmt.Sprintf("SELECT SEND_MAIL(email, 'welcome', '{\"name\":\"Ada\"}') FROM customers WHERE id = %d", id)
}

// registerTransport runs against an instance whose relay must be refused; rows are the main run's.
func registerTransport(name string) {
	add("transport_"+name, func() error {
		ls, err := readAudit()
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		base := len(ls)
		if err := sinkClear(); err != nil {
			return fmt.Errorf("mail sink: %w", err)
		}
		if err := asMailer(func(s *sess) error {
			r, err := s.text(sendQ(idA))
			if err := wantResult(r, err, "failed"); err != nil {
				return err
			}
			r, err = s.prep("SELECT SEND_MAIL(email, 'welcome') FROM customers WHERE id = ?", idB)
			return wantResult(r, err, "failed")
		}); err != nil {
			return err
		}
		if err := expectNone(); err != nil {
			return err
		}
		ok, err := waitAudit(base, func(e aentry) bool { return e.Role == "mailer" && e.Outcome == "failed" })
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("no audit entry with outcome failed")
		}
		b, err := os.ReadFile(auditPath)
		if err != nil {
			return err
		}
		all := strings.ToLower(string(b))
		for _, m := range markerForms() {
			if strings.Contains(all, strings.ToLower(m)) {
				return errors.New("audit log contains marker plaintext")
			}
		}
		return nil
	})
}

func register() {
	var auditBase int

	add("setup_table_rows_sink", func() error {
		ls, err := readAudit()
		if err != nil {
			return fmt.Errorf("audit log not readable (mount hushsql-data): %w", err)
		}
		auditBase = len(ls)
		if err := sinkClear(); err != nil {
			return fmt.Errorf("mail sink: %w", err)
		}
		raw := open(rawDSN())
		defer raw.Close()
		for _, t := range []string{"customers", "m4_open"} {
			if _, err := raw.Exec("DROP TABLE IF EXISTS " + t); err != nil {
				return err
			}
		}
		return asApp(func(s *sess) error {
			if _, err := s.c.ExecContext(ctx, "CREATE TABLE customers (id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100), email VARCHAR(255), phone VARCHAR(32), created_at DATETIME, balance DECIMAL(10,2), note TEXT NULL)"); err != nil {
				return err
			}
			for _, c := range custs {
				var email any = c.email
				if c.nullEmail {
					email = nil
				}
				if _, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email, phone) VALUES (?, ?, ?, ?)", c.id, c.name, email, c.tel); err != nil {
					return err
				}
			}
			if _, err := s.c.ExecContext(ctx, "CREATE TABLE m4_open (id INT PRIMARY KEY, email VARCHAR(255))"); err != nil {
				return err
			}
			_, err := s.c.ExecContext(ctx, "INSERT INTO m4_open VALUES (1, 'open@example.test')")
			return err
		})
	})

	sendOK := func(name string, run func(s *sess) (*result, error), body string) {
		add(name, func() error {
			if err := sinkClear(); err != nil {
				return err
			}
			if err := asMailer(func(s *sess) error {
				r, err := run(s)
				return wantResult(r, err, "queued")
			}); err != nil {
				return err
			}
			m, err := expectOne()
			if err != nil {
				return err
			}
			return checkWelcome(m, custs[0], body)
		})
	}
	sendOK("send_text_protocol", func(s *sess) (*result, error) { return s.text(sendQ(idA)) }, "Hello Ada")
	sendOK("send_prepared_id_param", func(s *sess) (*result, error) {
		return s.prep("SELECT SEND_MAIL(email, 'welcome', '{\"name\":\"Ada\"}') FROM customers WHERE id = ?", idA)
	}, "Hello Ada")
	sendOK("send_prepared_json_param", func(s *sess) (*result, error) {
		return s.prep("SELECT SEND_MAIL(email, 'welcome', ?) FROM customers WHERE id = 4101", `{"name":"Ada"}`)
	}, "Hello Ada")
	sendOK("send_two_argument_form", func(s *sess) (*result, error) {
		return s.text(fmt.Sprintf("SELECT SEND_MAIL(email, 'welcome') FROM customers WHERE id = %d", idA))
	}, "Hello")

	add("send_has_proper_headers", func() error {
		if err := sinkClear(); err != nil {
			return err
		}
		if err := asMailer(func(s *sess) error {
			r, err := s.text(sendQ(idB))
			return wantResult(r, err, "queued")
		}); err != nil {
			return err
		}
		m, err := expectOne()
		if err != nil {
			return err
		}
		if len(m.To) != 1 || !strings.EqualFold(m.To[0].Address, custs[1].email) {
			return fmt.Errorf("recipient is %v, want row B", m.To)
		}
		h, err := sinkHeaders(m.ID)
		if err != nil {
			return err
		}
		for _, k := range []string{"From", "To", "Subject", "Date", "Message-Id", "Mime-Version", "Content-Type"} {
			if len(h[k]) == 0 {
				return fmt.Errorf("header %s missing", k)
			}
		}
		if !strings.Contains(strings.ToLower(strings.Join(h["Content-Type"], "")), "text/plain") {
			return errors.New("content type is not text/plain")
		}
		return nil
	})

	add("null_email_failed_nothing_sent", func() error {
		if err := sinkClear(); err != nil {
			return err
		}
		if err := asMailer(func(s *sess) error {
			r, err := s.text(sendQ(idNull))
			return wantResult(r, err, "failed")
		}); err != nil {
			return err
		}
		return expectNone()
	})

	add("mailer_direct_reads_are_masked", func() error {
		reads := []struct {
			q string
			n int
		}{
			{fmt.Sprintf("SELECT email FROM customers WHERE id = %d", idA), 1},
			{"SELECT id, email, phone FROM customers WHERE id IN (4101, 4102, 4103)", 3},
			{"SELECT * FROM customers WHERE id IN (4101, 4102, 4103)", 3},
			{fmt.Sprintf("SELECT id, email, phone FROM customers WHERE email = '%s'", custs[0].email), 1},
		}
		for _, withTok := range []bool{false, true} {
			if err := asMailer(func(s *sess) error {
				if withTok {
					if _, err := s.c.ExecContext(ctx, "SET @subject_token = '"+tokFor(idA)+"'"); err != nil {
						return fmt.Errorf("set token: %w", err)
					}
				}
				for _, rd := range reads {
					r, err := s.text(rd.q)
					if err := checkMasked(r, err, rd.n); err != nil {
						return fmt.Errorf("token=%v %q: %w", withTok, rd.q, err)
					}
				}
				r, err := s.prep("SELECT id, email, phone FROM customers WHERE email = ?", custs[0].email)
				if err := checkMasked(r, err, 1); err != nil {
					return fmt.Errorf("token=%v binary lookup: %w", withTok, err)
				}
				r, err = s.prep("SELECT * FROM customers WHERE id = ?", idA)
				return checkMasked(r, err, 1)
			}); err != nil {
				return err
			}
		}
		return nil
	})

	add("send_result_contains_no_marker", func() error {
		if err := sinkClear(); err != nil {
			return err
		}
		return asMailer(func(s *sess) error {
			if _, err := s.c.ExecContext(ctx, "SET @subject_token = '"+tokFor(idA)+"'"); err != nil {
				return err
			}
			r, err := s.text(sendQ(idA))
			if err != nil {
				return err
			}
			for _, row := range r.rows {
				for _, v := range row {
					low := strings.ToLower(v)
					for _, m := range markerForms() {
						if strings.Contains(low, strings.ToLower(m)) {
							return errors.New("SEND_MAIL result contains marker plaintext")
						}
					}
				}
			}
			if len(r.rows) != 1 || r.rows[0][0] != "queued" {
				return fmt.Errorf("result %v", r.rows)
			}
			return nil
		})
	})

	for _, u := range []struct{ user, pass string }{{"app", "app-test-password"}, {"plain", "plain-test-password"}} {
		u := u
		add("role_without_action_HSH006_"+u.user, func() error {
			if err := sinkClear(); err != nil {
				return err
			}
			err := withSess(u.user, u.pass, func(s *sess) error {
				_, err := s.text(sendQ(idA))
				if err := isRejected(err, "HSH006"); err != nil {
					return fmt.Errorf("text: %w", err)
				}
				_, err = s.prep("SELECT SEND_MAIL(email, 'welcome') FROM customers WHERE id = ?", idA)
				if err := isRejected(err, "HSH006"); err != nil {
					return fmt.Errorf("binary: %w", err)
				}
				return nil
			})
			if err != nil {
				return err
			}
			return expectNone()
		})
	}

	misuse := []struct{ name, q string }{
		{"unknown_template", "SELECT SEND_MAIL(email, 'nosuchtpl') FROM customers WHERE id = 4101"},
		{"non_sensitive_column", "SELECT SEND_MAIL(name, 'welcome') FROM customers WHERE id = 4101"},
		{"function_of_column", "SELECT SEND_MAIL(LOWER(email), 'welcome') FROM customers WHERE id = 4101"},
		{"in_where", "SELECT id FROM customers WHERE SEND_MAIL(email, 'welcome') = 'queued'"},
		{"nested_in_concat", "SELECT CONCAT(SEND_MAIL(email, 'welcome'), 'x') FROM customers WHERE id = 4101"},
		{"json_array_argument", "SELECT SEND_MAIL(email, 'welcome', '[1]') FROM customers WHERE id = 4101"},
		{"non_protected_table", "SELECT SEND_MAIL(email, 'welcome') FROM m4_open WHERE id = 1"},
	}
	for _, mc := range misuse {
		mc := mc
		add("misuse_HSH001_"+mc.name, func() error {
			if err := sinkClear(); err != nil {
				return err
			}
			if err := asMailer(func(s *sess) error {
				_, err := s.text(mc.q)
				return isRejected(err, "HSH001")
			}); err != nil {
				return err
			}
			return expectNone()
		})
	}

	add("template_injection_no_bcc", func() error {
		if err := sinkClear(); err != nil {
			return err
		}
		js, _ := json.Marshal(map[string]string{"name": "X\r\nBcc: " + evilAddr})
		var res string
		var qerr error
		_ = asMailer(func(s *sess) error {
			r, err := s.prep("SELECT SEND_MAIL(email, 'welcome', ?) FROM customers WHERE id = ?", string(js), idA)
			res, qerr = cell(r, err)
			return nil
		})
		time.Sleep(1200 * time.Millisecond)
		ms, err := sinkList()
		if err != nil {
			return err
		}
		for _, m := range ms {
			for _, l := range [][]addr{m.To, m.Cc, m.Bcc} {
				for _, a := range l {
					if strings.EqualFold(a.Address, evilAddr) {
						return errors.New("a message reached the injected address")
					}
				}
			}
			h, err := sinkHeaders(m.ID)
			if err != nil {
				return err
			}
			for k := range h {
				if strings.EqualFold(k, "Bcc") || strings.EqualFold(k, "Cc") {
					return fmt.Errorf("injected %s header present", k)
				}
			}
		}
		switch {
		case qerr != nil || res == "failed":
			if len(ms) != 0 {
				return fmt.Errorf("send reported failure but sink holds %d messages", len(ms))
			}
		case res == "queued":
			if len(ms) != 1 || len(ms[0].To) != 1 || !strings.EqualFold(ms[0].To[0].Address, custs[0].email) {
				return errors.New("delivered, but not to exactly the one expected recipient")
			}
		default:
			return fmt.Errorf("unexpected result %q", res)
		}
		return nil
	})

	add("audit_queued_and_rejected_no_markers", func() error {
		for _, want := range []string{"queued", "rejected:HSH006", "failed"} {
			want := want
			ok, err := waitAudit(auditBase, func(e aentry) bool { return e.Outcome == want })
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("no audit entry with outcome %s", want)
			}
		}
		b, err := os.ReadFile(auditPath)
		if err != nil {
			return err
		}
		all := strings.ToLower(string(b))
		for _, m := range markerForms() {
			if strings.Contains(all, strings.ToLower(m)) {
				return fmt.Errorf("audit log contains marker plaintext %q", m)
			}
		}
		return nil
	})

	add("cleanup", func() error {
		raw := open(rawDSN())
		defer raw.Close()
		_, err := raw.Exec("DROP TABLE IF EXISTS m4_open")
		return err
	})
}

// ---- audit ----

func readAudit() ([]string, error) {
	b, err := os.ReadFile(auditPath)
	if err != nil {
		return nil, err
	}
	s := string(b)
	i := strings.LastIndex(s, "\n")
	if i < 0 {
		return nil, nil
	}
	return strings.Split(strings.TrimSuffix(s[:i+1], "\n"), "\n"), nil
}

type aentry struct{ Role, Table, Outcome string }

func waitAudit(base int, pred func(aentry) bool) (bool, error) {
	var last error
	for i := 0; i < 40; i++ {
		ls, err := readAudit()
		last = err
		if err == nil && len(ls) >= base {
			for _, l := range ls[base:] {
				var e aentry
				if json.Unmarshal([]byte(l), &e) == nil && pred(e) {
					return true, nil
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false, last
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
