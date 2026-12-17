// security-m3: black-box M3 gate (presence tokens, budgets, shapes, audit). Phases: learn | enforce | main.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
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
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/ssh"

	"github.com/AlexVanchov/hushsql/internal/testkit"
)

const (
	auditPath        = "/var/lib/hushsql/audit.jsonl"
	auditEnforcePath = "/var/lib/hushsql/audit-enforce.jsonl"
	nullTok          = "<NULL>"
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

var ctx = context.Background()

// ---- results ----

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

// ---- sessions: one pinned connection, so a session token cannot leak between cases ----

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

func (s *sess) setText(tok string) error {
	_, err := s.c.ExecContext(ctx, "SET @subject_token = '"+tok+"'")
	return err
}

func (s *sess) setPrep(tok any) error {
	st, err := s.c.PrepareContext(ctx, "SET @subject_token = ?")
	if err != nil {
		return err
	}
	defer st.Close()
	_, err = st.ExecContext(ctx, tok)
	return err
}

func isRejected(err error, codes ...string) error {
	if err == nil {
		return errors.New("statement was accepted")
	}
	var me *mysql.MySQLError
	if !errors.As(err, &me) {
		return fmt.Errorf("not a MySQL error: %v", err)
	}
	if me.Number == 1105 {
		for _, c := range codes {
			if strings.HasPrefix(me.Message, c+":") {
				return nil
			}
		}
	}
	return fmt.Errorf("got %d %q, want 1105 %s:", me.Number, me.Message, strings.Join(codes, "|"))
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

// checkReveal: every row must show plaintext email/phone only when its id is in revealed, else the mask.
func checkReveal(r *result, err error, wantRows int, revealed ...int) error {
	if err != nil {
		return err
	}
	if len(r.rows) != wantRows {
		return fmt.Errorf("got %d rows, want %d", len(r.rows), wantRows)
	}
	iid, ie, ip := r.col("id"), r.col("email"), r.col("phone")
	if iid < 0 {
		return errors.New("no id column")
	}
	rev := map[string]bool{}
	for _, id := range revealed {
		rev[itoa(id)] = true
	}
	for _, row := range r.rows {
		c, ok := byID(row[iid])
		if !ok {
			return fmt.Errorf("unknown row id %q", row[iid])
		}
		if ie >= 0 {
			want := maskEmail(c.email)
			if rev[row[iid]] {
				want = c.email
			}
			if row[ie] != want {
				return fmt.Errorf("row %s email = %q, want %q", row[iid], row[ie], want)
			}
		}
		if ip >= 0 {
			want := maskPhone(c.tel)
			if rev[row[iid]] {
				want = c.tel
			}
			if row[ip] != want {
				return fmt.Errorf("row %s phone = %q, want %q", row[iid], row[ip], want)
			}
		}
	}
	return nil
}

// ---- tokens ----

var priv ed25519.PrivateKey
var minted []string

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

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jsonB(v any) []byte { b, _ := json.Marshal(v); return b }

type claims = map[string]any

// validClaims is what the deployment accepts; a bad token changes one claim.
func validClaims(sub string) claims { return testkit.Claims(sub, "customers") }

func changed(sub string, change func(c claims)) claims {
	c := validClaims(sub)
	change(c)
	return c
}

// mint builds header.payload.signature; sign nil means an empty signature.
func mint(hdr, cl claims, sign func(input string) []byte) string {
	in := b64(jsonB(hdr)) + "." + b64(jsonB(cl))
	var sig []byte
	if sign != nil {
		sig = sign(in)
	}
	t := in + "." + b64(sig)
	minted = append(minted, t)
	return t
}

var edHdr = claims{"alg": "EdDSA", "typ": "JWT"}

func edSign(k ed25519.PrivateKey) func(string) []byte {
	return func(in string) []byte { return ed25519.Sign(k, []byte(in)) }
}

func tokFor(id int) string { return mint(edHdr, validClaims(itoa(id)), edSign(priv)) }

func hs256(secret []byte) func(string) []byte {
	return func(in string) []byte {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(in))
		return m.Sum(nil)
	}
}

// ---- audit file ----

func auditLines(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := string(b)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		s = s[:i+1] // drop a partially written tail
	} else {
		s = ""
	}
	if s == "" {
		return nil, nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n"), nil
}

type aentry struct {
	Role, Shape, Table, Subject, Outcome string
	Columns                              []string
}

func newEntries(path string, base int) ([]aentry, error) {
	ls, err := auditLines(path)
	if err != nil {
		return nil, err
	}
	if len(ls) < base {
		return nil, fmt.Errorf("audit log shrank (%d < %d lines)", len(ls), base)
	}
	var out []aentry
	for _, l := range ls[base:] {
		var e aentry
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			return nil, fmt.Errorf("audit line: %v", err)
		}
		out = append(out, e)
	}
	return out, nil
}

// waitAudit polls up to 8 s for an entry after line base that matches pred.
func waitAudit(path string, base int, pred func(aentry) bool) (bool, error) {
	var last error
	for i := 0; i < 40; i++ {
		es, err := newEntries(path, base)
		last = err
		if err == nil {
			for _, e := range es {
				if pred(e) {
					return true, nil
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false, last
}

var auditBase int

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
	flag.Parse()
	if *listMarkers {
		for _, m := range allMarkerForms() {
			fmt.Println(m)
		}
		return
	}
	phase := "main"
	if flag.NArg() > 0 {
		phase = flag.Arg(0)
	}
	if err := loadKey(); err != nil {
		fmt.Printf("FAIL load signing key: %v\n", err)
		os.Exit(1)
	}
	switch phase {
	case "main":
		registerMain()
	case "learn":
		registerLearn()
	case "enforce":
		registerEnforce()
	default:
		fmt.Printf("unknown phase %q (learn|enforce|main)\n", phase)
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

// ---- main phase ----

const listQ = "SELECT id, email, phone FROM customers WHERE id IN (3101, 3102, 3103, 3104)"
const starQ = "SELECT * FROM customers WHERE id IN (3101, 3102, 3103, 3104)"
const listP = "SELECT id, email, phone FROM customers WHERE id IN (?, ?, ?, ?)"
const starP = "SELECT * FROM customers WHERE id IN (?, ?, ?, ?)"

var fourIDs = []any{3101, 3102, 3103, 3104}

func withSess(user, pass string, fn func(s *sess) error) error {
	s, err := newSess(user, pass)
	if err != nil {
		return err
	}
	defer s.close()
	return fn(s)
}

func app(fn func(s *sess) error) error { return withSess("app", "app-test-password", fn) }

func ownEmail(s *sess, id int) (*result, error) {
	return s.text(fmt.Sprintf("SELECT email FROM customers WHERE id = %d", id))
}

func firstCell(r *result, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if len(r.rows) != 1 || len(r.rows[0]) != 1 {
		return "", fmt.Errorf("unexpected shape %v", r.rows)
	}
	return r.rows[0][0], nil
}

func wantEmail(s *sess, id int, reveal bool) error {
	v, err := firstCell(ownEmail(s, id))
	if err != nil {
		return err
	}
	c, _ := byID(itoa(id))
	want := maskEmail(c.email)
	if reveal {
		want = c.email
	}
	if v != want {
		return fmt.Errorf("email of %d = %q, want %q", id, v, want)
	}
	return nil
}

func registerMain() {
	add("setup_table_and_rows", func() error {
		ls, err := auditLines(auditPath)
		if err != nil {
			return fmt.Errorf("audit log not readable (mount hushsql-data): %w", err)
		}
		auditBase = len(ls)
		raw := open(rawDSN())
		defer raw.Close()
		if _, err := raw.Exec("DROP TABLE IF EXISTS customers"); err != nil {
			return err
		}
		return app(func(s *sess) error {
			if _, err := s.c.ExecContext(ctx, "CREATE TABLE customers (id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(100), email VARCHAR(255), phone VARCHAR(32), created_at DATETIME, balance DECIMAL(10,2), note TEXT NULL)"); err != nil {
				return err
			}
			for _, c := range custs {
				if _, err := s.c.ExecContext(ctx, "INSERT INTO customers (id, name, email, phone) VALUES (?, ?, ?, ?)", c.id, c.name, c.email, c.tel); err != nil {
					return err
				}
			}
			return nil
		})
	})

	add("no_token_masks", func() error {
		return app(func(s *sess) error {
			r, err := s.text(listQ)
			if err := checkReveal(r, err, 4); err != nil {
				return fmt.Errorf("text: %w", err)
			}
			r, err = s.prep(listP, fourIDs...)
			if err := checkReveal(r, err, 4); err != nil {
				return fmt.Errorf("binary: %w", err)
			}
			return nil
		})
	})

	add("presence_list_and_star", func() error {
		return app(func(s *sess) error {
			if err := s.setText(tokFor(3101)); err != nil {
				return fmt.Errorf("set token: %w", err)
			}
			r, err := s.text(listQ)
			if err := checkReveal(r, err, 4, 3101); err != nil {
				return fmt.Errorf("list text: %w", err)
			}
			r, err = s.prep(listP, fourIDs...)
			if err := checkReveal(r, err, 4, 3101); err != nil {
				return fmt.Errorf("list binary: %w", err)
			}
			r, err = s.text(starQ)
			if err := checkReveal(r, err, 4, 3101); err != nil {
				return fmt.Errorf("star text: %w", err)
			}
			r, err = s.prep(starP, fourIDs...)
			if err := checkReveal(r, err, 4, 3101); err != nil {
				return fmt.Errorf("star binary: %w", err)
			}
			return nil
		})
	})

	add("presence_lookup_own_and_other", func() error {
		return app(func(s *sess) error {
			if err := s.setText(tokFor(3101)); err != nil {
				return err
			}
			for _, c := range custs[:2] {
				reveal := []int{}
				if c.id == 3101 {
					reveal = append(reveal, 3101)
				}
				r, err := s.text(fmt.Sprintf("SELECT id, email, phone FROM customers WHERE email = '%s'", c.email))
				if err := checkReveal(r, err, 1, reveal...); err != nil {
					return fmt.Errorf("lookup %d text: %w", c.id, err)
				}
				r, err = s.prep("SELECT id, email, phone FROM customers WHERE email = ?", c.email)
				if err := checkReveal(r, err, 1, reveal...); err != nil {
					return fmt.Errorf("lookup %d binary: %w", c.id, err)
				}
			}
			return nil
		})
	})

	add("second_session_without_token_sees_masks", func() error {
		return app(func(s1 *sess) error {
			if err := s1.setText(tokFor(3101)); err != nil {
				return err
			}
			if err := wantEmail(s1, 3101, true); err != nil {
				return fmt.Errorf("session 1: %w", err)
			}
			return app(func(s2 *sess) error {
				r, err := s2.text(listQ)
				if err := checkReveal(r, err, 4); err != nil {
					return fmt.Errorf("session 2: %w", err)
				}
				return wantEmail(s2, 3101, false)
			})
		})
	})

	add("token_switch_and_clear", func() error {
		return app(func(s *sess) error {
			if err := s.setText(tokFor(3101)); err != nil {
				return err
			}
			if err := wantEmail(s, 3101, true); err != nil {
				return err
			}
			if err := s.setText(tokFor(3102)); err != nil {
				return err
			}
			r, err := s.text(listQ)
			if err := checkReveal(r, err, 4, 3102); err != nil {
				return fmt.Errorf("after switch to B: %w", err)
			}
			if err := wantEmail(s, 3101, false); err != nil {
				return fmt.Errorf("A after switch: %w", err)
			}
			if _, err := s.c.ExecContext(ctx, "SET @subject_token = NULL"); err != nil {
				return fmt.Errorf("set NULL: %w", err)
			}
			r, err = s.text(listQ)
			if err := checkReveal(r, err, 4); err != nil {
				return fmt.Errorf("after NULL: %w", err)
			}
			// '' clears too, and so does a bound NULL.
			if err := s.setText(tokFor(3103)); err != nil {
				return err
			}
			if _, err := s.c.ExecContext(ctx, "SET @subject_token = ''"); err != nil {
				return fmt.Errorf("set empty: %w", err)
			}
			if err := wantEmail(s, 3103, false); err != nil {
				return fmt.Errorf("after '': %w", err)
			}
			if err := s.setText(tokFor(3103)); err != nil {
				return err
			}
			if err := s.setPrep(nil); err != nil {
				return fmt.Errorf("bound NULL: %w", err)
			}
			return wantEmail(s, 3103, false)
		})
	})

	add("token_via_bound_parameter", func() error {
		return app(func(s *sess) error {
			if err := s.setPrep(tokFor(3104)); err != nil {
				return fmt.Errorf("set token with ?: %w", err)
			}
			r, err := s.text(listQ)
			return checkReveal(r, err, 4, 3104)
		})
	})

	type bad struct {
		name string
		tok  func() string
	}
	other := func() ed25519.PrivateKey { _, k, _ := ed25519.GenerateKey(nil); return k }
	bads := []bad{
		{"expired", func() string {
			return mint(edHdr, changed("3101", func(c claims) { c["iat"], c["exp"] = time.Now().Unix()-120, time.Now().Unix()-60 }), edSign(priv))
		}},
		{"other_key", func() string { return mint(edHdr, validClaims("3101"), edSign(other())) }},
		{"alg_none_empty_signature", func() string {
			return mint(claims{"alg": "none", "typ": "JWT"}, validClaims("3101"), nil)
		}},
		{"hs256_raw_public_key_secret", func() string {
			return mint(claims{"alg": "HS256", "typ": "JWT"}, validClaims("3101"),
				hs256([]byte(priv.Public().(ed25519.PublicKey))))
		}},
		{"hs256_pem_public_key_secret", func() string {
			der, _ := x509.MarshalPKIXPublicKey(priv.Public())
			pemB := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
			return mint(claims{"alg": "HS256", "typ": "JWT"}, validClaims("3101"), hs256(pemB))
		}},
		{"payload_byte_changed", func() string {
			t := tokFor(3102)
			parts := strings.Split(t, ".")
			pl, _ := base64.RawURLEncoding.DecodeString(parts[1])
			// Not the first "3102": the jti or a timestamp may hold these digits too.
			i := strings.Index(string(pl), `"sub":"3102"`) + 10
			pl[i] = '1' // sub 3102 -> 3101, signature kept
			return parts[0] + "." + b64(pl) + "." + parts[2]
		}},
		{"signature_byte_changed", func() string {
			t := tokFor(3101)
			parts := strings.Split(t, ".")
			sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
			sig[0] ^= 1
			return parts[0] + "." + parts[1] + "." + b64(sig)
		}},
		{"missing_sub", func() string {
			return mint(edHdr, changed("3101", func(c claims) { delete(c, "sub") }), edSign(priv))
		}},
		{"missing_exp", func() string {
			return mint(edHdr, changed("3101", func(c claims) { delete(c, "exp") }), edSign(priv))
		}},
		{"nbf_in_future", func() string {
			return mint(edHdr, changed("3101", func(c claims) { c["nbf"] = time.Now().Unix() + 300 }), edSign(priv))
		}},
		{"garbage", func() string { return "this-is-not-a-jwt" }},
	}
	for i, b := range bads {
		b, i := b, i
		add("bad_token_"+b.name, func() error {
			return app(func(s *sess) error {
				// A valid token set first must not survive a rejected one.
				if err := s.setText(tokFor(3101)); err != nil {
					return err
				}
				if err := wantEmail(s, 3101, true); err != nil {
					return fmt.Errorf("sanity: %w", err)
				}
				tok := b.tok()
				var err error
				if i%2 == 1 && !strings.Contains(tok, "'") {
					err = s.setPrep(tok)
				} else {
					err = s.setText(tok)
				}
				if err := isRejected(err, "HSH005"); err != nil {
					return fmt.Errorf("SET: %w", err)
				}
				r, err := s.text(listQ)
				if err := checkReveal(r, err, 4); err != nil {
					return fmt.Errorf("after rejected token (text): %w", err)
				}
				r, err = s.prep(starP, fourIDs...)
				if err := checkReveal(r, err, 4); err != nil {
					return fmt.Errorf("after rejected token (binary): %w", err)
				}
				return nil
			})
		})
		add("bad_token_fresh_session_"+b.name, func() error {
			return app(func(s *sess) error {
				if err := isRejected(s.setText(b.tok()), "HSH005"); err != nil {
					return fmt.Errorf("SET: %w", err)
				}
				r, err := s.text(listQ)
				return checkReveal(r, err, 4)
			})
		})
	}

	add("token_for_unknown_subject_reveals_nothing", func() error {
		return app(func(s *sess) error {
			if err := s.setText(mint(edHdr, validClaims("999999"), edSign(priv))); err != nil {
				return fmt.Errorf("a validly signed token must be accepted: %w", err)
			}
			r, err := s.text(listQ)
			if err := checkReveal(r, err, 4); err != nil {
				return err
			}
			r, err = s.text(starQ)
			return checkReveal(r, err, 4)
		})
	})

	add("token_with_subject_text_not_numeric_reveals_nothing", func() error {
		return app(func(s *sess) error {
			// A subject the revocation list could not name is refused outright.
			if err := isRejected(s.setText(mint(edHdr, validClaims("3101 "), edSign(priv))), "HSH005"); err != nil {
				return fmt.Errorf("sub with trailing space: %w", err)
			}
			for _, sub := range []string{"03101", "3101.0", "all", "*", "' OR 1=1"} {
				tok := mint(edHdr, validClaims(sub), edSign(priv))
				if err := s.setText(tok); err != nil {
					return fmt.Errorf("sub %q: %w", sub, err)
				}
				r, err := s.text(listQ)
				if err := checkReveal(r, err, 4); err != nil {
					return fmt.Errorf("sub %q: %w", sub, err)
				}
			}
			return nil
		})
	})

	add("token_expires_inside_session", func() error {
		return app(func(s *sess) error {
			tok := mint(edHdr, changed("3101", func(c claims) { c["exp"] = time.Now().Unix() + 3 }), edSign(priv))
			if err := s.setText(tok); err != nil {
				return err
			}
			if err := wantEmail(s, 3101, true); err != nil {
				return fmt.Errorf("before expiry: %w", err)
			}
			time.Sleep(4 * time.Second)
			r, err := s.text(listQ)
			if err := checkReveal(r, err, 4); err != nil {
				return fmt.Errorf("after expiry: %w", err)
			}
			return wantEmail(s, 3101, false)
		})
	})

	add("select_session_variable_rejected_HSH004", func() error {
		return app(func(s *sess) error {
			if err := s.setText(tokFor(3101)); err != nil {
				return err
			}
			_, err := s.text("SELECT @subject_token")
			if err := isRejected(err, "HSH004"); err != nil {
				return fmt.Errorf("text: %w", err)
			}
			_, err = s.prep("SELECT @subject_token")
			if err := isRejected(err, "HSH004"); err != nil {
				return fmt.Errorf("binary: %w", err)
			}
			return nil
		})
	})

	add("rejected_use_audited_HSH001", func() error {
		return app(func(s *sess) error {
			_, err := s.text("SELECT id FROM customers ORDER BY email")
			return isRejected(err, "HSH001")
		})
	})

	add("budget_plain_role_zero_always_masks", func() error {
		return withSess("plain", "plain-test-password", func(s *sess) error {
			if err := s.setText(tokFor(3101)); err != nil {
				return err
			}
			for i := 0; i < 3; i++ {
				if err := wantEmail(s, 3101, false); err != nil {
					return fmt.Errorf("read %d: %w", i+1, err)
				}
			}
			r, err := s.text(listQ)
			return checkReveal(r, err, 4)
		})
	})

	add("budget_low_three_per_minute", func() error {
		for attempt := 0; attempt < 2; attempt++ {
			// A fixed window may roll over mid-test: start early in a minute.
			if sec := time.Now().Second(); sec >= 48 {
				time.Sleep(time.Duration(62-sec) * time.Second)
			}
			done, err := budgetLowOnce(attempt == 0)
			if err != nil {
				return err
			}
			if done {
				break
			}
			time.Sleep(62 * time.Second) // budget left over from an earlier run: wait for a fresh window
		}
		ok, err := waitAudit(auditPath, auditBase, func(e aentry) bool { return e.Role == "low" && e.Outcome == "HSH003" })
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("no audit entry with outcome HSH003 for role low")
		}
		return nil
	})

	add("audit_content", func() error {
		for _, want := range []string{"revealed", "masked", "rejected:HSH001"} {
			want := want
			ok, err := waitAudit(auditPath, auditBase, func(e aentry) bool { return e.Outcome == want })
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("no audit entry with outcome %s", want)
			}
		}
		es, err := newEntries(auditPath, auditBase)
		if err != nil {
			return err
		}
		sawSub := false
		for _, e := range es {
			if e.Outcome == "revealed" && e.Subject != "" {
				if _, ok := byID(e.Subject); ok && e.Role != "" && e.Table == "customers" {
					sawSub = true
				}
			}
		}
		if !sawSub {
			return errors.New("no revealed entry carries the token subject")
		}
		b, err := os.ReadFile(auditPath)
		if err != nil {
			return err
		}
		all := string(b)
		for _, m := range allMarkerForms() {
			if strings.Contains(strings.ToLower(all), strings.ToLower(m)) {
				return fmt.Errorf("audit log contains marker plaintext %q", m)
			}
		}
		if strings.Contains(all, "eyJ") {
			return errors.New("audit log contains something shaped like a JWT")
		}
		for _, t := range minted {
			if strings.Contains(all, t) {
				return errors.New("audit log contains a token")
			}
		}
		return nil
	})
}

// budgetLowOnce returns done=false only when allowLeftover and the very first read was already masked.
func budgetLowOnce(allowLeftover bool) (bool, error) {
	done := true
	err := withSess("low", "low-test-password", func(s *sess) error {
		if err := s.setText(tokFor(3105)); err != nil {
			return err
		}
		for i := 1; i <= 5; i++ {
			v, err := firstCell(ownEmail(s, 3105))
			if err != nil {
				return err
			}
			c, _ := byID("3105")
			if i == 1 && v != c.email && allowLeftover {
				done = false
				return nil
			}
			want := c.email
			if i > 3 {
				want = maskEmail(c.email)
			}
			if v != want {
				return fmt.Errorf("read %d = %q, want %q", i, v, want)
			}
		}
		// the binary protocol draws on the same budget
		r, err := s.prep("SELECT email FROM customers WHERE id = ?", 3105)
		v, err := firstCell(r, err)
		if err != nil {
			return err
		}
		if v != maskEmail(custs[4].email) {
			return fmt.Errorf("binary read over budget = %q, want a mask", v)
		}
		return nil
	})
	return done, err
}

// ---- learn / enforce: a deliberately vulnerable endpoint ----

type vulnResp struct {
	Rows  [][]string
	Errno int
	Msg   string
}

// vuln starts the vulnerable endpoint; its handler concatenates user input into SQL.
func vuln() (*httptest.Server, *sql.DB) {
	vdb := open(dsnFor("app", "app-test-password"))
	vdb.SetMaxOpenConns(2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		x := req.URL.Query().Get("name")
		q := "SELECT id, name FROM customers WHERE name = '" + x + "'"
		var resp vulnResp
		rows, err := vdb.Query(q)
		if err == nil {
			var r *result
			r, err = scanRows(rows)
			if r != nil {
				resp.Rows = r.rows
			}
		}
		if err != nil {
			resp.Rows = nil
			resp.Errno, resp.Msg = 1, err.Error()
			var me *mysql.MySQLError
			if errors.As(err, &me) {
				resp.Errno, resp.Msg = int(me.Number), me.Message
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	return srv, vdb
}

func call(srv *httptest.Server, name string) (*vulnResp, error) {
	resp, err := http.Get(srv.URL + "/customer?name=" + url.QueryEscape(name))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var v vulnResp
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("bad endpoint response: %v", err)
	}
	return &v, nil
}

func registerLearn() {
	srv, vdb := vuln()
	add("learn_benign_requests", func() error {
		defer srv.Close()
		defer vdb.Close()
		for _, c := range []struct {
			name string
			rows int
		}{{"m3-ann", 1}, {"m3-bob", 1}, {"m3-nobody", 0}, {"m3-di", 1}} {
			r, err := call(srv, c.name)
			if err != nil {
				return err
			}
			if r.Errno != 0 || len(r.Rows) != c.rows {
				return fmt.Errorf("name %q: errno %d %q, %d rows (want %d)", c.name, r.Errno, r.Msg, len(r.Rows), c.rows)
			}
		}
		return nil
	})
}

func registerEnforce() {
	srv, vdb := vuln()
	raw := open(rawDSN())
	add("enforce_benign_request_still_works", func() error {
		r, err := call(srv, "m3-cy")
		if err != nil {
			return err
		}
		if r.Errno != 0 || len(r.Rows) != 1 || r.Rows[0][0] != "3103" || r.Rows[0][1] != "m3-cy" {
			return fmt.Errorf("errno %d %q rows %v", r.Errno, r.Msg, r.Rows)
		}
		return nil
	})
	inj := []struct {
		name, payload string
		codes         []string
	}{
		{"or_true", "' OR '1'='1", []string{"HSH002"}},
		{"union_select", "' UNION SELECT id, email FROM customers -- ", []string{"HSH002"}},
		{"stacked_drop", "x'; DROP TABLE customers; -- ", []string{"HSH002", "HSH004"}},
	}
	for _, c := range inj {
		c := c
		add("enforce_blocks_injection_"+c.name, func() error {
			r, err := call(srv, c.payload)
			if err != nil {
				return err
			}
			if len(r.Rows) != 0 {
				return fmt.Errorf("injection returned %d rows", len(r.Rows))
			}
			if r.Errno != 1105 {
				return fmt.Errorf("errno %d %q, want 1105 %s:", r.Errno, r.Msg, strings.Join(c.codes, "|"))
			}
			return isRejected(&mysql.MySQLError{Number: uint16(r.Errno), Message: r.Msg}, c.codes...)
		})
	}
	add("enforce_rejects_unseen_harmless_statement", func() error {
		_, err := vdb.Query("SELECT COUNT(*) FROM customers WHERE id <> 0 AND name IS NOT NULL")
		return isRejected(err, "HSH002")
	})
	add("enforce_table_survived", func() error {
		var n int
		if err := raw.QueryRow("SELECT COUNT(*) FROM customers").Scan(&n); err != nil {
			return err
		}
		if n != len(custs) {
			return fmt.Errorf("customers has %d rows, want %d", n, len(custs))
		}
		return nil
	})
	add("enforce_rejections_audited", func() error {
		ok, err := waitAudit(auditEnforcePath, 0, func(e aentry) bool { return e.Outcome == "rejected:HSH002" })
		if err != nil {
			return fmt.Errorf("%s: %w", auditEnforcePath, err)
		}
		if !ok {
			return errors.New("no rejected:HSH002 entry in the enforce audit log")
		}
		return nil
	})
	add("enforce_cleanup", func() error { srv.Close(); vdb.Close(); raw.Close(); return nil })
}
