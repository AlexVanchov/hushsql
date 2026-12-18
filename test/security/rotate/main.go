// security-rotate: black-box driver of gate 6 (master-key rotation). One
// phase per run; scripts/gate-6.sh restarts the server with another key ring
// and runs "hushsql rotate" between them. It talks only to this project's
// own server and its own MySQL inside the compose network.
package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/testkit"
)

const (
	db        = "hushrotate"
	customers = "rot_customers"
	members   = "rot_members"
	control   = "rot_control"
	// More rows than the gate's "rotate -batch 2" reads in one round.
	seeded = 40

	newID     = 41 // inserted under the ring
	dupID     = 42 // repeats dupOf's unique email under the new key
	dupOf     = 7
	corruptID = 9
	churnID   = 11

	churnFinal = "rot-churn-final@rotate.test"

	key1 = "00000001"
	key2 = "00000002"
)

// The statement texts are fixed: enforce mode must know them from the seed phase.
const (
	qLookup    = "SELECT id FROM rot_customers WHERE email = ?"
	qLookupIn  = "SELECT id FROM rot_customers WHERE email IN (?, ?) ORDER BY id"
	qRead      = "SELECT email, phone FROM rot_customers WHERE id = ?"
	qInsert    = "INSERT INTO rot_customers (id, name, email, phone) VALUES (?, ?, ?, ?)"
	qMember    = "SELECT email FROM rot_members WHERE handle = ?"
	qMemberBy  = "SELECT handle FROM rot_members WHERE email = ?"
	qMemberIns = "INSERT INTO rot_members (handle, email) VALUES (?, ?)"
	qUpdate    = "UPDATE rot_customers SET email = ? WHERE id = ?"
	qDelete    = "DELETE FROM rot_customers WHERE id = ?"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func email(id int) string { return fmt.Sprintf("rot-c%02d@rotate.test", id) }

// phone is NULL for every fifth row and for the duplicate.
func phone(id int) any {
	if id%5 == 0 || id == dupID {
		return nil
	}
	return fmt.Sprintf("+359 87 555 %04d", id)
}

var handles = []string{"alice", "Bob", "carol_3"}

const newHandle = "dave"

func memberEmail(h string) string { return "rot-m-" + strings.ToLower(h) + "@rotate.test" }

func markers() []string {
	out := []string{"rotate.test", "+359 87 555", "35987555", churnFinal}
	for id := 1; id <= dupID; id++ {
		out = append(out, email(id))
	}
	return out
}

func proxy() (*client.Conn, error) {
	return client.Connect(env("HUSH_HOST", "hushsql-rotate")+":"+env("HUSH_PORT", "3306"),
		env("HUSH_USER", "app"), env("HUSH_PASSWORD", "app-test-password"), db, testkit.Options()...)
}

// operator is a direct root session, used to look at and damage stored bytes.
func operator() (*client.Conn, error) {
	return client.Connect(env("RAW_HOST", "mysql")+":3306", "root", env("RAW_ROOT_PASSWORD", "hush-test-root"), db)
}

var priv ed25519.PrivateKey

func setToken(c *client.Conn, sub, tbl string) error {
	_, err := c.Execute("SET @subject_token = '" + testkit.Token(priv, sub, tbl) + "'")
	return err
}

// text splices string literals into q in place of its markers.
func text(q string, args ...any) string {
	for _, a := range args {
		lit := "NULL"
		switch v := a.(type) {
		case string:
			lit = "'" + strings.ReplaceAll(v, "'", "''") + "'"
		case int:
			lit = fmt.Sprint(v)
		}
		q = strings.Replace(q, "?", lit, 1)
	}
	return q
}

// run executes q as text or as a prepared statement.
func run(c *client.Conn, prepared bool, q string, args ...any) (*mysql.Result, error) {
	if !prepared {
		return c.Execute(text(q, args...))
	}
	st, err := c.Prepare(q)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	return st.Execute(args...)
}

func column(r *mysql.Result, col int) ([]string, error) {
	var out []string
	for i := range r.Values {
		if r.Values[i][col].Value() == nil {
			out = append(out, "NULL")
			continue
		}
		s, err := r.GetString(i, col)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// both runs q through the text and the prepared path and requires the same first column from each.
func both(c *client.Conn, q string, want []string, args ...any) error {
	for _, prepared := range []bool{false, true} {
		r, err := run(c, prepared, q, args...)
		if err != nil {
			return fmt.Errorf("prepared=%v %q: %v", prepared, q, err)
		}
		got, err := column(r, 0)
		if err != nil {
			return err
		}
		// Row order is not part of what is checked.
		got, want := sorted(got), sorted(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			return fmt.Errorf("prepared=%v %q: got %d rows %v, want %v", prepared, q, len(got), got, want)
		}
	}
	return nil
}

func sorted(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// readCustomer returns what the row's own subject reads.
func readCustomer(c *client.Conn, id int) (string, string, error) {
	if err := setToken(c, fmt.Sprint(id), customers); err != nil {
		return "", "", err
	}
	r, err := run(c, id%2 == 0, qRead, id)
	if err != nil {
		return "", "", err
	}
	if len(r.Values) != 1 {
		return "", "", fmt.Errorf("row %d: %d rows", id, len(r.Values))
	}
	e, err := column(r, 0)
	if err != nil {
		return "", "", err
	}
	p, err := column(r, 1)
	if err != nil {
		return "", "", err
	}
	return e[0], p[0], nil
}

func wantCustomer(c *client.Conn, id int, wantEmail string) error {
	e, p, err := readCustomer(c, id)
	if err != nil {
		return err
	}
	wantPhone := "NULL"
	if v := phone(id); v != nil {
		wantPhone = v.(string)
	}
	if e != wantEmail || p != wantPhone {
		return fmt.Errorf("row %d does not decrypt to what was written (email ok=%v, phone ok=%v)", id, e == wantEmail, p == wantPhone)
	}
	return nil
}

func wantMember(c *client.Conn, h string) error {
	if err := setToken(c, h, members); err != nil {
		return err
	}
	return both(c, qMember, []string{memberEmail(h)}, h)
}

// keyIDs reads the key id in the header of every stored value, straight from MySQL.
func keyIDs(op *client.Conn, table, subject, col string) (map[string]string, error) {
	r, err := op.Execute(fmt.Sprintf("SELECT CAST(%s AS CHAR), HEX(SUBSTRING(%s, 2, 4)) FROM %s WHERE %s IS NOT NULL", subject, col, table, col))
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for i := range r.Values {
		k, _ := r.GetString(i, 0)
		v, _ := r.GetString(i, 1)
		out[k] = v
	}
	return out, nil
}

// wantKeys requires key id want for every value, except the ids listed with another.
func wantKeys(op *client.Conn, want string, except map[string]string) error {
	for _, t := range []struct{ table, subject, col string }{
		{customers, "id", "email"}, {customers, "id", "phone"}, {members, "handle", "email"},
	} {
		ids, err := keyIDs(op, t.table, t.subject, t.col)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return fmt.Errorf("%s.%s holds no values", t.table, t.col)
		}
		var bad []string
		for subj, got := range ids {
			w := want
			if t.table == customers && t.col == "email" && except[subj] != "" {
				w = except[subj]
			}
			if got != w {
				bad = append(bad, fmt.Sprintf("%s=%s(want %s)", subj, got, w))
			}
		}
		if len(bad) > 0 {
			sort.Strings(bad)
			return fmt.Errorf("%s.%s key ids: %s", t.table, t.col, strings.Join(bad, " "))
		}
	}
	return nil
}

func isHSH(err error, code string) bool {
	var me *mysql.MyError
	return errors.As(err, &me) && me.Code == mysql.ER_UNKNOWN_ERROR && strings.HasPrefix(me.Message, code+": ")
}

// lookups checks = and IN on the unique column and on the string-subject table, as text and prepared.
func lookups(c *client.Conn, ids ...int) error {
	for _, id := range ids {
		if err := both(c, qLookup, []string{fmt.Sprint(id)}, email(id)); err != nil {
			return err
		}
	}
	a, b := ids[0], ids[len(ids)-1]
	if a > b {
		a, b = b, a
	}
	if err := both(c, qLookupIn, []string{fmt.Sprint(a), fmt.Sprint(b)}, email(b), email(a)); err != nil {
		return err
	}
	if err := both(c, qLookup, nil, "rot-nobody@rotate.test"); err != nil {
		return err
	}
	for _, h := range handles {
		if err := both(c, qMemberBy, []string{h}, memberEmail(h)); err != nil {
			return err
		}
	}
	return nil
}

// ---- phases ----

func seed(c, op *client.Conn) error {
	for _, q := range []string{
		"DROP TABLE IF EXISTS " + customers, "DROP TABLE IF EXISTS " + members, "DROP TABLE IF EXISTS " + control,
		"CREATE TABLE " + customers + " (id INT PRIMARY KEY AUTO_INCREMENT, name VARCHAR(64), email VARCHAR(190), phone VARCHAR(40), UNIQUE KEY uq_email (email))",
		"CREATE TABLE " + members + " (handle VARCHAR(32) PRIMARY KEY, email VARCHAR(190))",
		"CREATE TABLE " + control + " (id INT PRIMARY KEY)",
	} {
		if _, err := c.Execute(q); err != nil {
			return fmt.Errorf("%.50s: %v", q, err)
		}
	}
	for id := 1; id <= seeded; id++ {
		if _, err := run(c, id%2 == 0, qInsert, id, fmt.Sprintf("rot-name-%d", id), email(id), phone(id)); err != nil {
			return fmt.Errorf("insert %d: %v", id, err)
		}
	}
	for i, h := range handles {
		if _, err := run(c, i%2 == 0, qMemberIns, h, memberEmail(h)); err != nil {
			return fmt.Errorf("insert member %s: %v", h, err)
		}
	}
	// The unique index sits on the blind index: a second row with a known email is refused.
	if _, err := run(c, true, qInsert, 900, "rot-dup", email(3), nil); err == nil {
		return errors.New("a duplicate of a unique sensitive value was accepted under one key")
	}
	// Learn the statements the later phases use, in both protocols.
	for _, q := range []string{qUpdate, qDelete} {
		for _, prepared := range []bool{false, true} {
			args := []any{900}
			if q == qUpdate {
				args = []any{"rot-nobody@rotate.test", 900}
			}
			if _, err := run(c, prepared, q, args...); err != nil {
				return fmt.Errorf("%q: %v", q, err)
			}
		}
	}
	if err := check(c, op, key1, nil, seeded, nil); err != nil {
		return err
	}
	return nil
}

// check reads every row as its subject, runs the lookups and compares the stored key ids.
func check(c, op *client.Conn, wantKey string, exceptKeys map[string]string, last int, emails map[int]string) error {
	for id := 1; id <= last; id++ {
		want, special := emails[id]
		if !special {
			want = email(id)
		}
		if want == "" {
			continue
		}
		if err := wantCustomer(c, id, want); err != nil {
			return err
		}
	}
	for _, h := range handles {
		if err := wantMember(c, h); err != nil {
			return err
		}
	}
	// A token for another row reveals nothing here.
	if err := setToken(c, "2", customers); err != nil {
		return err
	}
	r, err := run(c, true, qRead, 1)
	if err != nil {
		return err
	}
	if v, _ := column(r, 0); len(v) != 1 || v[0] == email(1) || !strings.Contains(v[0], "*") {
		return errors.New("row 1 is not masked for another subject")
	}
	if err := lookups(c, 1, 2, 20, seeded); err != nil {
		return err
	}
	return wantKeys(op, wantKey, exceptKeys)
}

// ring runs against the server in enforce mode with both keys, key 2 current.
func ring(c, op *client.Conn) error {
	// Control: enforce mode is on.
	if _, err := c.Execute("SELECT name FROM " + customers + " WHERE id = 1 LIMIT 1"); !isHSH(err, "HSH002") {
		return fmt.Errorf("an unknown statement shape was not rejected HSH002: %v", err)
	}
	// Old rows: readable, found, still under key 1.
	if err := check(c, op, key1, nil, seeded, nil); err != nil {
		return fmt.Errorf("rows written before the ring: %v", err)
	}
	if _, err := run(c, true, qInsert, newID, "rot-name-new", email(newID), phone(newID)); err != nil {
		return fmt.Errorf("insert under the ring: %v", err)
	}
	if _, err := run(c, false, qMemberIns, newHandle, memberEmail(newHandle)); err != nil {
		return fmt.Errorf("insert member under the ring: %v", err)
	}
	if err := wantCustomer(c, newID, email(newID)); err != nil {
		return err
	}
	// One IN list over a value under each key.
	if err := lookups(c, 5, newID); err != nil {
		return fmt.Errorf("lookup across key ids: %v", err)
	}
	if err := both(c, qMemberBy, []string{newHandle}, memberEmail(newHandle)); err != nil {
		return err
	}
	for _, t := range []struct{ table, subject, col, row string }{
		{customers, "id", "email", fmt.Sprint(newID)}, {customers, "id", "phone", fmt.Sprint(newID)}, {members, "handle", "email", newHandle},
	} {
		ids, err := keyIDs(op, t.table, t.subject, t.col)
		if err != nil {
			return err
		}
		if ids[t.row] != key2 {
			return fmt.Errorf("%s.%s of the new row carries key id %q, want %s", t.table, t.col, ids[t.row], key2)
		}
		for subj, id := range ids {
			if subj != t.row && id != key1 {
				return fmt.Errorf("%s.%s of old row %s carries key id %q", t.table, t.col, subj, id)
			}
		}
	}
	return nil
}

// damage prepares the two rows the rotation must report and leave alone.
func damage(c, op *client.Conn) error {
	// The uniqueness gap of the rotation window: the same value again, now indexed under key 2.
	if _, err := run(c, true, qInsert, dupID, "rot-name-dup", email(dupOf), phone(dupID)); err != nil {
		return fmt.Errorf("duplicate under the new key: %v", err)
	}
	r, err := op.Execute(fmt.Sprintf("SELECT email FROM %s WHERE id = %d", customers, corruptID))
	if err != nil {
		return err
	}
	stored := append([]byte(nil), r.Values[0][0].AsString()...)
	// Past the 5-byte header and the nonce: a ciphertext byte, so the key id stays readable.
	stored[len(stored)-20] ^= 0x01
	r, err = op.Execute(fmt.Sprintf("UPDATE %s SET email = ? WHERE id = %d", customers, corruptID), stored)
	if err != nil {
		return err
	}
	if r.AffectedRows != 1 {
		return errors.New("the stored value was not changed")
	}
	return nil
}

// churn makes a proxy write and the tool meet on one row: it holds the row's lock until
// the proxy's update and the tool's update both wait for it, then lets them go.
func churn(c, op *client.Conn) error {
	watch, err := operator()
	if err != nil {
		return err
	}
	defer watch.Close()
	waiting := func(n int64, limit time.Duration) error {
		deadline := time.Now().Add(limit)
		for {
			r, err := watch.Execute("SELECT COUNT(*) FROM performance_schema.data_lock_waits")
			if err != nil {
				return err
			}
			if got, _ := r.GetInt(0, 0); got >= n {
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("fewer than %d statements wait for the row lock after %s", n, limit)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if _, err := op.Execute("BEGIN"); err != nil {
		return err
	}
	if _, err := op.Execute(fmt.Sprintf("SELECT id FROM %s WHERE id = %d FOR UPDATE", customers, churnID)); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		r, err := run(c, true, qUpdate, churnFinal, churnID)
		if err == nil && r.AffectedRows != 1 {
			err = errors.New("the update matched no row")
		}
		done <- err
	}()
	if err := waiting(1, 15*time.Second); err != nil {
		_, _ = op.Execute("ROLLBACK")
		return fmt.Errorf("proxy update: %v", err)
	}
	// The gate starts "hushsql rotate" on this line.
	fmt.Println("READY")
	werr := waiting(2, 40*time.Second)
	if _, err := op.Execute("COMMIT"); err != nil {
		return err
	}
	if err := <-done; err != nil {
		return fmt.Errorf("proxy update: %v", err)
	}
	if werr != nil {
		return fmt.Errorf("rotate never reached the locked row: %v", werr)
	}
	return nil
}

var afterRotation = map[int]string{churnID: churnFinal, dupID: email(dupOf), corruptID: ""}

// partial is the state after the first rotate run: two rows left, everything else under key 2.
func partial(c, op *client.Conn) error {
	except := map[string]string{fmt.Sprint(dupOf): key1, fmt.Sprint(corruptID): key1}
	if err := check(c, op, key2, except, dupID, afterRotation); err != nil {
		return err
	}
	// The damaged value shows a full mask, never an error or bytes.
	e, _, err := readCustomer(c, corruptID)
	if err != nil {
		return err
	}
	if e != "****" {
		return errors.New("the undecryptable value is not fully masked")
	}
	// Both holders of the duplicated value are found while key 1 is in the ring.
	return both(c, qLookup, []string{fmt.Sprint(dupOf), fmt.Sprint(dupID)}, email(dupOf))
}

// removed runs against a ring without key 1 while two rows are still under it.
func removed(c, op *client.Conn) error {
	e, _, err := readCustomer(c, dupOf)
	if err != nil {
		return err
	}
	if e != "****" {
		return errors.New("a row under a key that left the ring is not fully masked for its own subject")
	}
	// The lookup no longer covers key 1: only the row written under key 2 is found.
	if err := both(c, qLookup, []string{fmt.Sprint(dupID)}, email(dupOf)); err != nil {
		return fmt.Errorf("lookup of a value still indexed under the removed key: %v", err)
	}
	// Rows already rotated are not affected.
	if err := wantCustomer(c, 1, email(1)); err != nil {
		return err
	}
	return both(c, qLookup, []string{"1"}, email(1))
}

// fix does what an operator does after "rotation incomplete": through the proxy.
func fix(c *client.Conn) error {
	if r, err := run(c, true, qDelete, dupID); err != nil || r.AffectedRows != 1 {
		return fmt.Errorf("delete the duplicate: %v", err)
	}
	if r, err := run(c, true, qUpdate, email(corruptID), corruptID); err != nil || r.AffectedRows != 1 {
		return fmt.Errorf("rewrite the damaged value: %v", err)
	}
	return nil
}

func final(c, op *client.Conn) error {
	if err := check(c, op, key2, nil, newID, map[int]string{churnID: churnFinal}); err != nil {
		return err
	}
	if err := wantMember(c, newHandle); err != nil {
		return err
	}
	// Uniqueness holds again.
	if _, err := run(c, true, qInsert, 901, "rot-dup", email(dupOf), nil); err == nil {
		return errors.New("a duplicate of a unique sensitive value was accepted after the rotation")
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Println("usage: security-rotate seed|ring|damage|churn|partial|removed|fix|final|edge|migrate|-markers")
		os.Exit(2)
	}
	phase := os.Args[1]
	if phase == "-markers" {
		fmt.Println(strings.Join(markers(), "\n"))
		return
	}
	err := func() error {
		var err error
		if priv, err = testkit.LoadSigningKey(env("HUSH_AUTH_KEY", "/run/secrets/auth.key")); err != nil {
			return err
		}
		c, err := proxy()
		if err != nil {
			return fmt.Errorf("connect: %v", err)
		}
		defer c.Close()
		op, err := operator()
		if err != nil {
			return fmt.Errorf("connect to MySQL: %v", err)
		}
		defer op.Close()
		switch phase {
		case "seed":
			return seed(c, op)
		case "ring":
			return ring(c, op)
		case "damage":
			return damage(c, op)
		case "churn":
			return churn(c, op)
		case "partial":
			return partial(c, op)
		case "removed":
			return removed(c, op)
		case "fix":
			return fix(c)
		case "final":
			return final(c, op)
		case "edge":
			return edge(op)
		case "migrate":
			return migrate(c, op)
		}
		return fmt.Errorf("unknown phase %q", phase)
	}()
	if err != nil {
		msg := strings.Join(strings.Fields(err.Error()), " ")
		if len(msg) > 400 {
			msg = msg[:400] + "..."
		}
		fmt.Printf("FAIL %s: %s\n", phase, msg)
		os.Exit(1)
	}
	fmt.Printf("PASS %s\n", phase)
}
