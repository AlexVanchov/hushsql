package wire

import (
	"strings"
	"testing"

	"github.com/go-mysql-org/go-mysql/client"
)

// SET sql_mode = DEFAULT takes the backend's global mode as it is now: it is checked again.
func TestFourthSQLModeIsCheckedAgainAfterSet(t *testing.T) {
	setMode := func(p *prodProxy, mode string) {
		p.fake.mu.Lock()
		p.fake.sqlMode = mode
		p.fake.queries = nil
		p.fake.mu.Unlock()
	}
	checks := func(p *prodProxy) int {
		p.fake.mu.Lock()
		defer p.fake.mu.Unlock()
		n := 0
		for _, q := range p.fake.queries {
			if q == modeQuery {
				n++
			}
		}
		return n
	}
	run := map[string]func(c *client.Conn, q string) error{
		"text": func(c *client.Conn, q string) error {
			_, err := c.Execute(q)
			return err
		},
		"prepared": func(c *client.Conn, q string) error {
			st, err := c.Prepare(q)
			if err != nil {
				return err
			}
			// The fake backend reports three parameters for every statement.
			_, err = st.Execute(1, 2, 3)
			return err
		},
	}
	for how, do := range run {
		for _, q := range []string{"SET sql_mode = DEFAULT", "SET SESSION sql_mode=DEFAULT", "SET @@session.sql_mode = DEFAULT", "SET @@SQL_MODE = default",
			"SET autocommit = 1, `sql_mode` = DEFAULT", "SET NAMES utf8mb4, sql_mode = DEFAULT", "SET LOCAL sql_mode /* c */ = DEFAULT"} {
			p := startProd(t, "", "")
			c := p.must(t)
			// The global mode changed after this session opened.
			setMode(p, "ANSI_QUOTES,STRICT_TRANS_TABLES")
			err := do(c, q)
			if err == nil || !strings.Contains(err.Error(), "HSH004") {
				t.Errorf("%s %q with a backend mode the parser does not share: %v", how, q, err)
			}
			if _, err := c.Execute("SELECT 1"); err == nil {
				t.Errorf("%s %q: the session went on in that mode", how, q)
			}
		}
		// A mode on the list: the session goes on, and it was looked at.
		p := startProd(t, "", "")
		c := p.must(t)
		setMode(p, "STRICT_ALL_TABLES")
		if err := do(c, "SET sql_mode = DEFAULT"); err != nil {
			t.Errorf("%s: %v", how, err)
		}
		if n := checks(p); n != 1 {
			t.Errorf("%s: the backend's mode was read %d times after the SET, want 1", how, n)
		}
		setMode(p, "STRICT_ALL_TABLES")
		if err := do(c, "SET autocommit = 1"); err != nil {
			t.Errorf("%s: %v", how, err)
		}
		for _, q := range []string{"SELECT 1", "SELECT @@sql_mode", "INSERT INTO t (a) VALUES ('SET sql_mode = DEFAULT')"} {
			if err := do(c, q); err != nil {
				t.Errorf("%s %q: %v", how, q, err)
			}
		}
		if n := checks(p); n != 0 {
			t.Errorf("%s: the backend's mode was read %d times after statements that do not set it", how, n)
		}
	}
}
