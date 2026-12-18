package wire

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
)

// A few addresses together could hold every slot without logging in.
func TestThirdUnauthenticatedTotal(t *testing.T) {
	for name, limits := range map[string]string{
		"default, half of max_connections": "limits: {max_connections: 6, max_unauthenticated_per_source: -1}\n",
		"max_unauthenticated":              "limits: {max_connections: 50, max_unauthenticated_per_source: -1, max_unauthenticated: 3}\n",
	} {
		p := startProd(t, "", limits)
		var open []net.Conn
		for i := 0; i < 3; i++ {
			nc, err := net.Dial("tcp", p.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer nc.Close()
			if b := firstPacket(t, nc); b[0] != 10 {
				t.Fatalf("%s: connection %d got no greeting", name, i)
			}
			open = append(open, nc)
		}
		nc, err := net.Dial("tcp", p.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer nc.Close()
		b := firstPacket(t, nc)
		if b[0] != mysql.ERR_HEADER || int(b[1])|int(b[2])<<8 != mysql.ER_CON_COUNT_ERROR || !strings.Contains(string(b), "HSH008") {
			t.Fatalf("%s: fourth unauthenticated connection: % x", name, b[:8])
		}
		// With one slot free, sessions log in one after the other and stay.
		open[0].Close()
		deadline := time.Now().Add(3 * time.Second)
		var sessions []*client.Conn
		for len(sessions) < 3 {
			c, err := p.connect("app", testPassword)
			if err != nil {
				if time.Now().After(deadline) {
					t.Fatalf("%s: logged-in sessions are counted against the cap: %v", name, err)
				}
				time.Sleep(20 * time.Millisecond)
				continue
			}
			defer c.Close()
			sessions = append(sessions, c)
		}
		p.srv.mu.Lock()
		n := p.srv.unauth
		p.srv.mu.Unlock()
		if n != 2 {
			t.Fatalf("%s: %d unauthenticated connections counted, want 2", name, n)
		}
		// A handshake that ends frees its slot.
		open[1].Close()
		open[2].Close()
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			p.srv.mu.Lock()
			n := p.srv.unauth
			p.srv.mu.Unlock()
			if n == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d slots still held after the handshakes ended", name, n)
			}
		}
		// A session that ends gives back nothing: its slot went at login.
		for _, c := range sessions {
			c.Close()
		}
		time.Sleep(100 * time.Millisecond)
		p.srv.mu.Lock()
		n = p.srv.unauth
		pre := len(p.srv.preAuth)
		p.srv.mu.Unlock()
		if n != 0 || pre != 0 {
			t.Fatalf("%s: after the sessions closed the count is %d, with %d sources", name, n, pre)
		}
	}
}

// A backend whose sessions start in a mode the parser does not share
// (ANSI_QUOTES: "x" is a name there, a string here) serves nobody.
func TestThirdBackendSQLModeMustBeOneTheParserShares(t *testing.T) {
	for _, mode := range []string{"ANSI_QUOTES,STRICT_TRANS_TABLES", "IGNORE_SPACE", "PIPES_AS_CONCAT", "NO_BACKSLASH_ESCAPES", "ANSI", "REAL_AS_FLOAT"} {
		p := startProd(t, "", "")
		p.fake.mu.Lock()
		p.fake.sqlMode = mode
		p.fake.mu.Unlock()
		if c, err := p.connect("app", testPassword); err == nil {
			c.Close()
			t.Errorf("backend sql_mode %s: session opened", mode)
		} else if !strings.Contains(err.Error(), "HSH004") {
			t.Errorf("backend sql_mode %s: %v", mode, err)
		}
	}
	p := startProd(t, "", "")
	c := p.must(t)
	if _, err := c.Execute("SELECT 1"); err != nil {
		t.Fatal(err)
	}
}

// What the parser skipped is not sent: the backend gets the tokens only.
func TestThirdPassThroughSendsTheParsedText(t *testing.T) {
	p := startProd(t, "", "")
	c := p.must(t)
	for q, want := range map[string]string{
		"SELECT 1 /* note */ -- tail":             "SELECT 1",
		"SELECT 1 --- '\n1 --\xA0x.a FROM t -- '": "",
		"SELECT 2 # c\n+ 3":                       "SELECT 2 + 3",
		"SELECT 4--5":                             "SELECT 4- -5",
		"BEGIN":                                   "BEGIN",
	} {
		p.fake.mu.Lock()
		p.fake.queries = nil
		p.fake.mu.Unlock()
		_, err := c.Execute(q)
		st, perr := c.Prepare(q)
		if perr == nil {
			st.Close()
		}
		p.fake.mu.Lock()
		got := append([]string(nil), p.fake.queries...)
		p.fake.mu.Unlock()
		if want == "" {
			if err == nil || perr == nil || len(got) != 0 {
				t.Errorf("%q: %v, %v, backend saw %q", q, err, perr, got)
			}
			continue
		}
		if err != nil || len(got) == 0 || got[0] != want {
			t.Errorf("%q: %v, backend saw %q, want %q", q, err, got, want)
		}
		for _, g := range got {
			if g != want {
				t.Errorf("%q: backend saw %q, want %q", q, g, want)
			}
		}
	}
}
