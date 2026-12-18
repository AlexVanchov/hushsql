package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/testkit"
)

const (
	hsh008 = "HSH008"
	// ER_SECURE_TRANSPORT_REQUIRED
	erSecureTransport = 3159
	protected         = "review_accounts"
	// What the deployed policy sets or leaves at its default.
	maxPrepared    = 1024
	maxInList      = 1000
	maxParameters  = 4096
	maxResultRows  = 100000
	maxUserConns   = 100
	maxFailures    = 10
	lockout        = 3 * time.Second
	stmtTimeout    = 15 * time.Second
	handshakeLimit = 10 * time.Second
)

// ---- wire helpers ----

func readPacket(nc net.Conn) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(nc, h[:]); err != nil {
		return nil, err
	}
	b := make([]byte, int(h[0])|int(h[1])<<8|int(h[2])<<16)
	_, err := io.ReadFull(nc, b)
	return b, err
}

func writePacket(nc net.Conn, seq byte, b []byte) error {
	_, err := nc.Write(append([]byte{byte(len(b)), byte(len(b) >> 8), byte(len(b) >> 16), seq}, b...))
	return err
}

// greeting dials the server and returns its first packet's salt and capabilities.
func greeting() (net.Conn, []byte, uint32, error) {
	nc, err := net.DialTimeout("tcp", proxyAddr(), 5*time.Second)
	if err != nil {
		return nil, nil, 0, err
	}
	_ = nc.SetDeadline(time.Now().Add(20 * time.Second))
	hs, err := readPacket(nc)
	if err != nil || len(hs) < 40 || hs[0] != 10 {
		nc.Close()
		return nil, nil, 0, fmt.Errorf("no protocol-10 greeting (%v)", err)
	}
	p := 1 + strings.IndexByte(string(hs[1:]), 0) + 1 + 4
	salt := append([]byte(nil), hs[p:p+8]...)
	p += 8 + 1
	caps := uint32(binary.LittleEndian.Uint16(hs[p:]))
	p += 2 + 1 + 2
	caps |= uint32(binary.LittleEndian.Uint16(hs[p:])) << 16
	p += 2
	n := int(hs[p]) - 8
	if n < 13 {
		n = 13
	}
	p += 1 + 10
	salt = append(salt, hs[p:p+n-1]...)
	return nc, salt, caps, nil
}

func response(caps uint32, user string, auth []byte, plugin string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, caps)
	b = append(b, 0, 0, 0, 1, 45)
	b = append(b, make([]byte, 23)...)
	if user == "" {
		return b
	}
	b = append(b, user...)
	b = append(b, 0, byte(len(auth)))
	b = append(b, auth...)
	b = append(b, plugin...)
	return append(b, 0)
}

const baseCaps = mysql.CLIENT_PROTOCOL_41 | mysql.CLIENT_SECURE_CONNECTION | mysql.CLIENT_PLUGIN_AUTH | mysql.CLIENT_LONG_PASSWORD

// command sends one raw command on an established session.
func command(c *client.Conn, payload ...byte) ([]byte, error) {
	c.ResetSequence()
	if err := c.WritePacket(append([]byte{0, 0, 0, 0}, payload...)); err != nil {
		return nil, err
	}
	return c.ReadPacket()
}

func packetErr(p []byte) error {
	if len(p) >= 3 && p[0] == mysql.ERR_HEADER {
		msg := string(p[3:])
		if strings.HasPrefix(msg, "#") && len(msg) >= 6 {
			msg = msg[6:]
		}
		return mysql.NewError(binary.LittleEndian.Uint16(p[1:]), msg)
	}
	return nil
}

func withOptions(extra ...client.Option) []client.Option {
	return append(testkit.Options(), extra...)
}

// ---- tokens ----

func token(sub string) (string, error) {
	priv, err := testkit.LoadSigningKey(env("HUSH_AUTH_KEY", "/run/secrets/auth.key"))
	if err != nil {
		return "", err
	}
	return testkit.Token(priv, sub, protected), nil
}

// ---- metrics ----

func metricsURL() string {
	return "http://" + env("HUSH_HOST", "hushsql") + ":" + env("METRICS_PORT", "9104")
}

func httpGet(path string) (int, string, error) {
	hc := &http.Client{Timeout: 10 * time.Second}
	resp, err := hc.Get(metricsURL() + path)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b), err
}

var sample = regexp.MustCompile(`^([a-z_]+)(?:\{([a-z]+)="([^"]*)"\})? ([0-9]+)$`)

// scrape returns every sample as name{label} -> value.
func scrape() (map[string]int, error) {
	code, body, err := httpGet("/metrics")
	if err != nil || code != 200 {
		return nil, fmt.Errorf("GET /metrics: %d %v", code, err)
	}
	out := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		m := sample.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("unexpected metrics line %q", oneLine(line))
		}
		n, _ := strconv.Atoi(m[4])
		key := m[1]
		if m[2] != "" {
			key += "{" + m[3] + "}"
		}
		out[key] = n
	}
	return out, nil
}

// ---- cases ----

func registerHardened() {
	registerTLS()
	registerLimits()
	registerProtocol()
	registerOperability()
	registerTokens()
	registerAudit()
	registerSecond()
	// Last: they lock this container's address out for a few seconds.
	registerLockout()
	registerLockoutOpen()
}

func registerTLS() {
	add("tls:verified_login", func() error {
		if testkit.ClientTLS() == nil {
			return errors.New("HUSH_TLS_CA is not set: this suite needs the hardened deployment")
		}
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		// The session really runs inside TLS 1.2 or later.
		tc, ok := c.Conn.Conn.(*tls.Conn)
		if !ok {
			return fmt.Errorf("the client connection is %T, not TLS", c.Conn.Conn)
		}
		st := tc.ConnectionState()
		if st.Version < tls.VersionTLS12 || len(st.VerifiedChains) == 0 {
			return fmt.Errorf("TLS version %x, %d verified chains", st.Version, len(st.VerifiedChains))
		}
		_, err = c.Execute("SELECT 1")
		return err
	})

	// No credential exchange completes in cleartext: whatever the client
	// sends as its login, the only answer is an error packet and a hang-up.
	add("tls:plaintext_login_refused_on_the_wire", func() error {
		for _, u := range []user{appU, users[1], {"nobody", "nobody-test-password"}} {
			if _, err := client.Connect(proxyAddr(), u.name, u.pass, appDB); wantCode(err, erSecureTransport) != nil {
				return fmt.Errorf("%s without TLS: %v", u.name, err)
			}
		}
		for _, plugin := range []string{mysql.AUTH_NATIVE_PASSWORD, mysql.AUTH_CACHING_SHA2_PASSWORD, mysql.AUTH_CLEAR_PASSWORD, mysql.AUTH_SHA256_PASSWORD} {
			nc, salt, caps, err := greeting()
			if err != nil {
				return err
			}
			if caps&mysql.CLIENT_SSL == 0 {
				nc.Close()
				return errors.New("the greeting does not offer TLS")
			}
			var auth []byte
			switch plugin {
			case mysql.AUTH_NATIVE_PASSWORD:
				auth = mysql.CalcNativePassword(salt, []byte(appU.pass))
			case mysql.AUTH_CACHING_SHA2_PASSWORD:
				auth = mysql.CalcCachingSha2Password(salt, []byte(appU.pass))
			default:
				auth = append([]byte(appU.pass), 0)
			}
			if err := writePacket(nc, 1, response(baseCaps, appU.name, auth, plugin)); err != nil {
				nc.Close()
				return err
			}
			reply, err := readPacket(nc)
			if err != nil {
				nc.Close()
				return fmt.Errorf("%s: no reply: %v", plugin, err)
			}
			if wantCode(packetErr(reply), erSecureTransport) != nil {
				nc.Close()
				return fmt.Errorf("%s: cleartext login answered with packet type 0x%02x (%v)", plugin, reply[0], packetErr(reply))
			}
			// Nothing more: no auth switch, no request for the password, no OK.
			if more, err := readPacket(nc); err == nil {
				nc.Close()
				return fmt.Errorf("%s: a second packet (type 0x%02x) followed the refusal", plugin, more[0])
			}
			nc.Close()
		}
		return nil
	})

	add("tls:old_protocol_versions_refused", func() error {
		base := testkit.ClientTLS()
		try := func(min, max uint16) error {
			nc, _, _, err := greeting()
			if err != nil {
				return err
			}
			defer nc.Close()
			if err := writePacket(nc, 1, response(baseCaps|mysql.CLIENT_SSL, "", nil, "")); err != nil {
				return err
			}
			cfg := base.Clone()
			cfg.MinVersion, cfg.MaxVersion = min, max
			return tls.Client(nc, cfg).Handshake()
		}
		for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
			if err := try(v, v); err == nil {
				return fmt.Errorf("a TLS %x handshake was accepted", v)
			}
		}
		// Control: the same hand-made upgrade works with a current version.
		for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			if err := try(v, v); err != nil {
				return fmt.Errorf("TLS %x handshake: %v", v, err)
			}
		}
		return nil
	})

	add("tls:client_with_wrong_ca_refuses_server", func() error {
		wrong, err := testkit.CAConfig(env("HUSH_TLS_WRONG_CA", "/run/secrets/wrong-ca.pem"), env("HUSH_HOST", "hushsql"))
		if err != nil {
			return err
		}
		c, err := client.Connect(proxyAddr(), appU.name, appU.pass, appDB, testkit.OptionsFor(wrong)...)
		if err == nil {
			c.Close()
			return errors.New("a client that trusts another CA connected")
		}
		var ua x509.UnknownAuthorityError
		if !errors.As(err, &ua) && !strings.Contains(err.Error(), "unknown authority") {
			return fmt.Errorf("want a certificate verification error, got %v", err)
		}
		// The right CA under a name the certificate does not carry.
		named := testkit.ClientTLS().Clone()
		named.ServerName = "not-the-server.test"
		c, err = client.Connect(proxyAddr(), appU.name, appU.pass, appDB, testkit.OptionsFor(named)...)
		if err == nil {
			c.Close()
			return errors.New("the certificate was accepted for another host name")
		}
		return nil
	})

	add("tls:backend_account_needs_tls", func() error {
		// MySQL itself refuses the proxy's account without TLS (REQUIRE SSL).
		c, err := client.Connect(mysqlAddr(), env("BACKEND_USER", "hushproxy"), env("BACKEND_PASSWORD", "hushproxy-test-backend"), "")
		if err == nil {
			c.Close()
			return errors.New("MySQL took the backend account without TLS")
		}
		if err := wantCode(err, mysql.ER_ACCESS_DENIED_ERROR); err != nil {
			return err
		}
		c, err = backend()
		if err != nil {
			return fmt.Errorf("backend account over verified TLS: %v", err)
		}
		defer c.Close()
		// What the server's own backend sessions use.
		c2, err := operator()
		if err != nil {
			return err
		}
		defer c2.Close()
		r, err := c2.Execute("SELECT COUNT(*), SUM(connection_type = 'SSL/TLS') FROM performance_schema.threads WHERE processlist_user = '" + env("BACKEND_USER", "hushproxy") + "'")
		if err != nil {
			return err
		}
		all, _ := r.GetInt(0, 0)
		enc, _ := r.GetInt(0, 1)
		if all < 1 || all != enc {
			return fmt.Errorf("%d backend sessions, %d of them over TLS", all, enc)
		}
		return nil
	})
}

func registerLimits() {
	add("limits:setup", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		for _, q := range []string{
			"DROP TABLE IF EXISTS " + protected,
			"CREATE TABLE " + protected + " (id INT PRIMARY KEY, email VARCHAR(100))",
			"INSERT INTO " + protected + " (id, email) VALUES (1, 'prod-one@limits.test'), (2, 'prod-two@limits.test')",
		} {
			if _, err := c.Execute(q); err != nil {
				return fmt.Errorf("%.60s: %v", q, err)
			}
		}
		return nil
	})

	add("limits:100k_prepares_capped", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		var first error
		ok := 0
		for i := 0; i < 100000; i++ {
			q := "SELECT ? + 1"
			if i%2 == 1 {
				q = "SELECT email FROM " + protected + " WHERE id = ?"
			}
			if _, err := c.Prepare(q); err != nil {
				if first == nil {
					first = err
				}
				if e := wantHSH(err, hsh008); e != nil {
					return fmt.Errorf("prepare %d: %v", i, e)
				}
				// Every later prepare is refused too; a few are enough.
				if i > ok+50 {
					break
				}
				continue
			}
			ok++
		}
		if ok != maxPrepared {
			return fmt.Errorf("%d prepared statements accepted in one session, want %d", ok, maxPrepared)
		}
		// The session and its existing statements go on.
		if _, err := c.Execute("SELECT 1"); err != nil {
			return fmt.Errorf("session after the limit: %v", err)
		}
		info("100 000 prepares in one session: %d accepted, then %v", ok, first)
		return nil
	})

	add("limits:prepared_slots_freed_on_close", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		for i := 0; i < 3*maxPrepared; i++ {
			st, err := c.Prepare("SELECT ? + 1")
			if err != nil {
				return fmt.Errorf("prepare %d after closing the earlier ones: %v", i, err)
			}
			if err := st.Close(); err != nil {
				return err
			}
		}
		return nil
	})

	add("limits:17MB_query_refused", func() error {
		for _, q := range []string{
			"SELECT LENGTH('" + strings.Repeat("x", 17<<20) + "')",
			"SELECT id FROM " + protected + " WHERE email = '" + strings.Repeat("x", 17<<20) + "'",
		} {
			c, err := proxy(appU, appDB)
			if err != nil {
				return err
			}
			_, err = c.Execute(q)
			_, after := c.Execute("SELECT 1")
			c.Close()
			// Over max_packet_bytes: refused from the packet header and the connection ends. A client
			// still writing the body may see the reset before it reads the error packet.
			if err == nil {
				return fmt.Errorf("%.40s...: accepted", q)
			}
			var me *mysql.MyError
			if errors.As(err, &me) && me.Code != mysql.ER_NET_PACKET_TOO_LARGE {
				return fmt.Errorf("%.40s...: want error 1153, got %v", q, err)
			}
			if after == nil {
				return errors.New("the connection survived an oversized packet")
			}
		}
		// On the wire: one protocol packet carries at most 16 MiB - 1, which is within the limit. The
		// header of the packet that continues it is refused; its body is never sent here.
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		nc := c.Conn.Conn
		_ = nc.SetDeadline(time.Now().Add(20 * time.Second))
		first := make([]byte, 4+0xffffff)
		copy(first, []byte{0xff, 0xff, 0xff, 0, mysql.COM_QUERY})
		copy(first[5:], "SELECT '")
		for i := 13; i < len(first); i++ {
			first[i] = 'x'
		}
		if _, err := nc.Write(first); err != nil {
			return err
		}
		if _, err := nc.Write([]byte{0, 0, 0x10, 1}); err != nil {
			return err
		}
		reply, err := readPacket(nc)
		if err != nil {
			return fmt.Errorf("no answer to an oversized packet header: %v", err)
		}
		if err := wantCode(packetErr(reply), mysql.ER_NET_PACKET_TOO_LARGE); err != nil {
			return fmt.Errorf("oversized packet header: %v", err)
		}
		if _, err := readPacket(nc); err == nil {
			return errors.New("the connection stays open after an oversized packet header")
		}
		return nil
	})

	add("limits:5MB_query_rejected", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		for _, q := range []string{
			"SELECT LENGTH('" + strings.Repeat("x", 5<<20) + "')",
			"SELECT id FROM " + protected + " WHERE email = '" + strings.Repeat("x", 5<<20) + "'",
		} {
			// Over max_query_bytes, under the packet limit: HSH008, session goes on.
			_, err := c.Execute(q)
			if err := wantHSH(err, hsh008); err != nil {
				return fmt.Errorf("text %.40s...: %v", q, err)
			}
			_, err = c.Prepare(q)
			if err := wantHSH(err, hsh008); err != nil {
				return fmt.Errorf("prepare %.40s...: %v", q, err)
			}
		}
		// Control: 3 MB is under the limit.
		r, err := c.Execute("SELECT LENGTH('" + strings.Repeat("x", 3<<20) + "')")
		if err != nil {
			return fmt.Errorf("3 MB statement: %v", err)
		}
		if n, _ := r.GetInt(0, 0); n != 3<<20 {
			return fmt.Errorf("3 MB statement returned %d", n)
		}
		return nil
	})

	add("limits:10k_in_list_rejected", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		list := func(n int) (string, string, []any) {
			lits, marks, args := make([]string, n), make([]string, n), make([]any, n)
			for i := range lits {
				v := fmt.Sprintf("prod-in-%05d@limits.test", i)
				lits[i], marks[i], args[i] = "'"+v+"'", "?", v
			}
			lits[n-1], args[n-1] = "'prod-one@limits.test'", "prod-one@limits.test"
			return strings.Join(lits, ","), strings.Join(marks, ","), args
		}
		sel := "SELECT id FROM " + protected + " WHERE email IN ("
		for _, n := range []int{10000, maxInList + 1} {
			lits, marks, args := list(n)
			_, err := c.Execute(sel + lits + ")")
			if err := wantHSH(err, hsh008); err != nil {
				return fmt.Errorf("text, %d values: %v", n, err)
			}
			st, err := c.Prepare(sel + marks + ")")
			if err == nil {
				_, err = st.Execute(args...)
			}
			if err := wantHSH(err, hsh008); err != nil {
				return fmt.Errorf("prepared, %d values: %v", n, err)
			}
			for _, q := range []string{
				"UPDATE " + protected + " SET email = 'prod-never@limits.test' WHERE email IN (" + lits + ")",
				"DELETE FROM " + protected + " WHERE email IN (" + lits + ")",
			} {
				_, err = c.Execute(q)
				if err := wantHSH(err, hsh008); err != nil {
					return fmt.Errorf("%.30s, %d values: %v", q, n, err)
				}
			}
		}
		// Control: a list at the limit still finds its row, in both protocols.
		lits, marks, args := list(maxInList)
		r, err := c.Execute(sel + lits + ")")
		if err != nil || len(r.Values) != 1 {
			return fmt.Errorf("text, %d values: %v", maxInList, err)
		}
		st, err := c.Prepare(sel + marks + ")")
		if err != nil {
			return fmt.Errorf("prepare, %d values: %v", maxInList, err)
		}
		r, err = st.Execute(args...)
		if err != nil || len(r.Values) != 1 {
			return fmt.Errorf("prepared, %d values: %v", maxInList, err)
		}
		return nil
	})

	add("limits:too_many_parameters_rejected", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		marks := func(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }
		_, err = c.Prepare("SELECT email FROM " + protected + " WHERE id IN (" + marks(maxParameters+1) + ")")
		if err := wantHSH(err, hsh008); err != nil {
			return fmt.Errorf("%d parameters on a protected table: %v", maxParameters+1, err)
		}
		st, err := c.Prepare("SELECT email FROM " + protected + " WHERE id IN (" + marks(maxParameters) + ")")
		if err != nil {
			return fmt.Errorf("%d parameters on a protected table: %v", maxParameters, err)
		}
		return st.Close()
	})

	add("limits:1MB_mail_json_rejected", func() error {
		c, err := proxy(users[1], appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		big := `{"name":"` + strings.Repeat("z", 1<<20) + `"}`
		_, err = c.Execute("SELECT SEND_MAIL(email, 'welcome', '" + big + "') FROM " + protected + " WHERE id = 1")
		if err := wantHSH(err, hsh008); err != nil {
			return fmt.Errorf("text: %v", err)
		}
		st, err := c.Prepare("SELECT SEND_MAIL(email, 'welcome', ?) FROM " + protected + " WHERE id = 1")
		if err != nil {
			return fmt.Errorf("prepare: %v", err)
		}
		_, err = st.Execute(big)
		if err := wantHSH(err, hsh008); err != nil {
			return fmt.Errorf("prepared: %v", err)
		}
		_, err = c.Execute("SELECT 1")
		return err
	})

	add("limits:huge_protected_result_rejected", func() error {
		// Filled past the row limit straight in the store: NULL needs no encryption.
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		for _, q := range []string{
			"SET SESSION cte_max_recursion_depth = 200000",
			fmt.Sprintf("INSERT INTO %s.%s (id) WITH RECURSIVE n (i) AS (SELECT 1000 UNION ALL SELECT i + 1 FROM n WHERE i < %d) SELECT i FROM n", appDB, protected, 1000+maxResultRows),
		} {
			if _, err := op.Execute(q); err != nil {
				return fmt.Errorf("%.50s: %v", q, err)
			}
		}
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.Execute("SELECT id, email FROM " + protected)
		if err := wantHSH(err, hsh008); err != nil {
			return fmt.Errorf("%d rows of a protected table: %v", maxResultRows+3, err)
		}
		st, err := c.Prepare("SELECT id, email FROM " + protected + " WHERE id > ?")
		if err == nil {
			_, err = st.Execute(0)
		}
		if err := wantHSH(err, hsh008); err != nil {
			return fmt.Errorf("prepared: %v", err)
		}
		// Control: the session goes on and a bounded read works.
		r, err := c.Execute("SELECT id, email FROM " + protected + " ORDER BY id LIMIT 5000")
		if err != nil || len(r.Values) != 5000 {
			return fmt.Errorf("bounded read after the rejection: %v", err)
		}
		_, err = op.Execute(fmt.Sprintf("DELETE FROM %s.%s WHERE id >= 1000", appDB, protected))
		return err
	})

	add("limits:huge_result_bytes_ends_session", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		// 128 rows of 1 MB: twice max_result_bytes, on a table that is not protected.
		var from []string
		for i := 0; i < 7; i++ {
			from = append(from, fmt.Sprintf("%s t%d", table, i))
		}
		_, err = c.Execute("SELECT REPEAT('x', 1048576) FROM " + strings.Join(from, ", "))
		if err := wantHSH(err, hsh008); err != nil {
			return err
		}
		// The rest of the result was not read: the backend connection, and so the session, is gone.
		if _, err := c.Execute("SELECT 1"); err == nil {
			return errors.New("the session survived an abandoned result")
		}
		c2, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c2.Close()
		_, err = c2.Execute("SELECT 1")
		return err
	})

	add("limits:statement_timeout", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		// A SELECT is stopped by MySQL itself (max_execution_time set by the
		// server). Waiting functions are rejected, so the statement is a join
		// too large to finish.
		const slow = "SELECT COUNT(*) FROM information_schema.columns a, information_schema.columns b, information_schema.columns c, information_schema.columns d"
		start := time.Now()
		_, err = c.Execute(slow)
		d := time.Since(start)
		if err == nil {
			return fmt.Errorf("the slow SELECT finished after %s", d.Round(time.Second))
		}
		if d < stmtTimeout-time.Second || d > stmtTimeout+4*time.Second {
			return fmt.Errorf("the slow SELECT ended after %s: %s", d.Round(time.Second), oneLine(err.Error()))
		}
		info("slow SELECT with statement_timeout %s: %s after %s", stmtTimeout, oneLine(err.Error()), d.Round(time.Second))
		c.Close()

		// Other statements have no such limit in MySQL: the proxy's deadline
		// ends them. This one waits for a row lock another session holds.
		holder, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer holder.Close()
		if err := execAll(holder, "BEGIN", "UPDATE "+table+" SET v = 'held' WHERE id = 1"); err != nil {
			return err
		}
		c, err = proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		start = time.Now()
		_, err = c.Execute("UPDATE " + table + " SET v = 'slept' WHERE id = 1")
		d = time.Since(start)
		if e := wantHSH(err, hsh008); e != nil {
			return fmt.Errorf("after %s: %v", d.Round(time.Second), e)
		}
		if d < stmtTimeout || d > stmtTimeout+12*time.Second {
			return fmt.Errorf("the deadline hit after %s", d.Round(time.Second))
		}
		if _, err := c.Execute("SELECT 1"); err == nil {
			return errors.New("the session survived its statement deadline")
		}
		if _, err := holder.Execute("ROLLBACK"); err != nil {
			return err
		}
		// The statement was killed on the backend, not left running.
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		for i := 0; ; i++ {
			n, err := scalar(op, "SELECT COUNT(*) FROM information_schema.processlist WHERE info LIKE 'UPDATE "+table+" SET v = ''slept''%'")
			if err != nil {
				return err
			}
			if n == "0" {
				break
			}
			if i == 10 {
				return errors.New("the timed-out statement still runs on the backend")
			}
			time.Sleep(500 * time.Millisecond)
		}
		v, err := scalar(op, "SELECT v FROM "+appDB+"."+table+" WHERE id = 1")
		if err != nil || v != "one" {
			return fmt.Errorf("the timed-out update took effect: %q %v", v, err)
		}
		info("UPDATE waiting for a row lock: ended by the proxy after %s, backend statement killed", d.Round(time.Second))
		return nil
	})

	add("limits:silent_client_dropped_at_handshake", func() error {
		nc, _, _, err := greeting()
		if err != nil {
			return err
		}
		defer nc.Close()
		start := time.Now()
		_ = nc.SetDeadline(time.Now().Add(handshakeLimit + 10*time.Second))
		_, err = io.Copy(io.Discard, nc)
		d := time.Since(start)
		if err != nil {
			return fmt.Errorf("a client that never answers the greeting is still connected after %s", d.Round(time.Second))
		}
		if d < handshakeLimit-2*time.Second {
			return fmt.Errorf("dropped after only %s", d.Round(time.Second))
		}
		return nil
	})

	add("limits:connections_per_user", func() error {
		low := users[3]
		var open []*client.Conn
		defer func() {
			for _, c := range open {
				c.Close()
			}
		}()
		for i := 0; i < maxUserConns; i++ {
			c, err := proxy(low, appDB)
			if err != nil {
				return fmt.Errorf("session %d: %v", i+1, err)
			}
			open = append(open, c)
		}
		_, err := proxy(low, appDB)
		var me *mysql.MyError
		if !errors.As(err, &me) || me.Code != mysql.ER_CON_COUNT_ERROR || !strings.HasPrefix(me.Message, hsh008+": ") {
			return fmt.Errorf("session %d of one user: %v", maxUserConns+1, err)
		}
		// Another user is not affected, and a closed session frees its slot.
		c, err := proxy(appU, appDB)
		if err != nil {
			return fmt.Errorf("another user: %v", err)
		}
		c.Close()
		open[0].Close()
		for i := 0; ; i++ {
			c, err = proxy(low, appDB)
			if err == nil {
				open[0] = c
				return nil
			}
			if i == 20 {
				return fmt.Errorf("slot not freed: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	})

	add("limits:backend_exhaustion_is_a_clean_error", func() error {
		// More sessions than MySQL takes (max_connections 151), fewer than the proxy's own limit.
		var open []*client.Conn
		defer func() {
			for _, c := range open {
				c.Close()
			}
		}()
		refused := 0
		for i := 0; i < 180; i++ {
			c, err := proxy(users[i%3], appDB)
			if err == nil {
				open = append(open, c)
				continue
			}
			var me *mysql.MyError
			if !errors.As(err, &me) || me.Code != mysql.ER_CON_COUNT_ERROR {
				return fmt.Errorf("session %d: %v", i+1, err)
			}
			if strings.Contains(me.Message, "hushproxy") || strings.Contains(me.Message, "mysql:") {
				return errors.New("the refusal names the backend")
			}
			refused++
		}
		if refused == 0 {
			return errors.New("180 sessions were all accepted")
		}
		if _, err := open[0].Execute("SELECT 1"); err != nil {
			return fmt.Errorf("an established session broke: %v", err)
		}
		info("180 logins: %d sessions, %d refused with 1040 once MySQL was full", len(open), refused)
		return nil
	})
}

func registerProtocol() {
	add("protocol:reset_connection_clears_session", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		tok, err := token("1")
		if err != nil {
			return err
		}
		for _, q := range []string{"SET @prod_v = 5", "SET @subject_token = '" + tok + "'", "SET SESSION sql_mode = 'STRICT_TRANS_TABLES'", "START TRANSACTION",
			"INSERT INTO " + table + " (id, v) VALUES (50, 'uncommitted')"} {
			if _, err := c.Execute(q); err != nil {
				return fmt.Errorf("%.40s: %v", q, err)
			}
		}
		sel := "SELECT email FROM " + protected + " WHERE id = 1"
		if v, err := scalar(c, sel); err != nil || v != "prod-one@limits.test" {
			return fmt.Errorf("the token did not reveal the row (%v)", err)
		}
		if m, err := scalar(c, "SELECT @@SESSION.sql_mode = @@GLOBAL.sql_mode"); err != nil || m != "0" {
			return fmt.Errorf("session setting not in place (%v)", err)
		}
		st, err := c.Prepare("SELECT ? + 1")
		if err != nil {
			return err
		}
		p, err := command(c, mysql.COM_RESET_CONNECTION)
		if err != nil {
			return err
		}
		if len(p) == 0 || p[0] != mysql.OK_HEADER {
			return fmt.Errorf("COM_RESET_CONNECTION: %v", packetErr(p))
		}
		// The token is gone: the same statement is masked again.
		v, err := scalar(c, sel)
		if err != nil {
			return fmt.Errorf("after reset: %v", err)
		}
		if v == "prod-one@limits.test" || !strings.Contains(v, "*") {
			return errors.New("the subject token survived COM_RESET_CONNECTION")
		}
		if _, err := st.Execute(1); wantCode(err, mysql.ER_UNKNOWN_STMT_HANDLER) != nil {
			return fmt.Errorf("prepared statement after reset: %v", err)
		}
		r, err := c.Execute("SELECT @prod_v, DATABASE()")
		if err != nil {
			return err
		}
		if r.Values[0][0].Value() != nil {
			return errors.New("a user variable survived the reset")
		}
		if d, _ := r.GetString(0, 1); d != appDB {
			return fmt.Errorf("current database after reset: %q", d)
		}
		if m, err := scalar(c, "SELECT @@SESSION.sql_mode = @@GLOBAL.sql_mode"); err != nil || m != "1" {
			return fmt.Errorf("a session setting survived the reset (%v)", err)
		}
		if n, err := scalar(c, "SELECT COUNT(*) FROM "+table+" WHERE id = 50"); err != nil || n != "0" {
			return fmt.Errorf("the open transaction was not rolled back (%s, %v)", n, err)
		}
		return nil
	})

	add("protocol:change_user_reauthenticates", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		tok, err := token("1")
		if err != nil {
			return err
		}
		for _, q := range []string{"SET @prod_v = 5", "SET @subject_token = '" + tok + "'"} {
			if _, err := c.Execute(q); err != nil {
				return err
			}
		}
		st, err := c.Prepare("SELECT ? + 1")
		if err != nil {
			return err
		}
		before, err := scrape()
		if err != nil {
			return err
		}
		low := users[3]
		if err := c.ChangeUser(low.name, low.pass, appDB); err != nil {
			return fmt.Errorf("COM_CHANGE_USER: %v", err)
		}
		after, err := scrape()
		if err != nil {
			return err
		}
		if after["hushsql_sessions_total{low}"] != before["hushsql_sessions_total{low}"]+1 {
			return errors.New("no new session for the new user")
		}
		v, err := scalar(c, "SELECT email FROM "+protected+" WHERE id = 1")
		if err != nil {
			return err
		}
		if v == "prod-one@limits.test" {
			return errors.New("the subject token survived COM_CHANGE_USER")
		}
		if _, err := st.Execute(1); wantCode(err, mysql.ER_UNKNOWN_STMT_HANDLER) != nil {
			return fmt.Errorf("prepared statement after change user: %v", err)
		}
		r, err := c.Execute("SELECT @prod_v")
		if err != nil || r.Values[0][0].Value() != nil {
			return fmt.Errorf("a user variable survived the change (%v)", err)
		}
		// A wrong password ends the connection.
		if err := c.ChangeUser(appU.name, "prod-wrong-password", appDB); err == nil {
			return errors.New("COM_CHANGE_USER accepted a wrong password")
		}
		if _, err := c.Execute("SELECT 1"); err == nil {
			return errors.New("the session survived a failed COM_CHANGE_USER")
		}
		return nil
	})

	add("protocol:server_commands_rejected", func() error {
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		id, err := scalar(c, "SELECT CONNECTION_ID()")
		if err != nil {
			return err
		}
		n, _ := strconv.Atoi(id)
		kill := binary.LittleEndian.AppendUint32([]byte{mysql.COM_PROCESS_KILL}, uint32(n))
		for name, payload := range map[string][]byte{
			"COM_STATISTICS": {mysql.COM_STATISTICS}, "COM_DEBUG": {mysql.COM_DEBUG}, "COM_PROCESS_INFO": {mysql.COM_PROCESS_INFO},
			"COM_PROCESS_KILL": kill, "COM_SHUTDOWN": {mysql.COM_SHUTDOWN, 0}, "COM_REFRESH": {mysql.COM_REFRESH, 1},
			"COM_BINLOG_DUMP": append([]byte{mysql.COM_BINLOG_DUMP}, make([]byte, 10)...), "COM_STMT_FETCH": append([]byte{mysql.COM_STMT_FETCH}, make([]byte, 8)...),
		} {
			p, err := command(c, payload...)
			if err != nil {
				return fmt.Errorf("%s: %v", name, err)
			}
			if packetErr(p) == nil {
				return fmt.Errorf("%s was answered with packet type 0x%02x", name, p[0])
			}
			if _, err := c.Execute("SELECT 1"); err != nil {
				return fmt.Errorf("session after %s: %v", name, err)
			}
		}
		if err := c.Ping(); err != nil {
			return fmt.Errorf("COM_PING: %v", err)
		}
		return nil
	})

	add("protocol:found_rows_and_info", func() error {
		upd := "UPDATE " + table + " SET v = 'two' WHERE id = 2"
		plainConn, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer plainConn.Close()
		r, err := plainConn.Execute(upd)
		if err != nil || r.AffectedRows != 0 {
			return fmt.Errorf("without CLIENT_FOUND_ROWS: %d affected, %v", r.AffectedRows, err)
		}
		c, err := client.Connect(proxyAddr(), appU.name, appU.pass, appDB, withOptions(func(c *client.Conn) error {
			if err := c.SetCapability(mysql.CLIENT_FOUND_ROWS); err != nil {
				return err
			}
			return c.SetCapability(mysql.CLIENT_SESSION_TRACK)
		})...)
		if err != nil {
			return err
		}
		defer c.Close()
		// Matched rows, not changed rows, and MySQL's own info text.
		r, err = c.Execute(upd)
		if err != nil {
			return err
		}
		if r.AffectedRows != 1 || r.StatusMessage != "Rows matched: 1  Changed: 0  Warnings: 0" {
			return fmt.Errorf("pass-through update: %d affected, info %q", r.AffectedRows, r.StatusMessage)
		}
		// On a protected table the count is relayed and the info text is not.
		r, err = c.Execute("UPDATE " + protected + " SET email = 'prod-two@limits.test' WHERE id = 2")
		if err != nil {
			return err
		}
		if r.AffectedRows != 1 || r.StatusMessage != "" {
			return fmt.Errorf("protected update: %d affected, info %q", r.AffectedRows, r.StatusMessage)
		}
		return nil
	})
}

func registerOperability() {
	add("metrics:health_and_readiness", func() error {
		for _, path := range []string{"/healthz", "/readyz"} {
			code, body, err := httpGet(path)
			if err != nil || code != 200 {
				return fmt.Errorf("GET %s: %d %q %v", path, code, oneLine(body), err)
			}
		}
		if code, _, _ := httpGet("/debug/pprof/"); code != 404 {
			return fmt.Errorf("GET /debug/pprof/: %d", code)
		}
		return nil
	})

	add("metrics:counters", func() error {
		before, err := scrape()
		if err != nil {
			return err
		}
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		marker := "prod-metric-marker@limits.test"
		_, _ = c.Execute("SELECT 1")
		_, _ = c.Execute("SELECT email FROM " + protected + " WHERE email = '" + marker + "'")
		_, _ = c.Execute("SELECT email FROM " + protected + " WHERE id = 1")
		_, _ = c.Execute("SELECT id FROM " + protected + " ORDER BY email")
		_, _ = c.Execute("SELECT LENGTH('" + strings.Repeat("x", 5<<20) + "')")
		c.Close()
		if _, err := client.Connect(proxyAddr(), "prod-metric-nobody", "prod-wrong-password", appDB, testkit.Options()...); err == nil {
			return errors.New("an unknown user logged in")
		}
		after, err := scrape()
		if err != nil {
			return err
		}
		for _, k := range []string{
			"hushsql_connections_total", "hushsql_sessions_total{app}", "hushsql_auth_failures_total", "hushsql_statements_total{ok}",
			"hushsql_statements_total{HSH001}", "hushsql_statements_total{HSH008}", "hushsql_masks_total", "hushsql_limits_hit_total{query_bytes}",
		} {
			if after[k] <= before[k] {
				return fmt.Errorf("%s did not increase (%d -> %d)", k, before[k], after[k])
			}
		}
		for _, k := range []string{"hushsql_reveals_total", "hushsql_limits_hit_total{prepared_statements}", "hushsql_limits_hit_total{in_list}", "hushsql_limits_hit_total{result_rows}",
			"hushsql_limits_hit_total{result_bytes}", "hushsql_limits_hit_total{statement_timeout}", "hushsql_limits_hit_total{user_connections}", "hushsql_limits_hit_total{mail_json_bytes}"} {
			if after[k] == 0 {
				return fmt.Errorf("%s is zero after the cases above", k)
			}
		}
		if after["hushsql_audit_failures_total"] != 0 || after["hushsql_panics_total"] != 0 {
			return fmt.Errorf("audit failures %d, panics %d", after["hushsql_audit_failures_total"], after["hushsql_panics_total"])
		}
		// Nothing a client sent shows up: label values are fixed words and configured names.
		_, body, _ := httpGet("/metrics")
		for _, bad := range []string{marker, "prod-metric-nobody", "prod-wrong-password", "limits.test", appU.pass} {
			if strings.Contains(body, bad) {
				return errors.New("the metrics page holds a value a client sent")
			}
		}
		for k := range after {
			if i := strings.IndexByte(k, '{'); i >= 0 && !regexp.MustCompile(`^[A-Za-z0-9_]+$`).MatchString(k[i+1:len(k)-1]) {
				return fmt.Errorf("label value in %s", k)
			}
		}
		return nil
	})
}

func registerLockout() {
	add("auth:failures_then_lockout", func() error {
		// Wrong passwords and unknown users are refused alike.
		// The cases above left a few failures inside the window, so the lockout may come a little early.
		start := time.Now()
		denied := 0
		for i := 0; i < maxFailures; i++ {
			u := user{appU.name, fmt.Sprintf("prod-wrong-password-%d", i)}
			if i%2 == 1 {
				u.name = "prod-nobody"
			}
			_, err := proxy(u, appDB)
			if wantCode(err, mysql.ER_HOST_IS_BLOCKED) == nil && denied >= maxFailures/2 {
				break
			}
			if err := wantCode(err, mysql.ER_ACCESS_DENIED_ERROR); err != nil {
				return fmt.Errorf("failed login %d: %v", i+1, err)
			}
			denied++
			// Between failures the right password still works.
			if denied < maxFailures/2 {
				c, err := proxy(appU, appDB)
				if err != nil {
					return fmt.Errorf("right password after %d failures: %v", denied, err)
				}
				c.Close()
			}
		}
		// Locked out: even the right password is not looked at.
		_, err := proxy(appU, appDB)
		if err := wantCode(err, mysql.ER_HOST_IS_BLOCKED); err != nil {
			return fmt.Errorf("login after %d failures in %s: %v", denied, time.Since(start).Round(time.Millisecond), err)
		}
		var me *mysql.MyError
		if errors.As(err, &me) && (strings.Contains(me.Message, appU.name) || strings.Contains(me.Message, "prod-")) {
			return errors.New("the lockout message names a user")
		}
		m, err := scrape()
		if err != nil {
			return err
		}
		if m["hushsql_auth_lockouts_total"] == 0 || m["hushsql_connections_rejected_total{lockout}"] == 0 {
			return errors.New("the lockout is not counted")
		}
		time.Sleep(lockout + time.Second)
		c, err := proxy(appU, appDB)
		if err != nil {
			return fmt.Errorf("login after the lockout ended: %v", err)
		}
		c.Close()
		return nil
	})
}

// ---- helper modes for gate-5.sh ----

// fingerprint prints the SHA-256 of the certificate the server presents.
func fingerprint() error {
	nc, _, _, err := greeting()
	if err != nil {
		return err
	}
	defer nc.Close()
	if err := writePacket(nc, 1, response(baseCaps|mysql.CLIENT_SSL, "", nil, "")); err != nil {
		return err
	}
	tc := tls.Client(nc, testkit.ClientTLS())
	if err := tc.Handshake(); err != nil {
		return err
	}
	sum := sha256.Sum256(tc.ConnectionState().PeerCertificates[0].Raw)
	fmt.Println(hex.EncodeToString(sum[:]))
	return nil
}

// drain holds a statement open across a server shutdown: the statement must
// finish, and the session must end after it. The statement waits for a row
// lock a direct session holds for four seconds.
func drain() error {
	const drainTable = appDB + ".prod_drain"
	op, err := operator()
	if err != nil {
		return err
	}
	defer op.Close()
	if err := execAll(op, "DROP TABLE IF EXISTS "+drainTable, "CREATE TABLE "+drainTable+" (id INT PRIMARY KEY)",
		"INSERT INTO "+drainTable+" VALUES (1)", "BEGIN", "SELECT id FROM "+drainTable+" WHERE id = 1 FOR UPDATE"); err != nil {
		return err
	}
	defer func() { _, _ = op.Execute("DROP TABLE IF EXISTS " + drainTable) }()
	c, err := proxy(appU, appDB)
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Println("READY")
	released := make(chan error, 1)
	go func() {
		time.Sleep(4 * time.Second)
		_, err := op.Execute("COMMIT")
		released <- err
	}()
	start := time.Now()
	r, err := c.Execute("SELECT id, 'drained' FROM " + drainTable + " WHERE id = 1 FOR UPDATE")
	if err != nil {
		return fmt.Errorf("the running statement was cut off: %v", err)
	}
	if err := <-released; err != nil {
		return err
	}
	if v, _ := r.GetString(0, 1); v != "drained" {
		return errors.New("unexpected result")
	}
	if time.Since(start) < 3*time.Second {
		return errors.New("the statement did not wait")
	}
	if _, err := c.Execute("SELECT 1"); err == nil {
		return errors.New("the session went on after the shutdown")
	}
	if _, err := proxy(appU, appDB); err == nil {
		return errors.New("a new session was accepted during the shutdown")
	}
	fmt.Println("PASS drain")
	return nil
}
