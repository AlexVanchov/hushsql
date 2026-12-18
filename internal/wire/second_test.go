package wire

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/authn"
	"github.com/AlexVanchov/hushsql/internal/metrics"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

// A connection opened before the lockout, and COM_CHANGE_USER on an
// established session, are refused while the source is locked out.
func TestSecondLockoutCoversOpenConnections(t *testing.T) {
	p := startProd(t, "", "auth: {max_failures: 3, failure_window: 1m, lockout: 30s}\n")
	waiting, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer waiting.Close()
	sess := p.must(t)
	for i := 0; i < 3; i++ {
		if _, err := p.connect("app", "wrong-password-here"); errCode(err) != mysql.ER_ACCESS_DENIED_ERROR {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	failures := metrics.AuthFailures.Value()
	dial := func(context.Context, string, string) (net.Conn, error) { return waiting, nil }
	c, err := client.ConnectWithDialer(context.Background(), "tcp", p.addr, "app", testPassword, "", dial, withTLS(p.pki.clientTLS()))
	if err == nil {
		c.Close()
		t.Fatal("a connection opened before the lockout logged in during it")
	}
	if errCode(err) != mysql.ER_HOST_IS_BLOCKED {
		t.Fatalf("open connection during the lockout: %v", err)
	}
	if err := sess.ChangeUser("other", testPassword, ""); errCode(err) != mysql.ER_HOST_IS_BLOCKED {
		t.Fatalf("COM_CHANGE_USER during the lockout: %v", err)
	}
	if metrics.AuthFailures.Value() != failures {
		t.Fatal("a login refused for the lockout was counted as a wrong password")
	}
}

func firstPacket(t *testing.T, nc net.Conn) []byte {
	t.Helper()
	_ = nc.SetReadDeadline(time.Now().Add(3 * time.Second))
	return readRaw(t, nc)
}

func TestSecondUnauthenticatedPerSource(t *testing.T) {
	p := startProd(t, "", "limits: {max_unauthenticated_per_source: 2}\n")
	var open []net.Conn
	for i := 0; i < 2; i++ {
		nc, err := net.Dial("tcp", p.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer nc.Close()
		if b := firstPacket(t, nc); b[0] != 10 {
			t.Fatalf("connection %d got no greeting", i)
		}
		open = append(open, nc)
	}
	before := metrics.AuthFailures.Value()
	nc, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	b := firstPacket(t, nc)
	if b[0] != mysql.ERR_HEADER || int(b[1])|int(b[2])<<8 != mysql.ER_CON_COUNT_ERROR || !strings.Contains(string(b), "HSH008") {
		t.Fatalf("third unauthenticated connection: % x", b[:8])
	}
	if metrics.AuthFailures.Value() != before {
		t.Fatal("the refusal was counted as a failed login")
	}
	// A slot is free again when a handshake ends, either way.
	open[0].Close()
	deadline := time.Now().Add(3 * time.Second)
	var sessions []*client.Conn
	for len(sessions) < 4 {
		c, err := p.connect("app", testPassword)
		if err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("authenticated sessions are counted against the cap: %v", err)
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		defer c.Close()
		sessions = append(sessions, c)
	}
	p.srv.mu.Lock()
	n := p.srv.preAuth[authn.SourceKey(open[1].LocalAddr())]
	p.srv.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d unauthenticated connections counted, want 1", n)
	}
}

func TestSecondDefaultUnauthenticatedCap(t *testing.T) {
	if got := policy.DefaultLimits().MaxUnauthenticatedPerSource; got != 32 {
		t.Fatalf("default max_unauthenticated_per_source is %d", got)
	}
}

// Before the login a packet may not be larger than a handshake needs.
func TestSecondHandshakePacketLimit(t *testing.T) {
	p := startProd(t, "", "")
	nc, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	firstPacket(t, nc)
	n := 1 << 20
	if _, err := nc.Write([]byte{byte(n), byte(n >> 8), byte(n >> 16), 1}); err != nil {
		t.Fatal(err)
	}
	_ = nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	if _, err := nc.Read(buf); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("the server waits for the body of a 1 MiB handshake packet")
		}
	}
	// After the login the configured limit applies.
	c := p.must(t)
	if _, err := c.Execute("SELECT '" + strings.Repeat("x", 200<<10) + "'"); err != nil {
		t.Fatalf("200 KiB statement after login: %v", err)
	}
}

// A login that finds every hashing slot busy is turned away without being
// counted against its address.
func TestSecondBusySlotsAreNotFailedLogins(t *testing.T) {
	p := startProd(t, "", "auth: {max_failures: 2, failure_window: 1m, lockout: 30s}\n")
	old := authSlotWait
	authSlotWait = 50 * time.Millisecond
	defer func() { authSlotWait = old }()
	for i := 0; i < cap(p.srv.auth.sem); i++ {
		p.srv.auth.sem <- struct{}{}
	}
	before := metrics.AuthFailures.Value()
	for i := 0; i < 3; i++ {
		_, err := p.connect("app", testPassword)
		if errCode(err) != mysql.ER_CON_COUNT_ERROR || !strings.Contains(err.Error(), "HSH008") {
			t.Fatalf("login with all slots busy: %v", err)
		}
	}
	for i := 0; i < cap(p.srv.auth.sem); i++ {
		<-p.srv.auth.sem
	}
	if metrics.AuthFailures.Value() != before {
		t.Fatal("waiting logins were counted as failed")
	}
	c, err := p.connect("app", testPassword)
	if err != nil {
		t.Fatalf("the address was locked out by its own waiting logins: %v", err)
	}
	c.Close()
}

func TestSecondOutcomeLabels(t *testing.T) {
	for msg, want := range map[string]string{
		"HSH001: unsupported": "HSH001", "HSH008: resource limit exceeded: x": "HSH008",
		"HSH999: made up": "error", "HSHabc: made up": "error", "HSH00a: x": "error", "HSH0010: x": "error",
		"HSH003: budget": "error", "Unknown column 'HSH001: x'": "error", "": "error",
	} {
		if got := outcome(mysql.NewError(mysql.ER_UNKNOWN_ERROR, msg)); got != want {
			t.Errorf("outcome(%q) = %q, want %q", msg, got, want)
		}
	}
	// A backend error cannot pose as a rejection.
	if got := outcome(mysql.NewError(mysql.ER_PARSE_ERROR, "HSH001: x")); got != "error" {
		t.Errorf("backend error 1064 labelled %q", got)
	}
	if got := outcome(mysql.NewError(mysql.ER_CON_COUNT_ERROR, "HSH008: resource limit exceeded: x")); got != "HSH008" {
		t.Errorf("connection limit labelled %q", got)
	}
	if got := outcome(nil); got != "ok" {
		t.Errorf("no error labelled %q", got)
	}
}

func TestSecondFieldListOfProtectedTable(t *testing.T) {
	pol, err := policy.Parse([]byte(`
backend: {dsn: "root:x@tcp(127.0.0.1:3306)/"}
users: {app: {password: p, role: app}}
roles: {app: {plaintext_budget: 1/min}}
tables: {customers: {subject: id, sensitive: {email: {}}}}
`))
	if err != nil {
		t.Fatal(err)
	}
	e := &hushEngine{sh: &shared{pol: pol, opt: Options{Now: time.Now}}, role: "app"}
	for _, name := range []string{"customers", "CUSTOMERS", "Customers"} {
		_, err := e.FieldList(name, "")
		if me, ok := err.(*mysql.MyError); !ok || !strings.HasPrefix(me.Message, sqlx.CodeUnsupported+": ") {
			t.Errorf("COM_FIELD_LIST %s: %v", name, err)
		}
	}
}

// An unknown user must cost the same hash as a known one, also when the
// verifiers were made with other parameters than the default.
func TestSecondDecoyFollowsVerifierParameters(t *testing.T) {
	h := "$argon2id$v=19$m=32768,t=3,p=2$c29tZXNhbHRzb21lc2FsdA$" + strings.Repeat("A", 43)
	pol, err := policy.Parse([]byte("backend: {dsn: \"root:pw@tcp(127.0.0.1:1)/\"}\ntls: {cert: /c, key: /k}\n" +
		"users: {app: {password_hash: \"" + h + "\", role: r}}\nroles: {r: {}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := newAuthState(pol)
	if err != nil {
		t.Fatal(err)
	}
	m, tm, p := a.decoy.Params()
	if m != 32768 || tm != 3 || p != 2 {
		t.Fatalf("decoy parameters m=%d t=%d p=%d", m, tm, p)
	}
}
