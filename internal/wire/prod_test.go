package wire

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
	gomysql "github.com/go-sql-driver/mysql"

	"github.com/AlexVanchov/hushsql/internal/authn"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/metrics"
	"github.com/AlexVanchov/hushsql/internal/policy"
)

const testPassword = "correct-horse-battery"

var testHash = sync.OnceValue(func() string {
	h, err := authn.Hash([]byte(testPassword))
	if err != nil {
		panic(err)
	}
	return h
})

// pki is a throwaway CA with a server and a client certificate on disk.
type pki struct {
	dir        string
	caKey      *ecdsa.PrivateKey
	ca         *x509.Certificate
	pool       *x509.CertPool
	clientCert tls.Certificate
	serial     int64
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{dir: t.TempDir(), serial: 1}
	var err error
	if p.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &p.caKey.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	p.ca, _ = x509.ParseCertificate(der)
	p.pool = x509.NewCertPool()
	p.pool.AddCert(p.ca)
	p.write(t, "ca.pem", "CERTIFICATE", der)
	p.issue(t, "server", "localhost")
	c, k := p.issue(t, "client", "")
	if p.clientCert, err = tls.LoadX509KeyPair(c, k); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *pki) write(t *testing.T, name, typ string, der []byte) string {
	t.Helper()
	path := filepath.Join(p.dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// issue writes <name>.pem and <name>-key.pem signed by the CA.
func (p *pki) issue(t *testing.T, name, host string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	if host != "" {
		tpl.DNSNames = []string{host}
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return p.write(t, name+".pem", "CERTIFICATE", der), p.write(t, name+"-key.pem", "PRIVATE KEY", kder)
}

func (p *pki) clientTLS() *tls.Config {
	return &tls.Config{RootCAs: p.pool, ServerName: "localhost"}
}

type prodProxy struct {
	addr string
	srv  *Server
	fake *fakeBackend
	pki  *pki
}

// startProd runs a proxy with TLS in front of the fake backend. extra is
// appended to the policy; tlsExtra goes into its tls section.
func startProd(t *testing.T, tlsExtra, extra string) *prodProxy {
	t.Helper()
	p := &prodProxy{fake: startFake(t), pki: newPKI(t)}
	doc := `
backend: {dsn: "root:pw@tcp(` + p.fake.addr + `)/"}
tls: {cert: ` + p.pki.dir + `/server.pem, key: ` + p.pki.dir + `/server-key.pem` + tlsExtra + `}
users:
  app: {password_hash: "` + testHash() + `", role: app}
  other: {password_hash: "` + testHash() + `", role: app}
  legacy: {password: legacy-plain-password, role: app}
roles: {app: {plaintext_budget: 0}}
` + extra
	p.addr, p.srv = startPolicy(t, doc)
	return p
}

func startPolicy(t *testing.T, doc string) (string, *Server) {
	t.Helper()
	pol, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := backend.ParseDSN(pol.Backend.DSN)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = pol.Limits.MaxConnections
	srv, err := New(pol, backend.NewPool(cfg), nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return ln.Addr().String(), srv
}

func withTLS(cfg *tls.Config) client.Option {
	return func(c *client.Conn) error {
		c.SetTLSConfig(cfg)
		return nil
	}
}

func (p *prodProxy) connect(user, pass string, opts ...client.Option) (*client.Conn, error) {
	return client.Connect(p.addr, user, pass, "", append([]client.Option{withTLS(p.pki.clientTLS())}, opts...)...)
}

func (p *prodProxy) must(t *testing.T) *client.Conn {
	t.Helper()
	c, err := p.connect("app", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func errCode(err error) uint16 {
	var me *mysql.MyError
	if errors.As(err, &me) {
		return me.Code
	}
	return 0
}

func wantLimit(t *testing.T, err error, text string) {
	t.Helper()
	var me *mysql.MyError
	if !errors.As(err, &me) || !strings.HasPrefix(me.Message, "HSH008: resource limit exceeded: "+text) {
		t.Fatalf("want HSH008 %q, got %v", text, err)
	}
}

// command sends one raw command packet and returns the first reply packet.
func command(c *client.Conn, payload ...byte) ([]byte, error) {
	c.ResetSequence()
	if err := c.WritePacket(append([]byte{0, 0, 0, 0}, payload...)); err != nil {
		return nil, err
	}
	return c.ReadPacket()
}

func TestTLSLoginWithHash(t *testing.T) {
	p := startProd(t, "", "")
	c, err := p.connect("app", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Execute("SELECT a, b"); err != nil {
		t.Fatal(err)
	}
	c.Close()
	// A second login takes the cached path and must still check the password.
	for _, pw := range []string{"wrong-password-here", "", testPassword + "x"} {
		if _, err := p.connect("app", pw); errCode(err) != mysql.ER_ACCESS_DENIED_ERROR {
			t.Fatalf("password %q: %v", pw, err)
		}
	}
	if _, err := p.connect("nobody", testPassword); errCode(err) != mysql.ER_ACCESS_DENIED_ERROR {
		t.Fatalf("unknown user: %v", err)
	}
	if c, err = p.connect("app", testPassword); err != nil {
		t.Fatalf("cached login: %v", err)
	}
	c.Close()
	// A policy password (escape hatch) is verified the same way over TLS.
	if c, err = p.connect("legacy", "legacy-plain-password"); err != nil {
		t.Fatalf("legacy user over TLS: %v", err)
	}
	c.Close()
	if _, err := p.connect("legacy", testPassword); errCode(err) != mysql.ER_ACCESS_DENIED_ERROR {
		t.Fatalf("legacy user, wrong password: %v", err)
	}

	// database/sql with go-sql-driver, verifying the certificate.
	if err := gomysql.RegisterTLSConfig("hush-test-"+p.addr, p.pki.clientTLS()); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("mysql", "app:"+testPassword+"@tcp("+p.addr+")/?tls=hush-test-"+p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var a int
	var b sql.NullString
	if err := db.QueryRow("SELECT a, b").Scan(&a, &b); err != nil || a != 1 {
		t.Fatalf("go-sql-driver over TLS: %v", err)
	}
}

func TestTLSRequiredRefusesPlaintext(t *testing.T) {
	p := startProd(t, "", "")
	for _, u := range [][2]string{{"app", testPassword}, {"legacy", "legacy-plain-password"}, {"nobody", "x"}} {
		_, err := client.Connect(p.addr, u[0], u[1], "")
		if errCode(err) != erSecureTransportRequired {
			t.Fatalf("%s in plaintext: %v", u[0], err)
		}
	}
	// On the wire: a handshake response with the right native-password
	// scramble, sent in cleartext, is answered with an error packet. No
	// auth switch, no "more data", no OK.
	nc, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(5 * time.Second))
	hs := readRaw(t, nc)
	salt := handshakeSalt(t, hs)
	scramble := mysql.CalcNativePassword(salt, []byte("legacy-plain-password"))
	caps := mysql.CLIENT_PROTOCOL_41 | mysql.CLIENT_SECURE_CONNECTION | mysql.CLIENT_PLUGIN_AUTH | mysql.CLIENT_LONG_PASSWORD
	resp := binary.LittleEndian.AppendUint32(nil, caps)
	resp = append(resp, 0, 0, 0, 1, 45)
	resp = append(resp, make([]byte, 23)...)
	resp = append(resp, "legacy\x00"...)
	resp = append(resp, byte(len(scramble)))
	resp = append(resp, scramble...)
	resp = append(resp, "mysql_native_password\x00"...)
	writeRaw(t, nc, 1, resp)
	reply := readRaw(t, nc)
	if len(reply) < 3 || reply[0] != mysql.ERR_HEADER || binary.LittleEndian.Uint16(reply[1:]) != erSecureTransportRequired {
		t.Fatalf("cleartext login answered with % x", reply)
	}
	if _, err := nc.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("connection stays open after the refusal: %v", err)
	}
}

func readRaw(t *testing.T, nc net.Conn) []byte {
	t.Helper()
	var h [4]byte
	if _, err := io.ReadFull(nc, h[:]); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, int(h[0])|int(h[1])<<8|int(h[2])<<16)
	if _, err := io.ReadFull(nc, b); err != nil {
		t.Fatal(err)
	}
	return b
}

func writeRaw(t *testing.T, nc net.Conn, seq byte, b []byte) {
	t.Helper()
	h := []byte{byte(len(b)), byte(len(b) >> 8), byte(len(b) >> 16), seq}
	if _, err := nc.Write(append(h, b...)); err != nil {
		t.Fatal(err)
	}
}

// handshakeSalt extracts the 20-byte scramble of an initial handshake.
func handshakeSalt(t *testing.T, hs []byte) []byte {
	t.Helper()
	if hs[0] != 10 {
		t.Fatalf("not a handshake: % x", hs[:8])
	}
	pos := 1 + bytes.IndexByte(hs[1:], 0) + 1 + 4
	salt := append([]byte{}, hs[pos:pos+8]...)
	pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10
	return append(salt, hs[pos:pos+12]...)
}

func TestTLSOptionalKeepsPlaintextForPolicyPasswords(t *testing.T) {
	p := startProd(t, ", require: false", "")
	c, err := client.Connect(p.addr, "legacy", "legacy-plain-password", "")
	if err != nil {
		t.Fatalf("plaintext login with a policy password: %v", err)
	}
	c.Close()
	// A verifier cannot answer a challenge: such users need TLS, and the
	// refusal looks like a wrong password.
	for _, u := range []string{"app", "nobody"} {
		if _, err := client.Connect(p.addr, u, testPassword, ""); errCode(err) != mysql.ER_ACCESS_DENIED_ERROR {
			t.Fatalf("%s in plaintext: %v", u, err)
		}
	}
	if c, err = p.connect("app", testPassword); err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestTLSVersionsAndVerification(t *testing.T) {
	p := startProd(t, "", "")
	old := p.pki.clientTLS()
	old.MinVersion, old.MaxVersion = tls.VersionTLS10, tls.VersionTLS11
	if _, err := p.connect("app", testPassword, withTLS(old)); err == nil {
		t.Fatal("TLS 1.1 accepted")
	}
	other := newPKI(t)
	if _, err := p.connect("app", testPassword, withTLS(other.clientTLS())); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("certificate from another CA verified: %v", err)
	}
	wrongName := p.pki.clientTLS()
	wrongName.ServerName = "db.example.test"
	if _, err := p.connect("app", testPassword, withTLS(wrongName)); err == nil {
		t.Fatal("wrong server name verified")
	}

	p13 := startProd(t, `, min_version: "1.3"`, "")
	tls12 := p13.pki.clientTLS()
	tls12.MaxVersion = tls.VersionTLS12
	if _, err := p13.connect("app", testPassword, withTLS(tls12)); err == nil {
		t.Fatal("TLS 1.2 accepted with min_version 1.3")
	}
	c, err := p13.connect("app", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestMutualTLS(t *testing.T) {
	p := startProd(t, "", "")
	// Restart with client_ca: the proxy's own CA signs client certificates.
	p2 := &prodProxy{fake: p.fake, pki: p.pki}
	p2.addr, p2.srv = startPolicy(t, `
backend: {dsn: "root:pw@tcp(`+p.fake.addr+`)/"}
tls: {cert: `+p.pki.dir+`/server.pem, key: `+p.pki.dir+`/server-key.pem, client_ca: `+p.pki.dir+`/ca.pem}
users: {app: {password_hash: "`+testHash()+`", role: app}}
roles: {app: {plaintext_budget: 0}}
`)
	if _, err := p2.connect("app", testPassword); err == nil {
		t.Fatal("login without a client certificate")
	}
	stranger := newPKI(t)
	cfg := p2.pki.clientTLS()
	cfg.Certificates = []tls.Certificate{stranger.clientCert}
	if _, err := p2.connect("app", testPassword, withTLS(cfg)); err == nil {
		t.Fatal("client certificate from another CA accepted")
	}
	cfg = p2.pki.clientTLS()
	cfg.Certificates = []tls.Certificate{p2.pki.clientCert}
	c, err := p2.connect("app", testPassword, withTLS(cfg))
	if err != nil {
		t.Fatalf("with client certificate: %v", err)
	}
	c.Close()
	// The certificate does not replace the password.
	if _, err := p2.connect("app", "wrong-password-here", withTLS(cfg)); errCode(err) != mysql.ER_ACCESS_DENIED_ERROR {
		t.Fatalf("wrong password with client certificate: %v", err)
	}
}

func TestCertificateReload(t *testing.T) {
	p := startProd(t, "", "")
	serial := func() string {
		t.Helper()
		var got string
		cfg := p.pki.clientTLS()
		// No server name: the path where a static certificate list would win.
		cfg.ServerName = ""
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			c, err := x509.ParseCertificate(raw[0])
			if err == nil {
				got = c.SerialNumber.String()
			}
			return err
		}
		c, err := p.connect("app", testPassword, withTLS(cfg))
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		return got
	}
	before := serial()
	p.pki.issue(t, "server", "localhost")
	if serial() != before {
		t.Fatal("certificate changed without a reload")
	}
	if err := p.srv.ReloadTLS(); err != nil {
		t.Fatal(err)
	}
	after := serial()
	if after == before {
		t.Fatal("reload kept the old certificate")
	}
	// A broken file keeps the certificate in use.
	if err := os.WriteFile(filepath.Join(p.pki.dir, "server.pem"), []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.srv.ReloadTLS(); err == nil {
		t.Fatal("broken certificate loaded")
	}
	if serial() != after {
		t.Fatal("failed reload changed the certificate")
	}
}

func TestNewRefusesBadTLSFiles(t *testing.T) {
	pk := newPKI(t)
	for name, tlsDoc := range map[string]string{
		"missing":   `{cert: /nonexistent.pem, key: /nonexistent-key.pem}`,
		"swapped":   `{cert: ` + pk.dir + `/server-key.pem, key: ` + pk.dir + `/server.pem}`,
		"mismatch":  `{cert: ` + pk.dir + `/server.pem, key: ` + pk.dir + `/client-key.pem}`,
		"client ca": `{cert: ` + pk.dir + `/server.pem, key: ` + pk.dir + `/server-key.pem, client_ca: ` + pk.dir + `/server-key.pem}`,
	} {
		pol, err := policy.Parse([]byte("backend: {dsn: \"u:p@tcp(h)/\"}\ntls: " + tlsDoc + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := New(pol, backend.NewPool(backend.Config{}), nil); err == nil {
			t.Errorf("%s: server created", name)
		}
	}
}

func TestLockout(t *testing.T) {
	p := startProd(t, "", "auth: {max_failures: 3, failure_window: 1m, lockout: 2s}\n")
	before := metrics.AuthFailures.Value()
	for i := 0; i < 3; i++ {
		user := "app"
		if i == 1 {
			user = "nobody"
		}
		if _, err := p.connect(user, "wrong-password-here"); errCode(err) != mysql.ER_ACCESS_DENIED_ERROR {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if got := metrics.AuthFailures.Value() - before; got != 3 {
		t.Fatalf("%d failures counted", got)
	}
	// Locked out: refused before the handshake, right password or not.
	if _, err := p.connect("app", testPassword); errCode(err) != mysql.ER_HOST_IS_BLOCKED {
		t.Fatalf("during lockout: %v", err)
	}
	time.Sleep(2100 * time.Millisecond)
	c, err := p.connect("app", testPassword)
	if err != nil {
		t.Fatalf("after lockout: %v", err)
	}
	c.Close()
	// Connections that end before a login verdict are not failures.
	before = metrics.AuthFailures.Value()
	for i := 0; i < 5; i++ {
		nc, err := net.Dial("tcp", p.addr)
		if err != nil {
			t.Fatal(err)
		}
		readRaw(t, nc)
		nc.Close()
	}
	if c, err = p.connect("app", testPassword); err != nil {
		t.Fatalf("after dropped handshakes: %v", err)
	}
	c.Close()
	if metrics.AuthFailures.Value() != before {
		t.Fatal("dropped handshakes counted as failed logins")
	}
}

func TestAuthFailureLogHasNoPassword(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(lockedWriter{&mu, &buf}, nil)))
	defer slog.SetDefault(old)
	p := startProd(t, "", "")
	_, _ = p.connect("app", "s3cret-wrong-password")
	_, _ = p.connect("mallory\nforged=1", "another-s3cret-guess")
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if !strings.Contains(out, `"msg":"login failed"`) || !strings.Contains(out, `"user":"app"`) || !strings.Contains(out, `"source":"127.0.0.1"`) {
		t.Fatalf("no login-failed line: %s", out)
	}
	if strings.Contains(out, "s3cret") || strings.Contains(out, testPassword) {
		t.Fatalf("log holds a password: %s", out)
	}
	if strings.Count(out, "\n") != 2 {
		t.Fatalf("a user name forged a log line: %s", out)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func TestConnectionLimits(t *testing.T) {
	p := startProd(t, "", "limits: {max_connections: 3, max_user_connections: 2}\n")
	a := p.must(t)
	p.must(t)
	// Third session of the same user: per-user limit, after login.
	_, err := p.connect("app", testPassword)
	if errCode(err) != mysql.ER_CON_COUNT_ERROR || !strings.Contains(err.Error(), "HSH008") || !strings.Contains(err.Error(), "for this user") {
		t.Fatalf("per-user limit: %v", err)
	}
	// The refused session gives its slot back a moment after its error.
	var o *client.Conn
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if o, err = p.connect("other", testPassword); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("another user below the total: %v", err)
		}
	}
	defer o.Close()
	// Fourth connection: refused before the handshake.
	_, err = p.connect("other", testPassword)
	if errCode(err) != mysql.ER_CON_COUNT_ERROR || !strings.Contains(err.Error(), "HSH008") {
		t.Fatalf("total limit: %v", err)
	}
	a.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := p.connect("app", testPassword)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not released: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestStatementLimits(t *testing.T) {
	p := startProd(t, "", "limits: {max_query_bytes: 2000, max_packet_bytes: 100000, max_prepared_statements: 5, max_result_bytes: 50000}\n")
	c := p.must(t)
	long := "SELECT '" + strings.Repeat("a", 3000) + "'"
	_, err := c.Execute(long)
	wantLimit(t, err, "statement too long")
	_, err = c.Prepare(long)
	wantLimit(t, err, "statement too long")
	if _, err := c.Execute("SELECT a, b"); err != nil {
		t.Fatalf("session after HSH008: %v", err)
	}
	var open []*client.Stmt
	for i := 0; i < 5; i++ {
		st, err := c.Prepare("SELECT ?, ?, ?")
		if err != nil {
			t.Fatalf("prepare %d: %v", i, err)
		}
		open = append(open, st)
	}
	_, err = c.Prepare("SELECT ?, ?, ?")
	wantLimit(t, err, "too many prepared statements")
	if err := open[0].Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Prepare("SELECT ?, ?, ?"); err != nil {
		t.Fatalf("prepare after close: %v", err)
	}

	// A result over the byte limit ends the session: the rest is never read.
	_, err = c.Execute("SELECT BIG")
	wantLimit(t, err, "result too large")
	if _, err := c.Execute("SELECT a, b"); err == nil {
		t.Fatal("session survived an oversized result")
	}

	// A packet over max_packet_bytes is refused from its header alone.
	c2 := p.must(t)
	_, err = c2.Execute("SELECT '" + strings.Repeat("b", 200000) + "'")
	if errCode(err) != mysql.ER_NET_PACKET_TOO_LARGE {
		t.Fatalf("oversized packet: %v", err)
	}
	if _, err := c2.Execute("SELECT a, b"); err == nil {
		t.Fatal("session survived an oversized packet")
	}
}

// A client still sending its oversized packet reads error 1153, not a reset.
func TestOversizedPacketAnswerSurvivesLateBody(t *testing.T) {
	p := startProd(t, "", "limits: {max_packet_bytes: 100000}\n")
	nc := p.must(t).Conn.Conn
	_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
	n := 200000
	body := make([]byte, n)
	body[0] = mysql.COM_QUERY
	if _, err := nc.Write(append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 0}, body[:1000]...)); err != nil {
		t.Fatal(err)
	}
	// The server has refused the header by now; the rest arrives after its answer.
	time.Sleep(200 * time.Millisecond)
	if _, err := nc.Write(body[1000:]); err != nil {
		t.Fatalf("writing the rest of the packet: %v", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(nc, head[:]); err != nil {
		t.Fatalf("no answer to an oversized packet: %v", err)
	}
	reply := make([]byte, int(head[0])|int(head[1])<<8|int(head[2])<<16)
	if _, err := io.ReadFull(nc, reply); err != nil {
		t.Fatal(err)
	}
	if len(reply) < 3 || reply[0] != mysql.ERR_HEADER || int(reply[1])|int(reply[2])<<8 != mysql.ER_NET_PACKET_TOO_LARGE {
		t.Fatalf("answer is not error 1153: % x", reply[:min(len(reply), 8)])
	}
	if _, err := nc.Read(head[:]); err == nil {
		t.Fatal("session survived an oversized packet")
	}
}

func TestStatementTimeout(t *testing.T) {
	old := deadlineSlackForTest(200 * time.Millisecond)
	defer deadlineSlackForTest(old)
	p := startProd(t, "", "limits: {statement_timeout: 1s}\n")
	c := p.must(t)
	start := time.Now()
	_, err := c.Execute("SELECT slow FROM t")
	wantLimit(t, err, "statement timeout")
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Fatalf("took %v", d)
	}
	if _, err := c.Execute("SELECT a, b"); err == nil {
		t.Fatal("session survived the timeout")
	}
	p.fake.mu.Lock()
	defer p.fake.mu.Unlock()
	found, killed := false, false
	for _, q := range p.fake.queries {
		found = found || q == "SET SESSION max_execution_time=1000"
		killed = killed || strings.HasPrefix(q, "KILL ")
	}
	if !found {
		t.Fatalf("max_execution_time not set: %q", p.fake.queries)
	}
	// Sent before the client was answered, so before the socket closed.
	if !killed {
		t.Fatalf("the backend session was not killed: %q", p.fake.queries)
	}
}

func TestTimeouts(t *testing.T) {
	p := startProd(t, "", "limits: {handshake_timeout: 1s, idle_timeout: 1s}\n")
	nc, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(5 * time.Second))
	readRaw(t, nc)
	start := time.Now()
	if _, err := io.Copy(io.Discard, nc); err != nil {
		t.Fatalf("silent client: %v", err)
	}
	if d := time.Since(start); d < 800*time.Millisecond || d > 3*time.Second {
		t.Fatalf("handshake timeout after %v", d)
	}
	c := p.must(t)
	if _, err := c.Execute("SELECT a, b"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err := c.Execute("SELECT a, b"); err == nil {
		t.Fatal("idle session still open")
	}
}

func TestResetConnection(t *testing.T) {
	p := startProd(t, "", "")
	c, err := client.Connect(p.addr, "app", testPassword, "shop", withTLS(p.pki.clientTLS()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	st, err := c.Prepare("SELECT ?, ?, ?")
	if err != nil {
		t.Fatal(err)
	}
	dials := p.fake.dials.Load()
	reply, err := command(c, mysql.COM_RESET_CONNECTION)
	if err != nil || reply[0] != mysql.OK_HEADER {
		t.Fatalf("COM_RESET_CONNECTION: % x %v", reply, err)
	}
	if got := p.fake.dials.Load() - dials; got != 1 {
		t.Fatalf("%d new backend connections", got)
	}
	// The statement handle is gone, the database is kept.
	if _, err := st.Execute(1, 2, 3); errCode(err) != mysql.ER_UNKNOWN_STMT_HANDLER {
		t.Fatalf("statement after reset: %v", err)
	}
	p.fake.mu.Lock()
	dbs := append([]string{}, p.fake.dbs...)
	p.fake.mu.Unlock()
	if len(dbs) != 2 || dbs[1] != "shop" {
		t.Fatalf("databases selected on the backend: %q", dbs)
	}
	if _, err := c.Execute("SELECT a, b"); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []byte{mysql.COM_STATISTICS, mysql.COM_DEBUG, mysql.COM_PROCESS_INFO, mysql.COM_PROCESS_KILL,
		mysql.COM_SHUTDOWN, mysql.COM_REFRESH, mysql.COM_BINLOG_DUMP, mysql.COM_REGISTER_SLAVE, mysql.COM_BINLOG_DUMP_GTID} {
		reply, err := command(c, cmd, 1, 0, 0, 0)
		if err != nil || reply[0] != mysql.ERR_HEADER || binary.LittleEndian.Uint16(reply[1:]) != mysql.ER_UNKNOWN_COM_ERROR {
			t.Fatalf("command %d: % x %v", cmd, reply, err)
		}
	}
	if err := c.Ping(); err != nil {
		t.Fatalf("COM_PING: %v", err)
	}
}

func TestResetFailsClosed(t *testing.T) {
	p := startProd(t, "", "")
	c := p.must(t)
	// No backend to reconnect to: the session must end, not go on unreset.
	p.fake.stop()
	reply, err := command(c, mysql.COM_RESET_CONNECTION)
	if err == nil && reply[0] != mysql.ERR_HEADER {
		t.Fatalf("reset without a backend: % x", reply)
	}
	if _, err := c.Execute("SELECT a, b"); err == nil {
		t.Fatal("session survived a failed reset")
	}
}

func TestChangeUser(t *testing.T) {
	p := startProd(t, "", "")
	c := p.must(t)
	st, err := c.Prepare("SELECT ?, ?, ?")
	if err != nil {
		t.Fatal(err)
	}
	dials := p.fake.dials.Load()
	if err := c.ChangeUser("other", testPassword, "shop"); err != nil {
		t.Fatalf("COM_CHANGE_USER: %v", err)
	}
	if p.fake.dials.Load()-dials != 1 {
		t.Fatal("backend connection not replaced")
	}
	if _, err := st.Execute(1, 2, 3); errCode(err) != mysql.ER_UNKNOWN_STMT_HANDLER {
		t.Fatalf("statement after change user: %v", err)
	}
	if _, err := c.Execute("SELECT a, b"); err != nil {
		t.Fatal(err)
	}
	p.srv.mu.Lock()
	users := len(p.srv.perUser)
	n := p.srv.perUser["other"]
	p.srv.mu.Unlock()
	if users != 1 || n != 1 {
		t.Fatalf("per-user accounting after change user: %d users, other=%d", users, n)
	}
	// A wrong password ends the connection and counts as a failed login.
	before := metrics.AuthFailures.Value()
	if err := c.ChangeUser("app", "wrong-password-here", ""); err == nil {
		t.Fatal("change user with a wrong password")
	}
	if metrics.AuthFailures.Value() == before {
		t.Fatal("failed change user not counted")
	}
	if _, err := c.Execute("SELECT a, b"); err == nil {
		t.Fatal("session survived a failed change user")
	}
}

func TestFoundRowsAndInfoRelayed(t *testing.T) {
	p := startProd(t, "", "")
	c, err := p.connect("app", testPassword, func(c *client.Conn) error {
		if err := c.SetCapability(mysql.CLIENT_FOUND_ROWS); err != nil {
			return err
		}
		return c.SetCapability(mysql.CLIENT_SESSION_TRACK)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r, err := c.Execute("UPDATE info SET a = 1")
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusMessage != "Rows matched: 1  Changed: 0  Warnings: 0" || r.AffectedRows != 1 {
		t.Fatalf("info %q, affected %d", r.StatusMessage, r.AffectedRows)
	}
	p.fake.mu.Lock()
	caps := append([]uint32{}, p.fake.caps...)
	p.fake.mu.Unlock()
	if len(caps) == 0 || caps[len(caps)-1]&mysql.CLIENT_FOUND_ROWS == 0 {
		t.Fatalf("CLIENT_FOUND_ROWS not passed to the backend: %x", caps)
	}
	plain := p.must(t)
	if _, err := plain.Execute("SELECT a, b"); err != nil {
		t.Fatal(err)
	}
	p.fake.mu.Lock()
	defer p.fake.mu.Unlock()
	if p.fake.caps[len(p.fake.caps)-1]&mysql.CLIENT_FOUND_ROWS != 0 {
		t.Fatal("CLIENT_FOUND_ROWS set for a client that did not ask")
	}
}

func TestGracefulShutdown(t *testing.T) {
	p := startProd(t, "", "")
	busy := p.must(t)
	idle := p.must(t)
	if _, err := idle.Execute("SELECT a, b"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := busy.Execute("SELECT slow FROM t")
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	if err := p.srv.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if d := time.Since(start); d < 2*time.Second || d > 6*time.Second {
		t.Fatalf("shutdown took %v", d)
	}
	if err := <-done; err != nil {
		t.Fatalf("in-flight statement: %v", err)
	}
	if _, err := busy.Execute("SELECT a, b"); err == nil {
		t.Fatal("session open after shutdown")
	}
	if _, err := idle.Execute("SELECT a, b"); err == nil {
		t.Fatal("idle session open after shutdown")
	}
	if _, err := p.connect("app", testPassword); err == nil {
		t.Fatal("new connection after shutdown")
	}
}

func TestShutdownGraceExpires(t *testing.T) {
	p := startProd(t, "", "")
	busy := p.must(t)
	done := make(chan error, 1)
	go func() {
		_, err := busy.Execute("SELECT slow FROM t")
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := p.srv.Shutdown(ctx); err == nil {
		t.Fatal("shutdown reported a clean end")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("shutdown took %v", d)
	}
	if err := <-done; err == nil {
		t.Fatal("statement finished after the grace period")
	}
}

func TestPanicLogHasNoValue(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lockedWriter{&mu, &buf}, nil)))
	defer slog.SetDefault(old)
	fake := startFake(t)
	pol, err := policy.Parse([]byte("backend: {dsn: \"root:pw@tcp(" + fake.addr + ")/\"}\nusers: {app: {password: app-pass, role: app}}\nroles: {app: {plaintext_budget: 0}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := backend.ParseDSN(pol.Backend.DSN)
	srv, err := New(pol, backend.NewPool(cfg), func(*Session) (Engine, error) { return panicEngine{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.Serve(ln) }()
	defer srv.Shutdown(context.Background())
	c, err := client.Connect(ln.Addr().String(), "app", "app-pass", "")
	if err != nil {
		t.Fatal(err)
	}
	before := metrics.Panics.Value()
	if _, err := c.Execute("SELECT 'ada@example.test'"); err == nil {
		t.Fatal("no error after a panic")
	}
	deadline := time.Now().Add(2 * time.Second)
	for metrics.Panics.Value() == before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if !strings.Contains(out, "session panic") || !strings.Contains(out, "type=string") {
		t.Fatalf("panic not logged: %s", out)
	}
	if strings.Contains(out, "ada@example.test") {
		t.Fatalf("panic value logged: %s", out)
	}
}

type panicEngine struct{ Engine }

func (panicEngine) Query(q string) (*mysql.Result, error) { panic("statement was: " + q) }

func deadlineSlackForTest(d time.Duration) time.Duration {
	old := deadlineSlack
	deadlineSlack = d
	return old
}

// Every refused password takes the slow path: an unknown user, a wrong
// password for a verifier, and a wrong password for a policy password.
func TestRefusedLoginsCostAHash(t *testing.T) {
	p := startProd(t, "", "")
	fast := func() time.Duration {
		start := time.Now()
		for i := 0; i < 20; i++ {
			sha256.Sum256([]byte("legacy-plain-password"))
		}
		return time.Since(start)
	}()
	one := func(user, pw string) time.Duration {
		start := time.Now()
		if p.srv.verify(user, []byte(pw)) {
			t.Fatalf("%s: wrong password accepted", user)
		}
		return time.Since(start)
	}
	// Coarse on purpose: argon2 at these parameters takes milliseconds, the fast path microseconds.
	floor := 2 * time.Millisecond
	if fast > floor/4 {
		t.Skip("machine too slow for a coarse timing check")
	}
	for _, c := range [][2]string{{"nobody", "wrong-password-here"}, {"app", "wrong-password-here"}, {"legacy", "wrong-password-here"}, {"nobody", ""}, {"legacy", ""}} {
		if d := one(c[0], c[1]); d < floor {
			t.Errorf("%s with password %q was refused in %s", c[0], c[1], d)
		}
	}
	if !p.srv.verify("legacy", []byte("legacy-plain-password")) || !p.srv.verify("app", []byte(testPassword)) {
		t.Fatal("right password refused")
	}
}
