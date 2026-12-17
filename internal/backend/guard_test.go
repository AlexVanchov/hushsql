package backend

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/server"
)

type testCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	path string
}

func newCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &testCA{key: key, cert: cert, path: path}
}

func (ca *testCA) server(t *testing.T, host string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

type sleepHandler struct{ server.EmptyHandler }

func (sleepHandler) HandleQuery(q string) (*mysql.Result, error) {
	switch {
	case q == "SLOW":
		time.Sleep(2 * time.Second)
	case q == "BIG":
		r, err := mysql.BuildSimpleTextResultset([]string{"v"}, [][]any{{strings.Repeat("x", 200000)}})
		if err != nil {
			return nil, err
		}
		return mysql.NewResult(r), nil
	}
	return mysql.NewResultReserveResultset(0), nil
}

// fakeMySQL is a MySQL-protocol server, with TLS when tc is set.
func fakeMySQL(t *testing.T, tc *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := server.NewServer("8.4.0", mysql.DEFAULT_COLLATION_ID, mysql.AUTH_NATIVE_PASSWORD, nil, tc)
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer nc.Close()
				ah := server.NewInMemoryAuthenticationHandler(mysql.AUTH_NATIVE_PASSWORD)
				_ = ah.AddUser("proxy", "backend-pw")
				c, err := srv.NewCustomizedConn(nc, ah, sleepHandler{})
				if err != nil {
					return
				}
				for c.HandleCommand() == nil {
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func tlsConfig(t *testing.T, mode, ca, name, addr string) *tls.Config {
	t.Helper()
	c, err := TLSConfig(mode, ca, name, addr)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBackendTLS(t *testing.T) {
	ca, other := newCA(t, "ca"), newCA(t, "other ca")
	withTLS := fakeMySQL(t, ca.server(t, "backend.test"))
	plain := fakeMySQL(t, nil)
	cfg := func(addr string, tc *tls.Config) Config {
		return Config{Addr: addr, User: "proxy", Password: "backend-pw", TLS: tc, ConnectTimeout: 2 * time.Second}
	}

	// verify: chain and name are checked, and the session is encrypted.
	good := cfg(withTLS, tlsConfig(t, "verify", ca.path, "backend.test", withTLS))
	c, err := NewPool(good).Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Encrypted() {
		t.Fatal("verified backend session is not encrypted")
	}
	if _, err := c.Execute("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	c.Release()
	if err := Probe(good, 0); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		cfg  Config
		want string
	}{
		"another CA":        {cfg(withTLS, tlsConfig(t, "verify", other.path, "backend.test", withTLS)), "did not verify"},
		"another name":      {cfg(withTLS, tlsConfig(t, "verify", ca.path, "elsewhere.test", withTLS)), "did not verify"},
		"name from address": {cfg(withTLS, tlsConfig(t, "verify", ca.path, "", withTLS)), "did not verify"},
		// No silent fallback to plaintext when the server has no TLS.
		"no TLS, verify":   {cfg(plain, tlsConfig(t, "verify", ca.path, "backend.test", plain)), "does not offer TLS"},
		"no TLS, required": {cfg(plain, tlsConfig(t, "required", "", "", plain)), "does not offer TLS"},
	} {
		start := time.Now()
		// A long wait: a TLS failure must not be retried until it runs out.
		err := Probe(tc.cfg, time.Minute)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: probe: %v", name, err)
		}
		if time.Since(start) > 10*time.Second {
			t.Errorf("%s: TLS failure was retried", name)
		}
		if c, err := NewPool(tc.cfg).Acquire(""); err == nil {
			c.Release()
			t.Errorf("%s: session opened", name)
		}
		if err := VerifyAccount(tc.cfg, time.Minute); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: account check: %v", name, err)
		}
	}

	// required: encrypted without verification.
	req := cfg(withTLS, tlsConfig(t, "required", "", "", withTLS))
	c, err = NewPool(req).Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Encrypted() {
		t.Fatal("required: not encrypted")
	}
	c.Release()

	// Without a TLS configuration the session is plain, and says so.
	c, err = NewPool(cfg(plain, nil)).Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Encrypted() {
		t.Fatal("plain session reported as encrypted")
	}
	c.Release()
}

func TestTLSConfigErrors(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	os.WriteFile(empty, []byte("not a certificate"), 0o600)
	for name, c := range map[string][2]string{
		"unknown mode": {"sometimes", ""},
		"disabled":     {"disabled", ""},
		"missing ca":   {"verify", filepath.Join(dir, "none.pem")},
		"empty ca":     {"verify", empty},
	} {
		if _, err := TLSConfig(c[0], c[1], "", "h:1"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ca := newCA(t, "ca")
	cfg := tlsConfig(t, "verify", ca.path, "", "db.internal:3306")
	if cfg.ServerName != "db.internal" || cfg.InsecureSkipVerify || cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("verify config: %+v", cfg)
	}
}

func TestProbeUnreachable(t *testing.T) {
	err := Probe(Config{Addr: "127.0.0.1:1", User: "u", ConnectTimeout: time.Second}, 0)
	if err == nil || err.Error() != "backend: not reachable" {
		t.Fatalf("closed port: %v", err)
	}
	addr := fakeMySQL(t, nil)
	err = Probe(Config{Addr: addr, User: "proxy", Password: "wrong-backend-pw"}, 0)
	if err == nil || !strings.Contains(err.Error(), "login failed") || strings.Contains(err.Error(), "wrong-backend-pw") {
		t.Fatalf("wrong password: %v", err)
	}
}

func TestGuardLimits(t *testing.T) {
	addr := fakeMySQL(t, nil)
	pool := NewPool(Config{Addr: addr, User: "proxy", Password: "backend-pw"})

	// A statement past its deadline fails and marks the connection.
	c, err := pool.Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Limit() != LimitNone {
		t.Fatal("fresh connection is marked")
	}
	c.Arm(time.Now().Add(200*time.Millisecond), -1)
	start := time.Now()
	if _, err := c.Execute("SLOW"); err == nil {
		t.Fatal("statement outlived its deadline")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("deadline took %s", d)
	}
	if c.Limit() != LimitTimeout {
		t.Fatalf("limit %d after a deadline", c.Limit())
	}
	c.Release()

	// A result over the byte budget stops being read.
	c, err = pool.Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	c.Arm(time.Time{}, 50000)
	if _, err := c.Execute("BIG"); err == nil {
		t.Fatal("result over the byte budget was read")
	}
	if c.Limit() != LimitBytes {
		t.Fatalf("limit %d after the byte budget", c.Limit())
	}
	c.Release()

	// Under both limits nothing trips, and arming again resets the budget.
	c, err = pool.Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	for i := 0; i < 3; i++ {
		c.Arm(time.Now().Add(5*time.Second), 300000)
		if _, err := c.Execute("BIG"); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	if c.Limit() != LimitNone {
		t.Fatal("limit tripped under the budget")
	}
}

func TestGuardClampsLaterDeadlines(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	g := &guard{Conn: a}
	g.budget.Store(-1)
	g.arm(time.Now().Add(100*time.Millisecond), -1)
	// The client library clears its own deadlines: that must not lift ours.
	_ = g.SetReadDeadline(time.Time{})
	_ = g.SetDeadline(time.Now().Add(time.Hour))
	start := time.Now()
	if _, err := io.ReadFull(g, make([]byte, 1)); err == nil {
		t.Fatal("read returned without data")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("a later deadline replaced the statement deadline")
	}
	if g.tripped.Load() != LimitTimeout {
		t.Fatal("timeout not recorded")
	}
}

func TestIsTimeout(t *testing.T) {
	if !IsTimeout(mysql.NewError(3024, "x")) || !IsTimeout(mysql.NewError(1317, "x")) || IsTimeout(mysql.NewError(1064, "x")) || IsTimeout(io.EOF) {
		t.Fatal("IsTimeout")
	}
}

// The connect deadline does not stay on a connection that is never armed (rotate).
func TestAcquireLeavesNoDeadline(t *testing.T) {
	addr := fakeMySQL(t, nil)
	c, err := NewPool(Config{Addr: addr, User: "proxy", Password: "backend-pw", ConnectTimeout: 200 * time.Millisecond}).Acquire("")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	time.Sleep(500 * time.Millisecond)
	if _, err := c.Execute("SELECT 1"); err != nil {
		t.Fatalf("statement after the connect timeout had passed: %v", err)
	}
	if c.Limit() != LimitNone {
		t.Fatal("limit tripped on an unarmed connection")
	}
}
