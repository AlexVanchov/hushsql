package actions

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

const (
	relayUser = "hushsql"
	relayPass = "relay-secret-1"
	secretTo  = "secret.person@example.test"
)

func testCA(t *testing.T, dir, name string) (caPath string, cert tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPath = filepath.Join(dir, name+".pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	caCert, _ := x509.ParseCertificate(caDER)
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return caPath, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// relay records every command line, split by clear and TLS: "nothing leaked" is checked on them.
type relay struct {
	cert       tls.Certificate
	maxTLS     uint16
	implicit   bool // TLS from the first byte
	offerTLS   bool // advertise STARTTLS
	refuseTLS  bool // answer STARTTLS with 454
	offerAuth  bool
	rejectAuth bool
	silent     bool // never greet

	mu       sync.Mutex
	plain    []string // command lines received in clear
	secure   []string // command lines received over TLS
	authOK   bool
	messages int
}

func (r *relay) tlsConfig() *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{r.cert}, MaxVersion: r.maxTLS}
}

func (r *relay) start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(c)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return "localhost:" + port
}

func (r *relay) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if r.silent {
		_, _ = c.Read(make([]byte, 1))
		return
	}
	encrypted := false
	if r.implicit {
		tc := tls.Server(c, r.tlsConfig())
		if tc.Handshake() != nil {
			return
		}
		c, encrypted = tc, true
	}
	br := bufio.NewReader(c)
	w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
	w("220 relay ESMTP")
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		r.mu.Lock()
		if encrypted {
			r.secure = append(r.secure, line)
		} else {
			r.plain = append(r.plain, line)
		}
		r.mu.Unlock()
		cmd := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			ext := []string{"relay"}
			if r.offerTLS && !encrypted {
				ext = append(ext, "STARTTLS")
			}
			if r.offerAuth {
				ext = append(ext, "AUTH PLAIN")
			}
			for i, e := range ext {
				sep := "-"
				if i == len(ext)-1 {
					sep = " "
				}
				w("250" + sep + e)
			}
		case cmd == "STARTTLS":
			if r.refuseTLS || !r.offerTLS {
				w("454 TLS not available")
				continue
			}
			w("220 go ahead")
			tc := tls.Server(c, r.tlsConfig())
			if tc.Handshake() != nil {
				return
			}
			c, encrypted = tc, true
			br = bufio.NewReader(c)
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line[len("AUTH PLAIN"):]))
			if r.rejectAuth || string(raw) != "\x00"+relayUser+"\x00"+relayPass {
				w("535 authentication failed")
				continue
			}
			r.mu.Lock()
			r.authOK = true
			r.mu.Unlock()
			w("235 ok")
		case cmd == "DATA":
			w("354 go")
			for {
				l, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
			}
			r.mu.Lock()
			r.messages++
			r.mu.Unlock()
			w("250 queued")
		case cmd == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func saw(lines []string, cmd string) bool {
	for _, l := range lines {
		if strings.HasPrefix(strings.ToUpper(l), cmd) {
			return true
		}
	}
	return false
}

func tlsMailer(t *testing.T, cfg policy.SMTP) *Mailer {
	t.Helper()
	cfg.From = "noreply@hushsql.test"
	cfg.Templates = map[string]*policy.Template{"welcome": {Subject: "Welcome", Body: "Hello {{name}}"}}
	if cfg.Timeout == 0 {
		cfg.Timeout = policy.Duration(5 * time.Second)
	}
	m, err := NewMailer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// notSent: the relay must not have heard a sender, recipient or login.
func notSent(t *testing.T, r *relay, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("the mail was sent")
	}
	if s := err.Error(); strings.Contains(s, "secret") || strings.Contains(s, "example.test") || strings.Contains(s, relayPass) {
		t.Fatalf("error leaks: %v", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	all := append(append([]string{}, r.plain...), r.secure...)
	for _, cmd := range []string{"MAIL", "RCPT", "AUTH", "DATA"} {
		if saw(all, cmd) {
			t.Fatalf("the relay received %s: %q", cmd, all)
		}
	}
	if strings.Contains(strings.Join(all, "\n"), "secret.person") || r.messages != 0 {
		t.Fatalf("the recipient reached the relay: %q", all)
	}
}

func TestStartTLSWithLoginDelivers(t *testing.T) {
	ca, cert := testCA(t, t.TempDir(), "ca")
	r := &relay{cert: cert, offerTLS: true, offerAuth: true}
	m := tlsMailer(t, policy.SMTP{Host: r.start(t), TLS: policy.SMTPTLSStartTLS, CA: ca, Username: relayUser, Password: relayPass})
	if err := m.Send(time.Time{}, secretTo, "welcome", nil); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.messages != 1 || !r.authOK {
		t.Fatalf("messages %d, login %v", r.messages, r.authOK)
	}
	// In clear: the greeting exchange and STARTTLS, nothing else.
	for _, l := range r.plain {
		if u := strings.ToUpper(l); !strings.HasPrefix(u, "EHLO") && u != "STARTTLS" {
			t.Fatalf("sent in clear: %q", l)
		}
	}
	if !saw(r.secure, "AUTH PLAIN") || !saw(r.secure, "RCPT TO:<"+strings.ToUpper(secretTo)+">") {
		t.Fatalf("over TLS: %q", r.secure)
	}
}

func TestImplicitTLSWithLoginDelivers(t *testing.T) {
	ca, cert := testCA(t, t.TempDir(), "ca")
	r := &relay{cert: cert, implicit: true, offerAuth: true}
	m := tlsMailer(t, policy.SMTP{Host: r.start(t), TLS: policy.SMTPTLSImplicit, CA: ca, Username: relayUser, Password: relayPass})
	if err := m.Send(time.Time{}, secretTo, "welcome", nil); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.messages != 1 || !r.authOK || len(r.plain) != 0 {
		t.Fatalf("messages %d, login %v, in clear %q", r.messages, r.authOK, r.plain)
	}
}

func TestStartTLSRefusesToDowngrade(t *testing.T) {
	ca, cert := testCA(t, t.TempDir(), "ca")
	for name, r := range map[string]*relay{
		"not offered":        {cert: cert, offerAuth: true},
		"offered and denied": {cert: cert, offerTLS: true, refuseTLS: true, offerAuth: true},
	} {
		m := tlsMailer(t, policy.SMTP{Host: r.start(t), TLS: policy.SMTPTLSStartTLS, CA: ca, Username: relayUser, Password: relayPass})
		t.Log(name)
		notSent(t, r, m.Send(time.Time{}, secretTo, "welcome", nil))
	}
}

func TestRelayCertificateMustVerify(t *testing.T) {
	dir := t.TempDir()
	ca, cert := testCA(t, dir, "ca")
	otherCA, _ := testCA(t, dir, "other")
	for name, c := range map[string]struct {
		r   *relay
		cfg policy.SMTP
	}{
		"starttls, another CA":   {&relay{cert: cert, offerTLS: true}, policy.SMTP{TLS: policy.SMTPTLSStartTLS, CA: otherCA}},
		"implicit, another CA":   {&relay{cert: cert, implicit: true}, policy.SMTP{TLS: policy.SMTPTLSImplicit, CA: otherCA}},
		"starttls, system roots": {&relay{cert: cert, offerTLS: true}, policy.SMTP{TLS: policy.SMTPTLSStartTLS}},
		"another server name":    {&relay{cert: cert, offerTLS: true}, policy.SMTP{TLS: policy.SMTPTLSStartTLS, CA: ca, ServerName: "mx.example.test"}},
		"TLS 1.1 only":           {&relay{cert: cert, offerTLS: true, maxTLS: tls.VersionTLS11}, policy.SMTP{TLS: policy.SMTPTLSStartTLS, CA: ca}},
		"implicit, plain server": {&relay{cert: cert}, policy.SMTP{TLS: policy.SMTPTLSImplicit, CA: ca}},
	} {
		c.cfg.Host = c.r.start(t)
		t.Log(name)
		notSent(t, c.r, tlsMailer(t, c.cfg).Send(time.Time{}, secretTo, "welcome", nil))
	}
}

func TestLoginIsRequiredWhenConfigured(t *testing.T) {
	ca, cert := testCA(t, t.TempDir(), "ca")
	// No AUTH on offer: the mail is not sent without the login.
	r := &relay{cert: cert, offerTLS: true}
	m := tlsMailer(t, policy.SMTP{Host: r.start(t), TLS: policy.SMTPTLSStartTLS, CA: ca, Username: relayUser, Password: relayPass})
	notSent(t, r, m.Send(time.Time{}, secretTo, "welcome", nil))

	r = &relay{cert: cert, offerTLS: true, offerAuth: true, rejectAuth: true}
	m = tlsMailer(t, policy.SMTP{Host: r.start(t), TLS: policy.SMTPTLSStartTLS, CA: ca, Username: relayUser, Password: relayPass})
	err := m.Send(time.Time{}, secretTo, "welcome", nil)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil || r.messages != 0 || saw(r.secure, "MAIL") || saw(r.secure, "RCPT") || saw(r.plain, "AUTH") {
		t.Fatalf("refused login: %v, %q, %q", err, r.plain, r.secure)
	}
}

func TestSilentRelayTimesOut(t *testing.T) {
	r := &relay{silent: true}
	m := tlsMailer(t, policy.SMTP{Host: r.start(t), Timeout: policy.Duration(time.Second)})
	start := time.Now()
	notSent(t, r, m.Send(time.Time{}, secretTo, "welcome", nil))
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("gave up after %v", d)
	}
}

func TestNewMailerTransportValidation(t *testing.T) {
	ca, _ := testCA(t, t.TempDir(), "ca")
	base := policy.SMTP{Host: "relay:587", From: "a@b.test"}
	for name, mod := range map[string]func(*policy.SMTP){
		"login without TLS": func(c *policy.SMTP) { c.Username, c.Password = relayUser, relayPass },
		"unknown mode":      func(c *policy.SMTP) { c.TLS = "opportunistic" },
		"missing ca":        func(c *policy.SMTP) { c.TLS, c.CA = policy.SMTPTLSStartTLS, ca+".none" },
		"empty ca":          func(c *policy.SMTP) { c.TLS, c.CA = policy.SMTPTLSStartTLS, emptyFile(t) },
	} {
		c := base
		mod(&c)
		if _, err := NewMailer(c); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), relayPass) {
			t.Errorf("%s: error holds the password", name)
		}
	}
}

func emptyFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(p, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
