package policy

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestSMTPTransportSettings(t *testing.T) {
	doc := func(smtp string) string {
		return "backend: {dsn: \"u:p@tcp(h:3306)/\"}\nsmtp: {host: \"relay:587\", from: a@b.test" + smtp + "}\n"
	}
	p, err := Parse([]byte(doc("")))
	if err != nil || p.SMTP.TLS != SMTPTLSNone || p.SMTP.Encrypted() || time.Duration(p.SMTP.Timeout) != 10*time.Second {
		t.Fatalf("defaults: %v %+v", err, p.SMTP)
	}
	p, err = Parse([]byte(doc(", tls: starttls, ca: /c.pem, server_name: mx, username: u, password: smtp-secret-1, timeout: 3s")))
	if err != nil || !p.SMTP.Encrypted() || p.SMTP.Username != "u" || time.Duration(p.SMTP.Timeout) != 3*time.Second {
		t.Fatalf("starttls: %v %+v", err, p.SMTP)
	}
	if _, err = Parse([]byte(doc(", tls: implicit"))); err != nil {
		t.Fatalf("implicit: %v", err)
	}
	for name, c := range map[string]string{
		"unknown mode":            ", tls: opportunistic",
		"login without TLS":       ", username: u, password: smtp-secret-1",
		"login with tls none":     ", tls: none, username: u, password: smtp-secret-1",
		"ca without TLS":          ", ca: /c.pem",
		"username alone":          ", tls: starttls, username: u",
		"password alone":          ", tls: starttls, password: smtp-secret-1",
		"server_name without TLS": ", tls: none, server_name: mx",
	} {
		_, err := Parse([]byte(doc(c)))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "smtp-secret-1") {
			t.Errorf("%s: error holds the password: %v", name, err)
		}
	}
}

func TestStrictSMTP(t *testing.T) {
	dir := t.TempDir()
	ca := writeFile(t, dir, "smtp-ca.pem", "x", 0o600)
	open := writeFile(t, dir, "open-ca.pem", "x", 0o644)
	t.Setenv("HUSH_T_SMTP_PASSWORD", "smtp-secret-1")
	doc := func(insecure, smtp string) string {
		return `
backend: {dsn: "hushproxy@tcp(mysql:3306)/"}
insecure: {allow_plaintext_clients: true, allow_plaintext_backend: true` + insecure + `}
roles:
  app: {plaintext_budget: 1}
` + smtp
	}
	relay := func(extra string) string { return "smtp: {host: \"relay:587\", from: a@b.test" + extra + "}\n" }
	for _, c := range []struct {
		name, doc string
		mode      uint32
		want      string
	}{
		{"no smtp section", doc("", ""), 0o644, ""},
		{"templates only, no host", doc("", "smtp: {templates: {w: {subject: s, body: b}}}\n"), 0o644, ""},
		{"setting absent", doc("", relay("")), 0o644, "mail to the relay is not encrypted"},
		{"tls none", doc("", relay(", tls: none")), 0o644, "mail to the relay is not encrypted"},
		{"tls none allowed", doc(", allow_plaintext_smtp: true", relay(", tls: none")), 0o644, ""},
		{"absent allowed", doc(", allow_plaintext_smtp: true", relay("")), 0o644, ""},
		{"starttls, system roots", doc("", relay(", tls: starttls")), 0o644, ""},
		{"implicit with ca", doc("", relay(", tls: implicit, ca: "+ca)), 0o644, ""},
		{"ca others can write or read", doc("", relay(", tls: starttls, ca: "+open)), 0o644, "smtp.ca"},
		{"missing ca", doc("", relay(", tls: starttls, ca: "+dir+"/none.pem")), 0o644, "smtp.ca"},
		{"password from env, 644", doc("", relay(", tls: starttls, username: u, password: \"${HUSH_T_SMTP_PASSWORD}\"")), 0o644, ""},
		{"inline password, 644", doc("", relay(", tls: starttls, username: u, password: smtp-secret-1")), 0o644, "must not be accessible by group or others"},
		{"inline password, 600", doc("", relay(", tls: starttls, username: u, password: smtp-secret-1")), 0o600, ""},
	} {
		_, err := LoadStrict(writeFile(t, dir, "p.yaml", c.doc, os.FileMode(c.mode)))
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && strings.Contains(err.Error(), "smtp-secret-1") {
			t.Errorf("%s: error holds the password: %v", c.name, err)
		}
	}
}
