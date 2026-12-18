package actions

import (
	"bufio"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

type captured struct {
	mu    sync.Mutex
	rcpts []string
	data  string
	n     int
}

func fakeSMTP(t *testing.T) (string, *captured) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cp := &captured{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c, cp)
		}
	}()
	return ln.Addr().String(), cp
}

func serve(c net.Conn, cp *captured) {
	defer c.Close()
	r := bufio.NewReader(c)
	w := func(s string) { c.Write([]byte(s + "\r\n")) }
	w("220 fake ESMTP")
	var rcpts []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			w("250 fake")
		case strings.HasPrefix(cmd, "MAIL"):
			w("250 ok")
		case strings.HasPrefix(cmd, "RCPT"):
			rcpts = append(rcpts, strings.TrimSpace(line))
			w("250 ok")
		case cmd == "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			cp.mu.Lock()
			cp.rcpts, cp.data, cp.n = rcpts, b.String(), cp.n+1
			cp.mu.Unlock()
			w("250 queued")
		case cmd == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func newTestMailer(t *testing.T, host string) *Mailer {
	t.Helper()
	m, err := NewMailer(policy.SMTP{Host: host, From: "noreply@hushsql.test", Templates: map[string]*policy.Template{
		"welcome": {Subject: "Welcome {{name}}", Body: "Hello {{name}}\nline2 {{missing}}end"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSendHappyPath(t *testing.T) {
	host, cp := fakeSMTP(t)
	m := newTestMailer(t, host)
	if !m.HasTemplate("welcome") || m.HasTemplate("nope") {
		t.Fatal("HasTemplate wrong")
	}
	if err := m.Send(time.Time{}, "ada@example.test", "welcome", map[string]string{"name": "Ada"}); err != nil {
		t.Fatal(err)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.rcpts) != 1 || !strings.Contains(cp.rcpts[0], "<ada@example.test>") {
		t.Fatalf("rcpts %v", cp.rcpts)
	}
	for _, want := range []string{"From: noreply@hushsql.test\r\n", "To: ada@example.test\r\n", "Subject: Welcome Ada\r\n",
		"Date: ", "Message-ID: <", "MIME-Version: 1.0\r\n", "Content-Type: text/plain; charset=utf-8\r\n",
		"\r\n\r\nHello Ada\r\nline2 end\r\n"} {
		if !strings.Contains(cp.data, want) {
			t.Errorf("message lacks %q:\n%q", want, cp.data)
		}
	}
	if strings.Contains(strings.ReplaceAll(cp.data, "\r\n", ""), "\n") {
		t.Error("bare LF in message")
	}
}

func TestSendRejectsBadRecipients(t *testing.T) {
	host, cp := fakeSMTP(t)
	m := newTestMailer(t, host)
	bad := []string{"", "a@b.test\r\nBcc: x@evil.test", "a@b.test\nRCPT TO:<x@evil.test>", "a@b.test\x00", "a @b.test",
		"Ada <a@b.test>", "<a@b.test>", "a@b.test, c@d.test", "a@b.test;c@d.test", "no-at-sign", "\"a b\"@b.test", " a@b.test"}
	for _, to := range bad {
		err := m.Send(time.Time{}, to, "welcome", nil)
		if err == nil {
			t.Errorf("accepted %q", to)
		} else if strings.Contains(err.Error(), "b.test") {
			t.Errorf("error leaks recipient: %v", err)
		}
	}
	if cp.n != 0 {
		t.Fatal("something was delivered")
	}
}

func TestSendRejectsHeaderInjectionInVars(t *testing.T) {
	host, cp := fakeSMTP(t)
	m := newTestMailer(t, host)
	for _, v := range []string{"X\r\nBcc: evil@evil.test", "X\nBcc: evil@evil.test", "X\rBcc: e"} {
		if err := m.Send(time.Time{}, "a@b.test", "welcome", map[string]string{"name": v}); err == nil {
			t.Errorf("accepted subject injection %q", v)
		}
	}
	if cp.n != 0 {
		t.Fatal("something was delivered")
	}
}

func TestBodyNewlinesCannotAddHeaders(t *testing.T) {
	host, cp := fakeSMTP(t)
	m, _ := NewMailer(policy.SMTP{Host: host, From: "noreply@hushsql.test", Templates: map[string]*policy.Template{
		"t": {Subject: "S", Body: "{{x}}"}}})
	if err := m.Send(time.Time{}, "a@b.test", "t", map[string]string{"x": "hi\r\nBcc: evil@evil.test\r\n.\r\nQUIT"}); err != nil {
		t.Fatal(err)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	head := cp.data[:strings.Index(cp.data, "\r\n\r\n")]
	if strings.Contains(head, "Bcc") || len(cp.rcpts) != 1 {
		t.Fatalf("injection reached headers or recipients: %q %v", head, cp.rcpts)
	}
}

func TestUnknownTemplate(t *testing.T) {
	host, cp := fakeSMTP(t)
	m := newTestMailer(t, host)
	if err := m.Send(time.Time{}, "a@b.test", "nope", nil); err == nil {
		t.Fatal("unknown template accepted")
	}
	if cp.n != 0 {
		t.Fatal("delivered")
	}
}

func TestUnreachableHostErrorHasNoAddress(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	m := newTestMailer(t, addr)
	err := m.Send(time.Time{}, "secret.person@example.test", "welcome", map[string]string{"name": "Zed"})
	if err == nil {
		t.Fatal("expected error")
	}
	if s := err.Error(); strings.Contains(s, "secret") || strings.Contains(s, "Zed") || strings.Contains(s, "example.test") {
		t.Fatalf("error leaks: %v", err)
	}
}

func TestNewMailerValidation(t *testing.T) {
	for _, c := range []policy.SMTP{{}, {Host: "h:25"}, {From: "a@b.test"}, {Host: "h:25", From: "Ada <a@b.test>"}, {Host: "h", From: "a@b.test"}} {
		if _, err := NewMailer(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}
