package actions

import (
	"bufio"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

// scripted starts a relay that runs fn on each connection.
func scripted(t *testing.T, fn func(c net.Conn)) string {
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
			go func() {
				defer c.Close()
				fn(c)
			}()
		}
	}()
	return ln.Addr().String()
}

// A relay, or whoever sits on the path, that never ends its reply line.
func TestThirdEndlessReplyIsCutOff(t *testing.T) {
	for _, stage := range []string{"greeting", "ehlo"} {
		var written atomic.Int64
		host := scripted(t, func(c net.Conn) {
			if stage == "ehlo" {
				c.Write([]byte("220 relay ESMTP\r\n"))
				bufio.NewReader(c).ReadString('\n')
				c.Write([]byte("250-relay\r\n250-"))
			} else {
				c.Write([]byte("220-"))
			}
			chunk := []byte(strings.Repeat("a", 32<<10))
			for {
				n, err := c.Write(chunk)
				written.Add(int64(n))
				if err != nil {
					return
				}
			}
		})
		m, err := NewMailer(policy.SMTP{Host: host, From: "noreply@hushsql.test", Timeout: policy.Duration(4 * time.Second),
			Templates: map[string]*policy.Template{"welcome": {Subject: "s", Body: "b"}}})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := m.Send(time.Time{}, "ada@example.test", "welcome", nil); err == nil {
			t.Fatalf("%s: delivered", stage)
		}
		// The loopback buffers hold a few megabytes at most beyond what was read.
		if d, n := time.Since(start), written.Load(); d > 2*time.Second || n > 16<<20 {
			t.Errorf("%s: gave up after %v, the relay had written %d bytes", stage, d, n)
		}
	}
}

// The relay has the message once it answers the end of DATA.
func TestThirdQuitFailureIsNotAFailedDelivery(t *testing.T) {
	for _, quit := range []string{"", "421 closing\r\n"} {
		var got atomic.Int64
		host := scripted(t, func(c net.Conn) {
			r := bufio.NewReader(c)
			c.Write([]byte("220 relay ESMTP\r\n"))
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
				case cmd == "DATA":
					c.Write([]byte("354 go\r\n"))
					for {
						l, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if l == ".\r\n" {
							break
						}
					}
					got.Add(1)
					c.Write([]byte("250 queued\r\n"))
				case cmd == "QUIT":
					c.Write([]byte(quit))
					return
				default:
					c.Write([]byte("250 ok\r\n"))
				}
			}
		})
		m := newTestMailer(t, host)
		if err := m.Send(time.Time{}, "ada@example.test", "welcome", nil); err != nil || got.Load() != 1 {
			t.Errorf("QUIT answered %q: %v, %d message(s) accepted", quit, err, got.Load())
		}
	}
}

func TestThirdRecipientMustBeASCII(t *testing.T) {
	host, cp := fakeSMTP(t)
	m := newTestMailer(t, host)
	for _, to := range []string{"jos\xc3\xa9@example.test", "ada@ex\xc3\xa4mple.test", "ada\xc2\x85@example.test", "ada@example.test\xc2\xa0", "\xef\xbb\xbfada@example.test"} {
		if err := m.Send(time.Time{}, to, "welcome", nil); err != errRecip {
			t.Errorf("%q: %v", to, err)
		}
	}
	if cp.n != 0 {
		t.Errorf("%d message(s) reached the relay", cp.n)
	}
}

// The statement's deadline ends a delivery before the mailer's own timeout.
func TestThirdDeadlineBoundsDelivery(t *testing.T) {
	var conns atomic.Int64
	host := scripted(t, func(c net.Conn) {
		conns.Add(1)
		time.Sleep(5 * time.Second)
	})
	m, err := NewMailer(policy.SMTP{Host: host, From: "noreply@hushsql.test", Timeout: policy.Duration(4 * time.Second),
		Templates: map[string]*policy.Template{"welcome": {Subject: "s", Body: "b"}}})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := m.Send(start.Add(300*time.Millisecond), "ada@example.test", "welcome", nil); err == nil {
		t.Fatal("delivered")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("gave up after %v", d)
	}
	n := conns.Load()
	if err := m.Send(time.Now().Add(-time.Second), "ada@example.test", "welcome", nil); err == nil || conns.Load() != n {
		t.Errorf("past the deadline: %v, connected=%v", err, conns.Load() != n)
	}
}
