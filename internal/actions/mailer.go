// Package actions implements server-side actions such as SEND_MAIL.
package actions

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

const sendTimeout = 10 * time.Second

var (
	errSend     = errors.New("actions: send failed")
	errRecip    = errors.New("actions: invalid recipient")
	errTemplate = errors.New("actions: unknown template")
	errRender   = errors.New("actions: invalid rendered message")
)

// Mailer sends templated plain-text mail through one SMTP relay.
type Mailer struct {
	host      string
	from      string
	templates map[string]policy.Template
}

func NewMailer(cfg policy.SMTP) (*Mailer, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("actions: smtp host is required")
	}
	if _, _, err := net.SplitHostPort(cfg.Host); err != nil {
		return nil, errors.New("actions: smtp host must be host:port")
	}
	from, err := bareAddress(cfg.From)
	if err != nil {
		return nil, errors.New("actions: smtp from is invalid")
	}
	m := &Mailer{host: cfg.Host, from: from, templates: map[string]policy.Template{}}
	for name, t := range cfg.Templates {
		if t != nil {
			m.templates[name] = *t
		}
	}
	return m, nil
}

func (m *Mailer) HasTemplate(name string) bool {
	_, ok := m.templates[name]
	return ok
}

// bareAddress accepts exactly one plain address (no display name, no whitespace or control characters).
func bareAddress(s string) (string, error) {
	if s == "" || len(s) > 254 || !utf8.ValidString(s) {
		return "", errRecip
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || r == '<' || r == '>' || r == ',' || r == ';' || r == '"' || r == '(' || r == ')' {
			return "", errRecip
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" {
		return "", errRecip
	}
	return a.Address, nil
}

func render(tpl string, vars map[string]string) string {
	var b strings.Builder
	for {
		i := strings.Index(tpl, "{{")
		if i < 0 {
			break
		}
		j := strings.Index(tpl[i+2:], "}}")
		if j < 0 {
			break
		}
		b.WriteString(tpl[:i])
		b.WriteString(vars[tpl[i+2:i+2+j]])
		tpl = tpl[i+2+j+2:]
	}
	b.WriteString(tpl)
	return b.String()
}

func crlf(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// dotStuff is handled by smtp.Client.Data; the body only needs CRLF normalisation.
func (m *Mailer) Send(to, template string, vars map[string]string) error {
	rcpt, err := bareAddress(to)
	if err != nil {
		return errRecip
	}
	t, ok := m.templates[template]
	if !ok {
		return errTemplate
	}
	subject := render(t.Subject, vars)
	body := render(t.Body, vars)
	if strings.ContainsAny(subject, "\r\n\x00") || strings.ContainsRune(body, 0) || !utf8.ValidString(subject) || !utf8.ValidString(body) {
		return errRender
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return errSend
	}
	domain := "localhost"
	if i := strings.LastIndex(m.from, "@"); i >= 0 {
		domain = m.from[i+1:]
	}
	var msg bytes.Buffer
	msg.WriteString("From: " + m.from + "\r\n")
	msg.WriteString("To: " + rcpt + "\r\n")
	msg.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	msg.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	msg.WriteString("Message-ID: <" + hex.EncodeToString(id[:]) + "@" + domain + ">\r\n")
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	msg.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	msg.WriteString(crlf(body))
	msg.WriteString("\r\n")
	if deliver(m.host, m.from, rcpt, msg.Bytes()) != nil {
		return errSend
	}
	return nil
}

func deliver(host, from, rcpt string, msg []byte) error {
	deadline := time.Now().Add(sendTimeout)
	conn, err := net.DialTimeout("tcp", host, sendTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	h, _, _ := net.SplitHostPort(host)
	c, err := smtp.NewClient(conn, h)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Hello("hushsql"); err != nil {
		return err
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(rcpt); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
