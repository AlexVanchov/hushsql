// Package actions implements server-side actions such as SEND_MAIL.
package actions

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AlexVanchov/hushsql/internal/fsafe"
	"github.com/AlexVanchov/hushsql/internal/policy"
)

const defaultTimeout = 10 * time.Second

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
	mode      string
	tls       *tls.Config // nil: plain SMTP
	username  string
	password  string
	timeout   time.Duration
	templates map[string]policy.Template
}

func NewMailer(cfg policy.SMTP) (*Mailer, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("actions: smtp host is required")
	}
	name, _, err := net.SplitHostPort(cfg.Host)
	if err != nil {
		return nil, errors.New("actions: smtp host must be host:port")
	}
	from, err := bareAddress(cfg.From)
	if err != nil {
		return nil, errors.New("actions: smtp from is invalid")
	}
	m := &Mailer{host: cfg.Host, from: from, mode: cfg.TLS, username: cfg.Username, password: cfg.Password,
		timeout: time.Duration(cfg.Timeout), templates: map[string]policy.Template{}}
	if m.timeout <= 0 {
		m.timeout = defaultTimeout
	}
	switch cfg.TLS {
	case "", policy.SMTPTLSNone:
		m.mode = policy.SMTPTLSNone
		if cfg.Username != "" || cfg.Password != "" || cfg.CA != "" || cfg.ServerName != "" {
			return nil, errors.New("actions: smtp login and certificate settings need tls")
		}
	case policy.SMTPTLSStartTLS, policy.SMTPTLSImplicit:
		if (cfg.Username == "") != (cfg.Password == "") {
			return nil, errors.New("actions: smtp needs both username and password")
		}
		m.tls = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name}
		if cfg.ServerName != "" {
			m.tls.ServerName = cfg.ServerName
		}
		// Without a CA file the system roots decide.
		if cfg.CA != "" {
			data, err := fsafe.ReadPrivate(cfg.CA)
			if err != nil {
				return nil, fmt.Errorf("actions: smtp ca: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(data) {
				return nil, errors.New("actions: smtp ca holds no certificate")
			}
			m.tls.RootCAs = pool
		}
	default:
		return nil, errors.New("actions: smtp tls is not starttls, implicit or none")
	}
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
		// ASCII only: an 8-bit RCPT needs SMTPUTF8, which is not negotiated.
		if r <= 0x20 || r >= 0x7f || r == '<' || r == '>' || r == ',' || r == ';' || r == '"' || r == '(' || r == ')' {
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

// Send delivers one message; no delivery starts or goes on after deadline, if set.
func (m *Mailer) Send(deadline time.Time, to, template string, vars map[string]string) error {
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
	if stage := m.deliver(deadline, rcpt, msg.Bytes()); stage != "" {
		// The step only: relay answers can quote the recipient.
		slog.Warn("mail not sent", "step", stage)
		return errSend
	}
	return nil
}

// plainAuth: net/smtp's own allows plaintext to localhost; deliver uses this over TLS only.
type plainAuth struct{ username, password string }

func (a plainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.username + "\x00" + a.password), nil
}

func (a plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected server challenge")
	}
	return nil, nil
}

// maxReplyBytes bounds a delivery's replies: net/smtp reads a line of any length.
const maxReplyBytes = 64 << 10

var errReplyTooLong = errors.New("actions: relay sent too much")

// cappedConn fails every read once the relay has sent more than left bytes.
type cappedConn struct {
	net.Conn
	left int
}

func (c *cappedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errReplyTooLong
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= n
	return n, err
}

// deliver returns the step that failed, or "" when the relay accepted the message.
func (m *Mailer) deliver(deadline time.Time, rcpt string, msg []byte) string {
	// One deadline for the whole delivery: connect, TLS handshake, dialogue.
	end := time.Now().Add(m.timeout)
	if !deadline.IsZero() && deadline.Before(end) {
		end = deadline
	}
	if !time.Now().Before(end) {
		return "deadline"
	}
	d := net.Dialer{Deadline: end}
	raw, err := d.Dial("tcp", m.host)
	if err != nil {
		return "connect"
	}
	defer raw.Close()
	if err := raw.SetDeadline(end); err != nil {
		return "connect"
	}
	// Under TLS too: the cap counts what arrives on the socket.
	var conn net.Conn = &cappedConn{Conn: raw, left: maxReplyBytes}
	encrypted := false
	if m.mode == policy.SMTPTLSImplicit {
		tc := tls.Client(conn, m.tls.Clone())
		if err := tc.Handshake(); err != nil {
			return "tls"
		}
		conn, encrypted = tc, true
	}
	h, _, _ := net.SplitHostPort(m.host)
	c, err := smtp.NewClient(conn, h)
	if err != nil {
		return "greeting"
	}
	defer c.Close()
	if err := c.Hello("hushsql"); err != nil {
		return "hello"
	}
	if m.mode == policy.SMTPTLSStartTLS {
		// No downgrade: a relay that does not offer STARTTLS gets no mail.
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return "starttls-not-offered"
		}
		if err := c.StartTLS(m.tls.Clone()); err != nil {
			return "tls"
		}
		_, encrypted = c.TLSConnectionState()
	}
	if m.tls != nil && !encrypted {
		return "tls"
	}
	if m.username != "" {
		if !encrypted {
			return "auth"
		}
		if ok, mechs := c.Extension("AUTH"); !ok || !hasWord(mechs, "PLAIN") {
			return "auth-not-offered"
		}
		if err := c.Auth(plainAuth{m.username, m.password}); err != nil {
			return "auth"
		}
	}
	if err := c.Mail(m.from); err != nil {
		return "mail-from"
	}
	if err := c.Rcpt(rcpt); err != nil {
		return "rcpt-to"
	}
	w, err := c.Data()
	if err != nil {
		return "data"
	}
	if _, err := w.Write(msg); err != nil {
		return "data"
	}
	if err := w.Close(); err != nil {
		return "data"
	}
	// The relay has accepted the message: a failed QUIT changes nothing.
	_ = c.Quit()
	return ""
}

func hasWord(list, word string) bool {
	for _, w := range strings.Fields(list) {
		if strings.EqualFold(w, word) {
			return true
		}
	}
	return false
}
