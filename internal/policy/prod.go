package policy

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/AlexVanchov/hushsql/internal/authn"
)

// TLS configures TLS for client connections. Require defaults to true once
// a certificate is set.
type TLS struct {
	Cert       string `yaml:"cert"`
	Key        string `yaml:"key"`
	MinVersion string `yaml:"min_version"`
	Require    *bool  `yaml:"require"`
	ClientCA   string `yaml:"client_ca"`
}

// Enabled reports whether the listener offers TLS.
func (t TLS) Enabled() bool { return t.Cert != "" }

// Required reports whether clients that stay in plaintext are refused.
func (t TLS) Required() bool { return t.Enabled() && (t.Require == nil || *t.Require) }

const (
	BackendTLSDisabled = "disabled"
	BackendTLSRequired = "required"
	BackendTLSVerify   = "verify"
)

// BackendTLS configures TLS towards MySQL. Mode defaults to verify when a
// CA is given, else disabled.
type BackendTLS struct {
	CA         string `yaml:"ca"`
	ServerName string `yaml:"server_name"`
	Mode       string `yaml:"mode"`
}

const (
	SMTPTLSNone     = "none"
	SMTPTLSStartTLS = "starttls"
	SMTPTLSImplicit = "implicit"
)

// Encrypted reports whether mail leaves over TLS.
func (s SMTP) Encrypted() bool { return s.TLS == SMTPTLSStartTLS || s.TLS == SMTPTLSImplicit }

// Insecure holds the explicit escape hatches LoadStrict asks for.
type Insecure struct {
	AllowPlaintextClients   bool `yaml:"allow_plaintext_clients"`
	AllowPlaintextBackend   bool `yaml:"allow_plaintext_backend"`
	AllowPlaintextPasswords bool `yaml:"allow_plaintext_passwords"`
	AllowPlaintextSMTP      bool `yaml:"allow_plaintext_smtp"`
	// backend.tls.mode required: encrypted, the certificate not checked.
	AllowUnverifiedBackend bool `yaml:"allow_unverified_backend"`
	// auth.max_failures below zero: no lockout after failed logins.
	AllowNoLockout bool `yaml:"allow_no_lockout"`
}

// Auth is the failed-login limiter: after MaxFailures failures from one
// source within FailureWindow, the source is refused for Lockout.
type Auth struct {
	MaxFailures   int      `yaml:"max_failures"`
	FailureWindow Duration `yaml:"failure_window"`
	Lockout       Duration `yaml:"lockout"`
}

// Limits are the resource limits. A zero value means the default; a
// negative count or size turns that limit off.
type Limits struct {
	MaxConnections     int `yaml:"max_connections"`
	MaxUserConnections int `yaml:"max_user_connections"`
	// Connections of one source address that have not logged in yet.
	MaxUnauthenticatedPerSource int `yaml:"max_unauthenticated_per_source"`
	// Unset: half of MaxConnections, so logged-in sessions keep the other half.
	MaxUnauthenticated    int      `yaml:"max_unauthenticated"`
	HandshakeTimeout      Duration `yaml:"handshake_timeout"`
	IdleTimeout           Duration `yaml:"idle_timeout"`
	ClientWriteTimeout    Duration `yaml:"client_write_timeout"`
	MaxPacketBytes        int      `yaml:"max_packet_bytes"`
	MaxQueryBytes         int      `yaml:"max_query_bytes"`
	MaxPreparedStatements int      `yaml:"max_prepared_statements"`
	MaxParameters         int      `yaml:"max_parameters"`
	MaxInList             int      `yaml:"max_in_list"`
	MaxResultRows         int      `yaml:"max_result_rows"`
	MaxResultBytes        int      `yaml:"max_result_bytes"`
	MaxMailJSONBytes      int      `yaml:"max_mail_json_bytes"`
	MaxShapes             int      `yaml:"max_shapes"`
	StatementTimeout      Duration `yaml:"statement_timeout"`
	BackendConnectTimeout Duration `yaml:"backend_connect_timeout"`
	BackendWriteTimeout   Duration `yaml:"backend_write_timeout"`
}

// DefaultLimits are the limits of a policy that sets none.
func DefaultLimits() Limits {
	return Limits{
		MaxConnections:              200,
		MaxUserConnections:          100,
		MaxUnauthenticatedPerSource: 32,
		MaxUnauthenticated:          100,
		HandshakeTimeout:            Duration(10 * time.Second),
		IdleTimeout:                 Duration(time.Hour),
		ClientWriteTimeout:          Duration(time.Minute),
		MaxPacketBytes:              16 << 20,
		MaxQueryBytes:               4 << 20,
		MaxPreparedStatements:       1024,
		MaxParameters:               4096,
		MaxInList:                   1000,
		MaxResultRows:               100000,
		MaxResultBytes:              64 << 20,
		MaxMailJSONBytes:            64 << 10,
		MaxShapes:                   10000,
		StatementTimeout:            Duration(5 * time.Minute),
		BackendConnectTimeout:       Duration(10 * time.Second),
		BackendWriteTimeout:         Duration(30 * time.Second),
	}
}

// WithDefaults fills every unset limit.
func (l Limits) WithDefaults() Limits {
	d := DefaultLimits()
	ints := []struct{ v, d *int }{
		{&l.MaxConnections, &d.MaxConnections}, {&l.MaxUserConnections, &d.MaxUserConnections},
		{&l.MaxUnauthenticatedPerSource, &d.MaxUnauthenticatedPerSource},
		{&l.MaxPacketBytes, &d.MaxPacketBytes}, {&l.MaxQueryBytes, &d.MaxQueryBytes},
		{&l.MaxPreparedStatements, &d.MaxPreparedStatements}, {&l.MaxParameters, &d.MaxParameters},
		{&l.MaxInList, &d.MaxInList}, {&l.MaxResultRows, &d.MaxResultRows},
		{&l.MaxResultBytes, &d.MaxResultBytes}, {&l.MaxMailJSONBytes, &d.MaxMailJSONBytes},
		{&l.MaxShapes, &d.MaxShapes},
	}
	for _, f := range ints {
		if *f.v == 0 {
			*f.v = *f.d
		}
	}
	if l.MaxUnauthenticated == 0 {
		total := l.MaxConnections
		if total < 0 {
			total = d.MaxConnections
		}
		l.MaxUnauthenticated = max(total/2, 1)
	}
	durs := []struct{ v, d *Duration }{
		{&l.HandshakeTimeout, &d.HandshakeTimeout}, {&l.IdleTimeout, &d.IdleTimeout},
		{&l.ClientWriteTimeout, &d.ClientWriteTimeout}, {&l.StatementTimeout, &d.StatementTimeout},
		{&l.BackendConnectTimeout, &d.BackendConnectTimeout}, {&l.BackendWriteTimeout, &d.BackendWriteTimeout},
	}
	for _, f := range durs {
		if *f.v == 0 {
			*f.v = *f.d
		}
	}
	return l
}

// Over reports whether n exceeds a count or size limit (negative: no limit).
func Over(n, limit int) bool { return limit > 0 && n > limit }

const (
	LogText = "text"
	LogJSON = "json"
)

type Log struct {
	Format string `yaml:"format"`
	Level  string `yaml:"level"`
}

// Metrics is the optional HTTP listener for /metrics, /healthz and /readyz.
type Metrics struct {
	Listen string `yaml:"listen"`
}

type Shutdown struct {
	Grace Duration `yaml:"grace"`
}

// prod validates the TLS, authentication, limit and operability settings
// and fills their defaults.
func (p *Policy) prod() error {
	t := &p.TLS
	if (t.Cert == "") != (t.Key == "") {
		return errors.New("policy: tls needs both cert and key")
	}
	if !t.Enabled() && (t.ClientCA != "" || t.MinVersion != "" || (t.Require != nil && *t.Require)) {
		return errors.New("policy: tls options need tls.cert and tls.key")
	}
	switch t.MinVersion {
	case "":
		t.MinVersion = "1.2"
	case "1.2", "1.3":
	default:
		return errors.New("policy: tls.min_version is not 1.2 or 1.3")
	}

	b := &p.Backend.TLS
	if b.Mode == "" {
		b.Mode = BackendTLSDisabled
		if b.CA != "" {
			b.Mode = BackendTLSVerify
		}
	}
	switch b.Mode {
	case BackendTLSDisabled:
		if b.CA != "" || b.ServerName != "" {
			return errors.New("policy: backend.tls.ca and server_name need mode required or verify")
		}
	case BackendTLSRequired:
	case BackendTLSVerify:
		if b.CA == "" {
			return errors.New("policy: backend.tls.mode verify needs backend.tls.ca")
		}
	default:
		return errors.New("policy: backend.tls.mode is not disabled, required or verify")
	}

	m := &p.SMTP
	switch m.TLS {
	case "":
		m.TLS = SMTPTLSNone
	case SMTPTLSNone, SMTPTLSStartTLS, SMTPTLSImplicit:
	default:
		return errors.New("policy: smtp.tls is not starttls, implicit or none")
	}
	if (m.Username == "") != (m.Password == "") {
		return errors.New("policy: smtp needs both username and password")
	}
	if !m.Encrypted() && (m.CA != "" || m.ServerName != "" || m.Username != "") {
		// A login without TLS would send the password in clear.
		return errors.New("policy: smtp.ca, server_name, username and password need smtp.tls starttls or implicit")
	}
	if m.Timeout == 0 {
		m.Timeout = Duration(10 * time.Second)
	}

	a := &p.Auth
	if a.MaxFailures == 0 {
		a.MaxFailures = 10
	}
	if a.FailureWindow == 0 {
		a.FailureWindow = Duration(time.Minute)
	}
	if a.Lockout == 0 {
		a.Lockout = Duration(time.Minute)
	}

	p.Limits = p.Limits.WithDefaults()
	if p.Limits.MaxPacketBytes > 0 && p.Limits.MaxPacketBytes < 1024 {
		return errors.New("policy: limits.max_packet_bytes is below 1024")
	}

	switch p.Log.Format {
	case "":
		p.Log.Format = LogText
	case LogText, LogJSON:
	default:
		return errors.New("policy: log.format is not text or json")
	}
	p.Log.Level = strings.ToLower(p.Log.Level)
	switch p.Log.Level {
	case "":
		p.Log.Level = "info"
	case "debug", "info", "warn", "error":
	default:
		return errors.New("policy: log.level is not debug, info, warn or error")
	}
	if p.Shutdown.Grace == 0 {
		p.Shutdown.Grace = Duration(10 * time.Second)
	}
	return nil
}

// credentials checks a user's password settings; errors hold no value.
func (u *User) credentials() error {
	switch {
	case u.Password == "" && u.PasswordHash == "":
		return fmt.Errorf("policy: user %q has no password_hash", u.Name)
	case u.Password != "" && u.PasswordHash != "":
		return fmt.Errorf("policy: user %q has both password and password_hash", u.Name)
	case strings.Contains(u.PasswordHash, Placeholder):
		// The example policy: Validate refuses it, and so does the server.
	case u.PasswordHash != "":
		if _, err := authn.Parse(u.PasswordHash); err != nil {
			return fmt.Errorf("policy: user %q: password_hash: %w", u.Name, err)
		}
	}
	return nil
}

// strictProd is the part of Validate for transport and credentials: what a
// test may leave open, a server must be told explicitly.
func (p *Policy) strictProd(users []string) error {
	for _, name := range users {
		u := p.Users[name]
		if u.Password == "" {
			continue
		}
		if !p.Insecure.AllowPlaintextPasswords {
			return fmt.Errorf("policy: user %q: password is stored in plaintext; use password_hash (hushsql passwd) or set insecure.allow_plaintext_passwords", name)
		}
		if len(u.Password) < MinPasswordLength {
			return fmt.Errorf("policy: user %q: password is shorter than %d characters", name, MinPasswordLength)
		}
	}
	if !p.TLS.Required() && !p.Insecure.AllowPlaintextClients {
		return errors.New("policy: clients may connect without TLS; set tls.cert, tls.key and tls.require, or insecure.allow_plaintext_clients")
	}
	if !p.TLS.Enabled() {
		for _, name := range users {
			if p.Users[name].PasswordHash != "" {
				return fmt.Errorf("policy: user %q: password_hash needs tls (the password is verified over TLS only)", name)
			}
		}
	}
	if p.Backend.TLS.Mode == BackendTLSDisabled && !p.Insecure.AllowPlaintextBackend {
		return errors.New("policy: the backend connection is not encrypted; set backend.tls, or insecure.allow_plaintext_backend")
	}
	// Encrypted to whoever answers: an attacker on the path can be the backend.
	if p.Backend.TLS.Mode == BackendTLSRequired && !p.Insecure.AllowUnverifiedBackend {
		return errors.New("policy: backend.tls.mode required does not verify the backend certificate; use mode verify with backend.tls.ca, or set insecure.allow_unverified_backend")
	}
	if p.Auth.MaxFailures < 0 && !p.Insecure.AllowNoLockout {
		return errors.New("policy: auth.max_failures below zero turns the login lockout off; set a limit, or insecure.allow_no_lockout")
	}
	if p.SMTP.Host != "" && !p.SMTP.Encrypted() && !p.Insecure.AllowPlaintextSMTP {
		return errors.New("policy: mail to the relay is not encrypted; set smtp.tls to starttls or implicit, or insecure.allow_plaintext_smtp")
	}
	return nil
}
