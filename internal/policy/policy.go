package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

type Policy struct {
	Listen        string
	Backend       Backend
	Keys          Keys
	SubjectTokens SubjectTokens
	Tables        map[string]*Table
	Roles         map[string]*Role
	Users         map[string]*User
	Shapes        Shapes
	Audit         Audit
	SMTP          SMTP
	// Transport, authentication, limits and operability; see prod.go.
	TLS      TLS
	Insecure Insecure
	Auth     Auth
	Limits   Limits
	Log      Log
	Metrics  Metrics
	Shutdown Shutdown
}

type Backend struct {
	DSN string `yaml:"dsn"`
	// AllowPrivilegedAccount skips the start-up refusal of a backend
	// account with global or administrative privileges.
	AllowPrivilegedAccount bool       `yaml:"allow_privileged_account"`
	TLS                    BackendTLS `yaml:"tls"`
}

type Keys struct {
	Provider string `yaml:"provider"`
	Path     string `yaml:"path"`
	// Key ring for master-key rotation; see keys.go.
	Ring    KeyRing `yaml:"ring"`
	Current KeyID   `yaml:"current"`
}

type SubjectTokens struct {
	Alg       string `yaml:"alg"`
	PublicKey string `yaml:"public_key"`
	// Optional hardening; see hardening.go for defaults and validation.
	PublicKeys  []string `yaml:"public_keys"`
	RequireTbl  bool     `yaml:"require_tbl"`
	Audience    string   `yaml:"audience"`
	Issuer      string   `yaml:"issuer"`
	MaxLifetime Duration `yaml:"max_lifetime"`
	RevokedFile string   `yaml:"revoked_file"`
}

type Table struct {
	Name      string
	Subject   string
	Sensitive map[string]*Column
}

type Column struct {
	Name      string
	Normalize string `yaml:"normalize"`
	Mask      string `yaml:"mask"`
	Type      string `yaml:"type"`
}

type Role struct {
	Name            string
	Actions         []string
	PlaintextBudget int
	BudgetScope     string
	// BudgetRoleMax caps what all users or sessions of the role may
	// reveal per minute together; 0 means no cap.
	BudgetRoleMax int
}

type User struct {
	Name     string
	Password string `yaml:"password"`
	// PasswordHash is an argon2id verifier from "hushsql passwd".
	PasswordHash string `yaml:"password_hash"`
	Role         string `yaml:"role"`
}

type Shapes struct {
	Mode string `yaml:"mode"`
	File string `yaml:"file"`
}

type Audit struct {
	Path      string `yaml:"path"`
	Key       string `yaml:"key"`
	Sync      string `yaml:"sync"`
	OnFailure string `yaml:"on_failure"`
}

type SMTP struct {
	Host string `yaml:"host"`
	From string `yaml:"from"`
	// Transport to the relay; see prod.go for defaults and validation.
	TLS        string               `yaml:"tls"`
	CA         string               `yaml:"ca"`
	ServerName string               `yaml:"server_name"`
	Username   string               `yaml:"username"`
	Password   string               `yaml:"password"`
	Timeout    Duration             `yaml:"timeout"`
	Templates  map[string]*Template `yaml:"templates"`
}

type Template struct {
	Subject string `yaml:"subject"`
	Body    string `yaml:"body"`
}

const (
	NormalizeNone   = "none"
	NormalizeEmail  = "email"
	NormalizeDigits = "digits"

	MaskFull  = "full"
	MaskEmail = "email"
	MaskLast4 = "last4"

	ShapesLearn   = "learn"
	ShapesEnforce = "enforce"

	ActionSendMail = "SEND_MAIL"

	DefaultColumnType = "varchar(255)"
)

type rawPolicy struct {
	Listen        string              `yaml:"listen"`
	Backend       Backend             `yaml:"backend"`
	Keys          Keys                `yaml:"keys"`
	SubjectTokens SubjectTokens       `yaml:"subject_tokens"`
	Tables        map[string]rawTable `yaml:"tables"`
	Roles         map[string]rawRole  `yaml:"roles"`
	Users         map[string]User     `yaml:"users"`
	Shapes        Shapes              `yaml:"shapes"`
	Audit         Audit               `yaml:"audit"`
	SMTP          SMTP                `yaml:"smtp"`
	TLS           TLS                 `yaml:"tls"`
	Insecure      Insecure            `yaml:"insecure"`
	Auth          Auth                `yaml:"auth"`
	Limits        Limits              `yaml:"limits"`
	Log           Log                 `yaml:"log"`
	Metrics       Metrics             `yaml:"metrics"`
	Shutdown      Shutdown            `yaml:"shutdown"`
}

type rawTable struct {
	Subject   string            `yaml:"subject"`
	Sensitive map[string]Column `yaml:"sensitive"`
}

type rawRole struct {
	Actions         []string  `yaml:"actions"`
	PlaintextBudget yaml.Node `yaml:"plaintext_budget"`
	BudgetScope     string    `yaml:"budget_scope"`
	BudgetRoleMax   yaml.Node `yaml:"plaintext_budget_role_max"`
}

func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return Parse(data)
}

func Parse(data []byte) (*Policy, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, yamlError(err)
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("policy: empty file")
	}
	if err := expandEnv(&doc); err != nil {
		return nil, err
	}
	expanded, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(expanded))
	dec.KnownFields(true)
	var raw rawPolicy
	if err := dec.Decode(&raw); err != nil {
		return nil, yamlError(err)
	}
	return build(&raw)
}

var (
	yamlLine    = regexp.MustCompile(`line (\d+)`)
	yamlUnknown = regexp.MustCompile(`^line (\d+): field (\S+) not found in type `)
)

// yamlError rewrites a decoder error: the library quotes the start of a
// value it cannot convert, and that value may be a password. Line numbers
// and the names of unknown fields are kept.
func yamlError(err error) error {
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		// This package's own UnmarshalYAML messages: they quote no value.
		if strings.HasPrefix(err.Error(), "line ") {
			return fmt.Errorf("policy: %w", err)
		}
		if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
			return fmt.Errorf("policy: line %s: not valid YAML", m[1])
		}
		return errors.New("policy: not valid YAML")
	}
	var out []string
	for _, e := range te.Errors {
		switch m := yamlLine.FindStringSubmatch(e); {
		case yamlUnknown.MatchString(e):
			u := yamlUnknown.FindStringSubmatch(e)
			out = append(out, "line "+u[1]+": unknown field "+u[2])
		case m == nil:
			out = append(out, "a value has the wrong type")
		case strings.Contains(e, "already defined"):
			out = append(out, "line "+m[1]+": a key is defined twice")
		default:
			out = append(out, "line "+m[1]+": the value has the wrong type")
		}
	}
	return errors.New("policy: " + strings.Join(out, "; "))
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func expandEnv(n *yaml.Node) error {
	if n.Kind == yaml.MappingNode {
		for i := 1; i < len(n.Content); i += 2 {
			if err := expandEnv(n.Content[i]); err != nil {
				return err
			}
		}
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		if n.Tag != "!!str" || !strings.Contains(n.Value, "${") {
			return nil
		}
		var missing string
		n.Value = envRef.ReplaceAllStringFunc(n.Value, func(m string) string {
			name := envRef.FindStringSubmatch(m)[1]
			v, ok := os.LookupEnv(name)
			if !ok && missing == "" {
				missing = name
			}
			return v
		})
		if missing != "" {
			return fmt.Errorf("policy: line %d: environment variable %s is not set", n.Line, missing)
		}
		n.Style = yaml.DoubleQuotedStyle
		return nil
	}
	for _, c := range n.Content {
		if err := expandEnv(c); err != nil {
			return err
		}
	}
	return nil
}

func build(raw *rawPolicy) (*Policy, error) {
	p := &Policy{
		Listen:        raw.Listen,
		Backend:       raw.Backend,
		Keys:          raw.Keys,
		SubjectTokens: raw.SubjectTokens,
		Tables:        map[string]*Table{},
		Roles:         map[string]*Role{},
		Users:         map[string]*User{},
		Shapes:        raw.Shapes,
		Audit:         raw.Audit,
		SMTP:          raw.SMTP,
		TLS:           raw.TLS,
		Insecure:      raw.Insecure,
		Auth:          raw.Auth,
		Limits:        raw.Limits,
		Log:           raw.Log,
		Metrics:       raw.Metrics,
		Shutdown:      raw.Shutdown,
	}
	if p.Listen == "" {
		p.Listen = ":3306"
	}
	if p.Backend.DSN == "" {
		return nil, errors.New("policy: backend.dsn is required")
	}
	if p.Keys.Provider == "" {
		p.Keys.Provider = "file"
	}
	if p.Keys.Provider != "file" {
		return nil, errors.New("policy: keys.provider is not supported (only file)")
	}
	if err := p.keyRing(); err != nil {
		return nil, err
	}
	if p.SubjectTokens.Alg == "" {
		p.SubjectTokens.Alg = "EdDSA"
	}
	if p.SubjectTokens.Alg != "EdDSA" {
		return nil, errors.New("policy: subject_tokens.alg is not supported (only EdDSA)")
	}
	switch p.Shapes.Mode {
	case "":
		p.Shapes.Mode = ShapesLearn
	case ShapesLearn, ShapesEnforce:
	default:
		return nil, errors.New("policy: shapes.mode is not learn or enforce")
	}
	if err := p.hardening(); err != nil {
		return nil, err
	}
	if err := p.prod(); err != nil {
		return nil, err
	}
	if p.SMTP.Templates == nil {
		p.SMTP.Templates = map[string]*Template{}
	}
	for name, t := range p.SMTP.Templates {
		if t == nil {
			return nil, fmt.Errorf("policy: smtp template %q is empty", name)
		}
	}

	for name, rt := range raw.Tables {
		key := strings.ToLower(name)
		if _, dup := p.Tables[key]; dup {
			return nil, fmt.Errorf("policy: table %q is defined twice", name)
		}
		t, err := buildTable(name, rt)
		if err != nil {
			return nil, err
		}
		p.Tables[key] = t
	}

	for name, rr := range raw.Roles {
		if hasControl(name) {
			return nil, errors.New("policy: role name with a control character")
		}
		r := &Role{Name: name}
		for _, a := range rr.Actions {
			if a != ActionSendMail {
				return nil, fmt.Errorf("policy: role %q: unknown action", name)
			}
			r.Actions = append(r.Actions, a)
		}
		b, err := parseBudget(&rr.PlaintextBudget)
		if err != nil {
			return nil, fmt.Errorf("policy: role %q: %w", name, err)
		}
		r.PlaintextBudget = b
		if r.BudgetScope, err = budgetScope(rr.BudgetScope); err != nil {
			return nil, fmt.Errorf("policy: role %q: %w", name, err)
		}
		if rr.BudgetRoleMax.Kind != 0 {
			if r.BudgetRoleMax, err = parseBudget(&rr.BudgetRoleMax); err != nil {
				return nil, fmt.Errorf("policy: role %q: %w", name, err)
			}
			// With role scope the budget already is the role's total.
			if r.BudgetScope == BudgetScopeRole {
				return nil, fmt.Errorf("policy: role %q: plaintext_budget_role_max needs budget_scope user or session", name)
			}
			if r.BudgetRoleMax < 1 || r.BudgetRoleMax < r.PlaintextBudget {
				return nil, fmt.Errorf("policy: role %q: plaintext_budget_role_max must be at least plaintext_budget", name)
			}
		}
		p.Roles[name] = r
	}

	for name, u := range raw.Users {
		if name == "" {
			return nil, errors.New("policy: user with empty name")
		}
		if hasControl(name) {
			return nil, errors.New("policy: user name with a control character")
		}
		u := u
		u.Name = name
		if err := u.credentials(); err != nil {
			return nil, err
		}
		if _, ok := p.Roles[u.Role]; !ok {
			return nil, fmt.Errorf("policy: user %q: unknown role", name)
		}
		p.Users[name] = &u
	}
	return p, nil
}

func buildTable(name string, rt rawTable) (*Table, error) {
	if name == "" {
		return nil, errors.New("policy: table with empty name")
	}
	if rt.Subject == "" {
		return nil, fmt.Errorf("policy: table %q: subject is required", name)
	}
	t := &Table{Name: name, Subject: rt.Subject, Sensitive: map[string]*Column{}}
	for cname, c := range rt.Sensitive {
		key := strings.ToLower(cname)
		if cname == "" {
			return nil, fmt.Errorf("policy: table %q: column with empty name", name)
		}
		if _, dup := t.Sensitive[key]; dup {
			return nil, fmt.Errorf("policy: table %q: column %q is defined twice", name, cname)
		}
		if key == strings.ToLower(rt.Subject) {
			return nil, fmt.Errorf("policy: table %q: subject column %q cannot be sensitive", name, cname)
		}
		switch c.Normalize {
		case "":
			c.Normalize = NormalizeNone
		case NormalizeNone, NormalizeEmail, NormalizeDigits:
		default:
			return nil, fmt.Errorf("policy: table %q column %q: unknown normalize", name, cname)
		}
		switch c.Mask {
		case "":
			c.Mask = MaskFull
		case MaskFull, MaskEmail, MaskLast4:
		default:
			return nil, fmt.Errorf("policy: table %q column %q: unknown mask", name, cname)
		}
		if c.Type == "" {
			c.Type = DefaultColumnType
		}
		c.Name = cname
		col := c
		t.Sensitive[key] = &col
	}
	return t, nil
}

var budgetRe = regexp.MustCompile(`^([0-9]+)(/min)?$`)

// parseBudget reads "N" or "N/min"; its errors name the line, not the value.
func parseBudget(n *yaml.Node) (int, error) {
	if n.Kind == 0 {
		return 0, nil
	}
	if n.Kind != yaml.ScalarNode {
		return 0, fmt.Errorf("line %d: budget must be a number or N/min", n.Line)
	}
	m := budgetRe.FindStringSubmatch(strings.TrimSpace(n.Value))
	if m == nil {
		return 0, fmt.Errorf("line %d: bad budget (want N/min)", n.Line)
	}
	v, err := strconv.Atoi(m[1])
	if err != nil || v < 0 {
		return 0, fmt.Errorf("line %d: bad budget (want N/min)", n.Line)
	}
	return v, nil
}

func (p *Policy) Table(name string) *Table {
	if p == nil {
		return nil
	}
	return p.Tables[strings.ToLower(name)]
}

func (t *Table) Column(name string) *Column {
	if t == nil {
		return nil
	}
	return t.Sensitive[strings.ToLower(name)]
}

func (r *Role) Can(action string) bool {
	for _, a := range r.Actions {
		if a == action {
			return true
		}
	}
	return false
}

// Names are joined with NUL into budget keys and written to logs.
func hasControl(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}
