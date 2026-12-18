package policy

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/AlexVanchov/hushsql/internal/authn"
	"github.com/AlexVanchov/hushsql/internal/fsafe"
)

const (
	// MinPasswordLength is the shortest proxy user password a server starts with.
	MinPasswordLength = 12
	// Placeholder marks values of the example policy that must be replaced.
	Placeholder = "CHANGE_ME"
)

// LoadStrict is Load for a server about to start: it also refuses
// placeholders, short passwords and key files other users can read.
// Its errors never quote a value from the file.
func LoadStrict(path string) (*Policy, error) {
	// Whoever can write the policy can remove every protection in it.
	f, fi, err := fsafe.Open(path, 0o022)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	data, err := fsafe.ReadAll(f)
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o044 != 0 && inlineSecrets(data) {
		return nil, fmt.Errorf("policy: %s holds a password or password verifier and must not be accessible by group or others (chmod 600), or take them from the environment", path)
	}
	if err := placeholders(data); err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// placeholders scans every key and value after ${ENV} expansion.
func placeholders(data []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if err := expandEnv(&doc); err != nil {
		return err
	}
	var scan func(n *yaml.Node) error
	scan = func(n *yaml.Node) error {
		if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, Placeholder) {
			return fmt.Errorf("policy: line %d: replace the %s placeholder", n.Line, Placeholder)
		}
		for _, c := range n.Content {
			if err := scan(c); err != nil {
				return err
			}
		}
		return nil
	}
	return scan(&doc)
}

// Validate checks what Parse accepts for tests but a running server must not.
func (p *Policy) Validate() error {
	names := make([]string, 0, len(p.Users))
	for name := range p.Users {
		names = append(names, name)
	}
	sort.Strings(names)
	if err := p.strictProd(names); err != nil {
		return err
	}
	if err := p.verifierParams(); err != nil {
		return err
	}
	type keyFile struct{ what, path string }
	var files []keyFile
	if len(p.Tables) > 0 {
		if len(p.Keys.Files()) == 0 {
			return errors.New("policy: keys.path is required when tables are protected")
		}
		if p.Keys.Ring == nil {
			files = append(files, keyFile{"keys.path", p.Keys.Path})
		}
		for _, id := range p.Keys.IDs() {
			if p.Keys.Ring != nil {
				files = append(files, keyFile{fmt.Sprintf("keys.ring[%d]", id), p.Keys.Ring[id]})
			}
		}
	}
	if p.SubjectTokens.PublicKey != "" {
		files = append(files, keyFile{"subject_tokens.public_key", p.SubjectTokens.PublicKey})
	}
	for _, k := range p.SubjectTokens.PublicKeys {
		files = append(files, keyFile{"subject_tokens.public_keys", k})
	}
	if p.Audit.Key != "" {
		files = append(files, keyFile{"audit.key", p.Audit.Key})
	}
	if p.TLS.Enabled() {
		// The certificate is public, but a writable one can be replaced.
		files = append(files, keyFile{"tls.cert", p.TLS.Cert}, keyFile{"tls.key", p.TLS.Key})
	}
	if p.TLS.ClientCA != "" {
		files = append(files, keyFile{"tls.client_ca", p.TLS.ClientCA})
	}
	if p.Backend.TLS.CA != "" {
		files = append(files, keyFile{"backend.tls.ca", p.Backend.TLS.CA})
	}
	if p.SMTP.CA != "" {
		files = append(files, keyFile{"smtp.ca", p.SMTP.CA})
	}
	for _, f := range files {
		if err := privateFile(f.path); err != nil {
			return fmt.Errorf("policy: %s: %w", f.what, err)
		}
	}
	if path := p.SubjectTokens.RevokedFile; path != "" {
		// Not a secret, so it may be readable; whoever can write it can empty it.
		f, _, err := fsafe.Open(path, 0o022)
		if err != nil {
			return fmt.Errorf("policy: subject_tokens.revoked_file: %w", err)
		}
		f.Close()
	}
	return nil
}

// privateFile requires a regular file without group or other permission
// bits: a readable secret leaks, a writable public key can be replaced.
// The readers check again on the handle they read from.
func privateFile(path string) error {
	f, _, err := fsafe.Open(path, 0o077)
	if err != nil {
		return err
	}
	return f.Close()
}

// verifierParams requires one set of argon2id parameters for all users:
// the hash for an unknown user can only cost the same as one of them.
func (p *Policy) verifierParams() error {
	var first *authn.Verifier
	for _, u := range p.Users {
		if u.PasswordHash == "" {
			continue
		}
		v, err := authn.Parse(u.PasswordHash)
		if err != nil {
			return fmt.Errorf("policy: user %q: password_hash: %w", u.Name, err)
		}
		if first == nil {
			first = v
			continue
		}
		m1, t1, p1 := first.Params()
		if m2, t2, p2 := v.Params(); m1 != m2 || t1 != t2 || p1 != p2 {
			return errors.New("policy: every password_hash must use the same argon2id parameters (m, t, p)")
		}
	}
	return nil
}

// inlineSecrets reports a password or password verifier written into the
// file itself rather than taken from the environment. A verifier counts:
// whoever reads it can guess against it offline.
func inlineSecrets(data []byte) bool {
	var raw struct {
		Backend struct {
			DSN string `yaml:"dsn"`
		} `yaml:"backend"`
		Users map[string]struct {
			Password     string `yaml:"password"`
			PasswordHash string `yaml:"password_hash"`
		} `yaml:"users"`
		SMTP struct {
			Password string `yaml:"password"`
		} `yaml:"smtp"`
	}
	// Parse already accepted the file; a failure here cannot clear it.
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return true
	}
	literal := func(s string) bool { return s != "" && !strings.Contains(s, "${") }
	if literal(raw.SMTP.Password) {
		return true
	}
	for _, u := range raw.Users {
		if literal(u.Password) || literal(u.PasswordHash) {
			return true
		}
	}
	creds, _, ok := cutLast(raw.Backend.DSN, "@")
	if !ok {
		return false
	}
	_, pw, _ := strings.Cut(creds, ":")
	return literal(pw)
}

func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}
