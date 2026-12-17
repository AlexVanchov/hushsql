package policy

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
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
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, err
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
	for _, f := range files {
		if err := privateFile(f.path); err != nil {
			return fmt.Errorf("policy: %s: %w", f.what, err)
		}
	}
	return nil
}

// privateFile requires a regular file without group or other permission
// bits: a readable secret leaks, a writable public key can be replaced.
func privateFile(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must not be accessible by group or others (chmod 600)", path)
	}
	return nil
}
