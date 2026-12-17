package backend

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
)

// schemaPrivileges are the data and DDL privileges the backend account may
// hold on application schemas. Anything else, and anything global, lets
// proxy clients reach beyond their own schemas.
var schemaPrivileges = map[string]bool{
	"USAGE": true, "SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true,
	"CREATE": true, "DROP": true, "ALTER": true, "INDEX": true, "REFERENCES": true,
	"CREATE TEMPORARY TABLES": true, "LOCK TABLES": true, "CREATE VIEW": true, "SHOW VIEW": true,
}

var systemSchemas = []string{"mysql", "performance_schema", "sys", "information_schema"}

type grantToken struct {
	kind byte // 'w' word, 'q' quoted identifier or string, else the punctuation itself
	text string
}

func grantTokens(s string) ([]grantToken, error) {
	var out []grantToken
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '`' || c == '\'' || c == '"':
			var b strings.Builder
			j := i + 1
			for ; ; j++ {
				if j >= len(s) {
					return nil, errors.New("unterminated quote")
				}
				if s[j] == c {
					if j+1 < len(s) && s[j+1] == c {
						b.WriteByte(c)
						j++
						continue
					}
					break
				}
				b.WriteByte(s[j])
			}
			out = append(out, grantToken{'q', b.String()})
			i = j + 1
		case c == ',' || c == '(' || c == ')' || c == '.' || c == '*' || c == '@':
			out = append(out, grantToken{c, string(c)})
			i++
		case c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
			j := i
			for j < len(s) && (s[j] == '_' || s[j] >= '0' && s[j] <= '9' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= 'a' && s[j] <= 'z') {
				j++
			}
			out = append(out, grantToken{'w', s[i:j]})
			i = j
		default:
			return nil, fmt.Errorf("unexpected character %q", c)
		}
	}
	return out, nil
}

// likeMatch matches s against a GRANT database pattern: % and _ are
// wildcards unless escaped with a backslash. Comparison ignores case.
func likeMatch(pattern, s string) bool {
	p, t := []rune(strings.ToLower(pattern)), []rune(strings.ToLower(s))
	var match func(i, j int) bool
	match = func(i, j int) bool {
		for i < len(p) {
			switch p[i] {
			case '%':
				for k := j; k <= len(t); k++ {
					if match(i+1, k) {
						return true
					}
				}
				return false
			case '_':
				if j >= len(t) {
					return false
				}
			case '\\':
				if i+1 < len(p) {
					i++
				}
				fallthrough
			default:
				if j >= len(t) || t[j] != p[i] {
					return false
				}
			}
			i++
			j++
		}
		return j == len(t)
	}
	return match(0, 0)
}

// checkGrant returns why one SHOW GRANTS line is not acceptable, or nil.
// Every form it does not recognise is refused.
func checkGrant(line string) error {
	toks, err := grantTokens(strings.TrimSuffix(strings.TrimSpace(line), ";"))
	if err != nil {
		return fmt.Errorf("unrecognised grant (%v)", err)
	}
	word := func(i int, w string) bool {
		return i < len(toks) && toks[i].kind == 'w' && strings.EqualFold(toks[i].text, w)
	}
	if !word(0, "GRANT") {
		return errors.New("unrecognised grant statement")
	}
	var privs []string
	i := 1
	for {
		var name []string
		for i < len(toks) && toks[i].kind == 'w' && !word(i, "ON") && !word(i, "TO") {
			name = append(name, strings.ToUpper(toks[i].text))
			i++
		}
		if len(name) == 0 {
			// GRANT `role`@`%` TO ...: SHOW GRANTS does not say what the role holds.
			return errors.New("role or proxy grant")
		}
		privs = append(privs, strings.Join(name, " "))
		if i < len(toks) && toks[i].kind == '(' {
			for i < len(toks) && toks[i].kind != ')' {
				i++
			}
			if i == len(toks) {
				return errors.New("unrecognised grant (column list)")
			}
			i++
		}
		if i < len(toks) && toks[i].kind == ',' {
			i++
			continue
		}
		break
	}
	if !word(i, "ON") {
		return errors.New("role or proxy grant")
	}
	i++
	if word(i, "TABLE") {
		i++
	} else if word(i, "FUNCTION") || word(i, "PROCEDURE") {
		return errors.New("routine privilege")
	}
	ident := func(j int) bool { return j < len(toks) && (toks[j].kind == 'q' || toks[j].kind == '*') }
	if !ident(i) || i+2 >= len(toks) || toks[i+1].kind != '.' || !ident(i+2) {
		return errors.New("unrecognised grant (object)")
	}
	schema := toks[i]
	i += 3
	if !word(i, "TO") {
		return errors.New("unrecognised grant (grantee)")
	}
	i++
	if i >= len(toks) || toks[i].kind != 'q' && toks[i].kind != 'w' {
		return errors.New("unrecognised grant (grantee)")
	}
	i++
	if i < len(toks) && toks[i].kind == '@' {
		if i+1 >= len(toks) || toks[i+1].kind != 'q' && toks[i+1].kind != 'w' {
			return errors.New("unrecognised grant (grantee)")
		}
		i += 2
	}
	if i != len(toks) {
		// WITH GRANT OPTION and anything else that follows the grantee.
		return errors.New("grant option or unrecognised clause")
	}

	if schema.kind == '*' {
		for _, p := range privs {
			if p != "USAGE" {
				return fmt.Errorf("global privilege %s", p)
			}
		}
		return nil
	}
	for _, sys := range systemSchemas {
		if likeMatch(schema.text, sys) {
			return fmt.Errorf("privileges on system schema %s", sys)
		}
	}
	for _, p := range privs {
		if !schemaPrivileges[p] {
			return fmt.Errorf("privilege %s", p)
		}
	}
	return nil
}

// CheckGrants reports why an account with these SHOW GRANTS lines must not
// be the proxy's backend account, or nil.
func CheckGrants(lines []string) error {
	if len(lines) == 0 {
		return errors.New("backend: account has no grants to inspect")
	}
	for _, l := range lines {
		if err := checkGrant(l); err != nil {
			return fmt.Errorf("backend: account is too privileged: %v", err)
		}
	}
	return nil
}

// VerifyAccount connects as the backend account and refuses one that holds
// more than schema-level data and DDL privileges. An unreachable backend is
// retried until wait has passed.
func VerifyAccount(cfg Config, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	var c *client.Conn
	for {
		var err error
		if cfg.ConnectTimeout <= 0 || cfg.ConnectTimeout > 5*time.Second {
			cfg.ConnectTimeout = 5 * time.Second
		}
		c, _, err = cfg.connect("", 0)
		if err == nil {
			break
		}
		var me *mysql.MyError
		if errors.As(err, &me) {
			return fmt.Errorf("backend: login failed (error %d)", me.Code)
		}
		// A backend without TLS, or with a certificate that does not
		// verify, will not get better by waiting.
		if terr := tlsFailure(err); terr != nil {
			return terr
		}
		if time.Now().After(deadline) {
			return errors.New("backend: not reachable")
		}
		time.Sleep(time.Second)
	}
	defer c.Close()
	r, err := c.Execute("SHOW GRANTS FOR CURRENT_USER")
	if err != nil {
		return errors.New("backend: could not read the account's grants")
	}
	var lines []string
	for i := range r.Values {
		s, err := r.GetString(i, 0)
		if err != nil {
			return errors.New("backend: could not read the account's grants")
		}
		lines = append(lines, s)
	}
	return CheckGrants(lines)
}
