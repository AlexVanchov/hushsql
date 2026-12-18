package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-mysql-org/go-mysql/client"

	"github.com/AlexVanchov/hushsql/internal/subject"
	"github.com/AlexVanchov/hushsql/internal/testkit"
)

// Rows of the protected table, written by limits:setup.
var prodEmail = map[string]string{"1": "prod-one@limits.test", "2": "prod-two@limits.test"}

var (
	key1, key2 ed25519.PrivateKey
	edHdr      = map[string]any{"alg": "EdDSA", "typ": "JWT"}
	scopedU    = user{"scoped", "scoped-test-password"}
)

func revokedFile() string {
	return filepath.Join(env("HUSH_REVOKED_DIR", "/run/revocation"), "revoked.txt")
}

const revokedHeader = "# revoked subject tokens: one jti per line, or sub:<id>; last line: #end <number of entries>\n"

// writeRevoked replaces the list by rename, as an operator's tooling would.
func writeRevoked(lines ...string) error {
	tmp := revokedFile() + ".tmp"
	body := revokedHeader
	for _, l := range lines {
		body += l + "\n"
	}
	body += fmt.Sprintf("#end %d\n", len(lines))
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, revokedFile())
}

func claimsFor(sub string) map[string]any { return testkit.Claims(sub, protected) }

func setToken(c *client.Conn, tok string) error {
	_, err := c.Execute("SET @subject_token = '" + tok + "'")
	return err
}

// reveals reports whether the session reads the row of id in plaintext.
func reveals(c *client.Conn, id string) (bool, error) {
	v, err := scalar(c, "SELECT email FROM "+protected+" WHERE id = "+id)
	if err != nil {
		return false, err
	}
	if v == prodEmail[id] {
		return true, nil
	}
	if !strings.Contains(v, "*") {
		return false, fmt.Errorf("row %s is neither plaintext nor a mask", id)
	}
	return false, nil
}

func wantReveal(c *client.Conn, id string, want bool) error {
	got, err := reveals(c, id)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("row %s revealed=%v, want %v", id, got, want)
	}
	return nil
}

// stopsWithin polls until the session no longer reveals the row.
func stopsWithin(c *client.Conn, id string, limit time.Duration) (time.Duration, error) {
	start := time.Now()
	for {
		got, err := reveals(c, id)
		if err != nil {
			return 0, err
		}
		if !got {
			return time.Since(start), nil
		}
		if time.Since(start) > limit {
			return 0, fmt.Errorf("row %s still revealed after %s", id, limit)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func session(u user, fn func(c *client.Conn) error) error {
	c, err := proxy(u, appDB)
	if err != nil {
		return err
	}
	defer c.Close()
	return fn(c)
}

// refusedBothWays requires HSH005 for tok as text and as a parameter, and no reveal afterwards.
func refusedBothWays(tok string) error {
	return session(appU, func(c *client.Conn) error {
		if err := wantHSH(setToken(c, tok), "HSH005"); err != nil {
			return fmt.Errorf("text: %v", err)
		}
		st, err := c.Prepare("SET @subject_token = ?")
		if err != nil {
			return err
		}
		_, perr := st.Execute(tok)
		if err := wantHSH(perr, "HSH005"); err != nil {
			return fmt.Errorf("prepared: %v", err)
		}
		return wantReveal(c, "1", false)
	})
}

func registerTokens() {
	add("tokens:setup", func() error {
		var err error
		if key1, err = testkit.LoadSigningKey(env("HUSH_AUTH_KEY", "/run/secrets/auth.key")); err != nil {
			return err
		}
		if key2, err = testkit.LoadSigningKey(env("HUSH_AUTH_KEY_2", "/run/secrets/auth-2.key")); err != nil {
			return err
		}
		if err := writeRevoked(); err != nil {
			return fmt.Errorf("revocation list not writable: %v", err)
		}
		// Control: an unchanged claim set reveals its own row only.
		return session(appU, func(c *client.Conn) error {
			if err := setToken(c, testkit.SignToken(key1, edHdr, claimsFor("1"))); err != nil {
				return err
			}
			if err := wantReveal(c, "1", true); err != nil {
				return err
			}
			return wantReveal(c, "2", false)
		})
	})

	now := func() int64 { return time.Now().Unix() }
	for _, bad := range []struct {
		name   string
		change func(c map[string]any)
	}{
		{"without_tbl", func(c map[string]any) { delete(c, "tbl") }},
		{"wrong_aud", func(c map[string]any) { c["aud"] = "another-service" }},
		{"missing_aud", func(c map[string]any) { delete(c, "aud") }},
		{"aud_list_without_ours", func(c map[string]any) { c["aud"] = []string{"a", "b"} }},
		{"wrong_iss", func(c map[string]any) { c["iss"] = "https://auth.other.test" }},
		{"missing_iss", func(c map[string]any) { delete(c, "iss") }},
		{"missing_iat", func(c map[string]any) { delete(c, "iat") }},
		{"lifetime_over_max", func(c map[string]any) { c["exp"] = now() + 16*60 }},
		{"iat_in_the_future", func(c map[string]any) { c["iat"], c["exp"] = now()+300, now()+600 }},
		{"missing_jti", func(c map[string]any) { delete(c, "jti") }},
	} {
		bad := bad
		add("tokens:refused_"+bad.name, func() error {
			c := claimsFor("1")
			bad.change(c)
			return refusedBothWays(testkit.SignToken(key1, edHdr, c))
		})
	}

	add("tokens:aud_list_with_ours_accepted", func() error {
		return session(appU, func(c *client.Conn) error {
			cl := claimsFor("1")
			cl["aud"] = []string{"another-service", testkit.TokenAudience}
			if err := setToken(c, testkit.SignToken(key1, edHdr, cl)); err != nil {
				return err
			}
			return wantReveal(c, "1", true)
		})
	})

	add("tokens:second_key_reveals", func() error {
		kid2 := subject.Thumbprint(key2.Public().(ed25519.PublicKey))
		for _, hdr := range []map[string]any{edHdr, {"alg": "EdDSA", "typ": "JWT", "kid": kid2}} {
			err := session(appU, func(c *client.Conn) error {
				if err := setToken(c, testkit.SignToken(key2, hdr, claimsFor("2"))); err != nil {
					return err
				}
				if err := wantReveal(c, "2", true); err != nil {
					return err
				}
				return wantReveal(c, "1", false)
			})
			if err != nil {
				return fmt.Errorf("kid present=%v: %v", hdr["kid"] != nil, err)
			}
		}
		return nil
	})

	add("tokens:unknown_or_mismatched_kid_refused", func() error {
		kid1 := subject.Thumbprint(key1.Public().(ed25519.PublicKey))
		_, other, _ := ed25519.GenerateKey(nil)
		for name, tok := range map[string]string{
			"unknown kid, configured key":   testkit.SignToken(key1, map[string]any{"alg": "EdDSA", "kid": "no-such-key"}, claimsFor("1")),
			"kid of key 1, signed by key 2": testkit.SignToken(key2, map[string]any{"alg": "EdDSA", "kid": kid1}, claimsFor("1")),
			"kid is not a string":           testkit.SignToken(key1, map[string]any{"alg": "EdDSA", "kid": 1}, claimsFor("1")),
			"key that is not configured":    testkit.SignToken(other, edHdr, claimsFor("1")),
		} {
			if err := refusedBothWays(tok); err != nil {
				return fmt.Errorf("%s: %v", name, err)
			}
		}
		return nil
	})

	add("tokens:revoked_jti_stops_an_open_session", func() error {
		defer writeRevoked()
		return session(appU, func(c *client.Conn) error {
			cl := claimsFor("1")
			tok := testkit.SignToken(key1, edHdr, cl)
			if err := setToken(c, tok); err != nil {
				return err
			}
			if err := wantReveal(c, "1", true); err != nil {
				return fmt.Errorf("before revocation: %v", err)
			}
			if err := writeRevoked(cl["jti"].(string)); err != nil {
				return err
			}
			took, err := stopsWithin(c, "1", 2500*time.Millisecond)
			if err != nil {
				return err
			}
			info("revoked jti: the open session stopped revealing after %s", took.Round(100*time.Millisecond))
			if err := wantHSH(setToken(c, tok), "HSH005"); err != nil {
				return fmt.Errorf("revoked token set again: %v", err)
			}
			// Another token of the same subject is not affected by a jti entry.
			if err := setToken(c, testkit.SignToken(key1, edHdr, claimsFor("1"))); err != nil {
				return err
			}
			return wantReveal(c, "1", true)
		})
	})

	add("tokens:revoked_subject_stops_an_open_session", func() error {
		defer writeRevoked()
		return session(appU, func(c *client.Conn) error {
			if err := setToken(c, testkit.SignToken(key1, edHdr, claimsFor("2"))); err != nil {
				return err
			}
			if err := wantReveal(c, "2", true); err != nil {
				return fmt.Errorf("before revocation: %v", err)
			}
			if err := writeRevoked("sub:2"); err != nil {
				return err
			}
			took, err := stopsWithin(c, "2", 2500*time.Millisecond)
			if err != nil {
				return err
			}
			info("revoked subject: the open session stopped revealing after %s", took.Round(100*time.Millisecond))
			if err := wantHSH(setToken(c, testkit.SignToken(key1, edHdr, claimsFor("2"))), "HSH005"); err != nil {
				return fmt.Errorf("new token of a revoked subject: %v", err)
			}
			if err := setToken(c, testkit.SignToken(key1, edHdr, claimsFor("1"))); err != nil {
				return fmt.Errorf("another subject: %v", err)
			}
			return wantReveal(c, "1", true)
		})
	})

	add("tokens:missing_revocation_list_masks_everything", func() error {
		away := revokedFile() + ".away"
		defer func() {
			_ = os.Remove(away)
			_ = writeRevoked()
		}()
		return session(appU, func(c *client.Conn) error {
			if err := setToken(c, testkit.SignToken(key1, edHdr, claimsFor("1"))); err != nil {
				return err
			}
			if err := wantReveal(c, "1", true); err != nil {
				return fmt.Errorf("before: %v", err)
			}
			if err := os.Rename(revokedFile(), away); err != nil {
				return err
			}
			if _, err := stopsWithin(c, "1", 2500*time.Millisecond); err != nil {
				return fmt.Errorf("list removed: %v", err)
			}
			if err := wantHSH(setToken(c, testkit.SignToken(key1, edHdr, claimsFor("1"))), "HSH005"); err != nil {
				return fmt.Errorf("token accepted without a list: %v", err)
			}
			// The rejected SET cleared the session token: set one again once the list is back.
			if err := os.Rename(away, revokedFile()); err != nil {
				return err
			}
			deadline := time.Now().Add(2500 * time.Millisecond)
			for {
				err := setToken(c, testkit.SignToken(key1, edHdr, claimsFor("1")))
				if err == nil {
					break
				}
				if time.Now().After(deadline) {
					return fmt.Errorf("list restored, tokens still refused: %v", err)
				}
				time.Sleep(100 * time.Millisecond)
			}
			return wantReveal(c, "1", true)
		})
	})

	add("tokens:open_session_recovers_with_the_list", func() error {
		away := revokedFile() + ".away"
		defer func() {
			_ = os.Remove(away)
			_ = writeRevoked()
		}()
		return session(appU, func(c *client.Conn) error {
			if err := setToken(c, testkit.SignToken(key1, edHdr, claimsFor("1"))); err != nil {
				return err
			}
			if err := os.Rename(revokedFile(), away); err != nil {
				return err
			}
			if _, err := stopsWithin(c, "1", 2500*time.Millisecond); err != nil {
				return err
			}
			if err := os.Rename(away, revokedFile()); err != nil {
				return err
			}
			// The session kept its token: it reveals again without a new SET.
			deadline := time.Now().Add(2500 * time.Millisecond)
			for {
				got, err := reveals(c, "1")
				if err != nil {
					return err
				}
				if got {
					return nil
				}
				if time.Now().After(deadline) {
					return errors.New("list restored, the session still reads masks")
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	})

	add("tokens:long_lived_connection_stops_at_exp", func() error {
		return session(appU, func(c *client.Conn) error {
			cl := claimsFor("1")
			cl["exp"] = now() + 3
			if err := setToken(c, testkit.SignToken(key1, edHdr, cl)); err != nil {
				return err
			}
			if err := wantReveal(c, "1", true); err != nil {
				return fmt.Errorf("before exp: %v", err)
			}
			time.Sleep(time.Until(time.Unix(cl["exp"].(int64), 0)) + 300*time.Millisecond)
			return wantReveal(c, "1", false)
		})
	})

	add("budget:session_scope_gives_each_session_its_own", func() error {
		// The role allows 2 reveals a minute; windows are fixed minutes, so start early in one.
		if sec := time.Now().Second(); sec >= 45 {
			time.Sleep(time.Duration(61-sec) * time.Second)
		}
		for i := 0; i < 2; i++ {
			err := session(scopedU, func(c *client.Conn) error {
				if err := setToken(c, testkit.SignToken(key1, edHdr, claimsFor("1"))); err != nil {
					return err
				}
				for n := 1; n <= 2; n++ {
					if err := wantReveal(c, "1", true); err != nil {
						return fmt.Errorf("read %d: %v", n, err)
					}
				}
				return wantReveal(c, "1", false)
			})
			if err != nil {
				return fmt.Errorf("session %d: %v", i+1, err)
			}
		}
		// Reconnecting gives a new counter, but the role's maximum of 5 a
		// minute holds across sessions: one more reveal, then masks.
		return session(scopedU, func(c *client.Conn) error {
			if err := setToken(c, testkit.SignToken(key1, edHdr, claimsFor("1"))); err != nil {
				return err
			}
			if err := wantReveal(c, "1", true); err != nil {
				return fmt.Errorf("session 3, fifth reveal of the role: %v", err)
			}
			if err := wantReveal(c, "1", false); err != nil {
				return fmt.Errorf("session 3, past plaintext_budget_role_max: %v", err)
			}
			return nil
		})
	})
}

// ---- audit ----

const auditLog = "/var/lib/hushsql/audit.jsonl"

type auditLine struct {
	Seq     uint64 `json:"seq"`
	Role    string `json:"role"`
	Table   string `json:"table"`
	Outcome string `json:"outcome"`
	Kid     string `json:"kid"`
	raw     string
}

func auditLines() ([]auditLine, error) {
	b, err := os.ReadFile(env("HUSH_AUDIT_LOG", auditLog))
	if err != nil {
		return nil, err
	}
	var out []auditLine
	for _, l := range strings.Split(string(b), "\n") {
		var e auditLine
		// A line still being written does not parse yet.
		if l == "" || json.Unmarshal([]byte(l), &e) != nil {
			continue
		}
		e.raw = l
		out = append(out, e)
	}
	return out, nil
}

func registerAudit() {
	add("audit:backend_error_logged_by_code_only", func() error {
		before, err := auditLines()
		if err != nil {
			return fmt.Errorf("audit log not readable (mount hushsql-data): %v", err)
		}
		var last uint64
		if len(before) > 0 {
			last = before[len(before)-1].Seq
		}
		const dup = "prod-dup-probe@limits.test"
		err = session(appU, func(c *client.Conn) error {
			_, err := c.Execute("INSERT INTO " + protected + " (id, email) VALUES (1, '" + dup + "')")
			return wantCode(err, 1062)
		})
		if err != nil {
			return fmt.Errorf("duplicate key: %v", err)
		}
		lines, err := auditLines()
		if err != nil {
			return err
		}
		var attempt, failed bool
		for _, l := range lines {
			if l.Seq <= last || l.Role != "app" || l.Table != protected {
				continue
			}
			low := strings.ToLower(l.raw)
			if strings.Contains(low, "duplicate") || strings.Contains(low, "prod-dup-probe") || strings.Contains(low, "primary") {
				return errors.New("an audit line carries backend message text or a value")
			}
			if l.Kid == "" {
				return errors.New("an audit line is not keyed")
			}
			attempt = attempt || l.Outcome == "attempt"
			failed = failed || l.Outcome == "error:1062"
		}
		if !attempt || !failed {
			return fmt.Errorf("attempt entry=%v, error:1062 entry=%v", attempt, failed)
		}
		return nil
	})
}

// fullProbe is protected only by the audit-full instance. Its name makes every audit
// entry about it longer than the entry that did not fit, so none can slip in afterwards.
const fullProbe = "review_accounts_probe_with_a_name_too_long_to_fit_the_full_log"

// auditFull drives the instance whose audit log sits on a small file system
// until the log cannot grow, then checks that nothing runs unrecorded.
func auditFull() error {
	op, err := operator()
	if err != nil {
		return err
	}
	defer op.Close()
	stored := func(table string) (string, error) {
		return scalar(op, "SELECT HEX(email) FROM "+appDB+"."+table+" WHERE id = 2")
	}
	c, err := proxy(appU, appDB)
	if err != nil {
		return err
	}
	defer c.Close()
	unavailable := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "hushsql: audit log unavailable")
	}
	for _, q := range []string{
		"DROP TABLE IF EXISTS " + fullProbe,
		"CREATE TABLE " + fullProbe + " (id INT PRIMARY KEY, email VARCHAR(100))",
		"INSERT INTO " + fullProbe + " (id, email) VALUES (2, 'full-probe@limits.test')",
	} {
		if _, err := c.Execute(q); err != nil {
			return fmt.Errorf("%.40s: %v", q, err)
		}
	}
	n, ran := 0, false
	for ; ; n++ {
		before, err := stored(protected)
		if err != nil {
			return err
		}
		_, werr := c.Execute(fmt.Sprintf("UPDATE %s SET email = 'full-%d@limits.test' WHERE id = 2", protected, n))
		after, err := stored(protected)
		if err != nil {
			return err
		}
		if werr == nil {
			if after == before {
				return errors.New("an accepted update did not change the row")
			}
			if n > 500 {
				return errors.New("the audit log never filled up")
			}
			continue
		}
		if !unavailable(werr) {
			return fmt.Errorf("update %d: %v", n, werr)
		}
		// D72: if the entry that did not fit is the outcome entry, this one statement ran
		// and its attempt entry is the record. From here on nothing may run.
		ran = after != before
		break
	}
	if n == 0 {
		return errors.New("no update was accepted before the log filled up")
	}
	before, err := stored(fullProbe)
	if err != nil {
		return err
	}
	probes := 0
	refused := func(what string, err error) error {
		probes++
		if !unavailable(err) {
			return fmt.Errorf("%s with a full audit log: %v", what, err)
		}
		after, err := stored(fullProbe)
		if err != nil {
			return err
		}
		if after != before {
			return fmt.Errorf("%s was refused but changed the row in MySQL", what)
		}
		return nil
	}
	for i := 0; i < 3; i++ {
		_, err := c.Execute(fmt.Sprintf("UPDATE %s SET email = 'full-late-%d@limits.test' WHERE id = 2", fullProbe, i))
		if err := refused("update", err); err != nil {
			return err
		}
	}
	_, rerr := c.Execute("SELECT email FROM " + fullProbe + " WHERE id = 2")
	if err := refused("read", rerr); err != nil {
		return err
	}
	st, perr := c.Prepare("UPDATE " + fullProbe + " SET email = ? WHERE id = 2")
	if perr == nil {
		_, perr = st.Execute("full-prepared@limits.test")
	}
	if err := refused("prepared update", perr); err != nil {
		return err
	}
	_, derr := c.Execute("DELETE FROM " + fullProbe + " WHERE id = 2")
	if err := refused("delete", derr); err != nil {
		return err
	}
	if v, err := scalar(c, "SELECT 1"); err != nil || v != "1" {
		return fmt.Errorf("a statement on no protected table: %v", err)
	}
	first := "refused before it ran"
	if ran {
		first = "had run, only its outcome entry did not fit (its attempt entry is the record)"
	}
	fmt.Printf("PASS auditfull (%d updates recorded; the first statement answered \"audit log unavailable\" %s; the %d statements after it were refused with the row unchanged)\n", n, first, probes)
	return nil
}
