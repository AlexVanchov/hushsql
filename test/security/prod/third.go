package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/format"
	_ "github.com/pingcap/tidb/pkg/parser/test_driver"

	"github.com/AlexVanchov/hushsql/internal/testkit"
)

// Cases of the third review, on the table of the second (their own setup).
func registerThird() {
	add("third:setup", func() error {
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		if err := execAll(op, "DROP TABLE IF EXISTS "+secTable); err != nil {
			return err
		}
		return accepted(
			"CREATE TABLE "+secTable+" (id INT PRIMARY KEY, org_id INT NULL, email VARCHAR(100), UNIQUE KEY sec_uq (email))",
			"INSERT INTO "+secTable+" (id, org_id, email) VALUES (1, 1, '"+secEmail+"')",
		)
	})

	// Finding 1: "---" hid a comment start from the scanner, and with it a quote.
	add("third:comment_start_after_a_dash_rejected", func() error {
		for _, q := range []string{
			"SELECT 1 --- '\n1 --\xA0x.id, email, email__bidx FROM " + secTable + " \xA0x -- '",
			"SELECT 1 --- '\n1 --\xA0x.host, user FROM mysql.user \xA0x -- '",
			"WITH c AS (SELECT 1 --- '\n1) SELECT /*+ SET_VAR(max_execution_time=0) */ * FROM c -- '",
			"SELECT 1 ---- '\n1 --\xA0x.id, email__bidx FROM " + secTable + " \xA0x -- '",
		} {
			if err := rejectedAny(q); err != nil {
				return err
			}
		}
		return nil
	})

	// Found while testing finding 1: under load a statement was judged by
	// the statement another connection sent at the same moment.
	add("third:statements_judged_by_their_own_text_under_load", func() error {
		const workers = 24
		var wg sync.WaitGroup
		var passed, refused, ran atomic.Int64
		errs := make(chan error, workers)
		deadline := time.Now().Add(5 * time.Second)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				errs <- secSession(appU, func(c *client.Conn) error {
					for time.Now().Before(deadline) {
						if w%2 == 0 {
							if _, err := c.Execute("SELECT 1"); isHSH(err) {
								refused.Add(1)
							} else if err != nil {
								return err
							}
							continue
						}
						// Denied (D161); harmless if it does get through.
						ran.Add(1)
						if _, err := c.Execute("SELECT SLEEP(0)"); err == nil {
							passed.Add(1)
						} else if !isHSH(err) {
							return err
						}
					}
					return nil
				})
			}(w)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				return err
			}
		}
		if p, r := passed.Load(), refused.Load(); p > 0 || r > 0 {
			return fmt.Errorf("of %d denied statements %d reached the backend; %d plain statements were refused", ran.Load(), p, r)
		}
		return nil
	})

	// Finding 1, structural part: MySQL gets the parser's tokens, so what
	// the parser skipped cannot run and what it read keeps its meaning.
	add("third:mysql_runs_what_the_parser_read", func() error {
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		return secSession(appU, func(c *client.Conn) error {
			// A comment-free statement and its commented forms give one result.
			for plain, forms := range map[string][]string{
				"SELECT 1 + 2":                    {"SELECT 1 /* a */ + 2", "SELECT 1 -- a\n+ 2", "SELECT 1 # a\n+ 2 -- '", "SELECT 1 + 2 --", "SELECT 1\t+\r\n2"},
				"SELECT 4- -5":                    {"SELECT 4--5", "SELECT 4--/**/5"},
				"SELECT '-- a', '# b', '/* c */'": {"SELECT '-- a', /* x */ '# b', '/* c */' -- y"},
			} {
				want, err := firstRow(op, plain)
				if err != nil {
					return fmt.Errorf("%q: %v", plain, err)
				}
				for _, q := range append(forms, plain) {
					got, err := firstRow(c, q)
					if err != nil || got != want {
						return fmt.Errorf("%q through the server: %q, %v; MySQL gives %q for %q", q, got, err, want, plain)
					}
				}
			}
			// Statements keep their text, so result columns keep their names.
			// (Not on a protected table: those are sent printed back from the tree.)
			const two = "(SELECT 1 AS id UNION SELECT 2) t"
			for _, q := range []string{"SELECT COUNT(*) FROM " + two, "SELECT 1+1, NOW() IS NOT NULL, 'a', (2), -3, 1e3, 0x41",
				"SELECT COUNT(*),\n  MAX(id)\nFROM " + two} {
				a, err := c.Execute(q)
				if err != nil {
					return fmt.Errorf("%q: %v", q, err)
				}
				b, err := op.Execute(q)
				if err != nil {
					return fmt.Errorf("%q on MySQL: %v", q, err)
				}
				if len(a.Fields) != len(b.Fields) {
					return fmt.Errorf("%q: %d columns, MySQL gives %d", q, len(a.Fields), len(b.Fields))
				}
				for i := range a.Fields {
					if string(a.Fields[i].Name) != string(b.Fields[i].Name) {
						return fmt.Errorf("%q: column %d is named %q, MySQL names it %q", q, i, a.Fields[i].Name, b.Fields[i].Name)
					}
				}
			}
			// Every short string of comment and quote bytes, in two places: where the
			// server accepts the statement, MySQL must give what the parsed tree gives.
			const alphabet = "-#/*!+'\"`\\ \n\r\t\x00\x0b\x0c\xA0a1;"
			frames := [][2]string{{"SELECT 1 ", ""}, {"SELECT 1 ", " '\n1 -- '"}}
			pr := parser.New()
			total, accepted, odd := 0, 0, 0
			var check func(g []byte) error
			check = func(g []byte) error {
				for _, f := range frames {
					q := f[0] + string(g) + f[1]
					total++
					got, err := firstRow(c, q)
					if isHSH(err) {
						continue
					}
					stmts, _, perr := pr.ParseSQL(q)
					if perr != nil || len(stmts) != 1 {
						return fmt.Errorf("%q was accepted and does not parse as one statement", q)
					}
					var sb strings.Builder
					if rerr := stmts[0].Restore(format.NewRestoreCtx(format.DefaultRestoreFlags|format.RestoreStringEscapeBackslash|format.RestoreStringWithoutDefaultCharset, &sb)); rerr != nil {
						return fmt.Errorf("%q: %v", q, rerr)
					}
					want, werr := firstRow(op, sb.String())
					if (err != nil) != (werr != nil) || got != want {
						// Printed with a NUL or 0xA0 byte in a name (an alias given as a
						// string), it is another statement for MySQL: nothing to compare with.
						if i := strings.LastIndex(sb.String(), " AS `"); i >= 0 && strings.ContainsFunc(sb.String()[i:], func(r rune) bool { return r < 0x20 || r > 0x7e }) {
							odd++
							continue
						}
						return fmt.Errorf("%q through the server: %q, %v; the parsed statement %q gives %q, %v", q, got, err, sb.String(), want, werr)
					}
					accepted++
				}
				if len(g) == 3 {
					return nil
				}
				for i := 0; i < len(alphabet); i++ {
					if err := check(append(g[:len(g):len(g)], alphabet[i])); err != nil {
						return err
					}
				}
				return nil
			}
			if err := check(nil); err != nil {
				return err
			}
			if accepted < total/50 {
				return fmt.Errorf("only %d of %d generated statements were accepted", accepted, total)
			}
			if odd > 8 {
				return fmt.Errorf("%d accepted statements could not be compared in their printed form", odd)
			}
			info("third: %d generated statements, %d accepted and compared with MySQL's result for the parsed statement, %d not comparable", total, accepted, odd)
			return nil
		})
	})

	// The parser runs with no sql_mode: a session may set only flags that
	// do not change how MySQL reads a statement.
	add("third:sql_modes_the_parser_does_not_share_rejected", func() error {
		if err := allRejected("HSH004",
			"SET sql_mode='IGNORE_SPACE'", "SET SESSION sql_mode='STRICT_TRANS_TABLES,IGNORE_SPACE'", "SET sql_mode='REAL_AS_FLOAT'",
			"SET sql_mode='ANSI_QUOTES'", "SET sql_mode='NO_BACKSLASH_ESCAPES'", "SET sql_mode='PIPES_AS_CONCAT'", "SET sql_mode='ANSI'",
			"SET sql_mode='HIGH_NOT_PRECEDENCE'", "SET sql_mode=' STRICT_TRANS_TABLES'", "SET sql_mode='NO_SUCH_MODE'", "SET sql_mode='ANSI_QUOTES' 'x'",
			"SET sql_mode=_utf8mb4'STRICT_TRANS_TABLES'", "SET @@session.sql_mode='IGNORE_SPACE'"); err != nil {
			return err
		}
		return secSession(appU, func(c *client.Conn) error {
			if err := execAll(c, "SET sql_mode=''", "SET sql_mode='TRADITIONAL'", "SET sql_mode='strict_trans_tables,no_zero_date'",
				"SET SESSION sql_mode='ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'",
				"SET sql_mode=DEFAULT"); err != nil {
				return err
			}
			mode, err := scalar(c, "SELECT @@sql_mode")
			if err != nil {
				return err
			}
			for _, m := range strings.Split(mode, ",") {
				switch m {
				case "ANSI_QUOTES", "NO_BACKSLASH_ESCAPES", "PIPES_AS_CONCAT", "HIGH_NOT_PRECEDENCE", "IGNORE_SPACE", "REAL_AS_FLOAT":
					return fmt.Errorf("the backend's default sql_mode holds %s", m)
				}
			}
			return nil
		})
	})

	// Findings 3 and 4: an entry that looks right and matches nothing, and a
	// list others can write, make the whole list unreadable.
	add("third:revocation_list_printable_ascii_and_not_writable_by_others", func() error {
		if key1 == nil {
			var err error
			if key1, err = testkit.LoadSigningKey(env("HUSH_AUTH_KEY", "/run/secrets/auth.key")); err != nil {
				return err
			}
		}
		tok := testkit.SignToken(key1, edHdr, claimsFor("1"))
		defer func() { _ = writeRevoked() }()
		return secSession(appU, func(c *client.Conn) error {
			if err := writeRevoked(); err != nil {
				return err
			}
			if err := setToken(c, tok); err != nil {
				return err
			}
			if err := revealAfter(c, true); err != nil {
				return fmt.Errorf("control: %v", err)
			}
			for name, content := range map[string]string{
				"byte order mark":      "\xef\xbb\xbf" + revokedHeader + "#end 0\n",
				"byte order mark, sub": "\xef\xbb\xbfsub:999\n#end 1\n",
				"zero-width space":     revokedHeader + "sub:999\xe2\x80\x8b\n#end 1\n",
				"padded count":         revokedHeader + "#end 00\n",
				"writable by group":    "mode 0660",
				"writable by everyone": "mode 0666",
			} {
				if mode, ok := strings.CutPrefix(content, "mode "); ok {
					m, _ := strconv.ParseUint(mode, 8, 32)
					if err := writeRevoked(); err != nil {
						return err
					}
					if err := os.Chmod(revokedFile(), os.FileMode(m)); err != nil {
						return err
					}
				} else if err := replaceRevoked(content); err != nil {
					return err
				}
				if err := revealAfter(c, false); err != nil {
					return fmt.Errorf("%s: %v", name, err)
				}
				if err := writeRevoked("some-other-jti", "sub:999"); err != nil {
					return err
				}
				if err := revealAfter(c, true); err != nil {
					return fmt.Errorf("after %s, complete list: %v", name, err)
				}
			}
			return nil
		})
	})

	add("third:teardown", func() error {
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		return execAll(op, "DROP TABLE IF EXISTS "+secTable)
	})
}

// rejectedAny requires the server's own rejection, whatever its code, as
// text and as a prepared statement.
func rejectedAny(q string) error {
	return secSession(appU, func(c *client.Conn) error {
		r, terr := c.Execute(q)
		if terr == nil {
			return fmt.Errorf("text %q: accepted, %d row(s), %d column(s)", q, len(r.Values), len(r.Fields))
		}
		if !isHSH(terr) {
			return fmt.Errorf("text %q: %v", q, terr)
		}
		if _, perr := c.Prepare(q); perr == nil || !isHSH(perr) {
			return fmt.Errorf("prepare %q: %v", q, perr)
		}
		return nil
	})
}

// firstRow returns the first row of q, its values joined.
func firstRow(c *client.Conn, q string) (string, error) {
	r, err := c.Execute(q)
	if err != nil {
		return "", err
	}
	if r.Resultset == nil || len(r.Values) == 0 {
		return "", nil
	}
	var parts []string
	for i := range r.Fields {
		v, err := r.GetString(0, i)
		if err != nil {
			return "", err
		}
		parts = append(parts, v)
	}
	return strings.Join(parts, "|"), nil
}
