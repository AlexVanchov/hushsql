// security-prod: black-box checks of the hardened deployment. Every case
// talks to this project's own server (or its own backend) inside the compose
// network. Other packages add their cases with add().
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/testkit"
)

const (
	appDB = "hushtest"
	table = "prod_plain"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

type user struct{ name, pass string }

var (
	appU  = user{"app", "app-test-password"}
	users = []user{appU, {"mailer", "mailer-test-password"}, {"plain", "plain-test-password"}, {"low", "low-test-password"}}
)

func proxyAddr() string { return env("HUSH_HOST", "hushsql") + ":" + env("HUSH_PORT", "3306") }
func mysqlAddr() string { return env("RAW_HOST", "mysql") + ":3306" }

// proxy opens a session through the server.
func proxy(u user, db string) (*client.Conn, error) {
	return client.Connect(proxyAddr(), u.name, u.pass, db, testkit.Options()...)
}

// backend opens a direct session as the proxy's own backend account.
func backend() (*client.Conn, error) {
	// The account is REQUIRE SSL: MySQL takes it over TLS only.
	cfg, err := testkit.CAConfig(env("HUSH_TLS_CA", "/run/secrets/ca.pem"), env("RAW_HOST", "mysql"))
	if err != nil {
		return nil, err
	}
	return client.Connect(mysqlAddr(), env("BACKEND_USER", "hushproxy"), env("BACKEND_PASSWORD", "hushproxy-test-backend"), "", testkit.OptionsFor(cfg)...)
}

// operator opens a direct root session, used only to observe server state.
func operator() (*client.Conn, error) {
	return client.Connect(mysqlAddr(), "root", env("RAW_ROOT_PASSWORD", "hush-test-root"), "")
}

type testCase struct {
	name string
	fn   func() error
}

var cases []testCase

func add(name string, fn func() error) { cases = append(cases, testCase{name, fn}) }

func info(format string, a ...any) { fmt.Printf("INFO "+format+"\n", a...) }

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// wantHSH requires the server's own rejection with exactly this code: a
// backend refusal (1142, 1227) is not enough.
func wantHSH(err error, code string) error {
	var me *mysql.MyError
	if err == nil {
		return errors.New("accepted")
	}
	if !errors.As(err, &me) || me.Code != mysql.ER_UNKNOWN_ERROR || !strings.HasPrefix(me.Message, code+": ") {
		return fmt.Errorf("want %s, got %v", code, err)
	}
	return nil
}

// isHSH reports the server's own rejection, with any code.
func isHSH(err error) bool {
	var me *mysql.MyError
	return errors.As(err, &me) && me.Code == mysql.ER_UNKNOWN_ERROR && strings.HasPrefix(me.Message, "HSH")
}

// wantCode requires a MySQL error with this number.
func wantCode(err error, codes ...uint16) error {
	var me *mysql.MyError
	if err == nil {
		return errors.New("accepted")
	}
	if errors.As(err, &me) {
		for _, c := range codes {
			if me.Code == c {
				return nil
			}
		}
	}
	return fmt.Errorf("want error %v, got %v", codes, err)
}

// rejected runs q as every proxy user, as text and as a prepared statement.
func rejected(q, code string) error {
	for _, u := range users {
		c, err := proxy(u, appDB)
		if err != nil {
			return fmt.Errorf("connect %s: %v", u.name, err)
		}
		_, terr := c.Execute(q)
		_, perr := c.Prepare(q)
		// The session must survive its own rejections.
		_, aerr := c.Execute("SELECT 1")
		c.Close()
		if err := wantHSH(terr, code); err != nil {
			return fmt.Errorf("%s text %q: %v", u.name, q, err)
		}
		if err := wantHSH(perr, code); err != nil {
			return fmt.Errorf("%s prepare %q: %v", u.name, q, err)
		}
		if aerr != nil {
			return fmt.Errorf("%s session after %q: %v", u.name, q, aerr)
		}
	}
	return nil
}

func allRejected(code string, qs ...string) error {
	for _, q := range qs {
		if err := rejected(q, code); err != nil {
			return err
		}
	}
	return nil
}

func scalar(c *client.Conn, q string) (string, error) {
	r, err := c.Execute(q)
	if err != nil {
		return "", err
	}
	if r.Resultset == nil || len(r.Values) == 0 {
		return "", fmt.Errorf("%q returned no row", q)
	}
	return r.GetString(0, len(r.Fields)-1)
}

func main() {
	if len(os.Args) > 1 {
		var err error
		switch os.Args[1] {
		case "fingerprint":
			err = fingerprint()
		case "drain":
			err = drain()
		case "auditfull":
			err = auditFull()
		case "second":
			// Only the cases of the second review.
			registerSecond()
			registerLockoutOpen()
			runCases()
			return
		case "third":
			registerThird()
			runCases()
			return
		case "fourth":
			registerFourth()
			runCases()
			return
		default:
			err = fmt.Errorf("unknown mode %q", os.Args[1])
		}
		if err != nil {
			fmt.Printf("FAIL %s: %s\n", os.Args[1], oneLine(err.Error()))
			os.Exit(1)
		}
		return
	}
	registerBackend()
	registerHardened()
	runCases()
}

func runCases() {
	failed := 0
	for i, c := range cases {
		err := func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("panic: %v", r)
				}
			}()
			return c.fn()
		}()
		if err != nil {
			failed++
			fmt.Printf("FAIL %s: %s\n", c.name, oneLine(err.Error()))
			if i == 0 {
				fmt.Println("setup failed, aborting")
				break
			}
			continue
		}
		fmt.Printf("PASS %s\n", c.name)
	}
	if failed > 0 {
		fmt.Printf("%d case(s) failed\n", failed)
		os.Exit(1)
	}
}
