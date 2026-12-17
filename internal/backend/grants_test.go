package backend

import (
	"net"
	"strings"
	"testing"
)

func TestCheckGrantsAccepted(t *testing.T) {
	for _, lines := range [][]string{
		{"GRANT USAGE ON *.* TO `hushproxy`@`%`"},
		{
			"GRANT USAGE ON *.* TO `hushproxy`@`%`",
			"GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER ON `hushtest`.* TO `hushproxy`@`%`",
			"GRANT SELECT, CREATE TEMPORARY TABLES, LOCK TABLES, CREATE VIEW, SHOW VIEW ON `app`.* TO `hushproxy`@`%`",
		},
		{"GRANT USAGE ON *.* TO `p`@`10.0.0.%`", "GRANT SELECT ON `shop`.`orders` TO `p`@`10.0.0.%`"},
		{"GRANT USAGE ON *.* TO `p`@`%`", "GRANT SELECT (`id`, `name`), UPDATE (`name`) ON `shop`.`orders` TO `p`@`%`"},
		{"GRANT USAGE ON *.* TO `p`@`%`", "GRANT SELECT ON `app\\_prod`.* TO `p`@`%`"},
		{"GRANT USAGE ON *.* TO `p`@`%`", "GRANT SELECT ON `app\\_%`.* TO `p`@`%`"},
		{"GRANT USAGE ON *.* TO `p`@`%`", "GRANT SELECT ON `we``ird`.* TO `p`@`%`"},
		{"GRANT USAGE ON *.* TO 'p'@'localhost'", "grant select on `shop`.* to 'p'@'localhost'"},
		{"GRANT USAGE ON *.* TO `p`@`%`", "GRANT SELECT ON TABLE `shop`.`orders` TO `p`@`%`"},
		{"GRANT USAGE ON *.* TO `p`@`%`", "GRANT SELECT ON `mysql2`.* TO `p`@`%`"},
	} {
		if err := CheckGrants(lines); err != nil {
			t.Errorf("%q: %v", lines, err)
		}
	}
}

func TestCheckGrantsRefused(t *testing.T) {
	usage := "GRANT USAGE ON *.* TO `p`@`%`"
	for name, line := range map[string]string{
		"all global":             "GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION",
		"all global, no option":  "GRANT ALL PRIVILEGES ON *.* TO `p`@`%`",
		"root static list":       "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, RELOAD, SHUTDOWN, PROCESS, FILE, REFERENCES, INDEX, ALTER, SHOW DATABASES, SUPER, CREATE USER ON *.* TO `root`@`localhost` WITH GRANT OPTION",
		"root dynamic list":      "GRANT APPLICATION_PASSWORD_ADMIN,AUDIT_ABORT_EXEMPT,BINLOG_ADMIN,SYSTEM_VARIABLES_ADMIN ON *.* TO `root`@`localhost` WITH GRANT OPTION",
		"global select":          "GRANT SELECT ON *.* TO `p`@`%`",
		"super":                  "GRANT SUPER ON *.* TO `p`@`%`",
		"system variables admin": "GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO `p`@`%`",
		"session variables":      "GRANT SESSION_VARIABLES_ADMIN ON *.* TO `p`@`%`",
		"file":                   "GRANT FILE ON *.* TO `p`@`%`",
		"process":                "GRANT PROCESS ON *.* TO `p`@`%`",
		"reload":                 "GRANT RELOAD ON *.* TO `p`@`%`",
		"shutdown":               "GRANT SHUTDOWN ON *.* TO `p`@`%`",
		"create user":            "GRANT CREATE USER ON *.* TO `p`@`%`",
		"show databases":         "GRANT SHOW DATABASES ON *.* TO `p`@`%`",
		"usage with option":      "GRANT USAGE ON *.* TO `p`@`%` WITH GRANT OPTION",
		"usage plus dynamic":     "GRANT USAGE, CONNECTION_ADMIN ON *.* TO `p`@`%`",
		"schema grant option":    "GRANT SELECT ON `shop`.* TO `p`@`%` WITH GRANT OPTION",
		"schema all":             "GRANT ALL PRIVILEGES ON `shop`.* TO `p`@`%`",
		"schema routines":        "GRANT SELECT, EXECUTE ON `shop`.* TO `p`@`%`",
		"schema create routine":  "GRANT CREATE ROUTINE, ALTER ROUTINE ON `shop`.* TO `p`@`%`",
		"schema trigger":         "GRANT TRIGGER ON `shop`.* TO `p`@`%`",
		"schema event":           "GRANT EVENT ON `shop`.* TO `p`@`%`",
		"mysql schema":           "GRANT SELECT ON `mysql`.* TO `p`@`%`",
		"mysql table":            "GRANT SELECT ON `mysql`.`user` TO `p`@`%`",
		"mysql column":           "GRANT SELECT (`host`) ON `mysql`.`user` TO `p`@`%`",
		"mysql upper case":       "GRANT SELECT ON `MySQL`.* TO `p`@`%`",
		"performance_schema":     "GRANT SELECT ON `performance_schema`.* TO `p`@`%`",
		"sys":                    "GRANT SELECT ON `sys`.* TO `p`@`%`",
		"information_schema":     "GRANT SELECT ON `information_schema`.* TO `p`@`%`",
		"wildcard all":           "GRANT SELECT ON `%`.* TO `p`@`%`",
		"wildcard m_sql":         "GRANT SELECT ON `m_sql`.* TO `p`@`%`",
		"wildcard my%":           "GRANT SELECT ON `my%`.* TO `p`@`%`",
		"wildcard %schema":       "GRANT SELECT ON `%\\_schema`.* TO `p`@`%`",
		"wildcard ___":           "GRANT SELECT ON `___`.* TO `p`@`%`",
		"role":                   "GRANT `admin`@`%` TO `p`@`%`",
		"roles":                  "GRANT `r1`@`%`,`r2`@`%` TO `p`@`%`",
		"role admin option":      "GRANT `r1`@`%` TO `p`@`%` WITH ADMIN OPTION",
		"proxy":                  "GRANT PROXY ON ``@`` TO `p`@`%` WITH GRANT OPTION",
		"proxy plain":            "GRANT PROXY ON `a`@`%` TO `p`@`%`",
		"procedure":              "GRANT EXECUTE ON PROCEDURE `shop`.`p` TO `p`@`%`",
		"function":               "GRANT EXECUTE ON FUNCTION `shop`.`f` TO `p`@`%`",
		"partial revoke":         "REVOKE SELECT ON `mysql`.* FROM `p`@`%`",
		"empty":                  "",
		"garbage":                "something else",
		"no object":              "GRANT SELECT ON TO `p`@`%`",
		"bare star":              "GRANT SELECT ON * TO `p`@`%`",
		"unterminated":           "GRANT SELECT ON `shop.* TO `p`@`%",
		"trailing clause":        "GRANT SELECT ON `shop`.* TO `p`@`%` REQUIRE SSL",
		"two statements":         "GRANT SELECT ON `shop`.* TO `p`@`%`; GRANT SUPER ON *.* TO `p`@`%`",
	} {
		if err := CheckGrants([]string{usage, line}); err == nil {
			t.Errorf("%s: accepted %q", name, line)
		} else if strings.Contains(err.Error(), "`p`") {
			t.Errorf("%s: message repeats the grant line: %v", name, err)
		}
	}
	if CheckGrants(nil) == nil {
		t.Error("no grants accepted")
	}
}

func TestLikeMatch(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"mysql", "mysql", true}, {"MySQL", "mysql", true}, {"m_sql", "mysql", true}, {"my%", "mysql", true},
		{"%", "sys", true}, {"___", "sys", true}, {"s\\_s", "sys", false}, {"app\\_%", "app_x", true},
		{"app\\_%", "appx", false}, {"mysql2", "mysql", false}, {"", "", true}, {"%%", "", true},
		{"performance\\_schema", "performance_schema", true}, {"%\\_schema", "information_schema", true},
	} {
		if got := likeMatch(c.p, c.s); got != c.want {
			t.Errorf("likeMatch(%q, %q) = %v", c.p, c.s, got)
		}
	}
}

func TestVerifyAccountUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	err = VerifyAccount(Config{Addr: addr, User: "u", Password: "secret-pw"}, 0)
	if err == nil || !strings.Contains(err.Error(), "not reachable") || strings.Contains(err.Error(), "secret-pw") {
		t.Fatalf("unreachable backend: %v", err)
	}
}
