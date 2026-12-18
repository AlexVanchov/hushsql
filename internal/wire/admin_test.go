package wire

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
)

func wantAdmin(t *testing.T, what string, err error) {
	t.Helper()
	var me *mysql.MyError
	if !errors.As(err, &me) || me.Code != mysql.ER_UNKNOWN_ERROR || !strings.HasPrefix(me.Message, "HSH007: ") {
		t.Fatalf("%s: want HSH007, got %v", what, err)
	}
}

// Without protected tables the deny list still applies to every entry point.
func TestPassThroughDenyList(t *testing.T) {
	f := startFake(t)
	addr := startProxy(t, f.addr, 10)

	for _, db := range []string{"mysql", "performance_schema", "sys", "information_schema", "MySQL"} {
		_, err := client.Connect(addr, "app", "app-pass", db)
		wantAdmin(t, "handshake database "+db, err)
	}
	if n := f.dials.Load(); n != 0 {
		t.Fatalf("denied handshakes dialed the backend %d times", n)
	}

	c, err := client.Connect(addr, "app", "app-pass", "shop")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	denied := []string{
		"SET GLOBAL general_log = ON, log_output = 'TABLE'",
		"SELECT * FROM mysql.general_log",
		"SELECT * FROM `performance_schema`.`threads`",
		"SHOW FULL PROCESSLIST",
		"KILL 1",
		"USE mysql",
		"SELECT 1 INTO OUTFILE '/tmp/x'",
	}
	for _, q := range denied {
		_, err := c.Execute(q)
		wantAdmin(t, q, err)
		_, err = c.Prepare(q)
		wantAdmin(t, "prepare "+q, err)
	}
	for _, q := range []string{"FROB", "SELECT 1; KILL 1", "/*!50000 KILL 1 */", "PREPARE s FROM 'KILL 1'"} {
		if _, err := c.Execute(q); err == nil || !strings.Contains(err.Error(), "HSH004: ") {
			t.Fatalf("%q: want HSH004, got %v", q, err)
		}
	}
	wantAdmin(t, "COM_INIT_DB", c.UseDB("mysql"))
	_, err = c.FieldList("processlist", "")
	wantAdmin(t, "COM_FIELD_LIST", err)
	if _, err := c.Execute("SELECT a, b"); err != nil {
		t.Fatal(err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	for _, q := range f.queries {
		if q != "SELECT a, b" && q != modeQuery && !strings.HasPrefix(q, "SET NAMES ") && !strings.HasPrefix(q, "SET SESSION max_execution_time=") {
			t.Fatalf("backend received %q", q)
		}
	}
	for _, db := range f.dbs {
		if db != "shop" {
			t.Fatalf("backend received database %q", db)
		}
	}
}
