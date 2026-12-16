package backend

import "testing"

func TestParseDSN(t *testing.T) {
	c, err := ParseDSN("root:p@ss:w@tcp(mysql:3306)/")
	if err != nil || c.User != "root" || c.Password != "p@ss:w" || c.Addr != "mysql:3306" || c.MaxConns != 200 {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = ParseDSN("u@tcp(h)/db")
	if err != nil || c.Addr != "h:3306" || c.Password != "" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{"", "nouser", "u:p@unix(/x)/", "@tcp(h:1)/", "u:p@tcp(h:1/"} {
		if _, err := ParseDSN(bad); err == nil {
			t.Errorf("want error for %q", bad)
		}
	}
}
