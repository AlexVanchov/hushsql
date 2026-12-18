package policy

import (
	"fmt"
	"strings"
	"testing"
)

func keysPolicy(keys string) string {
	return "backend: {dsn: \"u:p@tcp(h:3306)/\"}\nkeys: " + keys + "\n"
}

func TestKeyRing(t *testing.T) {
	p, err := Parse([]byte(keysPolicy("{provider: file, ring: {1: /k/1.key, 2: /k/2.key, 10: /k/10.key}, current: 2}")))
	if err != nil {
		t.Fatal(err)
	}
	k := p.Keys
	if k.CurrentID() != 2 || len(k.Files()) != 3 || k.Files()[10] != "/k/10.key" {
		t.Fatalf("keys %+v", k)
	}
	if got := fmt.Sprint(k.IDs()); got != "[1 2 10]" {
		t.Errorf("ids %s", got)
	}
	if got := fmt.Sprint(k.LookupIDs()); got != "[2 1 10]" {
		t.Errorf("lookup ids %s", got)
	}

	// The path form is key id 1, current.
	p, err = Parse([]byte(keysPolicy("{provider: file, path: /k/master.key}")))
	if err != nil {
		t.Fatal(err)
	}
	k = p.Keys
	if k.CurrentID() != 1 || len(k.Files()) != 1 || k.Files()[1] != "/k/master.key" || fmt.Sprint(k.LookupIDs()) != "[1]" {
		t.Fatalf("keys %+v", k)
	}

	// No keys at all (no protected table) still parses.
	p, err = Parse([]byte("backend: {dsn: \"u:p@tcp(h:3306)/\"}\n"))
	if err != nil || len(p.Keys.Files()) != 0 || fmt.Sprint(p.Keys.LookupIDs()) != "[1]" {
		t.Fatalf("keys %+v, %v", p.Keys, err)
	}

	t.Setenv("HUSH_T_KEY2", "/k/from-env.key")
	p, err = Parse([]byte(keysPolicy("{ring: {1: /k/1.key, 2: \"${HUSH_T_KEY2}\"}, current: 1}")))
	if err != nil || p.Keys.Files()[2] != "/k/from-env.key" {
		t.Fatalf("env path: %+v, %v", p.Keys, err)
	}
}

func TestKeyRingRejects(t *testing.T) {
	many := "{ring: {"
	for i := 1; i <= 17; i++ {
		many += fmt.Sprintf("%d: /k/%d, ", i, i)
	}
	many += "}, current: 1}"
	for name, c := range map[string]struct{ keys, want string }{
		"path and ring":          {"{path: /k/1, ring: {1: /k/1}, current: 1}", "cannot both be set"},
		"current without ring":   {"{path: /k/1, current: 1}", "keys.current needs keys.ring"},
		"ring without current":   {"{ring: {1: /k/1}}", "keys.current is required"},
		"current not in ring":    {"{ring: {1: /k/1, 2: /k/2}, current: 3}", "not in keys.ring"},
		"empty ring":             {"{ring: {}, current: 1}", "keys.ring is empty"},
		"id 0":                   {"{ring: {0: /k/0}, current: 0}", "key id must be"},
		"current 0":              {"{ring: {1: /k/1}, current: 0}", "key id must be"},
		"leading zero":           {"{ring: {01: /k/1}, current: 1}", "key id must be"},
		"hex id":                 {"{ring: {0x1: /k/1}, current: 1}", "key id must be"},
		"hex current":            {"{ring: {1: /k/1}, current: 0x1}", "key id must be"},
		"negative id":            {"{ring: {-1: /k/1}, current: 1}", "key id must be"},
		"id beyond uint32":       {"{ring: {4294967296: /k/1}, current: 1}", "key id must be"},
		"word id":                {"{ring: {one: /k/1}, current: 1}", "key id must be"},
		"float id":               {"{ring: {1.0: /k/1}, current: 1}", "key id must be"},
		"same id twice":          {"{ring: {1: /k/1, 1: /k/2}, current: 1}", ""},
		"same id, other quoting": {"{ring: {1: /k/1, \"1\": /k/2}, current: 1}", ""},
		"same file twice":        {"{ring: {1: /k/1, 2: /k/1}, current: 1}", "name the same file"},
		"empty path":             {"{ring: {1: \"\"}, current: 1}", "needs a key file path"},
		"path list":              {"{ring: {1: [/k/1]}, current: 1}", "needs a key file path"},
		"ring is a list":         {"{ring: [/k/1], current: 1}", "must map key ids"},
		"ring is a scalar":       {"{ring: /k/1, current: 1}", "must map key ids"},
		"too many keys":          {many, "more than 16"},
		"unknown field":          {"{ring: {1: /k/1}, current: 1, active: 1}", "unknown field active"},
	} {
		_, err := Parse([]byte(keysPolicy(c.keys)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	if _, err := Parse([]byte(keysPolicy("{ring: {4294967295: /k/1}, current: 4294967295}"))); err != nil {
		t.Errorf("largest id: %v", err)
	}

	doc := keysPolicy("{ring: {1: /k/1, 2: /k/2}, current: 2}") + "audit: {path: /a/log, key: /k/1}\n"
	if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), "audit.key") {
		t.Errorf("audit key in ring: %v", err)
	}
}

func TestLoadStrictKeyRing(t *testing.T) {
	dir := t.TempDir()
	k1 := writeFile(t, dir, "1.key", "x", 0o600)
	k2 := writeFile(t, dir, "2.key", "x", 0o600)
	open := writeFile(t, dir, "open.key", "x", 0o644)
	pub := writeFile(t, dir, "auth.pub", "x", 0o600)
	doc := func(keys string) string {
		return strings.Replace(strictPolicy("K", pub), "{provider: file, path: K}", keys, 1)
	}
	load := func(keys string) error {
		_, err := LoadStrict(writeFile(t, dir, "p.yaml", doc(keys), 0o600))
		return err
	}
	if err := load("{ring: {1: " + k1 + ", 2: " + k2 + "}, current: 2}"); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ keys, want string }{
		"readable ring file": {"{ring: {1: " + k1 + ", 2: " + open + "}, current: 1}", "keys.ring[2]"},
		"missing ring file":  {"{ring: {1: " + k1 + ", 7: " + dir + "/none}, current: 1}", "keys.ring[7]"},
		"directory":          {"{ring: {1: " + dir + "}, current: 1}", "keys.ring[1]"},
		"no keys":            {"{provider: file}", "keys.path"},
	} {
		if err := load(c.keys); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}
