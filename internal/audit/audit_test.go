package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func fill(t *testing.T, path string, n int) {
	t.Helper()
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		e := Entry{Role: "app", Shape: fmt.Sprintf("SELECT ? FROM t%d", i), Table: "customers",
			Columns: []string{"email", "phone"}, Subject: fmt.Sprint(i), Outcome: "masked"}
		if i%3 == 0 {
			e.Columns = nil
			e.Subject = ""
			e.Outcome = "rejected:HSH001"
		}
		if i == 4 {
			e.Shape = "quote \" back\\slash <tag> & unicode é\n"
		}
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func lines(t *testing.T, path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
}

func write(t *testing.T, path string, ls []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(ls, "")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fixNL(ls []string) []string {
	for i := range ls {
		if !strings.HasSuffix(ls[i], "\n") {
			ls[i] += "\n"
		}
	}
	return ls
}

func TestChainVerifies(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	fill(t, p, 25)
	n, err := Verify(p)
	if err != nil || n != 25 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if !strings.Contains(lines(t, p)[0], `"prev_hash":"`+Genesis+`"`) {
		t.Fatal("genesis")
	}
}

func TestEmptyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if n, err := Verify(p); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestEditAnyFieldFails(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.jsonl")
	fill(t, p, 6)
	orig := lines(t, p)
	edits := []struct{ from, to string }{
		{`"role":"app"`, `"role":"apx"`},
		{`"table":"customers"`, `"table":"customerz"`},
		{`"subject":"1"`, `"subject":"7"`},
		{`"outcome":"masked"`, `"outcome":"revealed"`},
		{`"columns":["email","phone"]`, `"columns":["email"]`},
		{`"shape":"SELECT ? FROM t1"`, `"shape":"SELECT ? FROM t9"`},
		{`"ts":"20`, `"ts":"21`},
	}
	for li := range orig {
		for _, e := range edits {
			if !strings.Contains(orig[li], e.from) {
				continue
			}
			ls := append([]string{}, orig...)
			ls[li] = strings.Replace(ls[li], e.from, e.to, 1)
			write(t, p, ls)
			_, err := Verify(p)
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("line %d", li+1)) {
				t.Fatalf("line %d edit %q: err=%v", li+1, e.from, err)
			}
		}
	}
	// flip one hex digit of hash and prev_hash
	for _, key := range []string{`"hash":"`, `"prev_hash":"`} {
		ls := append([]string{}, orig...)
		i := strings.LastIndex(ls[2], key) + len(key)
		c := ls[2][i]
		r := byte('0')
		if c == '0' {
			r = '1'
		}
		ls[2] = ls[2][:i] + string(r) + ls[2][i+1:]
		write(t, p, ls)
		if _, err := Verify(p); err == nil {
			t.Fatalf("%s edit not detected", key)
		}
	}
}

func TestStructuralTamperFails(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	fill(t, p, 6)
	orig := lines(t, p)
	cases := map[string][]string{
		"delete middle": append(append([]string{}, orig[:2]...), orig[3:]...),
		"delete first":  orig[1:],
		"swap":          {orig[0], orig[2], orig[1], orig[3], orig[4], orig[5]},
		"blank middle":  {orig[0], orig[1], "\n", orig[2], orig[3], orig[4], orig[5]},
		"blank end":     append(append([]string{}, orig...), "\n"),
		"garbage":       append(append([]string{}, orig...), "not json\n"),
		"forged prev": append(append([]string{}, orig...),
			strings.Replace(orig[5], `"prev_hash":"`, `"prev_hash":"00`, 1)),
		"extra field":   {strings.Replace(orig[0], `"hash":`, `"x":1,"hash":`, 1)},
		"missing field": {strings.Replace(orig[0], `"subject":"",`, ``, 1)},
		"columns null":  {strings.Replace(orig[0], `"columns":[]`, `"columns":null`, 1)},
		"whitespace":    {strings.Replace(orig[0], `,"role"`, `, "role"`, 1)},
		"duplicate":     {orig[0], orig[0]},
	}
	for name, ls := range cases {
		write(t, p, fixNL(append([]string{}, ls...)))
		if name == "blank end" {
			// fixNL leaves "\n" as is
		}
		if _, err := Verify(p); err == nil {
			t.Errorf("%s: not detected", name)
		}
	}
	// truncated last line (no newline)
	b, _ := os.ReadFile(p)
	write(t, p, orig)
	b, _ = os.ReadFile(p)
	os.WriteFile(p, b[:len(b)-1], 0o600)
	if _, err := Verify(p); err == nil {
		t.Error("missing trailing newline not detected")
	}
}

func TestForgedLineWithWrongPrevHash(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	fill(t, p, 3)
	// Valid self-hash but wrong prev_hash.
	line, _ := render(record{TS: "2026-01-01T00:00:00Z", Entry: Entry{Role: "x", Columns: []string{}, Outcome: "revealed"}, PrevHash: Genesis}, nil)
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(line)
	f.Close()
	_, err := Verify(p)
	if err == nil || !strings.Contains(err.Error(), "line 4") {
		t.Fatalf("err=%v", err)
	}
}

func TestReopenContinues(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	fill(t, p, 5)
	fill(t, p, 7)
	if n, err := Verify(p); err != nil || n != 12 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestOpenRefusesBrokenChain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	fill(t, p, 4)
	ls := lines(t, p)
	ls[1] = strings.Replace(ls[1], `"outcome":"masked"`, `"outcome":"revealed"`, 1)
	write(t, p, ls)
	if l, err := Open(p); err == nil {
		l.Close()
		t.Fatal("opened a broken log")
	}
}

func TestConcurrentAppends(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				if err := l.Append(Entry{Role: "r", Table: "t", Columns: []string{"c"}, Subject: fmt.Sprint(g), Outcome: "masked"}); err != nil {
					t.Error(err)
				}
			}
		}(g)
	}
	wg.Wait()
	l.Close()
	if n, err := Verify(p); err != nil || n != 800 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestAppendAfterClose(t *testing.T) {
	l, _ := Open(filepath.Join(t.TempDir(), "a.jsonl"))
	l.Close()
	if err := l.Append(Entry{}); err == nil {
		t.Fatal("expected error")
	}
}
