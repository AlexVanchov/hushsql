package audit

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	keyA = bytes.Repeat([]byte{0xA1}, KeySize)
	keyB = bytes.Repeat([]byte{0xB2}, KeySize)
)

func openWith(t *testing.T, path string, key []byte) *Log {
	t.Helper()
	l, err := OpenOptions(path, Options{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func add(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := l.Append(Entry{Role: "app", Shape: fmt.Sprintf("s%d", i), Table: "customers", Columns: []string{"email"}, Subject: "7", Outcome: "masked"}); err != nil {
			t.Fatal(err)
		}
	}
}

func fillKey(t *testing.T, path string, key []byte, n int) {
	t.Helper()
	l := openWith(t, path, key)
	add(t, l, n)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func verify(path string, key []byte) (*Report, error) {
	return VerifyFiles([]string{path}, VerifyOptions{Key: key})
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSequenceAndHead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	fillKey(t, p, nil, 5)
	ls := lines(t, p)
	for i, l := range ls {
		if !strings.HasPrefix(l, fmt.Sprintf(`{"seq":%d,"ts":`, i+1)) || strings.Contains(l, `"kid"`) {
			t.Fatalf("line %d: %s", i+1, l)
		}
	}
	rep, err := verify(p, nil)
	if err != nil || rep.Entries != 5 || rep.FirstSeq != 1 || rep.LastSeq != 5 || rep.KeyID != "" || len(rep.Notes) != 0 || rep.StartPrev != Genesis {
		t.Fatalf("report %+v err %v", rep, err)
	}
	hd := mustRead(t, p+HeadSuffix)
	if len(hd) != headSize || !strings.HasPrefix(string(hd), `{"seq":5,"hash":"`+rep.LastHash+`"}`) {
		t.Fatalf("head %q", hd)
	}
	if fi, _ := os.Stat(p + HeadSuffix); fi.Mode().Perm() != 0o600 {
		t.Fatalf("head mode %v", fi.Mode())
	}
	a, err := Head(p, nil)
	if err != nil || a.Seq != 5 || a.Hash != rep.LastHash {
		t.Fatalf("Head %+v %v", a, err)
	}
	// A new log has a head before its first line.
	q := filepath.Join(t.TempDir(), "b.jsonl")
	fillKey(t, q, nil, 0)
	if a, err := Head(q, nil); err != nil || a.Seq != 0 || a.Hash != Genesis {
		t.Fatalf("empty Head %+v %v", a, err)
	}
}

func TestKeyedChain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	fillKey(t, p, keyA, 6)
	fillKey(t, p, keyA, 4) // reopen continues
	kid, err := KeyID(keyA)
	if err != nil || len(kid) != 16 {
		t.Fatalf("kid %q %v", kid, err)
	}
	if kb, _ := KeyID(keyB); kb == kid {
		t.Fatal("key ids collide")
	}
	rep, err := verify(p, keyA)
	if err != nil || rep.Entries != 10 || rep.LastSeq != 10 || rep.KeyID != kid || len(rep.Notes) != 0 {
		t.Fatalf("report %+v err %v", rep, err)
	}
	if _, err := verify(p, nil); !errors.Is(err, ErrKeyNeeded) || !strings.Contains(err.Error(), kid) {
		t.Fatalf("unkeyed verify of keyed log: %v", err)
	}
	if _, err := Verify(p); !errors.Is(err, ErrKeyNeeded) {
		t.Fatalf("Verify of keyed log: %v", err)
	}
	if _, err := verify(p, keyB); !errors.Is(err, ErrWrongKey) || !strings.Contains(err.Error(), kid) {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := Head(p, nil); !errors.Is(err, ErrKeyNeeded) {
		t.Fatalf("Head without key: %v", err)
	}
	if _, err := verify(p, keyA[:16]); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := OpenOptions(p, Options{Key: keyA[:16]}); err == nil {
		t.Fatal("short key accepted by Open")
	}
	if _, err := OpenOptions(p, Options{Sync: "sometimes"}); err == nil {
		t.Fatal("unknown sync mode accepted")
	}

	// Neither file holds the key or anything derived from it but the key id.
	keys, _ := deriveKeys(keyA)
	all := string(mustRead(t, p)) + string(mustRead(t, p+HeadSuffix))
	for name, secret := range map[string][]byte{"key": keyA, "chain key": keys.chain, "head key": keys.head} {
		if strings.Contains(all, hex.EncodeToString(secret)) || strings.Contains(all, string(secret)) {
			t.Errorf("%s found in the log or head file", name)
		}
	}
	for i, l := range lines(t, p) {
		if !strings.Contains(l, `"outcome":"masked","kid":"`+kid+`","prev_hash":"`) {
			t.Fatalf("line %d has no key id: %s", i+1, l)
		}
	}
	// The same entries hash differently keyed and unkeyed.
	if hashOf(nil, Genesis, []byte("{}")) == hashOf(keys.chain, Genesis, []byte("{}")) {
		t.Fatal("keyed hash equals unkeyed hash")
	}
}

func TestOpenRefusesModeChange(t *testing.T) {
	dir := t.TempDir()
	unkeyed := filepath.Join(dir, "u.jsonl")
	fillKey(t, unkeyed, nil, 3)
	if l, err := OpenOptions(unkeyed, Options{Key: keyA}); err == nil {
		l.Close()
		t.Fatal("keyed open of an unkeyed log")
	}
	keyed := filepath.Join(dir, "k.jsonl")
	fillKey(t, keyed, keyA, 3)
	if l, err := Open(keyed); !errors.Is(err, ErrKeyNeeded) {
		if l != nil {
			l.Close()
		}
		t.Fatalf("unkeyed open of a keyed log: %v", err)
	}
	if l, err := OpenOptions(keyed, Options{Key: keyB}); !errors.Is(err, ErrWrongKey) {
		if l != nil {
			l.Close()
		}
		t.Fatalf("open with another key: %v", err)
	}
	// Nothing was appended or changed by the refused opens.
	if rep, err := verify(keyed, keyA); err != nil || rep.Entries != 3 {
		t.Fatalf("keyed log after refused opens: %+v %v", rep, err)
	}
	if n, err := Verify(unkeyed); err != nil || n != 3 {
		t.Fatalf("unkeyed log after refused open: %d %v", n, err)
	}
	// An unkeyed log emptied but with its head still refuses keyed mode.
	os.Truncate(unkeyed, 0)
	if l, err := OpenOptions(unkeyed, Options{Key: keyA}); !errors.Is(err, ErrNotKeyed) {
		if l != nil {
			l.Close()
		}
		t.Fatalf("keyed open on an unkeyed head: %v", err)
	}
	// Documented migration: move log and head away, then start keyed.
	os.Remove(unkeyed)
	os.Remove(unkeyed + HeadSuffix)
	fillKey(t, unkeyed, keyA, 2)
	if rep, err := verify(unkeyed, keyA); err != nil || rep.FirstSeq != 1 || rep.Entries != 2 {
		t.Fatalf("after migration: %+v %v", rep, err)
	}
}

// tamper cases must fail in both modes, with and without the head file.
func TestTamperMatrix(t *testing.T) {
	for _, mode := range []struct {
		name string
		key  []byte
	}{{"unkeyed", nil}, {"keyed", keyA}} {
		for _, withHead := range []bool{true, false} {
			dir := t.TempDir()
			p := filepath.Join(dir, "a.jsonl")
			fillKey(t, p, mode.key, 8)
			orig := lines(t, p)
			end, err := Head(p, mode.key)
			if err != nil {
				t.Fatal(err)
			}
			if !withHead {
				os.Remove(p + HeadSuffix)
			}
			opt := VerifyOptions{Key: mode.key}
			if !withHead {
				// Without a head the externally stored anchor takes its place.
				opt.Expect = &end
			}
			if _, err := VerifyFiles([]string{p}, opt); err != nil {
				t.Fatalf("%s head=%v: clean log: %v", mode.name, withHead, err)
			}
			cp := func(ls ...string) []string { return append([]string{}, ls...) }
			cases := map[string][]string{
				"edited line":         append(cp(orig[:3]...), append([]string{strings.Replace(orig[3], `"outcome":"masked"`, `"outcome":"revealed"`, 1)}, orig[4:]...)...),
				"edited seq":          append(cp(orig[:3]...), append([]string{strings.Replace(orig[3], `"seq":4`, `"seq":5`, 1)}, orig[4:]...)...),
				"deleted middle line": append(cp(orig[:3]...), orig[4:]...),
				"deleted first line":  cp(orig[1:]...),
				"deleted tail":        cp(orig[:6]...),
				"deleted last line":   cp(orig[:7]...),
				"deleted everything":  {},
				"swapped lines":       append(cp(orig[:2]...), append([]string{orig[3], orig[2]}, orig[4:]...)...),
				"duplicated line":     append(cp(orig[:4]...), orig[3:]...),
				"duplicated last":     append(cp(orig...), orig[7]),
				"replayed first":      append(cp(orig...), orig[0]),
			}
			for name, ls := range cases {
				write(t, p, fixNL(ls))
				if _, err := VerifyFiles([]string{p}, opt); err == nil {
					t.Errorf("%s head=%v: %s not detected", mode.name, withHead, name)
				}
				// Open takes a missing start for a rotation; verify reports it.
				rotationLike := name == "deleted everything" || name == "deleted first line"
				if withHead && !rotationLike {
					if l, err := OpenOptions(p, Options{Key: mode.key}); err == nil {
						l.Close()
						t.Errorf("%s: %s: tampered log opened", mode.name, name)
						// Opening rewrote the head; restore the scenario.
						fillHead(t, p, mode.key, end)
					}
				}
			}
			for name, want := range map[string]error{"deleted tail": ErrTailMissing, "deleted everything": ErrTailMissing} {
				write(t, p, fixNL(cases[name]))
				if _, err := VerifyFiles([]string{p}, opt); !errors.Is(err, want) {
					t.Errorf("%s head=%v: %s: %v", mode.name, withHead, name, err)
				}
			}
		}
	}
}

func fillHead(t *testing.T, logPath string, key []byte, a Anchor) {
	t.Helper()
	keys, _ := deriveKeys(key)
	if err := os.WriteFile(logPath+HeadSuffix, renderHead(a.Seq, a.Hash, keys), 0o600); err != nil {
		t.Fatal(err)
	}
}

// forge writes n lines as someone without the audit key would.
func forge(t *testing.T, path string, n int, kid string, chainKey []byte) Anchor {
	t.Helper()
	var buf bytes.Buffer
	last := Genesis
	for i := 1; i <= n; i++ {
		line, h := render(record{Seq: uint64(i), TS: "2026-01-01T00:00:00Z", Entry: Entry{Role: "app", Columns: []string{}, Outcome: "masked"}, Kid: kid, PrevHash: last}, chainKey)
		buf.Write(line)
		last = h
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return Anchor{Seq: uint64(n), Hash: last}
}

func TestWholeFileRewriteWithoutKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	fillKey(t, p, keyA, 8)
	kid, _ := KeyID(keyA)
	attacker, _ := deriveKeys(keyB)

	// Rewritten as an unkeyed log with a matching unkeyed head.
	end := forge(t, p, 5, "", nil)
	fillHead(t, p, nil, end)
	if _, err := verify(p, keyA); !errors.Is(err, ErrNotKeyed) {
		t.Fatalf("unkeyed rewrite: %v", err)
	}
	if l, err := OpenOptions(p, Options{Key: keyA}); err == nil {
		l.Close()
		t.Fatal("unkeyed rewrite opened in keyed mode")
	}
	// Unkeyed lines under the real, untouched keyed head.
	fillHead(t, p, keyA, end)
	if _, err := verify(p, keyA); !errors.Is(err, ErrNotKeyed) {
		t.Fatalf("unkeyed lines, keyed head: %v", err)
	}

	// Rewritten with the attacker's own key.
	end = forge(t, p, 5, attacker.kid, attacker.chain)
	fillHead(t, p, keyB, end)
	if _, err := verify(p, keyA); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("rewrite with another key: %v", err)
	}

	// Rewritten claiming the real key id, MACs made with another key.
	end = forge(t, p, 5, kid, attacker.chain)
	fillHead(t, p, keyA, end) // even with a head only the key holder could make
	if _, err := verify(p, keyA); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("forged key id: %v", err)
	}
	// Plain SHA-256 values in lines that claim the key id.
	forge(t, p, 5, kid, nil)
	if _, err := verify(p, keyA); err == nil {
		t.Fatal("unkeyed hashes under a key id accepted")
	}

	// A forged head without the key: wrong MAC, or MAC by another key.
	p2 := filepath.Join(t.TempDir(), "b.jsonl")
	fillKey(t, p2, keyA, 8)
	good := mustRead(t, p2+HeadSuffix)
	write(t, p2, lines(t, p2)[:5])
	bad := bytes.Replace(good, []byte(`"seq":8`), []byte(`"seq":5`), 1)
	os.WriteFile(p2+HeadSuffix, bad, 0o600)
	if _, err := verify(p2, keyA); err == nil || !strings.Contains(err.Error(), "MAC mismatch") {
		t.Fatalf("edited head: %v", err)
	}
	wrong := renderHead(5, strings.Repeat("ab", 32), attacker)
	wrong = bytes.Replace(wrong, []byte(attacker.kid), []byte(kid), 1)
	os.WriteFile(p2+HeadSuffix, wrong, 0o600)
	if _, err := verify(p2, keyA); err == nil {
		t.Fatal("head with a foreign MAC accepted")
	}
	// Deleting the head does not hide the cut tail.
	os.Remove(p2 + HeadSuffix)
	if _, err := verify(p2, keyA); !errors.Is(err, ErrNoHead) {
		t.Fatalf("keyed log without head: %v", err)
	}
	if l, err := OpenOptions(p2, Options{Key: keyA}); err == nil {
		l.Close()
		t.Fatal("keyed log without head opened")
	}
}

// What the sidecar cannot catch, an external anchor does.
func TestExternalAnchor(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	l := openWith(t, p, keyA)
	add(t, l, 5)
	oldHead := mustRead(t, p+HeadSuffix) // an attacker saves the head early
	mid, err := Head(p, keyA)
	if err != nil || mid.Seq != 5 {
		t.Fatalf("mid anchor %+v %v", mid, err)
	}
	add(t, l, 5)
	l.Close()
	end, _ := Head(p, keyA)
	all := lines(t, p)

	expect := func(a Anchor) error {
		_, err := VerifyFiles([]string{p}, VerifyOptions{Key: keyA, Expect: &a})
		return err
	}
	if err := expect(end); err != nil {
		t.Fatal(err)
	}
	if err := expect(mid); err != nil {
		t.Fatalf("older anchor: %v", err)
	}
	if err := expect(Anchor{0, Genesis}); err != nil {
		t.Fatalf("genesis anchor: %v", err)
	}
	if err := expect(Anchor{end.Seq, mid.Hash}); !errors.Is(err, ErrRewritten) {
		t.Fatalf("wrong anchor hash: %v", err)
	}
	if err := expect(Anchor{end.Seq + 1, end.Hash}); !errors.Is(err, ErrTailMissing) {
		t.Fatalf("anchor past the end: %v", err)
	}
	if err := expect(Anchor{3, "xyz"}); err == nil {
		t.Fatal("malformed anchor hash accepted")
	}

	// Tail cut and head rolled back to the saved copy: the files agree...
	write(t, p, all[:5])
	os.WriteFile(p+HeadSuffix, oldHead, 0o600)
	if _, err := verify(p, keyA); err != nil {
		t.Fatalf("rolled-back pair should be self-consistent: %v", err)
	}
	// ...but the anchor stored elsewhere shows the missing tail.
	if err := expect(end); !errors.Is(err, ErrTailMissing) {
		t.Fatalf("rollback not caught by the anchor: %v", err)
	}

	// Unkeyed: a complete rewrite with a matching head passes on its own.
	u := filepath.Join(t.TempDir(), "u.jsonl")
	fillKey(t, u, nil, 6)
	real, _ := Head(u, nil)
	fake := forge(t, u, 6, "", nil)
	fillHead(t, u, nil, fake)
	if _, err := verify(u, nil); err != nil {
		t.Fatalf("unkeyed rewrite is expected to verify without an anchor: %v", err)
	}
	if _, err := VerifyFiles([]string{u}, VerifyOptions{Expect: &real}); !errors.Is(err, ErrRewritten) {
		t.Fatalf("unkeyed rewrite not caught by the anchor: %v", err)
	}
}

func TestHeadStates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	l := openWith(t, p, nil)
	add(t, l, 3)
	behind := mustRead(t, p+HeadSuffix)
	add(t, l, 2)
	l.Close()

	// Head behind the log (a stop between the two writes): accepted, noted.
	os.WriteFile(p+HeadSuffix, behind, 0o600)
	rep, err := verify(p, nil)
	if err != nil || len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "2 entries behind") {
		t.Fatalf("head behind: %+v %v", rep, err)
	}
	l = openWith(t, p, nil) // Open brings it up to date
	l.Close()
	if rep, err := verify(p, nil); err != nil || len(rep.Notes) != 0 {
		t.Fatalf("head after reopen: %+v %v", rep, err)
	}

	// Head behind but naming another chain value.
	os.WriteFile(p+HeadSuffix, renderHead(3, strings.Repeat("0f", 32), nil), 0o600)
	if _, err := verify(p, nil); !errors.Is(err, ErrRewritten) {
		t.Fatalf("head mismatch: %v", err)
	}
	if l, err := Open(p); !errors.Is(err, ErrRewritten) {
		if l != nil {
			l.Close()
		}
		t.Fatalf("Open with mismatching head: %v", err)
	}

	// No head, unkeyed: verifies with a note (copies and old logs).
	os.Remove(p + HeadSuffix)
	rep, err = verify(p, nil)
	if err != nil || len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "no head file") {
		t.Fatalf("no head: %+v %v", rep, err)
	}
	// An empty head file is what a crash during creation leaves.
	os.WriteFile(p+HeadSuffix, nil, 0o600)
	if _, err := verify(p, nil); err != nil {
		t.Fatalf("empty head: %v", err)
	}
	for name, content := range map[string]string{
		"garbage":    "not json\n",
		"bad hash":   `{"seq":5,"hash":"xyz"}` + "\n",
		"extra key":  `{"seq":5,"hash":"` + Genesis + `","x":1}` + "\n",
		"dup key":    `{"seq":9,"seq":5,"hash":"` + Genesis + `"}` + "\n",
		"seq 0":      `{"seq":0,"hash":"` + strings.Repeat("0f", 32) + `"}` + "\n",
		"kid no mac": `{"seq":5,"hash":"` + Genesis + `","kid":"00"}` + "\n",
		"oversize":   strings.Repeat(" ", headSize+1),
	} {
		os.WriteFile(p+HeadSuffix, []byte(content), 0o600)
		if _, err := verify(p, nil); err == nil {
			t.Errorf("head %s accepted", name)
		}
		if l, err := Open(p); err == nil {
			l.Close()
			t.Errorf("head %s: log opened", name)
		}
	}
}

// Lines written before sequence numbers existed still verify and continue.
func TestOldFormatLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	var buf bytes.Buffer
	last := Genesis
	for i := 0; i < 3; i++ {
		line, h := render(record{TS: "2026-01-01T00:00:00Z", Entry: Entry{Role: "app", Columns: []string{}, Outcome: "ok"}, PrevHash: last}, nil)
		buf.Write(line)
		last = h
	}
	os.WriteFile(p, buf.Bytes(), 0o600)
	if strings.Contains(buf.String(), `"seq"`) {
		t.Fatal("old-format fixture has seq")
	}
	rep, err := verify(p, nil)
	if err != nil || rep.Entries != 3 || rep.LastSeq != 3 || rep.LastHash != last {
		t.Fatalf("old log: %+v %v", rep, err)
	}
	if l, err := OpenOptions(p, Options{Key: keyA}); err == nil {
		l.Close()
		t.Fatal("old log opened keyed")
	}
	fillKey(t, p, nil, 2)
	ls := lines(t, p)
	if !strings.HasPrefix(ls[3], `{"seq":4,`) || !strings.Contains(ls[3], `"prev_hash":"`+last+`"`) {
		t.Fatalf("continuation line: %s", ls[3])
	}
	if rep, err := verify(p, nil); err != nil || rep.Entries != 5 || rep.LastSeq != 5 || len(rep.Notes) != 0 {
		t.Fatalf("mixed log: %+v %v", rep, err)
	}
	// An old-format line cannot follow a sequenced one.
	line, _ := render(record{TS: "2026-01-01T00:00:00Z", Entry: Entry{Columns: []string{}}, PrevHash: rep5(t, p)}, nil)
	os.Remove(p + HeadSuffix)
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(line)
	f.Close()
	if _, err := verify(p, nil); err == nil || !strings.Contains(err.Error(), "line 6") {
		t.Fatalf("old-format line after sequenced: %v", err)
	}
}

func rep5(t *testing.T, p string) string {
	t.Helper()
	a, err := Head(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a.Hash
}

func TestRotation(t *testing.T) {
	for _, key := range [][]byte{nil, keyA} {
		dir := t.TempDir()
		p := filepath.Join(dir, "a.jsonl")
		old := filepath.Join(dir, "a.jsonl.1")
		l := openWith(t, p, key)
		add(t, l, 4)
		if err := l.Reopen(); err != nil { // nothing rotated: no-op
			t.Fatal(err)
		}
		add(t, l, 1)
		prev, err := Head(p, key)
		if err != nil || prev.Seq != 5 {
			t.Fatalf("anchor before rotation: %+v %v", prev, err)
		}
		if err := os.Rename(p, old); err != nil {
			t.Fatal(err)
		}
		add(t, l, 1) // still lands in the moved file
		if err := l.Reopen(); err != nil {
			t.Fatal(err)
		}
		add(t, l, 3)
		l.Close()

		if n := len(lines(t, old)); n != 6 {
			t.Fatalf("old file has %d lines", n)
		}
		ls := lines(t, p)
		oldLast := lines(t, old)[5]
		lastHash := oldLast[strings.LastIndex(oldLast, `"hash":"`)+8:][:64]
		if len(ls) != 3 || !strings.HasPrefix(ls[0], `{"seq":7,`) || !strings.Contains(ls[0], `"prev_hash":"`+lastHash+`"`) {
			t.Fatalf("first line of the new file: %s", ls[0])
		}

		// Both files in order: one gap-free chain, head checked on the last.
		rep, err := VerifyFiles([]string{old, p}, VerifyOptions{Key: key})
		if err != nil || rep.Entries != 9 || rep.FirstSeq != 1 || rep.LastSeq != 9 || len(rep.Notes) != 0 {
			t.Fatalf("both files: %+v %v", rep, err)
		}
		if _, err := VerifyFiles([]string{p, old}, VerifyOptions{Key: key}); err == nil {
			t.Fatal("files in the wrong order verified")
		}
		// The new file alone starts mid-chain: refused unless asked for.
		if _, err := verify(p, key); !errors.Is(err, ErrPartial) {
			t.Fatalf("new file alone: %v", err)
		}
		rep, err = VerifyFiles([]string{p}, VerifyOptions{Key: key, Partial: true})
		if err != nil || rep.FirstSeq != 7 || rep.StartPrev != lastHash || len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "starts at seq 7") {
			t.Fatalf("partial: %+v %v", rep, err)
		}
		// Its starting link can be checked against the anchor of the old file.
		link := Anchor{6, lastHash}
		if _, err := VerifyFiles([]string{p}, VerifyOptions{Key: key, Partial: true, Expect: &link}); err != nil {
			t.Fatalf("partial with link anchor: %v", err)
		}
		link.Hash = prev.Hash
		if _, err := VerifyFiles([]string{p}, VerifyOptions{Key: key, Partial: true, Expect: &link}); !errors.Is(err, ErrRewritten) {
			t.Fatalf("partial with wrong link: %v", err)
		}
		early := Anchor{2, prev.Hash}
		if _, err := VerifyFiles([]string{p}, VerifyOptions{Key: key, Partial: true, Expect: &early}); err == nil {
			t.Fatal("anchor before the file accepted")
		}
		// The archived file alone: checked against its anchor.
		end := Anchor{6, lastHash}
		if _, err := VerifyFiles([]string{old}, VerifyOptions{Key: key, Expect: &end}); err != nil {
			t.Fatalf("archived file with anchor: %v", err)
		}
		if _, err := VerifyFiles([]string{old}, VerifyOptions{Key: key}); (err != nil) != (key != nil) {
			t.Fatalf("archived file without anchor (keyed=%v): %v", key != nil, err)
		}
		// A line dropped at the file boundary is a sequence gap.
		write(t, p, ls[1:])
		if _, err := VerifyFiles([]string{old, p}, VerifyOptions{Key: key}); err == nil {
			t.Fatal("gap across files not detected")
		}
		write(t, p, fixNL(ls))

		// Restart after rotation with nothing written yet: the head carries the chain.
		if err := os.Rename(p, filepath.Join(dir, "a.jsonl.2")); err != nil {
			t.Fatal(err)
		}
		fillKey(t, p, key, 0)
		if a, err := Head(p, key); err != nil || a.Seq != 9 {
			t.Fatalf("Head of a rotated empty log: %+v %v", a, err)
		}
		if _, err := verify(p, key); !errors.Is(err, ErrTailMissing) {
			t.Fatalf("empty file under a head at seq 9: %v", err)
		}
		rep, err = VerifyFiles([]string{p}, VerifyOptions{Key: key, Partial: true})
		if err != nil || rep.Entries != 0 || rep.LastSeq != 9 || len(rep.Notes) != 1 {
			t.Fatalf("partial verify of a rotated empty log: %+v %v", rep, err)
		}
		fillKey(t, p, key, 2)
		ls = lines(t, p)
		if len(ls) != 2 || !strings.HasPrefix(ls[0], `{"seq":10,`) {
			t.Fatalf("after restart: %v", ls)
		}
		rep, err = VerifyFiles([]string{old, filepath.Join(dir, "a.jsonl.2"), p}, VerifyOptions{Key: key})
		if err != nil || rep.Entries != 11 || rep.LastSeq != 11 {
			t.Fatalf("three files: %+v %v", rep, err)
		}
	}
}

func TestReopenRefusesForeignFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.jsonl")
	l := openWith(t, p, nil)
	add(t, l, 2)
	os.Rename(p, p+".1")
	os.WriteFile(p, []byte("something else\n"), 0o600)
	if err := l.Reopen(); err == nil {
		t.Fatal("reopened onto a non-empty file")
	}
	add(t, l, 1) // keeps writing to the previous file
	l.Close()
	if string(mustRead(t, p)) != "something else\n" || len(lines(t, p+".1")) != 3 {
		t.Fatal("foreign file was written to")
	}
	if err := l.Reopen(); err == nil {
		t.Fatal("reopen of a closed log")
	}
}

// flaky wraps the real file and fails on demand.
type flaky struct {
	file
	failWrite    bool
	partial      int // bytes that still reach the file before a failed write
	failSync     bool
	failTruncate bool
	failWriteAt  bool
	writes       atomic.Int32
	syncs        atomic.Int32
}

var errDisk = errors.New("disk full")

func (f *flaky) Write(b []byte) (int, error) {
	f.writes.Add(1)
	if f.failWrite {
		n := min(f.partial, len(b))
		if n > 0 {
			f.file.Write(b[:n])
		}
		return n, errDisk
	}
	return f.file.Write(b)
}

func (f *flaky) WriteAt(b []byte, off int64) (int, error) {
	if f.failWriteAt {
		return 0, errDisk
	}
	return f.file.WriteAt(b, off)
}

func (f *flaky) Sync() error {
	f.syncs.Add(1)
	if f.failSync {
		return errDisk
	}
	return f.file.Sync()
}

func (f *flaky) Truncate(n int64) error {
	if f.failTruncate {
		return errDisk
	}
	return f.file.Truncate(n)
}

func entry(i int) Entry {
	return Entry{Role: "app", Shape: fmt.Sprint("s", i), Table: "t", Columns: []string{"c"}, Outcome: "attempt"}
}

func TestFailingWriter(t *testing.T) {
	for _, key := range [][]byte{nil, keyA} {
		p := filepath.Join(t.TempDir(), "a.jsonl")
		l, err := OpenOptions(p, Options{Key: key, Sync: SyncAlways})
		if err != nil {
			t.Fatal(err)
		}
		lf, hf := &flaky{file: l.f}, &flaky{file: l.hf}
		l.f, l.hf = lf, hf
		good := 0
		ok := func(step string) {
			t.Helper()
			if err := l.Append(entry(good)); err != nil {
				t.Fatalf("%s: %v", step, err)
			}
			good++
			rep, err := verify(p, key)
			if err != nil || rep.Entries != good || rep.LastSeq != uint64(good) || len(rep.Notes) != 0 {
				t.Fatalf("%s: log does not verify: %+v %v", step, rep, err)
			}
		}
		fails := func(step string) {
			t.Helper()
			if err := l.Append(entry(-1)); err == nil {
				t.Fatalf("%s: append succeeded", step)
			}
			// A failed append leaves no trace: no line, no partial line, old head.
			rep, err := verify(p, key)
			if !lf.failTruncate && (err != nil || rep.Entries != good || len(rep.Notes) != 0) {
				t.Fatalf("%s: after failed append: %+v %v", step, rep, err)
			}
		}
		ok("start")
		ok("start")

		lf.failWrite = true
		fails("write error")
		fails("write error again")
		lf.failWrite = false
		ok("write works again")

		lf.failWrite, lf.partial = true, 25
		fails("partial write")
		lf.failWrite, lf.partial = false, 0
		ok("after partial write")

		lf.failSync = true
		fails("fsync error")
		lf.failSync = false
		ok("after fsync error")

		hf.failWriteAt = true
		fails("head write error")
		hf.failWriteAt = false
		ok("after head write error")

		hf.failSync = true
		fails("head fsync error")
		hf.failSync = false
		ok("after head fsync error")

		// The partial line cannot be cut off: every append is refused until it can.
		lf.failWrite, lf.partial, lf.failTruncate = true, 10, true
		fails("partial write, truncate fails")
		lf.failWrite, lf.partial = false, 0
		before := lf.writes.Load()
		fails("still cannot truncate")
		if err := l.Append(entry(-1)); !errors.Is(err, errUnwritable) || lf.writes.Load() != before {
			t.Fatalf("appended behind a partial line: %v", err)
		}
		lf.failTruncate = false
		ok("truncate works again")

		if lf.syncs.Load() == 0 || hf.syncs.Load() == 0 {
			t.Fatal("sync=always did not fsync")
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		// No "attempt -1" entry ever reached the file.
		if strings.Contains(string(mustRead(t, p)), `"shape":"s-1"`) {
			t.Fatal("a failed append is in the log")
		}
		fillKey(t, p, key, 1) // and the log reopens cleanly
	}
}

func TestSyncModes(t *testing.T) {
	old := syncEvery
	syncEvery = 5 * time.Millisecond
	defer func() { syncEvery = old }()

	count := func(mode string, wait bool) (int32, int32) {
		p := filepath.Join(t.TempDir(), "a.jsonl")
		l, err := OpenOptions(p, Options{Sync: mode})
		if err != nil {
			t.Fatal(err)
		}
		l.mu.Lock()
		lf := &flaky{file: l.f}
		l.f = lf
		l.mu.Unlock()
		add(t, l, 3)
		if wait {
			for i := 0; i < 400 && lf.syncs.Load() == 0; i++ {
				time.Sleep(5 * time.Millisecond)
			}
		}
		during := lf.syncs.Load()
		l.Close()
		return during, lf.syncs.Load()
	}
	if during, total := count(SyncNone, false); during != 0 || total != 0 {
		t.Fatalf("none: %d fsyncs, %d after close", during, total)
	}
	if during, _ := count("", false); during != 0 {
		t.Fatalf("default: %d fsyncs", during)
	}
	if during, _ := count(SyncAlways, false); during != 3 {
		t.Fatalf("always: %d fsyncs for 3 appends", during)
	}
	if during, total := count(SyncInterval, true); during == 0 || total <= during-1 {
		t.Fatalf("interval: %d fsyncs, %d after close", during, total)
	}

	// A failed background fsync is reported by the next append.
	p := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := OpenOptions(p, Options{Sync: SyncInterval})
	if err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	lf := &flaky{file: l.f, failSync: true}
	l.f = lf
	l.mu.Unlock()
	add(t, l, 1)
	for i := 0; i < 400 && lf.syncs.Load() == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if err := l.Append(entry(1)); err == nil || !strings.Contains(err.Error(), "sync") {
		t.Fatalf("background fsync failure not reported: %v", err)
	}
	l.mu.Lock()
	lf.failSync = false
	l.mu.Unlock()
	add(t, l, 1)
	l.Close()
}

func TestParallelAppendersGapFree(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := OpenOptions(p, Options{Key: keyA, Sync: SyncInterval})
	if err != nil {
		t.Fatal(err)
	}
	const workers, each = 24, 40
	var wg sync.WaitGroup
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				if err := l.Append(Entry{Role: "r", Table: "t", Subject: fmt.Sprint(g), Shape: fmt.Sprint(i), Outcome: "attempt"}); err != nil {
					t.Error(err)
				}
				if i == each/2 && g%8 == 0 {
					// Verifying a log in use must not report a false alarm.
					if _, err := verify(p, keyA); err != nil {
						t.Errorf("verify during appends: %v", err)
					}
					if err := l.Reopen(); err != nil {
						t.Errorf("reopen during appends: %v", err)
					}
				}
			}
		}(g)
	}
	wg.Wait()
	l.Close()
	rep, err := verify(p, keyA)
	if err != nil || rep.Entries != workers*each || rep.FirstSeq != 1 || rep.LastSeq != workers*each || len(rep.Notes) != 0 {
		t.Fatalf("report %+v err %v", rep, err)
	}
	// Per appender the entries are in its own order, and seq has no gap.
	next := map[string]int{}
	for i, line := range lines(t, p) {
		if !strings.HasPrefix(line, fmt.Sprintf(`{"seq":%d,`, i+1)) {
			t.Fatalf("line %d: %s", i+1, line)
		}
		sub := between(line, `"subject":"`, `"`)
		if between(line, `"shape":"`, `"`) != fmt.Sprint(next[sub]) {
			t.Fatalf("appender %s out of order at line %d", sub, i+1)
		}
		next[sub]++
	}
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	j := strings.Index(s, b)
	if j < 0 {
		return ""
	}
	return s[:j]
}

// Readiness follows the last append: failed until one succeeds again.
func TestLastAppendFailed(t *testing.T) {
	l, err := OpenOptions(filepath.Join(t.TempDir(), "a.jsonl"), Options{Sync: SyncAlways})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	lf := &flaky{file: l.f}
	l.f = lf
	if l.LastAppendFailed() {
		t.Fatal("a new log reports a failed append")
	}
	if err := l.Append(entry(0)); err != nil || l.LastAppendFailed() {
		t.Fatalf("after a good append: %v", err)
	}
	lf.failWrite = true
	if err := l.Append(entry(1)); err == nil || !l.LastAppendFailed() {
		t.Fatalf("after a failed append: %v", err)
	}
	lf.failWrite = false
	if !l.LastAppendFailed() {
		t.Fatal("cleared without a successful append")
	}
	if err := l.Append(entry(1)); err != nil || l.LastAppendFailed() {
		t.Fatalf("after the next good append: %v", err)
	}
}
