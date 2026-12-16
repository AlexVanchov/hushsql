package crypt

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// memProvider holds random master keys by id; current is used for writes.
type memProvider struct {
	current uint32
	keys    map[uint32][]byte
}

func (p *memProvider) Current() (uint32, []byte, error) {
	return p.current, bytes.Clone(p.keys[p.current]), nil
}

func (p *memProvider) Key(id uint32) ([]byte, error) {
	k, ok := p.keys[id]
	if !ok {
		return nil, errors.New("unknown")
	}
	return bytes.Clone(k), nil
}

func randomKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, masterKeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func newTestEngine(t *testing.T) (*Engine, *memProvider) {
	t.Helper()
	kp := &memProvider{current: 7, keys: map[uint32][]byte{7: randomKey(t)}}
	return NewEngine(kp), kp
}

func TestRoundTrip(t *testing.T) {
	e, _ := newTestEngine(t)
	cases := []struct {
		name      string
		table     string
		column    string
		subject   string
		plaintext []byte
	}{
		{"email", "users", "email", "42", []byte("alice@example.com")},
		{"empty plaintext", "users", "email", "42", []byte{}},
		{"multibyte", "users", "name", "abc", []byte("Zoë 東京")},
		{"binary", "t", "c", "1", []byte{0, 1, 2, 255}},
		{"pipes in names", "a|b", "c|d", "e|f", []byte("x")},
		{"long", "users", "notes", "9", bytes.Repeat([]byte("z"), 10000)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored, err := e.Encrypt(tc.table, tc.column, tc.subject, tc.plaintext)
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.Decrypt(tc.table, tc.column, tc.subject, stored)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil || !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("got %q, want %q", got, tc.plaintext)
			}
		})
	}
}

func TestTableColumnCaseInsensitive(t *testing.T) {
	e, _ := newTestEngine(t)
	stored, err := e.Encrypt("Users", "EMAIL", "1", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Decrypt("users", "email", "1", stored); err != nil {
		t.Fatalf("decrypt with lower-cased names: %v", err)
	}
	a, _ := e.BlindIndex("Users", "EMAIL", []byte("v"))
	b, _ := e.BlindIndex("users", "email", []byte("v"))
	if !bytes.Equal(a, b) {
		t.Fatal("blind index depends on identifier case")
	}
}

func TestStoredLayout(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, n := range []int{0, 1, 17, 300} {
		pt := bytes.Repeat([]byte("a"), n)
		stored, err := e.Encrypt("users", "email", "1", pt)
		if err != nil {
			t.Fatal(err)
		}
		if len(stored) != 29+n+16 {
			t.Fatalf("len = %d, want %d", len(stored), 29+n+16)
		}
		if stored[0] != 0x01 {
			t.Fatalf("version byte = %#x", stored[0])
		}
		if id := binary.BigEndian.Uint32(stored[1:5]); id != 7 {
			t.Fatalf("key id = %d, want 7", id)
		}
		if n >= 17 && bytes.Contains(stored, pt) {
			t.Fatal("plaintext visible in stored bytes")
		}
	}
}

// TestDerivationMatchesSpec recomputes D14–D16 by hand and decrypts with the
// raw AEAD, so the engine cannot drift from the documented format.
func TestDerivationMatchesSpec(t *testing.T) {
	e, kp := newTestEngine(t)
	stored, err := e.Encrypt("Users", "Email", "42", []byte("alice@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	lpf := func(prefix string, parts ...string) string {
		b := []byte(prefix)
		for _, p := range parts {
			b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
			b = append(b, p...)
		}
		return string(b)
	}
	master := kp.keys[7]
	dataKey, err := hkdf.Key(sha256.New, master, nil, lpf("hushsql/v1/data", "users", "email"), 32)
	if err != nil {
		t.Fatal(err)
	}
	rowKey, err := hkdf.Key(sha256.New, dataKey, nil, lpf("hushsql/v1/row", "42"), 32)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.NewX(rowKey)
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte(lpf("", "users", "email", "42"))
	pt, err := aead.Open(nil, stored[5:29], stored[29:], aad)
	if err != nil {
		t.Fatalf("manual decrypt: %v", err)
	}
	if string(pt) != "alice@example.com" {
		t.Fatalf("manual decrypt = %q", pt)
	}

	bidxKey, err := hkdf.Key(sha256.New, master, nil, lpf("hushsql/v1/bidx", "users", "email"), 32)
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, bidxKey)
	m.Write([]byte("alice@example.com"))
	want := m.Sum(nil)[:16]
	got, err := e.BlindIndex("users", "email", []byte("alice@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("blind index does not match D17")
	}
}

func TestEncryptionsDiffer(t *testing.T) {
	e, _ := newTestEngine(t)
	a, err := e.Encrypt("users", "email", "1", []byte("same"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.Encrypt("users", "email", "1", []byte("same"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two encryptions of the same value are equal")
	}
	if bytes.Equal(a[5:29], b[5:29]) {
		t.Fatal("nonce reused")
	}
}

func TestEncryptRejects(t *testing.T) {
	e, _ := newTestEngine(t)
	cases := []struct{ name, table, column, subject string }{
		{"empty subject", "users", "email", ""},
		{"empty table", "", "email", "1"},
		{"empty column", "users", "", "1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := e.Encrypt(tc.table, tc.column, tc.subject, []byte("x")); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	bad := NewEngine(&memProvider{current: 1, keys: map[uint32][]byte{1: make([]byte, 16)}})
	if _, err := bad.Encrypt("users", "email", "1", []byte("x")); err == nil {
		t.Fatal("expected error for short master key")
	}
}

func TestDecryptFailures(t *testing.T) {
	e, _ := newTestEngine(t)
	const table, column, subject = "users", "email", "42"
	stored, err := e.Encrypt(table, column, subject, []byte("alice@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	mod := func(f func([]byte) []byte) []byte { return f(bytes.Clone(stored)) }

	cases := []struct {
		name                   string
		table, column, subject string
		stored                 []byte
	}{
		{"wrong subject", table, column, "43", stored},
		{"empty subject", table, column, "", stored},
		{"wrong table", "accounts", column, subject, stored},
		{"wrong column", table, "phone", subject, stored},
		{"truncated by one", table, column, subject, stored[:len(stored)-1]},
		{"header only", table, column, subject, stored[:29]},
		{"below minimum", table, column, subject, stored[:44]},
		{"empty", table, column, subject, []byte{}},
		{"nil", table, column, subject, nil},
		{"wrong version", table, column, subject, mod(func(b []byte) []byte { b[0] = 0x02; return b })},
		{"zero version", table, column, subject, mod(func(b []byte) []byte { b[0] = 0x00; return b })},
		{"unknown key id", table, column, subject, mod(func(b []byte) []byte { binary.BigEndian.PutUint32(b[1:5], 8); return b })},
		{"extra byte", table, column, subject, append(bytes.Clone(stored), 0)},
	}
	// A flipped bit anywhere in the value must fail.
	for i := range len(stored) * 8 {
		cases = append(cases, struct {
			name                   string
			table, column, subject string
			stored                 []byte
		}{
			"flip bit", table, column, subject,
			mod(func(b []byte) []byte { b[i/8] ^= 1 << (i % 8); return b }),
		})
	}
	// Same id, a different master key.
	other := NewEngine(&memProvider{current: 7, keys: map[uint32][]byte{7: randomKey(t)}})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pt, err := e.Decrypt(tc.table, tc.column, tc.subject, tc.stored)
			if err != ErrDecrypt {
				t.Fatalf("err = %v, want ErrDecrypt", err)
			}
			if pt != nil {
				t.Fatal("plaintext returned on failure")
			}
		})
	}
	if _, err := other.Decrypt(table, column, subject, stored); err != ErrDecrypt {
		t.Fatalf("wrong master key: err = %v, want ErrDecrypt", err)
	}
}

func TestKeyRotation(t *testing.T) {
	kp := &memProvider{current: 1, keys: map[uint32][]byte{1: randomKey(t)}}
	e := NewEngine(kp)
	old, err := e.Encrypt("users", "email", "1", []byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	kp.keys[2] = randomKey(t)
	kp.current = 2
	cur, err := e.Encrypt("users", "email", "1", []byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(cur[1:5]) != 2 {
		t.Fatal("new write not under current key id")
	}
	for _, c := range []struct {
		stored []byte
		want   string
	}{{old, "old"}, {cur, "new"}} {
		got, err := e.Decrypt("users", "email", "1", c.stored)
		if err != nil || string(got) != c.want {
			t.Fatalf("got %q, %v; want %q", got, err, c.want)
		}
	}
}

func TestBlindIndex(t *testing.T) {
	e, _ := newTestEngine(t)
	idx := func(table, column, v string) []byte {
		t.Helper()
		b, err := e.BlindIndex(table, column, []byte(v))
		if err != nil {
			t.Fatal(err)
		}
		if len(b) != 16 {
			t.Fatalf("len = %d, want 16", len(b))
		}
		return b
	}
	base := idx("users", "email", "alice@example.com")

	if !bytes.Equal(base, idx("users", "email", "alice@example.com")) {
		t.Fatal("not deterministic")
	}
	differ := []struct{ name, table, column, value string }{
		{"other column", "users", "phone", "alice@example.com"},
		{"other table", "accounts", "email", "alice@example.com"},
		{"other value", "users", "email", "bob@example.com"},
	}
	for _, tc := range differ {
		t.Run(tc.name, func(t *testing.T) {
			if bytes.Equal(base, idx(tc.table, tc.column, tc.value)) {
				t.Fatal("index collides")
			}
		})
	}

	n1, err := Normalize("email", " Alice@Example.COM ")
	if err != nil {
		t.Fatal(err)
	}
	n2, err := Normalize("email", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(idx("users", "email", n1), idx("users", "email", n2)) {
		t.Fatal("normalized values give different indexes")
	}

	for _, c := range [][2]string{{"", "email"}, {"users", ""}} {
		if _, err := e.BlindIndex(c[0], c[1], []byte("x")); err == nil {
			t.Fatalf("BlindIndex(%q, %q): expected error", c[0], c[1])
		}
	}
}

// Table "ab" + column "c" must not derive the same keys as "a" + "bc".
func TestLengthPrefixSeparation(t *testing.T) {
	e, _ := newTestEngine(t)
	i1, err := e.BlindIndex("ab", "c", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	i2, err := e.BlindIndex("a", "bc", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(i1, i2) {
		t.Fatal("blind indexes collide across name splits")
	}
	stored, err := e.Encrypt("ab", "c", "1", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Decrypt("a", "bc", "1", stored); err != ErrDecrypt {
		t.Fatalf("decrypt across name split: err = %v, want ErrDecrypt", err)
	}
	// Column/subject boundary.
	stored, err = e.Encrypt("t", "ab", "c", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Decrypt("t", "a", "bc", stored); err != ErrDecrypt {
		t.Fatalf("decrypt across column/subject split: err = %v, want ErrDecrypt", err)
	}
}

func TestNormalize(t *testing.T) {
	cases := []struct {
		kind, in, want string
		wantErr        bool
	}{
		{"email", " Alice@Example.COM ", "alice@example.com", false},
		{"email", "\tBOB@X.IO\n", "bob@x.io", false},
		{"digits", "+1 (555) 010-9999", "15550109999", false},
		{"digits", "٣٤ abc", "", false}, // non-ASCII digits dropped
		{"none", " As Is ", " As Is ", false},
		{"", " As Is ", " As Is ", false},
		{"upper", "x", "", true},
		{"EMAIL", "x", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.kind+"/"+tc.in, func(t *testing.T) {
			got, err := Normalize(tc.kind, tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestConcurrentUse(t *testing.T) {
	e, _ := newTestEngine(t)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			col := []string{"email", "phone", "name"}[g%3]
			for i := range 50 {
				pt := []byte(strings.Repeat("x", i))
				s, err := e.Encrypt("users", col, "7", pt)
				if err != nil {
					errs <- err
					return
				}
				got, err := e.Decrypt("users", col, "7", s)
				if err != nil || !bytes.Equal(got, pt) {
					errs <- errors.New("round trip failed")
					return
				}
				if _, err := e.BlindIndex("users", col, pt); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFileProvider(t *testing.T) {
	key := randomKey(t)
	h := hex.EncodeToString(key)
	cases := []struct {
		name    string
		content string
		mode    os.FileMode
		wantErr bool
	}{
		{"plain", h, 0o600, false},
		{"whitespace", "  \n" + h + "\r\n\t", 0o600, false},
		{"upper-case hex", strings.ToUpper(h), 0o600, false},
		{"owner read only", h, 0o400, false},
		{"group readable", h, 0o640, true},
		{"other readable", h, 0o604, true},
		{"group writable", h, 0o620, true},
		{"short", h[:62], 0o600, true},
		{"long", h + "00", 0o600, true},
		{"16 bytes", h[:32], 0o600, true},
		{"not hex", "zz" + h[2:], 0o600, true},
		{"inner space", h[:32] + " " + h[32:], 0o600, true},
		{"empty", "", 0o600, true},
		{"raw bytes", string(key), 0o600, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp, err := NewFileProvider(writeFile(t, tc.content, tc.mode))
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				if strings.Contains(strings.ToLower(err.Error()), h[:8]) {
					t.Fatal("error contains key material")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			id, k, err := kp.Current()
			if err != nil || id != 1 || !bytes.Equal(k, key) {
				t.Fatalf("Current() = %d, %v; want id 1 and the file key", id, err)
			}
			k1, err := kp.Key(1)
			if err != nil || !bytes.Equal(k1, key) {
				t.Fatal("Key(1) does not return the file key")
			}
			if _, err := kp.Key(2); err == nil {
				t.Fatal("Key(2): expected error")
			}
			// Callers cannot mutate the provider's key.
			k1[0] ^= 0xff
			if k2, _ := kp.Key(1); !bytes.Equal(k2, key) {
				t.Fatal("provider key mutated through returned slice")
			}
		})
	}

	if _, err := NewFileProvider(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file: expected error")
	}
	if _, err := NewFileProvider(t.TempDir()); err == nil {
		t.Fatal("directory: expected error")
	}
}

func TestGenerateKeyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "master.key")
	if err := GenerateKeyFile(p); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
	kp, err := NewFileProvider(p)
	if err != nil {
		t.Fatal(err)
	}
	_, k, _ := kp.Current()
	if len(k) != 32 || bytes.Equal(k, make([]byte, 32)) {
		t.Fatal("generated key is not 32 random bytes")
	}

	before, _ := os.ReadFile(p)
	if err := GenerateKeyFile(p); err == nil {
		t.Fatal("expected error when the file exists")
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("existing key file was changed")
	}

	q := filepath.Join(t.TempDir(), "second.key")
	if err := GenerateKeyFile(q); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(q)
	if bytes.Equal(before, second) {
		t.Fatal("two generated keys are equal")
	}
}
