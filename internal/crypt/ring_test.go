package crypt

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Vectors produced by the engine before key rings existed: the stored
// format and the blind index must stay readable byte for byte.
const (
	katKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

	katStored1 = "01000000017bb74aab34b509c27c96bc87ef434a1fc7c49d5b4c6b3d0fa60170e42b2b9debae9a81dbdb50304205d567137a78a784e3782b66623305af10"
	katBidx1   = "0252243dc06bfc322fd9b2bdaec65cf1"
	katStored2 = "01000000018a628b0eec38fae50052fe22f18ab86a879d5d3fa2eda97898c25f6fef364327a67ba17e830730a2"
	katBidx2   = "0d9ad3b6fcbc18d4412ef03cd9823250"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func keyFile(t *testing.T, key []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(p, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func ringEngine(t *testing.T, current uint32, keys map[uint32][]byte) *Engine {
	t.Helper()
	files := map[uint32]string{}
	for id, k := range keys {
		files[id] = keyFile(t, k)
	}
	kp, err := NewRingProvider(files, current)
	if err != nil {
		t.Fatal(err)
	}
	return NewEngine(kp)
}

func TestKnownAnswers(t *testing.T) {
	key := unhex(t, katKeyHex)
	single, err := NewFileProvider(keyFile(t, key))
	if err != nil {
		t.Fatal(err)
	}
	engines := map[string]*Engine{
		"file":          NewEngine(single),
		"memory":        NewEngine(&memProvider{current: 1, keys: map[uint32][]byte{1: key}}),
		"ring of one":   ringEngine(t, 1, map[uint32][]byte{1: key}),
		"ring, current": ringEngine(t, 1, map[uint32][]byte{1: key, 2: randomKey(t)}),
		"ring, old":     ringEngine(t, 2, map[uint32][]byte{1: key, 2: randomKey(t)}),
	}
	for name, e := range engines {
		pt, err := e.Decrypt("customers", "email", "42", unhex(t, katStored1))
		if err != nil || string(pt) != "alice@example.com" {
			t.Errorf("%s: vector 1 = %q, %v", name, pt, err)
		}
		pt, err = e.Decrypt("accounts", "phone", "user-7", unhex(t, katStored2))
		if err != nil || pt == nil || len(pt) != 0 {
			t.Errorf("%s: vector 2 = %q, %v", name, pt, err)
		}
		b1, err1 := e.BlindIndexKey(1, "customers", "email", []byte("alice@example.com"))
		b2, err2 := e.BlindIndexKey(1, "Accounts", "Phone", []byte("0035312345"))
		if err1 != nil || err2 != nil || !bytes.Equal(b1, unhex(t, katBidx1)) || !bytes.Equal(b2, unhex(t, katBidx2)) {
			t.Errorf("%s: blind index vectors differ", name)
		}
		if name == "ring, old" {
			continue
		}
		// With key 1 current, BlindIndex is the same function as before.
		b1, err = e.BlindIndex("customers", "email", []byte("alice@example.com"))
		if err != nil || !bytes.Equal(b1, unhex(t, katBidx1)) {
			t.Errorf("%s: current blind index differs", name)
		}
	}
}

func TestRingRotation(t *testing.T) {
	k1, k2 := randomKey(t), randomKey(t)
	before := ringEngine(t, 1, map[uint32][]byte{1: k1})
	old, err := before.Encrypt("users", "email", "7", []byte("old@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	oldIdx, _ := before.BlindIndex("users", "email", []byte("old@example.com"))

	e := ringEngine(t, 2, map[uint32][]byte{1: k1, 2: k2})
	if pt, err := e.Decrypt("users", "email", "7", old); err != nil || string(pt) != "old@example.com" {
		t.Fatalf("old ciphertext after rotation: %q, %v", pt, err)
	}
	cur, err := e.Encrypt("users", "email", "7", []byte("new@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := StoredKeyID(cur); !ok || id != 2 {
		t.Fatalf("new write under key id %d", id)
	}
	if id, ok := StoredKeyID(old); !ok || id != 1 {
		t.Fatalf("old write under key id %d", id)
	}
	if id, err := e.CurrentKeyID(); err != nil || id != 2 {
		t.Fatalf("current = %d, %v", id, err)
	}
	ids, err := e.KeyIDs()
	if err != nil || len(ids) != 2 || ids[0] != 2 || ids[1] != 1 {
		t.Fatalf("key ids = %v, %v", ids, err)
	}
	i1, err1 := e.BlindIndexKey(1, "users", "email", []byte("old@example.com"))
	i2, err2 := e.BlindIndexKey(2, "users", "email", []byte("old@example.com"))
	now, err3 := e.BlindIndex("users", "email", []byte("old@example.com"))
	if err1 != nil || err2 != nil || err3 != nil {
		t.Fatal(err1, err2, err3)
	}
	if !bytes.Equal(i1, oldIdx) || bytes.Equal(i1, i2) || !bytes.Equal(i2, now) {
		t.Fatal("blind indexes per key id are wrong")
	}

	// Key 1 removed: its rows fail closed, nothing panics.
	after := ringEngine(t, 2, map[uint32][]byte{2: k2})
	if _, err := after.Decrypt("users", "email", "7", old); err != ErrDecrypt {
		t.Fatalf("removed key: err = %v, want ErrDecrypt", err)
	}
	if pt, err := after.Decrypt("users", "email", "7", cur); err != nil || string(pt) != "new@example.com" {
		t.Fatalf("current key after removal: %q, %v", pt, err)
	}
	if _, err := after.BlindIndexKey(1, "users", "email", []byte("x")); err == nil {
		t.Fatal("blind index under a removed key")
	}
	if ids, _ := after.KeyIDs(); len(ids) != 1 || ids[0] != 2 {
		t.Fatalf("key ids after removal = %v", ids)
	}
}

// A ciphertext stays bound to its table, column and subject under every key.
func TestRingKeepsBinding(t *testing.T) {
	k1, k2 := randomKey(t), randomKey(t)
	stored, err := ringEngine(t, 1, map[uint32][]byte{1: k1}).Encrypt("users", "email", "7", []byte("a@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	e := ringEngine(t, 2, map[uint32][]byte{1: k1, 2: k2})
	for _, c := range [][3]string{{"users", "email", "8"}, {"users", "phone", "7"}, {"orders", "email", "7"}, {"users", "email", "07"}} {
		if _, err := e.Decrypt(c[0], c[1], c[2], stored); err != ErrDecrypt {
			t.Errorf("%v: err = %v, want ErrDecrypt", c, err)
		}
	}
	// Relabelled as key 2, and every other id, it decrypts nowhere.
	for _, id := range []uint32{0, 2, 3} {
		moved := bytes.Clone(stored)
		binary.BigEndian.PutUint32(moved[1:5], id)
		for _, subject := range []string{"7", "8"} {
			if _, err := e.Decrypt("users", "email", subject, moved); err != ErrDecrypt {
				t.Errorf("key id %d subject %s: err = %v, want ErrDecrypt", id, subject, err)
			}
		}
	}
	// The same value re-encrypted under key 2 for another row does not open for this one.
	other, _ := e.Encrypt("users", "email", "8", []byte("a@example.com"))
	if _, err := e.Decrypt("users", "email", "7", other); err != ErrDecrypt {
		t.Errorf("other row: err = %v, want ErrDecrypt", err)
	}
}

func TestRingProviderRejects(t *testing.T) {
	k1, k2 := randomKey(t), randomKey(t)
	f1, f2 := keyFile(t, k1), keyFile(t, k2)
	same := keyFile(t, k1)
	open := keyFile(t, randomKey(t))
	if err := os.Chmod(open, 0o640); err != nil {
		t.Fatal(err)
	}
	short := filepath.Join(t.TempDir(), "short")
	if err := os.WriteFile(short, []byte("abcd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	many := map[uint32]string{}
	for i := uint32(1); i <= MaxRingKeys+1; i++ {
		many[i] = keyFile(t, randomKey(t))
	}
	cases := []struct {
		name    string
		files   map[uint32]string
		current uint32
		want    error
	}{
		{"empty", nil, 1, errRingEmpty},
		{"id 0", map[uint32]string{0: f1}, 0, errRingZeroID},
		{"id 0 beside others", map[uint32]string{0: f1, 1: f2}, 1, errRingZeroID},
		{"current missing", map[uint32]string{1: f1, 2: f2}, 3, errRingCurrent},
		{"current zero", map[uint32]string{1: f1}, 0, errRingCurrent},
		{"duplicate key bytes", map[uint32]string{1: f1, 2: same}, 1, errRingDuplicate},
		{"same file twice", map[uint32]string{1: f1, 2: f1}, 1, errRingDuplicate},
		{"group readable", map[uint32]string{1: f1, 2: open}, 1, errKeyFileMode},
		{"malformed", map[uint32]string{1: f1, 2: short}, 1, errKeyFileFormat},
		{"missing file", map[uint32]string{1: f1, 2: filepath.Join(t.TempDir(), "none")}, 1, os.ErrNotExist},
		{"directory", map[uint32]string{1: f1, 2: t.TempDir()}, 1, errKeyFileType},
		{"too many", many, 1, errRingSize},
	}
	for _, c := range cases {
		kp, err := NewRingProvider(c.files, c.current)
		if kp != nil || !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := NewRingProvider(map[uint32]string{4294967295: f1, 1: f2}, 4294967295); err != nil {
		t.Errorf("largest id: %v", err)
	}
}

func TestRingProviderCopiesKeys(t *testing.T) {
	kp, err := NewRingProvider(map[uint32]string{3: keyFile(t, randomKey(t))}, 3)
	if err != nil {
		t.Fatal(err)
	}
	_, a, _ := kp.Current()
	a[0] ^= 0xff
	b, _ := kp.Key(3)
	if bytes.Equal(a, b) {
		t.Fatal("provider handed out its own key slice")
	}
	if _, err := kp.Key(4); err == nil {
		t.Fatal("unknown id accepted")
	}
}

func TestStoredKeyID(t *testing.T) {
	e, _ := newTestEngine(t)
	stored, _ := e.Encrypt("t", "c", "1", nil)
	if id, ok := StoredKeyID(stored); !ok || id != 7 {
		t.Fatalf("id = %d, %v", id, ok)
	}
	bad := bytes.Clone(stored)
	bad[0] = 2
	for _, b := range [][]byte{nil, {}, stored[:len(stored)-1], bad} {
		if _, ok := StoredKeyID(b); ok {
			t.Errorf("accepted %d bytes", len(b))
		}
	}
}

// A provider that cannot list its keys looks up under the current one only.
func TestKeyIDsWithoutLister(t *testing.T) {
	e := NewEngine(&memProvider{current: 7, keys: map[uint32][]byte{7: randomKey(t), 8: randomKey(t)}})
	if ids, err := e.KeyIDs(); err != nil || len(ids) != 1 || ids[0] != 7 {
		t.Fatalf("ids = %v, %v", ids, err)
	}
	p, _ := NewRemoteProvider("https://kms.invalid")
	if len(p.IDs()) != 0 {
		t.Fatal("stub lists keys")
	}
	if _, err := NewEngine(p).KeyIDs(); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("stub KeyIDs: %v", err)
	}
	if _, err := NewEngine(p).BlindIndexKey(1, "t", "c", nil); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("stub BlindIndexKey: %v", err)
	}
}
