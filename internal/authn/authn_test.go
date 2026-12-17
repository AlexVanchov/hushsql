package authn

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHashVerify(t *testing.T) {
	h, err := Hash([]byte("correct horse battery"))
	if err != nil {
		t.Fatal(err)
	}
	if !IsHash(h) || !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("format: %s", h)
	}
	v, err := Parse(h)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Verify([]byte("correct horse battery")) {
		t.Fatal("right password refused")
	}
	for _, pw := range []string{"", "correct horse batter", "correct horse battery ", "Correct horse battery"} {
		if v.Verify([]byte(pw)) {
			t.Fatalf("%q accepted", pw)
		}
	}
	h2, _ := Hash([]byte("correct horse battery"))
	if h == h2 {
		t.Fatal("salt reused")
	}
}

func TestParseRejects(t *testing.T) {
	good, _ := Hash([]byte("x"))
	p := strings.Split(good, "$")
	mk := func(i int, s string) string {
		q := append([]string{}, p...)
		q[i] = s
		return strings.Join(q, "$")
	}
	for name, s := range map[string]string{
		"empty":       "",
		"plaintext":   "app-test-password",
		"argon2i":     mk(1, "argon2i"),
		"version":     mk(2, "v=16"),
		"low memory":  mk(3, "m=64,t=2,p=1"),
		"huge memory": mk(3, "m=4194304,t=2,p=1"),
		"zero time":   mk(3, "m=19456,t=0,p=1"),
		"huge time":   mk(3, "m=19456,t=1000,p=1"),
		"threads":     mk(3, "m=19456,t=2,p=200"),
		"unknown":     mk(3, "m=19456,t=2,p=1,x=1"),
		"salt":        mk(4, "!!"),
		"short salt":  mk(4, "AAAA"),
		"sum":         mk(5, "AAAA"),
		"extra":       good + "$x",
		"bcrypt":      "$2a$10$abcdefghijklmnopqrstuv",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%s: accepted", name)
		} else if s != "" && len(s) > 20 && strings.Contains(err.Error(), s) {
			t.Errorf("%s: error quotes the input", name)
		}
	}
}

func TestDecoyNeverMatches(t *testing.T) {
	d := Decoy()
	if d.Verify(nil) || d.Verify([]byte("x")) {
		t.Fatal("decoy matched")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1735689600, 0)
	l := NewLimiter(3, time.Minute, 30*time.Second, func() time.Time { return now })
	if l.Blocked("a") {
		t.Fatal("blocked at start")
	}
	if l.Fail("a") || l.Fail("a") {
		t.Fatal("locked early")
	}
	if l.Blocked("a") {
		t.Fatal("blocked before the limit")
	}
	if !l.Fail("a") || !l.Blocked("a") {
		t.Fatal("not locked at the limit")
	}
	if l.Blocked("b") {
		t.Fatal("another source is locked")
	}
	now = now.Add(29 * time.Second)
	if !l.Blocked("a") {
		t.Fatal("lockout ended early")
	}
	now = now.Add(2 * time.Second)
	if l.Blocked("a") {
		t.Fatal("lockout did not end")
	}
	// Failures outside the window do not add up.
	l.Fail("c")
	l.Fail("c")
	now = now.Add(2 * time.Minute)
	if l.Fail("c") {
		t.Fatal("old failures counted")
	}
	off := NewLimiter(0, time.Minute, time.Minute, nil)
	for i := 0; i < 10; i++ {
		if off.Fail("a") || off.Blocked("a") {
			t.Fatal("disabled limiter locks")
		}
	}
}

func TestLimiterBounded(t *testing.T) {
	l := NewLimiter(5, time.Minute, time.Minute, nil)
	for i := 0; i < maxSources+5000; i++ {
		l.Fail(strconv.Itoa(i))
	}
	if n := l.Len(); n > maxSources {
		t.Fatalf("%d sources tracked", n)
	}
}

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"10.1.2.3:5000":             "10.1.2.3",
		"[2001:db8:1:2:3:4:5:6]:99": "2001:db8:1:2::",
		"[::ffff:10.0.0.1]:1":       "10.0.0.1",
	} {
		a, err := net.ResolveTCPAddr("tcp", in)
		if err != nil {
			t.Fatal(err)
		}
		if got := SourceKey(a); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
