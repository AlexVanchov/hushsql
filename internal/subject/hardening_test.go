package subject

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func keyFile(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "auth.pub")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return priv, pub, path
}

func withOptions(t *testing.T, o Options) (ed25519.PrivateKey, *Verifier) {
	t.Helper()
	priv, _, path := keyFile(t)
	v, err := New(Config{PublicKey: path, Options: o})
	if err != nil {
		t.Fatal(err)
	}
	return priv, v
}

// check verifies every payload and compares with the wanted validity.
func check(t *testing.T, v *Verifier, priv ed25519.PrivateKey, cases map[string]bool) {
	t.Helper()
	for pl, want := range cases {
		c, err := v.Verify(sign(priv, hdrOK, pl), now)
		if (err == nil) != want || (err != nil && (err != ErrInvalid || c != nil)) {
			t.Errorf("%s: valid=%v err=%v, want valid=%v", pl, err == nil, err, want)
		}
	}
}

func TestNoOptionsIgnoresNewClaims(t *testing.T) {
	priv, v := withOptions(t, Options{})
	check(t, v, priv, map[string]bool{
		`{"sub":"1","exp":1800000060}`:                                   true,
		`{"sub":"1","exp":1800000060,"aud":7,"iss":7,"iat":"x","jti":7}`: true,
		`{"sub":"1","exp":1800000060,"iat":1900000000}`:                  true,
		`{"sub":"1"}`:                             false,
		`{"sub":"1","exp":1800000000}`:            false,
		`{"sub":"1","exp":1.80000006e9}`:          true,
		`{"sub":"1","exp":1e400}`:                 false,
		`{"sub":"1","exp":true}`:                  false,
		`{"sub":"1","exp":[1800000060]}`:          false,
		`{"sub":"1","exp":1800000060,"nbf":null}`: false,
		`{"sub":"1","exp":1800000060,"tbl":"customers","aud":["a",{"b":1}]}`: true,
	})
}

func TestRequireTbl(t *testing.T) {
	priv, v := withOptions(t, Options{RequireTbl: true})
	check(t, v, priv, map[string]bool{
		`{"sub":"1","exp":1800000060,"tbl":"customers"}`: true,
		`{"sub":"1","exp":1800000060}`:                   false,
		`{"sub":"1","exp":1800000060,"tbl":""}`:          false,
		`{"sub":"1","exp":1800000060,"tbl":null}`:        false,
		`{"sub":"1","exp":1800000060,"TBL":"customers"}`: false,
	})
}

func TestAudience(t *testing.T) {
	priv, v := withOptions(t, Options{Audience: "hushsql"})
	check(t, v, priv, map[string]bool{
		`{"sub":"1","exp":1800000060,"aud":"hushsql"}`:           true,
		`{"sub":"1","exp":1800000060,"aud":["x","hushsql"]}`:     true,
		`{"sub":"1","exp":1800000060}`:                           false,
		`{"sub":"1","exp":1800000060,"aud":"other"}`:             false,
		`{"sub":"1","exp":1800000060,"aud":"HushSQL"}`:           false,
		`{"sub":"1","exp":1800000060,"aud":"hushsql "}`:          false,
		`{"sub":"1","exp":1800000060,"aud":[]}`:                  false,
		`{"sub":"1","exp":1800000060,"aud":["x","y"]}`:           false,
		`{"sub":"1","exp":1800000060,"aud":["hushsql",1]}`:       false,
		`{"sub":"1","exp":1800000060,"aud":[["hushsql"]]}`:       false,
		`{"sub":"1","exp":1800000060,"aud":{"hushsql":true}}`:    false,
		`{"sub":"1","exp":1800000060,"aud":null}`:                false,
		`{"sub":"1","exp":1800000060,"aud":"x","aud":"hushsql"}`: false,
	})
}

func TestIssuer(t *testing.T) {
	priv, v := withOptions(t, Options{Issuer: "https://auth.example.test"})
	check(t, v, priv, map[string]bool{
		`{"sub":"1","exp":1800000060,"iss":"https://auth.example.test"}`:   true,
		`{"sub":"1","exp":1800000060}`:                                     false,
		`{"sub":"1","exp":1800000060,"iss":"https://auth.example.test/"}`:  false,
		`{"sub":"1","exp":1800000060,"iss":["https://auth.example.test"]}`: false,
		`{"sub":"1","exp":1800000060,"iss":""}`:                            false,
	})
}

func TestMaxLifetime(t *testing.T) {
	priv, v := withOptions(t, Options{MaxLifetime: 5 * time.Minute})
	check(t, v, priv, map[string]bool{
		`{"sub":"1","iat":1799999990,"exp":1800000060}`:           true,
		`{"sub":"1","iat":1799999990,"exp":1800000290}`:           true,  // exactly 300 s
		`{"sub":"1","iat":1799999990,"exp":1800000291}`:           false, // 301 s
		`{"sub":"1","exp":1800000060}`:                            false, // no iat
		`{"sub":"1","iat":"1799999990","exp":1800000060}`:         false,
		`{"sub":"1","iat":null,"exp":1800000060}`:                 false,
		`{"sub":"1","iat":1800000060,"exp":1800000120}`:           true,  // leeway edge
		`{"sub":"1","iat":1800000061,"exp":1800000120}`:           false, // issued in the future
		`{"sub":"1","iat":1800000050,"exp":1800000050}`:           false, // exp == iat
		`{"sub":"1","iat":1800000050,"exp":1800000040}`:           false,
		`{"sub":"1","iat":-1,"exp":1800000060}`:                   false,
		`{"sub":"1","iat":-9223372036854775808,"exp":1800000060}`: false, // would overflow exp-iat
		`{"sub":"1","iat":0,"exp":9223372036854775807}`:           false,
		`{"sub":"1","iat":1799999990.5,"exp":1800000060}`:         true,
	})
	c, err := v.Verify(sign(priv, hdrOK, `{"sub":"1","iat":1799999990,"exp":1800000060}`), now)
	if err != nil || c.Iat != 1799999990 {
		t.Fatalf("iat not kept: %+v %v", c, err)
	}
	_, _, path := keyFile(t)
	if _, err := New(Config{PublicKey: path, Options: Options{MaxLifetime: -time.Second}}); err == nil {
		t.Fatal("negative max lifetime accepted")
	}
}

// Classic attacks must fail on a fully configured verifier too.
func TestConfiguredVerifierStillRejectsForgeries(t *testing.T) {
	priv, pub, path := keyFile(t)
	pemBytes, _ := os.ReadFile(path)
	v, err := New(Config{RotationKeys: []string{path}, Options: Options{Audience: "a", Issuer: "i", RequireTbl: true}})
	if err != nil {
		t.Fatal(err)
	}
	pl := `{"sub":"1","exp":1800000060,"aud":"a","iss":"i","tbl":"t"}`
	if _, err := v.Verify(sign(priv, hdrOK, pl), now); err != nil {
		t.Fatal(err)
	}
	kid := Thumbprint(pub)
	mac := func(hdr string, key []byte) string {
		in := b64.EncodeToString([]byte(hdr)) + "." + b64.EncodeToString([]byte(pl))
		m := hmac.New(sha256.New, key)
		m.Write([]byte(in))
		return in + "." + b64.EncodeToString(m.Sum(nil))
	}
	none := b64.EncodeToString([]byte(`{"alg":"none","kid":"`+kid+`"}`)) + "." + b64.EncodeToString([]byte(pl)) + "."
	for name, tok := range map[string]string{
		"alg none":           none,
		"alg none signed":    sign(priv, `{"alg":"none","kid":"`+kid+`"}`, pl),
		"HS256 pem":          mac(`{"alg":"HS256","kid":"`+kid+`"}`, pemBytes),
		"HS256 raw key":      mac(`{"alg":"HS256"}`, pub),
		"EdDSA hdr, hmac":    mac(`{"alg":"EdDSA","kid":"`+kid+`"}`, pub),
		"dup alg":            sign(priv, `{"alg":"none","alg":"EdDSA"}`, pl),
		"dup kid":            sign(priv, `{"alg":"EdDSA","kid":"x","kid":"`+kid+`"}`, pl),
		"dup aud":            sign(priv, hdrOK, `{"sub":"1","exp":1800000060,"aud":"x","aud":"a","iss":"i","tbl":"t"}`),
		"dup nested":         sign(priv, hdrOK, `{"sub":"1","exp":1800000060,"aud":"a","iss":"i","tbl":"t","x":{"a":1,"a":2}}`),
		"jwk header ignored": sign(mustKey(t), `{"alg":"EdDSA","jwk":{"kty":"OKP","crv":"Ed25519","x":"AAAA"}}`, pl),
	} {
		if c, err := v.Verify(tok, now); err != ErrInvalid || c != nil {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}

func mustKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func TestKeyRotation(t *testing.T) {
	privA, pubA, pathA := keyFile(t)
	privB, pubB, pathB := keyFile(t)
	privC, pubC, _ := keyFile(t)
	v, err := New(Config{PublicKey: pathA, RotationKeys: []string{pathB}})
	if err != nil {
		t.Fatal(err)
	}
	if ids := v.KeyIDs(); len(ids) != 2 || ids[0] != Thumbprint(pubA) || ids[1] != Thumbprint(pubB) || ids[0] == ids[1] || len(ids[0]) != 43 {
		t.Fatalf("key ids %v", ids)
	}
	pl := `{"sub":"1","exp":1800000060}`
	hdr := func(kid string) string { return `{"alg":"EdDSA","kid":"` + kid + `"}` }
	valid := map[string]string{
		"A no kid": sign(privA, hdrOK, pl),
		"B no kid": sign(privB, hdrOK, pl),
		"A by kid": sign(privA, hdr(Thumbprint(pubA)), pl),
		"B by kid": sign(privB, hdr(Thumbprint(pubB)), pl),
	}
	for name, tok := range valid {
		if _, err := v.Verify(tok, now); err != nil {
			t.Errorf("%s: rejected", name)
		}
	}
	invalid := map[string]string{
		"unconfigured key":     sign(privC, hdrOK, pl),
		"unconfigured key kid": sign(privC, hdr(Thumbprint(pubC)), pl),
		"unknown kid":          sign(privA, hdr("nope"), pl),
		"empty kid":            sign(privA, hdr(""), pl),
		"kid of the other key": sign(privA, hdr(Thumbprint(pubB)), pl),
		"kid not a string":     sign(privA, `{"alg":"EdDSA","kid":1}`, pl),
		"kid null":             sign(privA, `{"alg":"EdDSA","kid":null}`, pl),
		"C claims kid of A":    sign(privC, hdr(Thumbprint(pubA)), pl),
	}
	for name, tok := range invalid {
		if c, err := v.Verify(tok, now); err != ErrInvalid || c != nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// A single public_key keeps ignoring kid, as before.
	single, err := New(Config{PublicKey: pathA})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := single.Verify(sign(privA, hdr("anything"), pl), now); err != nil {
		t.Error("single key: kid was not ignored")
	}
	if _, err := single.Verify(sign(privB, hdrOK, pl), now); err != ErrInvalid {
		t.Error("single key: other key accepted")
	}

	if _, err := New(Config{}); err == nil {
		t.Error("no key accepted")
	}
	if _, err := New(Config{RotationKeys: []string{pathA, filepath.Join(t.TempDir(), "missing")}}); err == nil {
		t.Error("missing key file accepted")
	}
	rsa := filepath.Join(t.TempDir(), "bad.pub")
	os.WriteFile(rsa, []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), 0o600)
	if _, err := New(Config{PublicKey: pathA, RotationKeys: []string{rsa}}); err == nil {
		t.Error("bad key file accepted")
	}
}

func revFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "revoked.txt")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func tok(priv ed25519.PrivateKey, sub, jti string) string {
	pl := `{"sub":"` + sub + `","exp":1800000600`
	if jti != "" {
		pl += `,"jti":"` + jti + `"`
	}
	return sign(priv, hdrOK, pl+"}")
}

func TestRevocation(t *testing.T) {
	path := revFile(t, "# comment\n\nj-revoked\nsub:99\nj-other\r\n#end 3\n")
	priv, v := withOptions(t, Options{RevokedFile: path})
	ok := func(tk string, at time.Time) bool {
		c, err := v.Verify(tk, at)
		return err == nil && c != nil
	}
	if !ok(tok(priv, "1", "j-good"), now) {
		t.Fatal("good token rejected")
	}
	for name, tk := range map[string]string{
		"revoked jti":      tok(priv, "1", "j-revoked"),
		"revoked jti crlf": tok(priv, "1", "j-other"),
		"revoked subject":  tok(priv, "99", "j-fresh"),
		"no jti":           tok(priv, "1", ""),
		"jti number":       sign(priv, hdrOK, `{"sub":"1","exp":1800000600,"jti":5}`),
		"jti empty":        sign(priv, hdrOK, `{"sub":"1","exp":1800000600,"jti":""}`),
		// Values no line of the file could name must not be accepted.
		"jti trailing space": tok(priv, "1", "j-revoked "),
		"jti leading tab":    tok(priv, "1", `\tj1`),
		"jti newline":        tok(priv, "1", `j1\nj2`),
		"jti inner CR":       tok(priv, "1", `j1\rj2`),
		"jti comment":        tok(priv, "1", "#j1"),
		"jti sub prefix":     tok(priv, "1", "sub:1"),
		"sub trailing space": tok(priv, "99 ", "j1"),
		"sub newline":        tok(priv, `99\n`, "j1"),
	} {
		if ok(tk, now) {
			t.Errorf("%s: accepted", name)
		}
	}
	// "sub:" entries do not revoke a jti of the same text, nor a prefix.
	if !ok(tok(priv, "9", "99"), now) || !ok(tok(priv, "999", "j1"), now) {
		t.Error("revocation matched too much")
	}

	// A session's claims are re-checked: revoked once the file lists them.
	c, err := v.Verify(tok(priv, "5", "j-session"), now)
	if err != nil {
		t.Fatal(err)
	}
	if v.Revoked(c, now) {
		t.Fatal("fresh claims revoked")
	}
	if err := os.WriteFile(path, []byte("j-session\n#end 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Checked at most once per second: same second keeps the old list.
	if v.Revoked(c, now) {
		t.Fatal("file was re-read within the same second")
	}
	later := now.Add(time.Second)
	if !v.Revoked(c, later) {
		t.Fatal("revoked jti still valid after reload")
	}
	if ok(tok(priv, "5", "j-session"), later) {
		t.Fatal("revoked jti accepted at verify")
	}
	if !ok(tok(priv, "1", "j-revoked"), later) {
		t.Fatal("entry removed from the file is still revoked")
	}
	if !v.Revoked(nil, later) || !v.Revoked(&Claims{Sub: "5", Exp: 1800000600}, later) {
		t.Fatal("claims without jti must count as revoked")
	}

	// Subject revocation reaches an existing session too.
	c2, _ := v.Verify(tok(priv, "6", "j-6"), later)
	os.WriteFile(path, []byte("sub:6\n#end 1\n"), 0o644)
	if later = later.Add(time.Second); !v.Revoked(c2, later) {
		t.Fatal("revoked subject still valid")
	}
}

func TestRevocationFailsClosed(t *testing.T) {
	_, _, key := keyFile(t)
	if _, err := New(Config{PublicKey: key, Options: Options{RevokedFile: filepath.Join(t.TempDir(), "missing")}}); err == nil {
		t.Fatal("started without the revocation file")
	}
	if _, err := New(Config{PublicKey: key, Options: Options{RevokedFile: t.TempDir()}}); err == nil {
		t.Fatal("a directory was accepted as revocation file")
	}
	if _, err := New(Config{PublicKey: key, Options: Options{RevokedFile: revFile(t, "sub:\n#end 1\n")}}); err == nil {
		t.Fatal("empty subject entry accepted")
	}
	if _, err := New(Config{PublicKey: key, Options: Options{RevokedFile: revFile(t, strings.Repeat("a", MaxTokenSize+1)+"\nj1\n#end 2\n")}}); err == nil {
		t.Fatal("over-long line accepted")
	}

	path := revFile(t, "j-revoked\n#end 1\n")
	priv, v := withOptions(t, Options{RevokedFile: path})
	at := now
	c, err := v.Verify(tok(priv, "1", "j1"), at)
	if err != nil {
		t.Fatal(err)
	}
	// The file disappears: every token and every session is rejected.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Second)
	if _, err := v.Verify(tok(priv, "1", "j2"), at); err != ErrInvalid {
		t.Fatal("token accepted while the revocation file is unreadable")
	}
	if !v.Revoked(c, at) {
		t.Fatal("session kept valid while the revocation file is unreadable")
	}
	// Still unreadable a second later (and the failure is logged only once).
	at = at.Add(time.Second)
	if !v.Revoked(c, at) {
		t.Fatal("session valid again without a readable file")
	}
	// It comes back: valid tokens work again, listed ones do not.
	if err := os.WriteFile(path, []byte("j-revoked\n#end 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Second)
	if v.Revoked(c, at) {
		t.Fatal("session not restored after the file came back")
	}
	if _, err := v.Verify(tok(priv, "1", "j-revoked"), at); err != ErrInvalid {
		t.Fatal("revoked jti accepted after recovery")
	}

	// Reload (SIGHUP) picks a change up without waiting for the next second.
	os.WriteFile(path, []byte("j1\n#end 1\n"), 0o644)
	if v.Revoked(c, at) {
		t.Fatal("re-read within the same second")
	}
	v.Reload()
	if !v.Revoked(c, at) {
		t.Fatal("Reload did not re-read the file")
	}
	var nilV *Verifier
	nilV.Reload()
	if nilV.Revoked(c, at) {
		t.Fatal("nil verifier reports revocation")
	}
}

// A replaced file with the same size and mtime is still noticed (new inode).
func TestRevocationReplacedFile(t *testing.T) {
	path := revFile(t, "j-aaa\n#end 1\n")
	priv, v := withOptions(t, Options{RevokedFile: path})
	c, err := v.Verify(tok(priv, "1", "j-bbb"), now)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	tmp := path + ".new"
	os.WriteFile(tmp, []byte("j-bbb\n#end 1\n"), 0o644)
	os.Chtimes(tmp, fi.ModTime(), fi.ModTime())
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	if !v.Revoked(c, now.Add(time.Second)) {
		t.Fatal("replaced file not noticed")
	}
}

func TestRevocationConcurrent(t *testing.T) {
	path := revFile(t, "j-x\n#end 1\n")
	priv, v := withOptions(t, Options{RevokedFile: path})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				at := now.Add(time.Duration(i) * 300 * time.Millisecond)
				c, err := v.Verify(tok(priv, "1", "j-"+strconv.Itoa(g)), at)
				if err != nil {
					t.Error("valid token rejected")
					return
				}
				if v.Revoked(c, at) {
					t.Error("valid session revoked")
				}
				if _, err := v.Verify(tok(priv, "1", "j-x"), at); err == nil {
					t.Error("revoked token accepted")
				}
				if i%50 == 0 {
					v.Reload()
				}
			}
		}(g)
	}
	wg.Wait()
}
