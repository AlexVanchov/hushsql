package subject

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var b64 = base64.RawURLEncoding

func keys(t *testing.T) (ed25519.PrivateKey, []byte, *Verifier) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	path := filepath.Join(t.TempDir(), "auth.pub")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(path)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pemBytes, v
}

func sign(priv ed25519.PrivateKey, hdr, pl string) string {
	in := b64.EncodeToString([]byte(hdr)) + "." + b64.EncodeToString([]byte(pl))
	return in + "." + b64.EncodeToString(ed25519.Sign(priv, []byte(in)))
}

const hdrOK = `{"alg":"EdDSA","typ":"JWT"}`

var now = time.Unix(1_800_000_000, 0)

func TestValid(t *testing.T) {
	priv, _, v := keys(t)
	c, err := v.Verify(sign(priv, hdrOK, `{"sub":"42","exp":1800000060,"nbf":1799999990}`), now)
	if err != nil {
		t.Fatal(err)
	}
	if c.Sub != "42" || c.Exp != 1800000060 || c.Nbf != 1799999990 {
		t.Fatalf("claims %+v", c)
	}
	if !c.ValidAt(now) || c.ValidAt(time.Unix(1800000060, 0)) || c.ValidAt(time.Unix(1799999989, 0)) {
		t.Fatal("ValidAt window")
	}
	if _, err := v.Verify(sign(priv, `{"alg":"EdDSA"}`, `{"sub":"a","exp":1800000001}`), now); err != nil {
		t.Fatal(err)
	}
	if (*Claims)(nil).ValidAt(now) {
		t.Fatal("nil claims valid")
	}
}

func TestRejected(t *testing.T) {
	priv, pubPEM, v := keys(t)
	other, _, _ := keys(t)
	good := sign(priv, hdrOK, `{"sub":"42","exp":1800000060}`)
	parts := strings.Split(good, ".")

	hs := func(alg string) string {
		in := b64.EncodeToString([]byte(`{"alg":"`+alg+`"}`)) + "." + parts[1]
		m := hmac.New(sha256.New, pubPEM)
		m.Write([]byte(in))
		return in + "." + b64.EncodeToString(m.Sum(nil))
	}
	swapped := sign(priv, hdrOK, `{"sub":"7","exp":1800000060}`)
	sp := strings.Split(swapped, ".")

	cases := map[string]string{
		"empty":            "",
		"two segments":     parts[0] + "." + parts[1],
		"four segments":    good + ".x",
		"forged signature": sign(other, hdrOK, `{"sub":"42","exp":1800000060}`),
		"bit flip":         parts[0] + "." + parts[1] + "." + flip(parts[2]),
		"payload swap":     parts[0] + "." + sp[1] + "." + parts[2],
		"key confusion":    hs("HS256"),
		"alg none":         b64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".",
		"alg none sig":     sign(priv, `{"alg":"none"}`, `{"sub":"42","exp":1800000060}`),
		"alg case":         sign(priv, `{"alg":"eddsa"}`, `{"sub":"42","exp":1800000060}`),
		"alg Ed25519":      sign(priv, `{"alg":"Ed25519"}`, `{"sub":"42","exp":1800000060}`),
		"alg key case":     sign(priv, `{"ALG":"EdDSA"}`, `{"sub":"42","exp":1800000060}`),
		"alg missing":      sign(priv, `{"typ":"JWT"}`, `{"sub":"42","exp":1800000060}`),
		"alg not string":   sign(priv, `{"alg":1}`, `{"sub":"42","exp":1800000060}`),
		"crit":             sign(priv, `{"alg":"EdDSA","crit":["exp"]}`, `{"sub":"42","exp":1800000060}`),
		"header array":     sign(priv, `["EdDSA"]`, `{"sub":"42","exp":1800000060}`),
		"dup header key":   sign(priv, `{"alg":"none","alg":"EdDSA"}`, `{"sub":"42","exp":1800000060}`),
		"dup sub":          sign(priv, hdrOK, `{"sub":"1","sub":"42","exp":1800000060}`),
		"trailing garbage": sign(priv, hdrOK, `{"sub":"42","exp":1800000060}x`),
		"two objects":      sign(priv, hdrOK, `{"sub":"42","exp":1800000060}{}`),
		"expired":          sign(priv, hdrOK, `{"sub":"42","exp":1800000000}`),
		"not yet":          sign(priv, hdrOK, `{"sub":"42","exp":1800000060,"nbf":1800000001}`),
		"nbf string":       sign(priv, hdrOK, `{"sub":"42","exp":1800000060,"nbf":"1"}`),
		"no exp":           sign(priv, hdrOK, `{"sub":"42"}`),
		"exp string":       sign(priv, hdrOK, `{"sub":"42","exp":"1800000060"}`),
		"exp null":         sign(priv, hdrOK, `{"sub":"42","exp":null}`),
		"no sub":           sign(priv, hdrOK, `{"exp":1800000060}`),
		"empty sub":        sign(priv, hdrOK, `{"sub":"","exp":1800000060}`),
		"sub number":       sign(priv, hdrOK, `{"sub":42,"exp":1800000060}`),
		"sub key case":     sign(priv, hdrOK, `{"Sub":"42","exp":1800000060}`),
		"payload array":    sign(priv, hdrOK, `[1]`),
		"padded":           parts[0] + "=." + parts[1] + "." + parts[2],
		"std alphabet":     strings.ReplaceAll(strings.ReplaceAll(good, "-", "+"), "_", "/") + "+",
		"newline":          parts[0] + "\n." + parts[1] + "." + parts[2],
		"space":            " " + good,
		"empty segment":    parts[0] + ".." + parts[2],
		"oversize":         sign(priv, hdrOK, `{"sub":"`+strings.Repeat("a", MaxTokenSize)+`","exp":1800000060}`),
	}
	for name, tok := range cases {
		c, err := v.Verify(tok, now)
		if err != ErrInvalid || c != nil {
			t.Errorf("%s: got %v, %v", name, c, err)
		}
	}
	var nilV *Verifier
	if _, err := nilV.Verify(good, now); err != ErrInvalid {
		t.Fatal("nil verifier accepted")
	}
}

func flip(s string) string {
	b, _ := b64.DecodeString(s)
	b[0] ^= 1
	return b64.EncodeToString(b)
}

func TestNewVerifier(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	if _, err := NewVerifierPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Fatal("private key accepted")
	}
	if _, err := NewVerifierPEM([]byte("nope")); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := NewVerifier(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file accepted")
	}
}

// Review finding 4: the optional tbl claim.
func TestReviewTableClaim(t *testing.T) {
	priv, _, v := keys(t)
	c, err := v.Verify(sign(priv, hdrOK, `{"sub":"5","exp":1800000060,"tbl":"Customers"}`), now)
	if err != nil || c.Tbl != "Customers" {
		t.Fatalf("tbl claim: %+v %v", c, err)
	}
	if c, err := v.Verify(sign(priv, hdrOK, `{"sub":"5","exp":1800000060}`), now); err != nil || c.Tbl != "" {
		t.Fatalf("no tbl claim: %+v %v", c, err)
	}
	for _, pl := range []string{
		`{"sub":"5","exp":1800000060,"tbl":""}`,
		`{"sub":"5","exp":1800000060,"tbl":5}`,
		`{"sub":"5","exp":1800000060,"tbl":null}`,
		`{"sub":"5","exp":1800000060,"tbl":["customers"]}`,
	} {
		if _, err := v.Verify(sign(priv, hdrOK, pl), now); err == nil {
			t.Errorf("accepted %s", pl)
		}
	}
}
