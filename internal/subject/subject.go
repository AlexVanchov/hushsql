// Package subject verifies subject tokens (D37): compact JWS, EdDSA only.
package subject

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"os"
	"strings"
	"time"
)

const MaxTokenSize = 8 << 10

// ErrInvalid is the only error Verify returns.
var ErrInvalid = errors.New("invalid subject token")

type Claims struct {
	Sub string
	Exp int64
	Nbf int64
	// Tbl, if set, limits reveals to one protected table (case-insensitive).
	Tbl string
}

// ValidAt reports whether the claims are within their validity window.
func (c *Claims) ValidAt(now time.Time) bool {
	if c == nil {
		return false
	}
	t := now.Unix()
	return t < c.Exp && t >= c.Nbf
}

type Verifier struct {
	key ed25519.PublicKey
}

func NewVerifier(publicKeyPEMPath string) (*Verifier, error) {
	data, err := os.ReadFile(publicKeyPEMPath)
	if err != nil {
		return nil, err
	}
	return NewVerifierPEM(data)
}

func NewVerifierPEM(data []byte) (*Verifier, error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, errors.New("subject: public key is not a PEM PUBLIC KEY")
	}
	pk, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("subject: bad public key")
	}
	key, ok := pk.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("subject: public key is not Ed25519")
	}
	return &Verifier{key: key}, nil
}

func (v *Verifier) Verify(token string, now time.Time) (*Claims, error) {
	if v == nil || len(token) == 0 || len(token) > MaxTokenSize {
		return nil, ErrInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalid
	}
	var raw [3][]byte
	for i, p := range parts {
		b, ok := decodeSegment(p)
		if !ok {
			return nil, ErrInvalid
		}
		raw[i] = b
	}
	hdr, ok := decodeObject(raw[0])
	if !ok {
		return nil, ErrInvalid
	}
	alg, ok := hdr["alg"].(string)
	if !ok || alg != "EdDSA" {
		return nil, ErrInvalid
	}
	if _, has := hdr["crit"]; has {
		return nil, ErrInvalid
	}
	if len(raw[2]) != ed25519.SignatureSize {
		return nil, ErrInvalid
	}
	signed := token[:len(parts[0])+1+len(parts[1])]
	if !ed25519.Verify(v.key, []byte(signed), raw[2]) {
		return nil, ErrInvalid
	}
	pl, ok := decodeObject(raw[1])
	if !ok {
		return nil, ErrInvalid
	}
	c := &Claims{}
	sub, ok := pl["sub"].(string)
	if !ok || sub == "" {
		return nil, ErrInvalid
	}
	c.Sub = sub
	if c.Exp, ok = numericDate(pl["exp"]); !ok {
		return nil, ErrInvalid
	}
	if t, has := pl["tbl"]; has {
		if c.Tbl, ok = t.(string); !ok || c.Tbl == "" {
			return nil, ErrInvalid
		}
	}
	if n, has := pl["nbf"]; has {
		if c.Nbf, ok = numericDate(n); !ok {
			return nil, ErrInvalid
		}
	}
	if !c.ValidAt(now) {
		return nil, ErrInvalid
	}
	return c, nil
}

// decodeSegment accepts only unpadded base64url characters.
func decodeSegment(s string) ([]byte, bool) {
	if s == "" {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

// decodeObject parses one JSON object with unique keys and nothing after it.
func decodeObject(b []byte) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if !uniqueKeys(dec, 0) {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	var m map[string]any
	d2 := json.NewDecoder(bytes.NewReader(b))
	d2.UseNumber()
	if err := d2.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

// uniqueKeys walks one JSON value (an object at depth 0) and rejects
// duplicate keys in any object.
func uniqueKeys(dec *json.Decoder, depth int) bool {
	if depth > 32 {
		return false
	}
	t, err := dec.Token()
	if err != nil {
		return false
	}
	d, isDelim := t.(json.Delim)
	if depth == 0 && (!isDelim || d != '{') {
		return false
	}
	if !isDelim {
		return true
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return false
			}
			k, ok := kt.(string)
			if !ok || seen[k] {
				return false
			}
			seen[k] = true
			if !uniqueKeys(dec, depth+1) {
				return false
			}
		}
		_, err := dec.Token()
		return err == nil
	case '[':
		for dec.More() {
			if !uniqueKeys(dec, depth+1) {
				return false
			}
		}
		_, err := dec.Token()
		return err == nil
	}
	return false
}

func numericDate(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	if i, err := n.Int64(); err == nil {
		return i, true
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f > math.MaxInt64/2 || f < math.MinInt64/2 {
		return 0, false
	}
	return int64(math.Floor(f)), true
}
