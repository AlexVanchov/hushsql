// Package subject verifies subject tokens (D37): compact JWS, EdDSA only.
package subject

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/AlexVanchov/hushsql/internal/fsafe"
	"io"
	"math"
	"slices"
	"strings"
	"time"
)

const MaxTokenSize = 8 << 10

// iatLeeway is how far in the future iat may be (issuer clock skew).
const iatLeeway = 60

// Options are the optional token rules; the zero value adds none.
type Options struct {
	RequireTbl  bool
	Audience    string
	Issuer      string
	MaxLifetime time.Duration // > 0: iat required and exp-iat bounded
	RevokedFile string        // set: jti required and checked against the file
}

// ErrInvalid is the only error Verify returns.
var ErrInvalid = errors.New("invalid subject token")

type Claims struct {
	Sub string
	Exp int64
	Nbf int64
	// Tbl, if set, limits reveals to one protected table (case-insensitive).
	Tbl string
	Jti string
	Iat int64
}

// ValidAt reports whether the claims are within their validity window.
func (c *Claims) ValidAt(now time.Time) bool {
	if c == nil {
		return false
	}
	t := now.Unix()
	return t < c.Exp && t >= c.Nbf
}

type verKey struct {
	key ed25519.PublicKey
	kid string
}

type Verifier struct {
	keys []verKey
	// byKid makes a kid header select its key; off keeps kid ignored.
	byKid bool
	opt   Options
	rev   *revocations
}

func NewVerifier(publicKeyPEMPath string) (*Verifier, error) {
	data, err := fsafe.ReadPrivate(publicKeyPEMPath)
	if err != nil {
		return nil, err
	}
	return NewVerifierPEM(data)
}

func NewVerifierPEM(data []byte) (*Verifier, error) {
	k, err := parseKey(data)
	if err != nil {
		return nil, err
	}
	return &Verifier{keys: []verKey{k}}, nil
}

// Config is a verifier's full configuration. Keys are tried in order;
// RotationKeys additionally turn on selection by the kid header.
type Config struct {
	PublicKey    string
	RotationKeys []string
	Options
}

// New builds a verifier from key files and loads the revocation file, if any.
func New(cfg Config) (*Verifier, error) {
	v := &Verifier{opt: cfg.Options, byKid: len(cfg.RotationKeys) > 0}
	paths := cfg.RotationKeys
	if cfg.PublicKey != "" {
		paths = append([]string{cfg.PublicKey}, paths...)
	}
	if len(paths) == 0 {
		return nil, errors.New("subject: no public key")
	}
	for _, p := range paths {
		// Checked on the handle that is read: a writable key can be replaced.
		data, err := fsafe.ReadPrivate(p)
		if err != nil {
			return nil, err
		}
		k, err := parseKey(data)
		if err != nil {
			return nil, err
		}
		v.keys = append(v.keys, k)
	}
	if v.opt.MaxLifetime < 0 {
		return nil, errors.New("subject: negative max lifetime")
	}
	if v.opt.RevokedFile != "" {
		r, err := openRevocations(v.opt.RevokedFile)
		if err != nil {
			return nil, err
		}
		v.rev = r
	}
	return v, nil
}

// KeyIDs returns the kid of each key (RFC 7638 thumbprint), in order.
func (v *Verifier) KeyIDs() []string {
	var out []string
	for _, k := range v.keys {
		out = append(out, k.kid)
	}
	return out
}

func parseKey(data []byte) (verKey, error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return verKey{}, errors.New("subject: public key is not a PEM PUBLIC KEY")
	}
	pk, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return verKey{}, errors.New("subject: bad public key")
	}
	key, ok := pk.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return verKey{}, errors.New("subject: public key is not Ed25519")
	}
	return verKey{key: key, kid: Thumbprint(key)}, nil
}

// Thumbprint is the RFC 7638 JWK thumbprint (SHA-256, base64url) of an
// Ed25519 public key; it is the kid a token may name.
func Thumbprint(key ed25519.PublicKey) string {
	jwk := `{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(key) + `"}`
	sum := sha256.Sum256([]byte(jwk))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// verifySig checks the signature with the key named by kid, or with every
// key when the header has none.
func (v *Verifier) verifySig(hdr map[string]any, signed string, sig []byte) bool {
	kid, named := "", false
	if v.byKid {
		if raw, has := hdr["kid"]; has {
			s, ok := raw.(string)
			if !ok {
				return false
			}
			kid, named = s, true
		}
	}
	for _, k := range v.keys {
		if named && k.kid != kid {
			continue
		}
		if ed25519.Verify(k.key, []byte(signed), sig) {
			return true
		}
	}
	return false
}

// Revoked reports whether a session's claims have been revoked since they
// were verified; it is false when no revocation file is configured.
func (v *Verifier) Revoked(c *Claims, now time.Time) bool {
	if v == nil || v.rev == nil {
		return false
	}
	return c == nil || v.rev.revoked(c, now)
}

// Reload re-reads the revocation file now (SIGHUP).
func (v *Verifier) Reload() {
	if v != nil && v.rev != nil {
		v.rev.load()
	}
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
	if !v.verifySig(hdr, signed, raw[2]) {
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
	if !v.checkOptions(c, pl, now) {
		return nil, ErrInvalid
	}
	return c, nil
}

// checkOptions applies the configured rules and fills Jti and Iat.
func (v *Verifier) checkOptions(c *Claims, pl map[string]any, now time.Time) bool {
	o := v.opt
	if o.RequireTbl && c.Tbl == "" {
		return false
	}
	if o.Audience != "" && !hasAudience(pl["aud"], o.Audience) {
		return false
	}
	if o.Issuer != "" {
		if iss, ok := pl["iss"].(string); !ok || iss != o.Issuer {
			return false
		}
	}
	if o.MaxLifetime > 0 {
		iat, ok := numericDate(pl["iat"])
		// iat >= 0 and exp > iat keep the subtraction from overflowing.
		if !ok || iat < 0 || c.Exp <= iat || iat > now.Unix()+iatLeeway {
			return false
		}
		if c.Exp-iat > int64(o.MaxLifetime/time.Second) {
			return false
		}
		c.Iat = iat
	}
	if v.rev != nil {
		jti, ok := pl["jti"].(string)
		// A value the revocation file cannot express could never be revoked.
		if !ok || !listableJti(jti) || !listable(c.Sub) {
			return false
		}
		c.Jti = jti
		if v.rev.revoked(c, now) {
			return false
		}
	}
	return true
}

// hasAudience accepts aud as one string or an array of strings.
func hasAudience(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		ss := make([]string, 0, len(a))
		for _, e := range a {
			s, ok := e.(string)
			if !ok {
				return false
			}
			ss = append(ss, s)
		}
		return slices.Contains(ss, want)
	}
	return false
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
