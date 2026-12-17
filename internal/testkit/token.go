package testkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

// What deploy/hushsql.yaml requires of a subject token.
const (
	TokenAudience = "hushsql-test"
	TokenIssuer   = "https://auth.hushsql.test"
	// TokenLifetime stays under the deployment's max_lifetime of 15 minutes.
	TokenLifetime = 10 * time.Minute
)

// LoadSigningKey reads an Ed25519 private key in PKCS#8 PEM form.
func LoadSigningKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("token key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("token key is %T", k)
	}
	return priv, nil
}

// NewJTI returns a random token id.
func NewJTI() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// Claims returns a claim set the test deployment accepts for sub in table
// tbl. A negative test changes exactly one of them.
func Claims(sub, tbl string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"sub": sub,
		"tbl": tbl,
		"aud": TokenAudience,
		"iss": TokenIssuer,
		"iat": now,
		"exp": now + int64(TokenLifetime/time.Second),
		"jti": NewJTI(),
	}
}

// SignToken builds header.payload.signature with an EdDSA signature by priv.
func SignToken(priv ed25519.PrivateKey, hdr, claims map[string]any) string {
	b64 := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(c)
	return in + "." + b64(ed25519.Sign(priv, []byte(in)))
}

// Token is a valid token for sub in tbl, signed by priv.
func Token(priv ed25519.PrivateKey, sub, tbl string) string {
	return SignToken(priv, map[string]any{"alg": "EdDSA", "typ": "JWT"}, Claims(sub, tbl))
}
