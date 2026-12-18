// Package authn holds password verifiers and the failed-login limiter.
package authn

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Parameters of new hashes: argon2id, 19 MiB, 2 passes, 1 lane.
const (
	DefaultMemoryKiB = 19 * 1024
	DefaultTime      = 2
	DefaultThreads   = 1
	saltLen          = 16
	keyLen           = 32

	// Bounds on a configured hash, so a typo cannot stall every login.
	maxMemoryKiB = 256 * 1024
	minMemoryKiB = 8 * 1024
	maxTime      = 10
	maxThreads   = 8

	prefix = "$argon2id$"
)

// Verifier is a parsed argon2id hash in PHC string format.
type Verifier struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	sum     []byte
}

var b64 = base64.RawStdEncoding

// Hash returns the PHC string of password under a fresh salt.
func Hash(password []byte) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey(password, salt, DefaultTime, DefaultMemoryKiB, DefaultThreads, keyLen)
	return fmt.Sprintf("%sv=%d$m=%d,t=%d,p=%d$%s$%s", prefix, argon2.Version,
		DefaultMemoryKiB, DefaultTime, DefaultThreads, b64.EncodeToString(salt), b64.EncodeToString(sum)), nil
}

// IsHash reports whether s looks like a hash this package produces.
func IsHash(s string) bool { return strings.HasPrefix(s, prefix) }

var errFormat = errors.New("not an argon2id hash (create one with: hushsql passwd)")

// Parse reads a PHC argon2id string. Its errors never quote the input.
func Parse(s string) (*Verifier, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return nil, errFormat
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return nil, errors.New("unsupported argon2 version")
	}
	v := &Verifier{}
	for _, kv := range strings.Split(parts[3], ",") {
		k, val, ok := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(val, 10, 32)
		if !ok || err != nil {
			return nil, errFormat
		}
		switch k {
		case "m":
			v.memory = uint32(n)
		case "t":
			v.time = uint32(n)
		case "p":
			if n > maxThreads {
				return nil, errors.New("argon2id parallelism out of range")
			}
			v.threads = uint8(n)
		default:
			return nil, errFormat
		}
	}
	if v.memory < minMemoryKiB || v.memory > maxMemoryKiB {
		return nil, fmt.Errorf("argon2id memory must be %d..%d KiB", minMemoryKiB, maxMemoryKiB)
	}
	if v.time < 1 || v.time > maxTime || v.threads < 1 {
		return nil, errors.New("argon2id time or parallelism out of range")
	}
	var err error
	if v.salt, err = b64.DecodeString(parts[4]); err != nil || len(v.salt) < 8 || len(v.salt) > 64 {
		return nil, errFormat
	}
	if v.sum, err = b64.DecodeString(parts[5]); err != nil || len(v.sum) < 16 || len(v.sum) > 64 {
		return nil, errFormat
	}
	return v, nil
}

// Verify reports whether password matches, comparing in constant time.
func (v *Verifier) Verify(password []byte) bool {
	sum := argon2.IDKey(password, v.salt, v.time, v.memory, v.threads, uint32(len(v.sum)))
	return subtle.ConstantTimeCompare(sum, v.sum) == 1
}

// Params returns the cost parameters: memory in KiB, passes, lanes.
func (v *Verifier) Params() (memoryKiB, time uint32, threads uint8) {
	return v.memory, v.time, v.threads
}

// Decoy returns a verifier with the default cost that matches no password
// anyone knows: unknown users cost a login attempt the same work.
func Decoy() *Verifier {
	return DecoyLike(&Verifier{memory: DefaultMemoryKiB, time: DefaultTime, threads: DefaultThreads})
}

// DecoyLike is Decoy at the cost of like, for policies whose verifiers
// were not made with the default parameters.
func DecoyLike(like *Verifier) *Verifier {
	v := &Verifier{memory: like.memory, time: like.time, threads: like.threads,
		salt: make([]byte, saltLen), sum: make([]byte, keyLen)}
	_, _ = rand.Read(v.salt)
	_, _ = rand.Read(v.sum)
	return v
}
