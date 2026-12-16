package crypt

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

// Stored value layout (D16): version(1) | key id(4, big-endian) | nonce(24) | ciphertext+tag.
const (
	formatVersion  byte = 0x01
	headerSize          = 1 + 4 + chacha20poly1305.NonceSizeX
	tagSize             = chacha20poly1305.Overhead
	derivedKeySize      = chacha20poly1305.KeySize
	blindIndexSize      = 16
)

// HKDF info labels (D14).
const (
	infoData = "hushsql/v1/data"
	infoBidx = "hushsql/v1/bidx"
	infoRow  = "hushsql/v1/row"
)

// ErrDecrypt is the only error Decrypt returns.
var ErrDecrypt = errors.New("crypt: decryption failed")

var (
	errEmptySubject = errors.New("crypt: empty subject")
	errEmptyName    = errors.New("crypt: empty table or column name")
	errTooLong      = errors.New("crypt: input too long")
	errKeySize      = errors.New("crypt: master key has the wrong length")
)

type columnID struct {
	keyID  uint32
	table  string
	column string
}

type columnKeys struct {
	data []byte
	bidx []byte
}

// Engine encrypts, decrypts and blind-indexes values. It is safe for
// concurrent use. Per (key id, table, column) keys are cached; per-row keys
// are derived on every call.
type Engine struct {
	kp    KeyProvider
	mu    sync.RWMutex
	cache map[columnID]columnKeys
}

// NewEngine returns an Engine that takes master keys from kp.
func NewEngine(kp KeyProvider) *Engine {
	return &Engine{kp: kp, cache: make(map[columnID]columnKeys)}
}

// Encrypt encrypts plaintext for one cell, bound to its table, column and
// subject (D14–D16).
func (e *Engine) Encrypt(table, column, subject string, plaintext []byte) ([]byte, error) {
	if subject == "" {
		return nil, errEmptySubject
	}
	table, column = strings.ToLower(table), strings.ToLower(column)
	if table == "" || column == "" {
		return nil, errEmptyName
	}
	if len(plaintext) > math.MaxInt-headerSize-tagSize {
		return nil, errTooLong
	}
	id, master, err := e.kp.Current()
	if err != nil {
		return nil, err
	}
	aead, err := e.rowAEAD(id, master, table, column, subject)
	if err != nil {
		return nil, err
	}
	aad, err := lp(nil, table, column, subject)
	if err != nil {
		return nil, err
	}

	out := make([]byte, headerSize, headerSize+len(plaintext)+tagSize)
	out[0] = formatVersion
	binary.BigEndian.PutUint32(out[1:5], id)
	nonce := out[5:headerSize]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(out, nonce, plaintext, aad), nil
}

// Decrypt reverses Encrypt. Any failure returns ErrDecrypt and nothing else.
func (e *Engine) Decrypt(table, column, subject string, stored []byte) ([]byte, error) {
	if subject == "" || len(stored) < headerSize+tagSize || stored[0] != formatVersion {
		return nil, ErrDecrypt
	}
	table, column = strings.ToLower(table), strings.ToLower(column)
	if table == "" || column == "" {
		return nil, ErrDecrypt
	}
	id := binary.BigEndian.Uint32(stored[1:5])
	master, err := e.kp.Key(id)
	if err != nil {
		return nil, ErrDecrypt
	}
	aead, err := e.rowAEAD(id, master, table, column, subject)
	if err != nil {
		return nil, ErrDecrypt
	}
	aad, err := lp(nil, table, column, subject)
	if err != nil {
		return nil, ErrDecrypt
	}
	// A non-nil dst keeps an empty value distinct from nil (SQL NULL).
	pt, err := aead.Open(make([]byte, 0, len(stored)-headerSize-tagSize), stored[5:headerSize], stored[headerSize:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// BlindIndex returns HMAC-SHA256(bidx key, normalized)[:16] (D17). The caller
// normalizes the value first (see Normalize). Equal values share an index.
func (e *Engine) BlindIndex(table, column string, normalized []byte) ([]byte, error) {
	table, column = strings.ToLower(table), strings.ToLower(column)
	if table == "" || column == "" {
		return nil, errEmptyName
	}
	id, master, err := e.kp.Current()
	if err != nil {
		return nil, err
	}
	keys, err := e.columnKeys(id, master, table, column)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, keys.bidx)
	m.Write(normalized)
	return m.Sum(nil)[:blindIndexSize:blindIndexSize], nil
}

// rowAEAD derives the per-row key and returns its AEAD. table and column are
// already lower-cased.
func (e *Engine) rowAEAD(id uint32, master []byte, table, column, subject string) (cipher.AEAD, error) {
	keys, err := e.columnKeys(id, master, table, column)
	if err != nil {
		return nil, err
	}
	info, err := lp([]byte(infoRow), subject)
	if err != nil {
		return nil, err
	}
	rowKey, err := hkdf.Key(sha256.New, keys.data, nil, string(info), derivedKeySize)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.NewX(rowKey)
}

// columnKeys returns the cached data and blind-index keys for (id, table,
// column), deriving them from master on first use.
func (e *Engine) columnKeys(id uint32, master []byte, table, column string) (columnKeys, error) {
	cid := columnID{keyID: id, table: table, column: column}
	e.mu.RLock()
	keys, ok := e.cache[cid]
	e.mu.RUnlock()
	if ok {
		return keys, nil
	}

	if len(master) != masterKeySize {
		return columnKeys{}, errKeySize
	}
	dataInfo, err := lp([]byte(infoData), table, column)
	if err != nil {
		return columnKeys{}, err
	}
	bidxInfo, err := lp([]byte(infoBidx), table, column)
	if err != nil {
		return columnKeys{}, err
	}
	data, err := hkdf.Key(sha256.New, master, nil, string(dataInfo), derivedKeySize)
	if err != nil {
		return columnKeys{}, err
	}
	bidx, err := hkdf.Key(sha256.New, master, nil, string(bidxInfo), derivedKeySize)
	if err != nil {
		return columnKeys{}, err
	}
	keys = columnKeys{data: data, bidx: bidx}

	e.mu.Lock()
	if cached, ok := e.cache[cid]; ok {
		keys = cached
	} else {
		e.cache[cid] = keys
	}
	e.mu.Unlock()
	return keys, nil
}

// lp appends each string to dst with a 4-byte big-endian length prefix (D14).
func lp(dst []byte, parts ...string) ([]byte, error) {
	for _, p := range parts {
		if uint64(len(p)) > math.MaxUint32 {
			return nil, errTooLong
		}
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(p)))
		dst = append(dst, p...)
	}
	return dst, nil
}
