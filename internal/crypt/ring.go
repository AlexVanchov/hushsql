package crypt

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// MaxRingKeys bounds a ring: every lookup carries one index per key.
const MaxRingKeys = 16

// KeyLister lists a provider's key ids, current first; optional, so providers written before rings keep working.
type KeyLister interface {
	IDs() []uint32
}

var (
	errRingEmpty     = errors.New("crypt: key ring is empty")
	errRingSize      = fmt.Errorf("crypt: key ring holds more than %d keys", MaxRingKeys)
	errRingZeroID    = errors.New("crypt: key id 0 is not allowed")
	errRingCurrent   = errors.New("crypt: current key id is not in the key ring")
	errRingDuplicate = errors.New("crypt: two key ids hold the same key")
)

type ringProvider struct {
	current uint32
	ids     []uint32
	keys    map[uint32][]byte
}

// NewRingProvider loads one key file per id under the NewFileProvider rules; current is the id for new writes.
func NewRingProvider(files map[uint32]string, current uint32) (KeyProvider, error) {
	if len(files) == 0 {
		return nil, errRingEmpty
	}
	if len(files) > MaxRingKeys {
		return nil, errRingSize
	}
	ids := make([]uint32, 0, len(files))
	for id := range files {
		if id == 0 {
			return nil, errRingZeroID
		}
		ids = append(ids, id)
	}
	if _, ok := files[current]; !ok {
		return nil, errRingCurrent
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	p := &ringProvider{current: current, keys: make(map[uint32][]byte, len(ids))}
	for _, id := range ids {
		key, err := readKeyFile(files[id])
		if err != nil {
			return nil, fmt.Errorf("key id %d: %w", id, err)
		}
		// Rotating to the same key bytes would change nothing.
		for _, other := range p.keys {
			if subtle.ConstantTimeCompare(key, other) == 1 {
				return nil, errRingDuplicate
			}
		}
		p.keys[id] = key
	}
	p.ids = append(p.ids, current)
	for _, id := range ids {
		if id != current {
			p.ids = append(p.ids, id)
		}
	}
	return p, nil
}

func (p *ringProvider) Current() (uint32, []byte, error) {
	return p.current, append([]byte(nil), p.keys[p.current]...), nil
}

func (p *ringProvider) Key(id uint32) ([]byte, error) {
	key, ok := p.keys[id]
	if !ok {
		return nil, errUnknownKeyID
	}
	return append([]byte(nil), key...), nil
}

func (p *ringProvider) IDs() []uint32 {
	return append([]uint32(nil), p.ids...)
}

// CurrentKeyID returns the id new writes are encrypted and indexed under.
func (e *Engine) CurrentKeyID() (uint32, error) {
	id, _, err := e.kp.Current()
	return id, err
}

// KeyIDs returns the ids a lookup must cover, current first.
func (e *Engine) KeyIDs() ([]uint32, error) {
	cur, _, err := e.kp.Current()
	if err != nil {
		return nil, err
	}
	l, ok := e.kp.(KeyLister)
	if !ok {
		return []uint32{cur}, nil
	}
	out := []uint32{cur}
	for _, id := range l.IDs() {
		if id != cur {
			out = append(out, id)
		}
	}
	return out, nil
}

// BlindIndexKey is BlindIndex under key id: rows written before a rotation are indexed under an older key.
func (e *Engine) BlindIndexKey(id uint32, table, column string, normalized []byte) ([]byte, error) {
	table, column = strings.ToLower(table), strings.ToLower(column)
	if table == "" || column == "" {
		return nil, errEmptyName
	}
	master, err := e.kp.Key(id)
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

// StoredKeyID returns the key id in a stored value's header; ok is false for anything that is not a ciphertext.
func StoredKeyID(stored []byte) (id uint32, ok bool) {
	if len(stored) < headerSize+tagSize || stored[0] != formatVersion {
		return 0, false
	}
	return binary.BigEndian.Uint32(stored[1:5]), true
}

// FormatVersion is the first byte of every stored value.
const FormatVersion = formatVersion
