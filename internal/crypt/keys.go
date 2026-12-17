// Package crypt encrypts sensitive column values and computes blind indexes
// (SPEC §7, DECISIONS D13–D19).
package crypt

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

// masterKeySize is the length of a master key in bytes (D13).
const masterKeySize = 32

// fileKeyID is the key id of the single key a file provider holds (D13).
const fileKeyID uint32 = 1

// maxKeyFileSize bounds how much of a key file is read.
const maxKeyFileSize = 4096

// KeyProvider supplies master keys by id.
type KeyProvider interface {
	Current() (id uint32, key []byte, err error) // master key used for new writes
	Key(id uint32) ([]byte, error)               // master key by id, error if unknown
}

var (
	errKeyFileMode   = errors.New("crypt: key file must not be readable or writable by group or other")
	errKeyFileFormat = errors.New("crypt: key file must hold the hex encoding of 32 bytes")
	errKeyFileType   = errors.New("crypt: key file is not a regular file")
	errUnknownKeyID  = errors.New("crypt: unknown key id")
)

type fileProvider struct {
	key []byte
}

// NewFileProvider loads a master key file: the hex encoding of 32 bytes,
// surrounding whitespace allowed, with no permission bits for group or other.
// The key gets id 1.
func NewFileProvider(path string) (KeyProvider, error) {
	key, err := readKeyFile(path)
	if err != nil {
		return nil, err
	}
	return &fileProvider{key: key}, nil
}

// readKeyFile is shared with the ring, so every key file meets the same rules.
func readKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Stat the opened file, not the path, so the checked file is the read one.
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errKeyFileType
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, errKeyFileMode
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxKeyFileSize {
		return nil, errKeyFileFormat
	}
	text := bytes.TrimSpace(raw)
	if len(text) != hex.EncodedLen(masterKeySize) {
		return nil, errKeyFileFormat
	}
	key := make([]byte, masterKeySize)
	// hex errors quote the offending character, so they are replaced.
	if _, err := hex.Decode(key, text); err != nil {
		return nil, errKeyFileFormat
	}
	return key, nil
}

func (p *fileProvider) Current() (uint32, []byte, error) {
	return fileKeyID, bytes.Clone(p.key), nil
}

func (p *fileProvider) IDs() []uint32 { return []uint32{fileKeyID} }

func (p *fileProvider) Key(id uint32) ([]byte, error) {
	if id != fileKeyID {
		return nil, errUnknownKeyID
	}
	return bytes.Clone(p.key), nil
}

// GenerateKeyFile writes a new random master key, hex-encoded, to path with
// mode 0600. It fails if the file exists.
func GenerateKeyFile(path string) error {
	key := make([]byte, masterKeySize)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	text := make([]byte, hex.EncodedLen(masterKeySize)+1)
	hex.Encode(text, key)
	text[len(text)-1] = '\n'

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(text); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}
