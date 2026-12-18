// Package fsafe reads files whose permission bits are part of the
// server's security: keys, certificates and the policy.
package fsafe

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// MaxSize bounds every file read here.
const MaxSize = 4 << 20

// Open opens a regular file and checks the permission bits of the opened
// file, not of the path: what was checked is what gets read. deny holds
// the bits that must be clear.
func Open(path string, deny os.FileMode) (*os.File, os.FileInfo, error) {
	// Non-blocking: a FIFO at the path must not hang the start.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err == nil && fi.Mode().Perm()&deny != 0 {
		err = modeError(path, deny)
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

func modeError(path string, deny os.FileMode) error {
	if deny&0o044 == 0 {
		return fmt.Errorf("%s must not be writable by group or others (chmod go-w)", path)
	}
	return fmt.Errorf("%s must not be accessible by group or others (chmod 600)", path)
}

// ReadPrivate returns the content of a file without group or other
// permission bits: a readable secret leaks, a writable public key or
// certificate can be replaced.
func ReadPrivate(path string) ([]byte, error) {
	f, _, err := Open(path, 0o077)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadAll(f)
}

// ReadAll reads an opened file up to MaxSize.
func ReadAll(f *os.File) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, errors.New(f.Name() + " is too large")
	}
	return data, nil
}
