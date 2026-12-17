//go:build !linux

package main

import (
	"errors"
	"os"
)

// lockFile without flock: the lock file must not exist, and is removed at the end.
func lockFile(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errors.New("another rotate run holds " + path + " (remove it after a crash)")
		}
		return nil, err
	}
	return func() {
		_ = f.Close()
		_ = os.Remove(path)
	}, nil
}
