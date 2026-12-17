package main

import (
	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
)

// newKeyProvider loads the master key file or the key ring of the policy.
func newKeyProvider(k policy.Keys) (crypt.KeyProvider, error) {
	if k.Ring == nil {
		return crypt.NewFileProvider(k.Path)
	}
	return crypt.NewRingProvider(k.Files(), k.CurrentID())
}

// masterKeys returns every master key of the policy.
func masterKeys(k policy.Keys) ([][]byte, error) {
	kp, err := newKeyProvider(k)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, id := range k.IDs() {
		key, err := kp.Key(id)
		if err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, nil
}
