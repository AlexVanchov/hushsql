package crypt

import (
	"errors"
	"testing"
)

func TestRemoteProviderStub(t *testing.T) {
	if _, err := NewRemoteProvider(""); err == nil {
		t.Fatal("empty endpoint accepted")
	}
	p, err := NewRemoteProvider("https://kms.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Current(); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Current: %v", err)
	}
	if _, err := p.Key(1); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Key: %v", err)
	}
	if _, err := NewEngine(p).Encrypt("t", "c", "1", []byte("x")); err == nil {
		t.Fatal("encrypt with the stub succeeded")
	}
}
