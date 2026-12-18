package fsafe

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadPrivate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	if err := os.WriteFile(p, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadPrivate(p); err != nil || string(b) != "content" {
		t.Fatalf("private file: %q %v", b, err)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o602, 0o660, 0o644, 0o610} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPrivate(p); err == nil || strings.Contains(err.Error(), "content") {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	if _, err := ReadPrivate(dir); err == nil {
		t.Error("a directory was read")
	}
	if _, err := ReadPrivate(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file was read")
	}
	// The link's target is what gets checked and read.
	os.Chmod(p, 0o644)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivate(link); err == nil {
		t.Error("a link to a readable file was accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadPrivate(fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was read")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("opening a FIFO blocks")
	}
}

func TestOpenDenyWrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p")
	os.WriteFile(p, []byte("x"), 0o600)
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o644: true, 0o640: true, 0o664: false, 0o646: false, 0o622: false} {
		os.Chmod(p, mode)
		f, _, err := Open(p, 0o022)
		if (err == nil) != ok {
			t.Errorf("mode %o: %v", mode, err)
		}
		if f != nil {
			f.Close()
		}
	}
}

func TestThirdTrustedOwner(t *testing.T) {
	for _, c := range []struct {
		owner, euid uint32
		want        bool
	}{{1000, 1000, true}, {0, 1000, true}, {0, 0, true}, {1000, 0, false}, {1001, 1000, false}, {65532, 65532, true}} {
		if got := trustedOwner(c.owner, c.euid); got != c.want {
			t.Errorf("owner %d, server %d: %v", c.owner, c.euid, got)
		}
	}
	// A file of this user passes; one of another user needs root to create.
	p := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivate(p); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivate(link); err != nil {
		t.Errorf("through a symbolic link: %v", err)
	}
}
