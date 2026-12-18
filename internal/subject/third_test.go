package subject

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// An entry the eye reads as "sub:7" and no token matches.
func TestThirdRevocationListIsPrintableASCII(t *testing.T) {
	_, _, key := keyFile(t)
	for name, content := range map[string]string{
		"byte order mark before sub": "\xef\xbb\xbfsub:7\n#end 1\n",
		"byte order mark before jti": "\xef\xbb\xbfj1\n#end 1\n",
		"byte order mark, comment":   "\xef\xbb\xbf# list\nj1\n#end 1\n",
		"zero-width space after sub": "sub:7\xe2\x80\x8b\n#end 1\n",
		"zero-width space after jti": "j1\xe2\x80\x8b\n#end 1\n",
		"zero-width space inside":    "su\xe2\x80\x8bb:7\n#end 1\n",
		"accented jti":               "j\xc3\xa91\n#end 1\n",
		"accented subject":           "sub:jos\xc3\xa9\n#end 1\n",
		"no-break space in subject":  "sub:7\xc2\xa0\n#end 1\n",
		"accented comment":           "# r\xc3\xa9voqu\xc3\xa9\n#end 0\n",
		"padded count":               "j1\nj2\n#end 02\n",
		"padded zero":                "#end 00\n",
		"form feed":                  "j1\f\n#end 1\n",
	} {
		if _, err := New(Config{PublicKey: key, Options: Options{RevokedFile: revFile(t, content)}}); err == nil {
			t.Errorf("%s: list accepted", name)
		} else if strings.Contains(err.Error(), "j1") || strings.Contains(err.Error(), "sub:") {
			t.Errorf("%s: the error quotes the file: %v", name, err)
		}
	}
	for name, content := range map[string]string{
		"plain":           "# list of 2024-05-01\nj1\nsub:7\nsub:john smith\n#end 3\n",
		"carriage return": "j1\r\n#end 1\r\n",
		"ten entries":     "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n#end 10\n",
	} {
		if _, err := New(Config{PublicKey: key, Options: Options{RevokedFile: revFile(t, content)}}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A token the list cannot name is not accepted while a list is in use.
func TestThirdTokenIdsMustBeListable(t *testing.T) {
	priv, v := withOptions(t, Options{RevokedFile: revFile(t, "#end 0\n")})
	for name, c := range map[string][2]string{
		"accented jti": {"1", "j\xc3\xa91"}, "zero-width space in jti": {"1", "j1\xe2\x80\x8b"}, "byte order mark in jti": {"1", "\xef\xbb\xbfj1"},
		"accented subject": {"jos\xc3\xa9", "j1"}, "zero-width space in subject": {"7\xe2\x80\x8b", "j1"},
	} {
		if cl, err := v.Verify(tok(priv, c[0], c[1]), now); err == nil && cl != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := v.Verify(tok(priv, "7", "j1"), now); err != nil {
		t.Errorf("plain token: %v", err)
	}
}

// Whoever can write the list can empty it; a FIFO in its place must not
// hold the lock every token check takes.
func TestThirdRevocationFileModeAndKind(t *testing.T) {
	_, _, key := keyFile(t)
	open := func(path string) error {
		done := make(chan error, 1)
		go func() {
			_, err := New(Config{PublicKey: key, Options: Options{RevokedFile: path}})
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(3 * time.Second):
			t.Fatalf("opening %s blocks", filepath.Base(path))
			return nil
		}
	}
	path := revFile(t, "#end 0\n")
	for _, mode := range []os.FileMode{0o666, 0o664, 0o646, 0o622, 0o602} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := open(path); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o640, 0o644, 0o400, 0o444} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := open(path); err != nil {
			t.Errorf("mode %o: %v", mode, err)
		}
	}

	fifo := filepath.Join(t.TempDir(), "revoked.txt")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no FIFO here:", err)
	}
	// Opened for writing at the end, so a reader that did block is released.
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
	})
	if err := open(fifo); err == nil {
		t.Error("a FIFO was accepted as the list")
	}

	// The list replaced by a FIFO, or made writable, while the server runs.
	priv, v := withOptions(t, Options{RevokedFile: path})
	if c, err := v.Verify(tok(priv, "7", "j1"), now); err != nil || c == nil {
		t.Fatalf("control: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	v.rev.load()
	if _, err := v.Verify(tok(priv, "7", "j1"), now); err == nil {
		t.Error("a token was accepted while the list is writable by others")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
	})
	done := make(chan struct{})
	go func() { v.rev.load(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("reloading blocks on a FIFO")
	}
	if _, err := v.Verify(tok(priv, "7", "j1"), now); err == nil {
		t.Error("a token was accepted while the list is a FIFO")
	}
}

// A list opened up after it was read is refused at the next check.
func TestThirdRevocationFileModeChangeIsNoticed(t *testing.T) {
	path := revFile(t, "#end 0\n")
	priv, v := withOptions(t, Options{RevokedFile: path})
	if _, err := v.Verify(tok(priv, "7", "j1"), now); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(tok(priv, "7", "j1"), now.Add(time.Second)); err == nil {
		t.Fatal("token accepted with a list everyone can write")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(tok(priv, "7", "j1"), now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
}
