package audit

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO at the log path takes every entry and keeps none; opening one
// for reading at start never returns.
func TestThirdLogPathMustBeARegularFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.jsonl")
	l := openWith(t, p, nil)
	add(t, l, 2)
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip("no FIFO here:", err)
	}
	if err := l.Reopen(); err == nil {
		t.Fatal("reopened onto a FIFO")
	}
	add(t, l, 1) // keeps writing to the previous file
	l.Close()
	if len(lines(t, p+".1")) != 3 {
		t.Fatal("the entry after the refused reopen is not in the previous file")
	}

	q := filepath.Join(dir, "b.jsonl")
	if err := syscall.Mkfifo(q, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		l, err := Open(q)
		if err == nil {
			l.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("opened a FIFO as the log")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("opening a FIFO as the log blocks")
	}

	// The same for the head file.
	r := filepath.Join(dir, "c.jsonl")
	if err := syscall.Mkfifo(headPath(r), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if f, err := os.OpenFile(headPath(r), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
	})
	go func() {
		l, err := Open(r)
		if err == nil {
			l.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("opened a log whose head file is a FIFO")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("opening a FIFO as the head file blocks")
	}
}
