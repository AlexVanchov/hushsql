package subject

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

// maxRevokedFileSize bounds the revocation file; a larger one fails closed.
const maxRevokedFileSize = 16 << 20

// subPrefix marks a line that revokes every token of one subject.
const subPrefix = "sub:"

// revocations is the revocation file's content, shared by all sessions.
// While the file cannot be read every token counts as revoked.
type revocations struct {
	path string

	mu      sync.Mutex
	ok      bool
	logged  bool // the current failure has been logged
	info    os.FileInfo
	checked int64 // unix second of the last stat
	jtis    map[string]struct{}
	subs    map[string]struct{}
}

// listable reports whether s can be written as one revocation-file entry.
func listable(s string) bool {
	return s == strings.TrimSpace(s) && !strings.ContainsAny(s, "\r\n")
}

func openRevocations(path string) (*revocations, error) {
	r := &revocations{path: path}
	if err := r.loadLocked(); err != nil {
		return nil, errors.New("subject: revoked_file: " + err.Error())
	}
	return r, nil
}

func (r *revocations) revoked(c *Claims, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t := now.Unix(); t != r.checked {
		r.checked = t
		r.refresh()
	}
	if !r.ok {
		return true
	}
	// A token verified before revoked_file was required has no jti.
	if c.Jti == "" {
		return true
	}
	if _, hit := r.jtis[c.Jti]; hit {
		return true
	}
	_, hit := r.subs[c.Sub]
	return hit
}

func (r *revocations) load() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.note(r.loadLocked())
}

// refresh reloads when the file changed or the last load failed.
func (r *revocations) refresh() {
	fi, err := os.Stat(r.path)
	if err == nil && r.ok && r.info != nil && os.SameFile(fi, r.info) &&
		fi.ModTime().Equal(r.info.ModTime()) && fi.Size() == r.info.Size() {
		return
	}
	r.note(r.loadLocked())
}

// note logs a state change once; it never logs file content.
func (r *revocations) note(err error) {
	if err != nil {
		if !r.logged {
			slog.Error("revoked_file unreadable, rejecting all subject tokens", "error", err.Error())
			r.logged = true
		}
		return
	}
	if r.logged {
		log.Printf("hushsql: revoked_file readable again")
		r.logged = false
	}
}

func (r *revocations) loadLocked() error {
	r.ok = false
	f, err := os.Open(r.path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRevokedFileSize+1))
	if err != nil {
		return err
	}
	if len(data) > maxRevokedFileSize {
		return errors.New("file too large")
	}
	jtis, subs := map[string]struct{}{}, map[string]struct{}{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, MaxTokenSize)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if s, isSub := strings.CutPrefix(line, subPrefix); isSub {
			if s == "" {
				return errors.New("empty subject entry")
			}
			subs[s] = struct{}{}
			continue
		}
		jtis[line] = struct{}{}
	}
	// An over-long line would otherwise drop the entries after it.
	if err := sc.Err(); err != nil {
		return errors.New("line too long")
	}
	r.jtis, r.subs, r.info, r.ok = jtis, subs, fi, true
	return nil
}
