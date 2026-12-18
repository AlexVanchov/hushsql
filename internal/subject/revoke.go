package subject

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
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

// endPrefix starts the last line of the file, "#end <number of entries>".
// A list that is still being written, or was cut short, does not have it.
const endPrefix = "#end"

// listable reports whether s can follow "sub:" on a line of the file.
func listable(s string) bool {
	return s == strings.TrimSpace(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// listableJti reports whether s can be a line of the file on its own.
func listableJti(s string) bool {
	if s == "" || s[0] == '#' || (len(s) >= len(subPrefix) && strings.EqualFold(s[:len(subPrefix)], subPrefix)) {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

// lineError names a line, never its content.
func lineError(n int, what string) error {
	return errors.New("line " + strconv.Itoa(n) + ": " + what)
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
	entries, ended := 0, false
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSuffix(sc.Text(), "\r")
		switch {
		case line == "":
		case ended:
			return lineError(n, "text after the end line")
		case len(line) >= len(endPrefix) && strings.EqualFold(line[:len(endPrefix)], endPrefix) &&
			(len(line) == len(endPrefix) || line[len(endPrefix)] == ' '):
			count, ok := endCount(line)
			if !ok {
				return lineError(n, "malformed end line")
			}
			if count != entries {
				return lineError(n, "end line does not match the number of entries")
			}
			ended = true
		case line[0] == '#':
		case strings.HasPrefix(line, subPrefix):
			// "sub: 7" would revoke nothing: refuse the list instead.
			s := line[len(subPrefix):]
			if s == "" || !listable(s) {
				return lineError(n, "malformed subject entry")
			}
			subs[s] = struct{}{}
			entries++
		case !listableJti(line):
			return lineError(n, "malformed entry")
		default:
			jtis[line] = struct{}{}
			entries++
		}
	}
	// An over-long line would otherwise drop the entries after it.
	if err := sc.Err(); err != nil {
		return errors.New("line too long")
	}
	if !ended {
		return errors.New("no end line: the list is incomplete")
	}
	r.jtis, r.subs, r.info, r.ok = jtis, subs, fi, true
	return nil
}

// endCount reads "#end <decimal>"; no sign, no padding.
func endCount(line string) (int, bool) {
	d := strings.TrimPrefix(line, endPrefix+" ")
	if d == line || d == "" || len(d) > 9 {
		return 0, false
	}
	for i := 0; i < len(d); i++ {
		if d[i] < '0' || d[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(d)
	return n, err == nil
}
