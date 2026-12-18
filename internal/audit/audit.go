// Package audit implements the tamper-evident JSONL audit log (SPEC §8, D40).
//
// Each line is
//
//	{"seq","ts","role","shape","table","columns","subject","outcome"[,"kid"],"prev_hash","hash"}
//
// canon is the JSON object of the fields before prev_hash, in that order,
// without whitespace, strings escaped by encoding/json and columns always an
// array. seq starts at 1 and grows by one per line. Unkeyed:
// hash = hex(SHA-256(prev_hash || canon)). Keyed (the line has "kid"):
// hash = hex(HMAC-SHA256(chain key, prev_hash || canon)). The prev_hash of
// seq 1 is 64 zeros. Lines written before sequence numbers existed have no
// "seq" and may only start an unkeyed log.
//
// A sidecar file <log>.head holds the last seq and hash (head.go).
package audit

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"time"
)

// Genesis is the prev_hash of the first line.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// KeySize is the length of an audit key in bytes.
const KeySize = 32

const (
	SyncNone     = "none"
	SyncInterval = "interval"
	SyncAlways   = "always"
)

// syncEvery is the fsync period of SyncInterval.
var syncEvery = time.Second

// Entry is the caller-supplied part of a log line.
type Entry struct {
	Role    string
	Shape   string
	Table   string
	Columns []string
	Subject string
	Outcome string
}

// Options configure Open; the zero value is an unkeyed log without fsync.
type Options struct {
	Key  []byte // KeySize bytes: keyed chain
	Sync string // SyncNone (default), SyncInterval or SyncAlways
}

// chainKeys are derived from the audit key; nil means an unkeyed chain.
type chainKeys struct {
	chain []byte
	head  []byte
	kid   string
}

func deriveKeys(key []byte) (*chainKeys, error) {
	if len(key) == 0 {
		return nil, nil
	}
	if len(key) != KeySize {
		return nil, errors.New("audit: key must be 32 bytes")
	}
	derive := func(info string, n int) ([]byte, error) {
		return hkdf.Key(sha256.New, key, nil, info, n)
	}
	chain, err := derive("hushsql/v1/audit/chain", 32)
	if err != nil {
		return nil, err
	}
	head, err := derive("hushsql/v1/audit/head", 32)
	if err != nil {
		return nil, err
	}
	kid, err := derive("hushsql/v1/audit/kid", 8)
	if err != nil {
		return nil, err
	}
	return &chainKeys{chain: chain, head: head, kid: hex.EncodeToString(kid)}, nil
}

// KeyID returns the public identifier of an audit key, as recorded in lines.
func KeyID(key []byte) (string, error) {
	k, err := deriveKeys(key)
	if err != nil || k == nil {
		return "", errors.New("audit: key must be 32 bytes")
	}
	return k.kid, nil
}

type record struct {
	Seq      uint64 // 0: line without a sequence number (old format)
	TS       string
	Entry    Entry
	Kid      string // "": unkeyed
	PrevHash string
}

func quote(s string) []byte {
	b, _ := json.Marshal(s) // cannot fail for a string
	return b
}

// canon renders the hashed part: every field before prev_hash, in fixed order.
func canon(r record) []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	if r.Seq != 0 {
		b.WriteString(`"seq":`)
		b.WriteString(strconv.FormatUint(r.Seq, 10))
		b.WriteByte(',')
	}
	b.WriteString(`"ts":`)
	b.Write(quote(r.TS))
	b.WriteString(`,"role":`)
	b.Write(quote(r.Entry.Role))
	b.WriteString(`,"shape":`)
	b.Write(quote(r.Entry.Shape))
	b.WriteString(`,"table":`)
	b.Write(quote(r.Entry.Table))
	b.WriteString(`,"columns":[`)
	for i, c := range r.Entry.Columns {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(quote(c))
	}
	b.WriteString(`],"subject":`)
	b.Write(quote(r.Entry.Subject))
	b.WriteString(`,"outcome":`)
	b.Write(quote(r.Entry.Outcome))
	if r.Kid != "" {
		b.WriteString(`,"kid":`)
		b.Write(quote(r.Kid))
	}
	b.WriteByte('}')
	return b.Bytes()
}

// hashOf is the chain value of one line; key is nil for an unkeyed line.
func hashOf(key []byte, prev string, c []byte) string {
	h := sha256.New()
	if key != nil {
		h = hmac.New(sha256.New, key)
	}
	h.Write([]byte(prev))
	h.Write(c)
	return hex.EncodeToString(h.Sum(nil))
}

// render returns the full line (with trailing newline) and its hash.
func render(r record, key []byte) ([]byte, string) {
	c := canon(r)
	hash := hashOf(key, r.PrevHash, c)
	line := make([]byte, 0, len(c)+len(r.PrevHash)+len(hash)+40)
	line = append(line, c[:len(c)-1]...)
	line = append(line, `,"prev_hash":`...)
	line = append(line, quote(r.PrevHash)...)
	line = append(line, `,"hash":`...)
	line = append(line, quote(hash)...)
	line = append(line, '}', '\n')
	return line, hash
}

// file is the part of *os.File the log uses; tests swap in failing ones.
type file interface {
	io.Writer
	io.WriterAt
	Truncate(size int64) error
	Sync() error
	Close() error
}

// Log is an append-only audit log, safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	path string
	f    file // nil: closed
	hf   file
	keys *chainKeys
	sync string

	seq  uint64
	last string
	size int64

	// broken: a failed append may have left bytes behind; undone before the next one.
	broken  bool
	failed  bool // the last append returned an error
	dirty   bool
	syncErr error
	stop    chan struct{}
}

var errUnwritable = errors.New("audit: log is not writable")

// Open creates the file (0600) or continues the chain of an existing one.
// It refuses a file whose chain does not verify.
func Open(path string) (*Log, error) {
	return OpenOptions(path, Options{})
}

// OpenOptions is Open with a key and a sync policy. A keyed log must be
// keyed from its first line, and its head file must be present and match.
func OpenOptions(path string, opt Options) (*Log, error) {
	keys, err := deriveKeys(opt.Key)
	if err != nil {
		return nil, err
	}
	switch opt.Sync {
	case "":
		opt.Sync = SyncNone
	case SyncNone, SyncInterval, SyncAlways:
	default:
		return nil, fmt.Errorf("audit: unknown sync mode %q", opt.Sync)
	}
	refuse := func(err error) (*Log, error) {
		return nil, fmt.Errorf("audit: refusing to open %s: %w", path, err)
	}
	hd, err := readHead(headPath(path), keys)
	if err != nil {
		return refuse(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := regular(f); err != nil {
		f.Close()
		return refuse(err)
	}
	st := newState(keys)
	if hd != nil {
		st.watch(hd.Seq)
	}
	data, err := io.ReadAll(f)
	if err == nil {
		err = st.verify(data)
	}
	if err == nil {
		switch {
		case hd == nil && keys != nil && st.n > 0:
			err = errors.New("head file is missing (a keyed log needs it to detect a deleted tail)")
		case hd != nil && st.n > 0:
			err = st.match(Anchor{hd.Seq, hd.Hash}, "the head file")
		case hd != nil:
			// An empty log with a head is a rotated log: the chain goes on.
			st.seq, st.last = hd.Seq, hd.Hash
		}
	}
	if err != nil {
		f.Close()
		return refuse(err)
	}
	hf, err := os.OpenFile(headPath(path), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		f.Close()
		return nil, err
	}
	l := &Log{path: path, f: f, hf: hf, keys: keys, sync: opt.Sync, seq: st.seq, last: st.last, size: int64(len(data))}
	if err := l.writeHead(l.seq, l.last); err != nil {
		l.closeFiles()
		return nil, err
	}
	if l.sync == SyncInterval {
		l.stop = make(chan struct{})
		go l.syncLoop(l.stop)
	}
	return l, nil
}

// A FIFO or device would take the entries and keep none.
func regular(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	return nil
}

// Append writes one line with a single write call, then the head file. On
// error nothing is recorded: the line is cut off again.
func (l *Log) Append(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.append(e)
	l.failed = err != nil
	return err
}

// LastAppendFailed stays true until an append succeeds: /readyz reads it.
func (l *Log) LastAppendFailed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.failed
}

func (l *Log) append(e Entry) error {
	if l.f == nil {
		return errors.New("audit: log is closed")
	}
	if err := l.syncErr; err != nil {
		l.syncErr = nil
		return fmt.Errorf("audit: sync: %w", err)
	}
	if l.broken {
		if l.restore(); l.broken {
			return errUnwritable
		}
	}
	if e.Columns == nil {
		e.Columns = []string{}
	}
	r := record{Seq: l.seq + 1, TS: time.Now().UTC().Format(time.RFC3339Nano), Entry: e, PrevHash: l.last}
	var key []byte
	if l.keys != nil {
		r.Kid, key = l.keys.kid, l.keys.chain
	}
	line, hash := render(r, key)
	n, err := l.f.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err == nil && l.sync == SyncAlways {
		err = l.f.Sync()
	}
	if err == nil {
		err = l.writeHead(r.Seq, hash)
	}
	if err == nil && l.sync == SyncAlways {
		err = l.hf.Sync()
	}
	if err != nil {
		l.restore()
		return fmt.Errorf("audit: write: %w", err)
	}
	l.seq, l.last, l.size = r.Seq, hash, l.size+int64(len(line))
	l.dirty = true
	return nil
}

// restore cuts the log back to its last recorded line and rewrites the head.
func (l *Log) restore() {
	l.broken = true
	if err := l.f.Truncate(l.size); err != nil {
		return
	}
	if err := l.writeHead(l.seq, l.last); err != nil {
		return
	}
	l.broken = false
}

// Reopen opens the log path again after an external rotation (SIGHUP). A
// new empty file continues the chain: its first line links to the last line
// of the previous file. Any other file at the path is refused and the
// current one stays in use.
func (l *Log) Reopen() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("audit: log is closed")
	}
	old, ok := l.f.(*os.File)
	if !ok {
		return errors.New("audit: log cannot be reopened")
	}
	oldInfo, err := old.Stat()
	if err != nil {
		return err
	}
	nf, err := os.OpenFile(l.path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	fi, err := nf.Stat()
	if err != nil {
		nf.Close()
		return err
	}
	if os.SameFile(oldInfo, fi) {
		return nf.Close()
	}
	if !fi.Mode().IsRegular() {
		nf.Close()
		return errors.New("audit: reopen: the log path is not a regular file; still writing to the previous file")
	}
	if fi.Size() != 0 {
		nf.Close()
		return errors.New("audit: reopen: the file at the log path is not empty; still writing to the previous file")
	}
	if l.broken {
		if l.restore(); l.broken {
			nf.Close()
			return errUnwritable
		}
	}
	_ = old.Sync()
	_ = old.Close()
	l.f, l.size = nf, 0
	return nil
}

func (l *Log) syncLoop(stop chan struct{}) {
	t := time.NewTicker(syncEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			l.mu.Lock()
			if l.f != nil && l.dirty {
				l.dirty = false
				if err := l.syncFiles(); err != nil {
					// Reported by the next Append, so the failure is not silent.
					l.syncErr = err
				}
			}
			l.mu.Unlock()
		}
	}
}

func (l *Log) syncFiles() error {
	if err := l.f.Sync(); err != nil {
		return err
	}
	return l.hf.Sync()
}

func (l *Log) closeFiles() error {
	err := l.f.Close()
	if herr := l.hf.Close(); err == nil {
		err = herr
	}
	l.f, l.hf = nil, nil
	return err
}

// Close closes the log and its head file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	if l.stop != nil {
		close(l.stop)
		l.stop = nil
	}
	var err error
	if l.sync != SyncNone {
		err = l.syncFiles()
	}
	if cerr := l.closeFiles(); err == nil {
		err = cerr
	}
	return err
}
