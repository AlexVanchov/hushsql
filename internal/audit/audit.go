// Package audit implements the tamper-evident JSONL audit log (SPEC §8, D40).
//
// Each line is {"ts","role","shape","table","columns","subject","outcome","prev_hash","hash"}.
// hash = hex(SHA-256(prev_hash || canon)), where canon is the JSON object of the first seven
// fields in that order, without whitespace, strings escaped by encoding/json and columns
// always an array. The first line's prev_hash is 64 zeros. The chain is unkeyed (known gap).
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Genesis is the prev_hash of the first line.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is the caller-supplied part of a log line.
type Entry struct {
	Role    string
	Shape   string
	Table   string
	Columns []string
	Subject string
	Outcome string
}

type record struct {
	TS       string
	Entry    Entry
	PrevHash string
}

func quote(s string) []byte {
	b, _ := json.Marshal(s) // cannot fail for a string
	return b
}

// canon renders the hashed part: the seven non-hash fields in fixed order.
func canon(r record) []byte {
	var b bytes.Buffer
	b.WriteString(`{"ts":`)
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
	b.WriteByte('}')
	return b.Bytes()
}

func hashOf(prev string, c []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(c)
	return hex.EncodeToString(h.Sum(nil))
}

// render returns the full line (with trailing newline) and its hash.
func render(r record) ([]byte, string) {
	c := canon(r)
	hash := hashOf(r.PrevHash, c)
	line := make([]byte, 0, len(c)+len(r.PrevHash)+len(hash)+40)
	line = append(line, c[:len(c)-1]...)
	line = append(line, `,"prev_hash":`...)
	line = append(line, quote(r.PrevHash)...)
	line = append(line, `,"hash":`...)
	line = append(line, quote(hash)...)
	line = append(line, '}', '\n')
	return line, hash
}

// Log is an append-only audit log, safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	last string
}

// Open creates the file (0600) or continues the chain of an existing one.
// It refuses a file whose chain does not verify.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	_, last, err := verifyReader(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("audit: refusing to open %s: %w", path, err)
	}
	return &Log{f: f, last: last}, nil
}

// Append writes one line with a single write call.
func (l *Log) Append(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("audit: log is closed")
	}
	if e.Columns == nil {
		e.Columns = []string{}
	}
	r := record{TS: time.Now().UTC().Format(time.RFC3339Nano), Entry: e, PrevHash: l.last}
	line, hash := render(r)
	n, err := l.f.Write(line)
	if err != nil || n != len(line) {
		if err == nil {
			err = io.ErrShortWrite
		}
		return fmt.Errorf("audit: write: %w", err)
	}
	l.last = hash
	return nil
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Verify checks the whole chain of the file and returns the number of lines.
func Verify(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n, _, err := verifyReader(f)
	return n, err
}

var fields = []string{"ts", "role", "shape", "table", "columns", "subject", "outcome", "prev_hash", "hash"}

func verifyReader(r io.Reader) (int, string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, "", err
	}
	last := Genesis
	n := 0
	for len(data) > 0 {
		n++
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			return n, "", fmt.Errorf("line %d: missing newline (truncated or partial write)", n)
		}
		line := data[:i]
		data = data[i+1:]
		if len(bytes.TrimSpace(line)) == 0 {
			return n, "", fmt.Errorf("line %d: blank line", n)
		}
		h, err := verifyLine(line, last)
		if err != nil {
			return n, "", fmt.Errorf("line %d: %w", n, err)
		}
		last = h
	}
	return n, last, nil
}

func verifyLine(line []byte, prev string) (string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil {
		return "", fmt.Errorf("malformed: %v", err)
	}
	for _, k := range fields {
		if _, ok := raw[k]; !ok {
			return "", fmt.Errorf("missing field %q", k)
		}
	}
	if len(raw) != len(fields) {
		return "", errors.New("unknown field")
	}
	var rec struct {
		TS       string   `json:"ts"`
		Role     string   `json:"role"`
		Shape    string   `json:"shape"`
		Table    string   `json:"table"`
		Columns  []string `json:"columns"`
		Subject  string   `json:"subject"`
		Outcome  string   `json:"outcome"`
		PrevHash string   `json:"prev_hash"`
		Hash     string   `json:"hash"`
	}
	if err := json.Unmarshal(line, &rec); err != nil {
		return "", fmt.Errorf("malformed: %v", err)
	}
	if rec.Columns == nil {
		return "", errors.New("columns must be an array")
	}
	if rec.PrevHash != prev {
		return "", errors.New("prev_hash does not match the previous line (chain broken)")
	}
	want, hash := render(record{
		TS:       rec.TS,
		Entry:    Entry{rec.Role, rec.Shape, rec.Table, rec.Columns, rec.Subject, rec.Outcome},
		PrevHash: prev,
	})
	if rec.Hash != hash {
		return "", errors.New("hash mismatch (line was modified)")
	}
	// Byte-exact canonical form: rejects duplicate keys, reordering, extra whitespace.
	if !bytes.Equal(append(append([]byte{}, line...), '\n'), want) {
		return "", errors.New("line is not in canonical form")
	}
	return hash, nil
}
