package audit

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

var (
	// ErrKeyNeeded: the log is keyed and no key was given.
	ErrKeyNeeded = errors.New("log is keyed: pass the audit key")
	// ErrWrongKey: the log was written with another key.
	ErrWrongKey = errors.New("wrong audit key")
	// ErrNotKeyed: a key was given and a line or the head carries no MAC.
	ErrNotKeyed = errors.New("not keyed")
	// ErrTailMissing: the log ends before the entry a head or anchor names.
	ErrTailMissing = errors.New("tail is missing")
	// ErrRewritten: the log holds another entry than a head or anchor names.
	ErrRewritten = errors.New("log was rewritten")
	// ErrPartial: the first file starts after seq 1 and Partial was not set.
	ErrPartial = errors.New("log does not start at seq 1")
	// ErrNoHead: a keyed log has neither a head file nor an expected anchor.
	ErrNoHead = errors.New("head file is missing")
)

func keyNeeded(kid string) error {
	return fmt.Errorf("%w (log key id %s)", ErrKeyNeeded, kid)
}

func wrongKey(logKid, keyKid string) error {
	return fmt.Errorf("%w (log key id %s, given key id %s)", ErrWrongKey, logKid, keyKid)
}

// Anchor names one entry by sequence number and chain value.
type Anchor struct {
	Seq  uint64
	Hash string
}

// state carries a chain across the lines of one or more files.
type state struct {
	keys *chainKeys

	n         int    // lines verified
	first     uint64 // seq of the first line
	startPrev string // prev_hash of the first line
	seq       uint64 // seq of the last line
	last      string // hash of the last line
	sequenced bool   // a line with "seq" was seen

	watched map[uint64]string // chain values kept for anchors
}

func newState(keys *chainKeys) *state {
	return &state{keys: keys, last: Genesis, watched: map[uint64]string{}}
}

// watch keeps the chain value of entry seq for a later match.
func (s *state) watch(seq uint64) { s.watched[seq] = "" }

// verify checks the lines of one file and advances the chain.
func (s *state) verify(data []byte) error {
	n := 0
	for len(data) > 0 {
		n++
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			return fmt.Errorf("line %d: missing newline (truncated or partial write)", n)
		}
		line := data[:i]
		data = data[i+1:]
		if len(bytes.TrimSpace(line)) == 0 {
			return fmt.Errorf("line %d: blank line", n)
		}
		if err := s.verifyLine(line); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
	return nil
}

var baseFields = []string{"ts", "role", "shape", "table", "columns", "subject", "outcome", "prev_hash", "hash"}

func (s *state) verifyLine(line []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil {
		return fmt.Errorf("malformed: %v", err)
	}
	for _, k := range baseFields {
		if _, ok := raw[k]; !ok {
			return fmt.Errorf("missing field %q", k)
		}
	}
	want := len(baseFields)
	_, hasSeq := raw["seq"]
	_, hasKid := raw["kid"]
	if hasSeq {
		want++
	}
	if hasKid {
		want++
	}
	if len(raw) != want || (hasKid && !hasSeq) {
		return errors.New("unknown field")
	}
	var rec struct {
		Seq      uint64   `json:"seq"`
		TS       string   `json:"ts"`
		Role     string   `json:"role"`
		Shape    string   `json:"shape"`
		Table    string   `json:"table"`
		Columns  []string `json:"columns"`
		Subject  string   `json:"subject"`
		Outcome  string   `json:"outcome"`
		Kid      string   `json:"kid"`
		PrevHash string   `json:"prev_hash"`
		Hash     string   `json:"hash"`
	}
	if err := json.Unmarshal(line, &rec); err != nil {
		return fmt.Errorf("malformed: %v", err)
	}
	if rec.Columns == nil {
		return errors.New("columns must be an array")
	}

	// The mode is checked first, so a missing or wrong key is named as such.
	var key []byte
	switch {
	case hasKid && s.keys == nil:
		return keyNeeded(rec.Kid)
	case hasKid && rec.Kid != s.keys.kid:
		return wrongKey(rec.Kid, s.keys.kid)
	case !hasKid && s.keys != nil:
		return fmt.Errorf("line is %w (log rewritten, or an unkeyed log)", ErrNotKeyed)
	case hasKid:
		key = s.keys.chain
	}

	seq := s.seq + 1
	switch {
	case !hasSeq && s.sequenced:
		return errors.New("line without seq after a sequenced line")
	case !hasSeq && s.n == 0 && rec.PrevHash != Genesis:
		return errors.New("prev_hash does not match the previous line (chain broken)")
	case hasSeq && rec.Seq == 0:
		return errors.New("seq must be at least 1")
	case hasSeq && s.n == 0:
		// A file may start mid-chain after a rotation; seq 1 must be the genesis.
		seq = rec.Seq
		if !isHash(rec.PrevHash) || (seq == 1 && rec.PrevHash != Genesis) {
			return errors.New("prev_hash does not match the previous line (chain broken)")
		}
	case hasSeq && rec.Seq != seq:
		return fmt.Errorf("seq %d where %d was expected (line deleted, duplicated or moved)", rec.Seq, seq)
	}
	if s.n > 0 && rec.PrevHash != s.last {
		return errors.New("prev_hash does not match the previous line (chain broken)")
	}

	r := record{TS: rec.TS, Entry: Entry{rec.Role, rec.Shape, rec.Table, rec.Columns, rec.Subject, rec.Outcome}, Kid: rec.Kid, PrevHash: rec.PrevHash}
	if hasSeq {
		r.Seq = seq
	}
	canonical, hash := render(r, key)
	if !hmac.Equal([]byte(rec.Hash), []byte(hash)) {
		return errors.New("hash mismatch (line was modified)")
	}
	// Byte-exact canonical form: rejects duplicate keys, reordering, extra whitespace.
	if !bytes.Equal(append(append([]byte{}, line...), '\n'), canonical) {
		return errors.New("line is not in canonical form")
	}

	if s.n == 0 {
		s.first, s.startPrev = seq, rec.PrevHash
	}
	s.n++
	s.seq, s.last = seq, hash
	s.sequenced = s.sequenced || hasSeq
	if _, ok := s.watched[seq]; ok {
		s.watched[seq] = hash
	}
	return nil
}

// match checks that the verified lines contain entry a; what names its
// source in the error.
func (s *state) match(a Anchor, what string) error {
	var got string
	switch {
	case a.Seq > s.seq || s.n == 0 && a.Seq > 0:
		return fmt.Errorf("%w: the log ends at seq %d but %s names seq %d", ErrTailMissing, s.seq, what, a.Seq)
	case s.n == 0:
		got = Genesis
	case a.Seq+1 < s.first:
		return fmt.Errorf("%s names seq %d, before the first entry here (seq %d): verify the earlier files too", what, a.Seq, s.first)
	case a.Seq+1 == s.first:
		got = s.startPrev
	default:
		got = s.watched[a.Seq]
	}
	if !hmac.Equal([]byte(got), []byte(a.Hash)) {
		return fmt.Errorf("%w: entry seq %d does not have the chain value %s names", ErrRewritten, a.Seq, what)
	}
	return nil
}

// VerifyOptions configure VerifyFiles.
type VerifyOptions struct {
	Key    []byte  // required for a keyed log
	Expect *Anchor // externally stored anchor the log must contain
	// Partial accepts a first file that starts mid-chain (a rotated file
	// checked without its predecessors).
	Partial bool

	// headOnly: an empty log is described by its head file (Head).
	headOnly bool
}

// Report describes a verified log.
type Report struct {
	Entries   int
	FirstSeq  uint64
	LastSeq   uint64
	StartPrev string // prev_hash of the first entry (genesis when FirstSeq is 1)
	LastHash  string
	KeyID     string // "": unkeyed
	Notes     []string
}

// VerifyFiles checks one log, or consecutive rotated files of one chain in
// order, then the head file of the last path and the expected anchor.
func VerifyFiles(paths []string, opt VerifyOptions) (*Report, error) {
	if len(paths) == 0 {
		return nil, errors.New("audit: no log file")
	}
	keys, err := deriveKeys(opt.Key)
	if err != nil {
		return nil, err
	}
	// The head is read before the log: on a live log it can then only be behind.
	hd, herr := readHead(headPath(paths[len(paths)-1]), keys)
	st := newState(keys)
	if hd != nil {
		st.watch(hd.Seq)
	}
	if opt.Expect != nil {
		st.watch(opt.Expect.Seq)
	}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if err := st.verify(data); err != nil {
			if len(paths) > 1 {
				err = fmt.Errorf("%s: %w", p, err)
			}
			return nil, err
		}
	}
	if herr != nil {
		return nil, herr
	}
	rep := &Report{Entries: st.n, FirstSeq: st.first, LastSeq: st.seq, StartPrev: st.startPrev, LastHash: st.last}
	if keys != nil {
		rep.KeyID = keys.kid
	}
	if st.first > 1 && !opt.Partial && !opt.headOnly {
		return nil, fmt.Errorf("%w but at seq %d: earlier entries were deleted, or are in a rotated file (verify it first in the same run, or accept a partial chain)", ErrPartial, st.first)
	}
	if st.first > 1 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("starts at seq %d: entries before it are in an earlier file, linked by prev_hash %s", st.first, st.startPrev))
	}
	switch {
	case hd == nil && keys != nil && opt.Expect == nil:
		return nil, fmt.Errorf("%w: a deleted tail cannot be detected (restore it or pass an expected anchor)", ErrNoHead)
	case hd == nil:
		rep.Notes = append(rep.Notes, "no head file: a deleted tail is not detected")
	case st.n == 0 && opt.headOnly:
		rep.LastSeq, rep.LastHash = hd.Seq, hd.Hash
	case st.n == 0 && opt.Partial && hd.Seq > 0:
		// Just rotated: nothing here yet, the chain is where the head says.
		rep.LastSeq, rep.LastHash = hd.Seq, hd.Hash
		rep.Notes = append(rep.Notes, fmt.Sprintf("no entries yet: the chain is at seq %d (head file), its entries are in earlier files", hd.Seq))
	default:
		if err := st.match(Anchor{hd.Seq, hd.Hash}, "the head file"); err != nil {
			return nil, err
		}
		if hd.Seq < st.seq {
			rep.Notes = append(rep.Notes, fmt.Sprintf("head file is %d entries behind (log in use, or stopped between two writes)", st.seq-hd.Seq))
		}
	}
	if opt.Expect != nil {
		if !isHash(opt.Expect.Hash) {
			return nil, errors.New("audit: expected hash must be 64 hex characters")
		}
		if opt.headOnly && st.n == 0 {
			return nil, errors.New("audit: no entries to compare with the expected anchor")
		}
		if err := st.match(*opt.Expect, "the expected anchor"); err != nil {
			return nil, err
		}
	}
	return rep, nil
}

// Verify checks the whole chain of an unkeyed file and returns the number of lines.
func Verify(path string) (int, error) {
	rep, err := VerifyFiles([]string{path}, VerifyOptions{})
	if err != nil {
		return 0, err
	}
	return rep.Entries, nil
}

// Head verifies the log and returns its last entry, for external anchoring.
// A log rotated empty is described by its head file.
func Head(path string, key []byte) (Anchor, error) {
	rep, err := VerifyFiles([]string{path}, VerifyOptions{Key: key, headOnly: true})
	if err != nil {
		return Anchor{}, err
	}
	return Anchor{Seq: rep.LastSeq, Hash: rep.LastHash}, nil
}
