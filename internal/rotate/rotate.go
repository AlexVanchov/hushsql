// Package rotate re-encrypts and re-indexes stored values under the current master key (DECISIONS D88–D99).
package rotate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/AlexVanchov/hushsql/internal/crypt"
)

const (
	DefaultBatch = 500
	// maxRetries bounds the re-reads of a subject that keeps changing.
	maxRetries = 5
	// maxListed bounds the report; every failure is still counted.
	maxListed = 100
)

// Failure reasons carry no stored or decrypted bytes.
const (
	ReasonUndecryptable = "undecryptable"
	ReasonUnknownKey    = "unknown-key-id"
	ReasonMalformed     = "malformed"
	ReasonNormalize     = "not-normalizable"
	ReasonDuplicate     = "duplicate-in-unique-index"
	ReasonConflict      = "concurrent-writes"
)

// ErrDuplicate: the new blind index collides in a unique index (D94).
var ErrDuplicate = errors.New("rotate: duplicate blind index")

// Column is one sensitive column of a target.
type Column struct {
	Name      string // backend column name; its index column is Name + "__bidx"
	Policy    string // policy column name, the name ciphertexts are bound to
	Normalize string
	NoIndex   bool // no blind-index column on the backend: counted, never rotated
}

// Target is one backend table that holds a protected table.
type Target struct {
	Schema     string
	Table      string
	Policy     string // policy table name, the name ciphertexts are bound to
	Subject    string // backend subject column
	SubjectInt bool   // integer column: subjects are bound as numbers
	Columns    []Column
	// Unrotated columns exist on the backend but cannot be rotated.
	Unrotated []Column
}

func (t Target) String() string { return t.Schema + "." + t.Table }

// Cell is one stored value and the subject of its row.
type Cell struct {
	Subject string
	Stored  []byte
}

// Cursor orders by (subject, stored): the subject column need not be unique.
type Cursor struct {
	Set     bool
	Subject string
	Stored  []byte
}

// Counts is the number of stored values of one column per key id.
type Counts struct {
	ByKey     map[uint32]uint64
	Malformed uint64 // not NULL and not a ciphertext of this format
	NoSubject uint64 // row has a NULL subject: unreadable under any key
}

// Store is the backend access the tool needs; a fake stands in for MySQL in tests.
type Store interface {
	// Pending: cells after the cursor that are not NULL, have a subject and are not under key id current.
	Pending(t Target, c Column, current uint32, after Cursor, limit int) ([]Cell, error)
	// Reload: the non-NULL cells of one subject.
	Reload(t Target, c Column, subject string) ([]Cell, error)
	// Swap must write value and index atomically, and only over old.
	Swap(t Target, c Column, subject string, old, stored, bidx []byte) (bool, error)
	Counts(t Target, c Column) (Counts, error)
}

type Options struct {
	Batch  int
	DryRun bool
	Out    io.Writer // progress lines; nil for none
}

// Failure names a row that was left untouched.
type Failure struct {
	Subject string
	Reason  string
}

// ColumnResult is the outcome for one column of one target.
type ColumnResult struct {
	Target     string
	Column     string
	Scanned    uint64
	Rotated    uint64 // in a dry run: values that would be rotated
	Superseded uint64 // changed by a concurrent write before the tool got to them
	Failed     uint64
	Failures   []Failure // the first maxListed
}

type Result struct {
	Columns []ColumnResult
}

// Failed is the number of rows left untouched over all columns.
func (r Result) Failed() uint64 {
	var n uint64
	for _, c := range r.Columns {
		n += c.Failed
	}
	return n
}

type runner struct {
	st      Store
	eng     *crypt.Engine
	current uint32
	opt     Options
	t       Target
	c       Column
	res     *ColumnResult
}

// Run rotates every column of every target; after an error the next run continues with what is still pending.
func Run(st Store, eng *crypt.Engine, targets []Target, opt Options) (Result, error) {
	var res Result
	if opt.Batch <= 0 {
		opt.Batch = DefaultBatch
	}
	current, err := eng.CurrentKeyID()
	if err != nil {
		return res, err
	}
	for _, t := range targets {
		for _, c := range t.Columns {
			res.Columns = append(res.Columns, ColumnResult{Target: t.String(), Column: c.Name})
			r := &runner{st: st, eng: eng, current: current, opt: opt, t: t, c: c, res: &res.Columns[len(res.Columns)-1]}
			if err := r.column(); err != nil {
				return res, err
			}
		}
	}
	return res, nil
}

func (r *runner) column() error {
	var cur Cursor
	for {
		cells, err := r.st.Pending(r.t, r.c, r.current, cur, r.opt.Batch)
		if err != nil {
			return err
		}
		// A subject type that compares otherwise than it sorts (a float)
		// would return failed rows for ever.
		if n := len(cells); n > 0 && cur.Set && cells[n-1].Subject == cur.Subject && bytes.Equal(cells[n-1].Stored, cur.Stored) {
			return errors.New("rotate: the scan of " + r.t.String() + " makes no progress (subject column type?)")
		}
		for _, cell := range cells {
			// The cursor moves past failed rows too, so the scan ends.
			cur = Cursor{Set: true, Subject: cell.Subject, Stored: cell.Stored}
			r.res.Scanned++
			if err := r.cell(cell, 0); err != nil {
				return err
			}
		}
		r.progress()
		if len(cells) < r.opt.Batch {
			return nil
		}
	}
}

func (r *runner) progress() {
	if r.opt.Out == nil {
		return
	}
	verb := "rotated"
	if r.opt.DryRun {
		verb = "would rotate"
	}
	fmt.Fprintf(r.opt.Out, "%s.%s: scanned %d, %s %d, superseded %d, failed %d\n",
		r.res.Target, r.res.Column, r.res.Scanned, verb, r.res.Rotated, r.res.Superseded, r.res.Failed)
}

func (r *runner) fail(subject, reason string) {
	r.res.Failed++
	if len(r.res.Failures) < maxListed {
		r.res.Failures = append(r.res.Failures, Failure{Subject: subject, Reason: reason})
	}
}

// pending reports whether a stored value still needs rotation.
func (r *runner) pending(stored []byte) bool {
	id, ok := crypt.StoredKeyID(stored)
	return !ok || id != r.current
}

// cell rotates one value. A failed row is recorded and left as it is.
func (r *runner) cell(cell Cell, depth int) error {
	id, ok := crypt.StoredKeyID(cell.Stored)
	if !ok {
		r.fail(cell.Subject, ReasonMalformed)
		return nil
	}
	if id == r.current {
		return nil
	}
	pt, err := r.eng.Decrypt(r.t.Policy, r.c.Policy, cell.Subject, cell.Stored)
	if err != nil {
		reason := ReasonUndecryptable
		if !r.hasKey(id) {
			reason = fmt.Sprintf("%s(%d)", ReasonUnknownKey, id)
		}
		r.fail(cell.Subject, reason)
		return nil
	}
	norm, err := crypt.Normalize(r.c.Normalize, string(pt))
	if err != nil {
		r.fail(cell.Subject, ReasonNormalize)
		return nil
	}
	if r.opt.DryRun {
		r.res.Rotated++
		return nil
	}
	stored, err := r.eng.Encrypt(r.t.Policy, r.c.Policy, cell.Subject, pt)
	if err != nil {
		return err
	}
	// The index below is made for r.current: the value must match it.
	if id, ok := crypt.StoredKeyID(stored); !ok || id != r.current {
		return errors.New("rotate: the current key changed during the run")
	}
	bidx, err := r.eng.BlindIndexKey(r.current, r.t.Policy, r.c.Policy, []byte(norm))
	if err != nil {
		return err
	}
	swapped, err := r.st.Swap(r.t, r.c, cell.Subject, cell.Stored, stored, bidx)
	if errors.Is(err, ErrDuplicate) {
		r.fail(cell.Subject, ReasonDuplicate)
		return nil
	}
	if err != nil {
		return err
	}
	if swapped {
		r.res.Rotated++
		return nil
	}
	return r.retry(cell, depth)
}

// retry: the value changed after it was read, so only what is still pending is rotated.
func (r *runner) retry(cell Cell, depth int) error {
	if depth >= maxRetries {
		r.fail(cell.Subject, ReasonConflict)
		return nil
	}
	cells, err := r.st.Reload(r.t, r.c, cell.Subject)
	if err != nil {
		return err
	}
	again := 0
	for _, n := range cells {
		if n.Subject != cell.Subject || !r.pending(n.Stored) {
			continue
		}
		// Same bytes still stored: the update cannot match this row.
		if bytes.Equal(n.Stored, cell.Stored) {
			r.fail(cell.Subject, ReasonConflict)
			return nil
		}
		again++
		if err := r.cell(n, depth+1); err != nil {
			return err
		}
	}
	if again == 0 {
		r.res.Superseded++
	}
	return nil
}

func (r *runner) hasKey(id uint32) bool {
	ids, err := r.eng.KeyIDs()
	if err != nil {
		return false
	}
	for _, k := range ids {
		if k == id {
			return true
		}
	}
	return false
}

// ColumnStatus is the key-id census of one column.
type ColumnStatus struct {
	Target    string
	Column    string
	Counts    Counts
	Unrotated bool
}

type Status struct {
	Current uint32
	Ring    []uint32
	Columns []ColumnStatus
}

// Census counts the stored values of every column per key id.
func Census(st Store, eng *crypt.Engine, targets []Target) (Status, error) {
	var s Status
	ids, err := eng.KeyIDs()
	if err != nil {
		return s, err
	}
	s.Current, s.Ring = ids[0], ids
	for _, t := range targets {
		for _, c := range t.Columns {
			n, err := st.Counts(t, c)
			if err != nil {
				return s, err
			}
			s.Columns = append(s.Columns, ColumnStatus{Target: t.String(), Column: c.Name, Counts: n})
		}
		for _, c := range t.Unrotated {
			n, err := st.Counts(t, c)
			if err != nil {
				return s, err
			}
			s.Columns = append(s.Columns, ColumnStatus{Target: t.String(), Column: c.Name, Counts: n, Unrotated: true})
		}
	}
	return s, nil
}

// Stranded is the part of Remaining in columns the tool does not rotate.
func (s Status) Stranded() uint64 {
	var n uint64
	for _, c := range s.Columns {
		if !c.Unrotated {
			continue
		}
		for id, v := range c.Counts.ByKey {
			if id != s.Current {
				n += v
			}
		}
	}
	return n
}

// Remaining is the number of readable-format values not under the current key.
func (s Status) Remaining() uint64 {
	var n uint64
	for _, c := range s.Columns {
		for id, v := range c.Counts.ByKey {
			if id != s.Current {
				n += v
			}
		}
	}
	return n
}

// InUse returns the ids, other than the current one, that still hold rows.
func (s Status) InUse() []uint32 {
	seen := map[uint32]bool{}
	for _, c := range s.Columns {
		for id, v := range c.Counts.ByKey {
			if id != s.Current && v > 0 {
				seen[id] = true
			}
		}
	}
	out := make([]uint32, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Print writes the census: counts only.
func (s Status) Print(w io.Writer) {
	inRing := map[uint32]bool{}
	for _, id := range s.Ring {
		inRing[id] = true
	}
	fmt.Fprintf(w, "current key id %d, key ring %s\n", s.Current, joinIDs(sortedIDs(s.Ring)))
	for _, c := range s.Columns {
		ids := make([]uint32, 0, len(c.Counts.ByKey))
		for id := range c.Counts.ByKey {
			ids = append(ids, id)
		}
		var parts []string
		for _, id := range sortedIDs(ids) {
			note := ""
			if !inRing[id] {
				note = " (not in ring: masked)"
			}
			parts = append(parts, fmt.Sprintf("key %d%s: %d", id, note, c.Counts.ByKey[id]))
		}
		if len(parts) == 0 {
			parts = append(parts, "no values")
		}
		name := c.Column
		if c.Unrotated {
			name += " (no blind-index column, not rotated)"
		}
		if c.Counts.Malformed > 0 {
			parts = append(parts, fmt.Sprintf("malformed: %d", c.Counts.Malformed))
		}
		if c.Counts.NoSubject > 0 {
			parts = append(parts, fmt.Sprintf("without subject: %d", c.Counts.NoSubject))
		}
		fmt.Fprintf(w, "%s.%s: %s\n", c.Target, name, strings.Join(parts, ", "))
	}
	if used := s.InUse(); len(used) > 0 {
		fmt.Fprintf(w, "key ids still in use besides the current one: %s (%d values)\n", joinIDs(used), s.Remaining())
		return
	}
	fmt.Fprintf(w, "every value is under key id %d: other key ids hold no rows in the tables listed\n", s.Current)
}

func sortedIDs(ids []uint32) []uint32 {
	out := append([]uint32(nil), ids...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func joinIDs(ids []uint32) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprint(id)
	}
	return "[" + strings.Join(parts, " ") + "]"
}
