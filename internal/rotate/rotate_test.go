package rotate

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/AlexVanchov/hushsql/internal/crypt"
)

type memKeys struct {
	current uint32
	keys    map[uint32][]byte
}

func (m memKeys) Current() (uint32, []byte, error) { return m.current, m.keys[m.current], nil }

func (m memKeys) Key(id uint32) ([]byte, error) {
	k, ok := m.keys[id]
	if !ok {
		return nil, errors.New("unknown key id")
	}
	return k, nil
}

func (m memKeys) IDs() []uint32 {
	out := []uint32{m.current}
	for id := range m.keys {
		if id != m.current {
			out = append(out, id)
		}
	}
	return out
}

func engine(current uint32, ids ...uint32) *crypt.Engine {
	keys := map[uint32][]byte{}
	for _, id := range ids {
		keys[id] = bytes.Repeat([]byte{byte(id)}, 32)
	}
	return crypt.NewEngine(memKeys{current: current, keys: keys})
}

type fakeCell struct {
	null   bool
	stored []byte
	bidx   []byte
}

type fakeRow struct {
	subject string
	noSubj  bool
	cells   map[string]*fakeCell
}

// fakeStore is a table in memory with the semantics the tool relies on.
type fakeStore struct {
	rows       []*fakeRow
	unique     map[string]bool // columns with a unique blind index
	swaps      int
	failAfter  int // Swap fails once this many swaps were made; 0: never
	beforeSwap func(subject string, old []byte)
	pendingN   int
}

var errBackend = errors.New("backend gone")

func (f *fakeStore) Pending(t Target, c Column, current uint32, after Cursor, limit int) ([]Cell, error) {
	f.pendingN++
	var out []Cell
	for _, r := range f.rows {
		cell := r.cells[c.Name]
		if r.noSubj || cell == nil || cell.null {
			continue
		}
		if id, ok := crypt.StoredKeyID(cell.stored); ok && id == current {
			continue
		}
		if after.Set && (r.subject < after.Subject || (r.subject == after.Subject && bytes.Compare(cell.stored, after.Stored) <= 0)) {
			continue
		}
		out = append(out, Cell{Subject: r.subject, Stored: bytes.Clone(cell.stored)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Subject != out[j].Subject {
			return out[i].Subject < out[j].Subject
		}
		return bytes.Compare(out[i].Stored, out[j].Stored) < 0
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeStore) Reload(t Target, c Column, subject string) ([]Cell, error) {
	var out []Cell
	for _, r := range f.rows {
		cell := r.cells[c.Name]
		if r.noSubj || r.subject != subject || cell == nil || cell.null {
			continue
		}
		out = append(out, Cell{Subject: r.subject, Stored: bytes.Clone(cell.stored)})
	}
	return out, nil
}

func (f *fakeStore) Swap(t Target, c Column, subject string, old, stored, bidx []byte) (bool, error) {
	if f.failAfter > 0 && f.swaps >= f.failAfter {
		return false, errBackend
	}
	if f.beforeSwap != nil {
		f.beforeSwap(subject, old)
	}
	for _, r := range f.rows {
		cell := r.cells[c.Name]
		if r.noSubj || r.subject != subject || cell == nil || cell.null || !bytes.Equal(cell.stored, old) {
			continue
		}
		if f.unique[c.Name] {
			for _, o := range f.rows {
				if oc := o.cells[c.Name]; o != r && oc != nil && !oc.null && bytes.Equal(oc.bidx, bidx) {
					return false, ErrDuplicate
				}
			}
		}
		cell.stored, cell.bidx = bytes.Clone(stored), bytes.Clone(bidx)
		f.swaps++
		return true, nil
	}
	return false, nil
}

func (f *fakeStore) Counts(t Target, c Column) (Counts, error) {
	out := Counts{ByKey: map[uint32]uint64{}}
	for _, r := range f.rows {
		cell := r.cells[c.Name]
		if cell == nil || cell.null {
			continue
		}
		id, ok := crypt.StoredKeyID(cell.stored)
		switch {
		case r.noSubj:
			out.NoSubject++
		case !ok:
			out.Malformed++
		default:
			out.ByKey[id]++
		}
	}
	return out, nil
}

func (f *fakeStore) snapshot() string {
	var sb strings.Builder
	for _, r := range f.rows {
		names := make([]string, 0, len(r.cells))
		for n := range r.cells {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			c := r.cells[n]
			fmt.Fprintf(&sb, "%s|%v|%s|%v|%x|%x\n", r.subject, r.noSubj, n, c.null, c.stored, c.bidx)
		}
	}
	return sb.String()
}

var testTarget = Target{
	Schema: "shop", Table: "Customers", Policy: "customers", Subject: "id", SubjectInt: true,
	Columns: []Column{
		{Name: "Email", Policy: "email", Normalize: "email"},
		{Name: "phone", Policy: "phone", Normalize: "digits"},
	},
}

// put writes a row the way the proxy does: ciphertext and index under one key.
func (f *fakeStore) put(t *testing.T, e *crypt.Engine, keyID uint32, subject, email, phone string) *fakeRow {
	t.Helper()
	r := &fakeRow{subject: subject, cells: map[string]*fakeCell{}}
	for i, v := range []string{email, phone} {
		c := testTarget.Columns[i]
		if v == "<null>" {
			r.cells[c.Name] = &fakeCell{null: true}
			continue
		}
		r.cells[c.Name] = cellUnder(t, e, keyID, c, subject, v)
	}
	f.rows = append(f.rows, r)
	return r
}

func cellUnder(t *testing.T, e *crypt.Engine, keyID uint32, c Column, subject, v string) *fakeCell {
	t.Helper()
	keys := map[uint32][]byte{keyID: bytes.Repeat([]byte{byte(keyID)}, 32)}
	w := crypt.NewEngine(memKeys{current: keyID, keys: keys})
	stored, err := w.Encrypt(testTarget.Policy, c.Policy, subject, []byte(v))
	if err != nil {
		t.Fatal(err)
	}
	norm, _ := crypt.Normalize(c.Normalize, v)
	bidx, err := w.BlindIndex(testTarget.Policy, c.Policy, []byte(norm))
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCell{stored: stored, bidx: bidx}
}

// check requires a cell to hold v under key id, with the matching index.
func check(t *testing.T, e *crypt.Engine, r *fakeRow, c Column, id uint32, v string) {
	t.Helper()
	cell := r.cells[c.Name]
	if got, ok := crypt.StoredKeyID(cell.stored); !ok || got != id {
		t.Errorf("subject %s %s: key id %d, want %d", r.subject, c.Name, got, id)
		return
	}
	pt, err := e.Decrypt(testTarget.Policy, c.Policy, r.subject, cell.stored)
	if err != nil || string(pt) != v {
		t.Errorf("subject %s %s: does not decrypt to the original value (%v)", r.subject, c.Name, err)
	}
	norm, _ := crypt.Normalize(c.Normalize, v)
	want, _ := e.BlindIndexKey(id, testTarget.Policy, c.Policy, []byte(norm))
	if !bytes.Equal(cell.bidx, want) {
		t.Errorf("subject %s %s: blind index is not under key id %d", r.subject, c.Name, id)
	}
}

func seed(t *testing.T, e *crypt.Engine, n int) *fakeStore {
	t.Helper()
	f := &fakeStore{}
	for i := 1; i <= n; i++ {
		f.put(t, e, 1, fmt.Sprintf("%03d", i), fmt.Sprintf("User%d@Example.com", i), fmt.Sprintf("+353 1 000 %04d", i))
	}
	return f
}

func run(t *testing.T, f *fakeStore, e *crypt.Engine, opt Options) Result {
	t.Helper()
	res, err := Run(f, e, []Target{testTarget}, opt)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRotateAll(t *testing.T) {
	e := engine(2, 1, 2)
	f := seed(t, e, 7)
	f.put(t, e, 1, "100", "<null>", "555 0100")
	cur := f.put(t, e, 2, "101", "new@example.com", "<null>")
	before := bytes.Clone(cur.cells["Email"].stored)

	var out bytes.Buffer
	res := run(t, f, e, Options{Batch: 3, Out: &out})
	if res.Failed() != 0 || res.Columns[0].Rotated != 7 || res.Columns[1].Rotated != 8 {
		t.Fatalf("result %+v", res)
	}
	for i, r := range f.rows[:7] {
		check(t, e, r, testTarget.Columns[0], 2, fmt.Sprintf("User%d@Example.com", i+1))
		check(t, e, r, testTarget.Columns[1], 2, fmt.Sprintf("+353 1 000 %04d", i+1))
	}
	if c := f.rows[7].cells["Email"]; !c.null || c.stored != nil || c.bidx != nil {
		t.Error("NULL did not stay NULL")
	}
	if !cur.cells["phone"].null || !bytes.Equal(cur.cells["Email"].stored, before) {
		t.Error("a row under the current key was rewritten")
	}
	if strings.Contains(out.String(), "Example") || strings.Contains(out.String(), "353") {
		t.Errorf("progress holds values: %s", out.String())
	}
	if !strings.Contains(out.String(), "shop.Customers.Email: scanned 7, rotated 7, superseded 0, failed 0") {
		t.Errorf("progress: %s", out.String())
	}

	// Idempotent: a second run finds nothing and writes nothing.
	snap, swaps := f.snapshot(), f.swaps
	res = run(t, f, e, Options{Batch: 3})
	if res.Columns[0].Scanned != 0 || res.Columns[1].Scanned != 0 || f.swaps != swaps || f.snapshot() != snap {
		t.Fatalf("second run changed something: %+v", res)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	e := engine(2, 1, 2)
	f := seed(t, e, 5)
	f.rows[2].cells["Email"].stored[40] ^= 1
	snap := f.snapshot()
	res := run(t, f, e, Options{Batch: 2, DryRun: true})
	if f.snapshot() != snap || f.swaps != 0 {
		t.Fatal("dry run wrote to the store")
	}
	if res.Columns[0].Rotated != 4 || res.Columns[0].Failed != 1 || res.Columns[1].Rotated != 5 {
		t.Fatalf("result %+v", res)
	}
}

func TestUndecryptableRowsAreLeft(t *testing.T) {
	e := engine(2, 1, 2)
	f := seed(t, e, 6)
	email := testTarget.Columns[0]
	// Tampered, moved from another row, under a key not in the ring, too short, empty.
	f.rows[0].cells["Email"].stored[35] ^= 0x80
	f.rows[1].cells["Email"].stored = bytes.Clone(f.rows[4].cells["Email"].stored)
	f.rows[2].cells["Email"] = cellUnder(t, e, 9, email, "003", "x@example.com")
	f.rows[3].cells["Email"].stored = []byte{1, 0, 0, 0, 1, 7}
	f.put(t, e, 1, "050", "e@example.com", "1").cells["Email"].stored = []byte{}
	orphan := f.put(t, e, 1, "orphan", "f@example.com", "2")
	orphan.noSubj = true
	snap := map[string]string{}
	for _, r := range f.rows {
		snap[r.subject] = fmt.Sprintf("%x|%x", r.cells["Email"].stored, r.cells["Email"].bidx)
	}

	res := run(t, f, e, Options{Batch: 2})
	c := res.Columns[0]
	want := map[string]string{
		"001": ReasonUndecryptable,
		"002": ReasonUndecryptable,
		"003": ReasonUnknownKey + "(9)",
		"004": ReasonMalformed,
		"050": ReasonMalformed,
	}
	if c.Failed != 5 || len(c.Failures) != 5 || c.Rotated != 2 {
		t.Fatalf("result %+v", c)
	}
	for _, fl := range c.Failures {
		if want[fl.Subject] != fl.Reason {
			t.Errorf("subject %s: reason %s, want %s", fl.Subject, fl.Reason, want[fl.Subject])
		}
	}
	for _, r := range f.rows {
		_, failed := want[r.subject]
		same := snap[r.subject] == fmt.Sprintf("%x|%x", r.cells["Email"].stored, r.cells["Email"].bidx)
		if (failed || r.noSubj) && !same {
			t.Errorf("subject %q: failed row was modified", r.subject)
		}
	}
	check(t, e, f.rows[4], email, 2, "User5@Example.com")
	check(t, e, f.rows[5], email, 2, "User6@Example.com")
	if res.Columns[1].Failed != 0 || res.Columns[1].Rotated != 7 {
		t.Fatalf("phone column %+v", res.Columns[1])
	}

	var out bytes.Buffer
	code, err := Report(&out, f, e, []Target{testTarget}, Options{Batch: 2}, false)
	if err != nil || code != 1 {
		t.Fatalf("exit code %d, %v", code, err)
	}
	for _, s := range []string{
		`FAILED shop.Customers.Email subject="001" reason=undecryptable`,
		`FAILED shop.Customers.Email subject="003" reason=unknown-key-id(9)`,
		"key 9 (not in ring: masked): 1",
		"malformed: 2",
		"without subject: 1",
		"rotation incomplete: 5 rows failed",
	} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("report lacks %q:\n%s", s, out.String())
		}
	}
	if strings.Contains(strings.ToLower(out.String()), "example.com") {
		t.Errorf("report holds values:\n%s", out.String())
	}
}

func TestConcurrentWriteIsKept(t *testing.T) {
	email := testTarget.Columns[0]
	for name, appKey := range map[string]uint32{"proxy on the new key": 2, "proxy still on the old key": 1} {
		e := engine(2, 1, 2)
		f := seed(t, e, 4)
		done := false
		// An application write lands between the tool's read and its update.
		f.beforeSwap = func(subject string, old []byte) {
			if subject != "002" || done || !bytes.Equal(f.rows[1].cells["Email"].stored, old) {
				return
			}
			done = true
			f.rows[1].cells["Email"] = cellUnder(t, e, appKey, email, "002", "changed@example.com")
		}
		res := run(t, f, e, Options{Batch: 10})
		if !done || res.Failed() != 0 {
			t.Fatalf("%s: result %+v", name, res)
		}
		// Either way the application's value survives, under the current key.
		check(t, e, f.rows[1], email, 2, "changed@example.com")
		c := res.Columns[0]
		if appKey == 2 && (c.Superseded != 1 || c.Rotated != 3) {
			t.Errorf("%s: %+v", name, c)
		}
		if appKey == 1 && (c.Superseded != 0 || c.Rotated != 4) {
			t.Errorf("%s: %+v", name, c)
		}
		for i, r := range f.rows {
			if i != 1 {
				check(t, e, r, email, 2, fmt.Sprintf("User%d@Example.com", i+1))
			}
		}
	}
}

func TestConcurrentDeleteAndNull(t *testing.T) {
	e := engine(2, 1, 2)
	f := seed(t, e, 3)
	f.beforeSwap = func(subject string, old []byte) {
		if subject == "001" {
			f.rows[0].cells["Email"] = &fakeCell{null: true}
		}
	}
	res := run(t, f, e, Options{})
	if res.Failed() != 0 || res.Columns[0].Superseded != 1 || !f.rows[0].cells["Email"].null {
		t.Fatalf("result %+v", res)
	}
}

func TestEndlessConflictsGiveUp(t *testing.T) {
	e := engine(2, 1, 2)
	f := seed(t, e, 2)
	email := testTarget.Columns[0]
	writes := 0
	f.beforeSwap = func(subject string, old []byte) {
		if subject == "001" && bytes.Equal(f.rows[0].cells["Email"].stored, old) {
			writes++
			f.rows[0].cells["Email"] = cellUnder(t, e, 1, email, "001", fmt.Sprintf("v%d@example.com", writes))
		}
	}
	res := run(t, f, e, Options{})
	c := res.Columns[0]
	if c.Failed != 1 || c.Failures[0] != (Failure{Subject: "001", Reason: ReasonConflict}) || c.Rotated != 1 {
		t.Fatalf("result %+v", c)
	}
	if writes != maxRetries+1 {
		t.Errorf("%d attempts, want %d", writes, maxRetries+1)
	}
	// The last application write is what stays.
	check(t, engine(1, 1), f.rows[0], email, 1, fmt.Sprintf("v%d@example.com", writes))
}

func TestResumeAfterInterruption(t *testing.T) {
	e := engine(2, 1, 2)
	f := seed(t, e, 9)
	f.failAfter = 4
	res, err := Run(f, e, []Target{testTarget}, Options{Batch: 3})
	if !errors.Is(err, errBackend) || f.swaps != 4 || res.Columns[0].Rotated != 4 {
		t.Fatalf("interrupted run: %v, %d swaps, %+v", err, f.swaps, res)
	}
	var out bytes.Buffer
	if code, err := Report(&out, f, e, []Target{testTarget}, Options{Batch: 3}, false); err == nil || code != 1 {
		t.Fatalf("interrupted report: code %d, %v", code, err)
	}

	f.failAfter = 0
	res = run(t, f, e, Options{Batch: 3})
	if res.Failed() != 0 || res.Columns[0].Rotated != 5 || res.Columns[1].Rotated != 9 || f.swaps != 18 {
		t.Fatalf("resumed run: %+v, %d swaps", res, f.swaps)
	}
	for i, r := range f.rows {
		check(t, e, r, testTarget.Columns[0], 2, fmt.Sprintf("User%d@Example.com", i+1))
		check(t, e, r, testTarget.Columns[1], 2, fmt.Sprintf("+353 1 000 %04d", i+1))
	}
	out.Reset()
	code, err := Report(&out, f, e, []Target{testTarget}, Options{Batch: 3}, false)
	if err != nil || code != 0 || f.swaps != 18 || !strings.Contains(out.String(), "rotation complete") {
		t.Fatalf("third run: code %d, %v, %d swaps\n%s", code, err, f.swaps, out.String())
	}
}

// Several rows per subject, in batches smaller than a subject's group.
func TestSubjectNotUnique(t *testing.T) {
	e := engine(2, 1, 2)
	f := &fakeStore{}
	for i := 0; i < 7; i++ {
		f.put(t, e, 1, "42", fmt.Sprintf("a%d@example.com", i), "1")
	}
	f.put(t, e, 1, "43", "b@example.com", "2")
	f.rows[3].cells["Email"].stored[30] ^= 1
	res := run(t, f, e, Options{Batch: 2})
	if c := res.Columns[0]; c.Rotated != 7 || c.Failed != 1 || c.Scanned != 8 {
		t.Fatalf("result %+v", c)
	}
	for i, r := range f.rows[:7] {
		if i != 3 {
			check(t, e, r, testTarget.Columns[0], 2, fmt.Sprintf("a%d@example.com", i))
		}
	}
}

// A value duplicated under the new key during the window cannot be
// re-indexed into a unique index: the old row is reported and left.
func TestDuplicateInUniqueIndex(t *testing.T) {
	e := engine(2, 1, 2)
	f := &fakeStore{unique: map[string]bool{"Email": true}}
	old := f.put(t, e, 1, "1", "same@example.com", "1")
	f.put(t, e, 2, "2", "Same@example.com", "2")
	before := bytes.Clone(old.cells["Email"].stored)
	res := run(t, f, e, Options{})
	c := res.Columns[0]
	if c.Failed != 1 || c.Failures[0] != (Failure{Subject: "1", Reason: ReasonDuplicate}) {
		t.Fatalf("result %+v", c)
	}
	if !bytes.Equal(old.cells["Email"].stored, before) {
		t.Fatal("the duplicate row was modified")
	}
}

func TestCensusAndStatus(t *testing.T) {
	e := engine(2, 1, 2)
	f := seed(t, e, 3)
	f.put(t, e, 2, "010", "n@example.com", "<null>")
	snap := f.snapshot()

	var out bytes.Buffer
	code, err := Report(&out, f, e, []Target{testTarget}, Options{}, true)
	if err != nil || code != 0 || f.snapshot() != snap || f.pendingN != 0 {
		t.Fatalf("status: code %d, %v", code, err)
	}
	for _, s := range []string{
		"current key id 2, key ring [1 2]",
		"shop.Customers.Email: key 1: 3, key 2: 1",
		"shop.Customers.phone: key 1: 3",
		"key ids still in use besides the current one: [1] (6 values)",
	} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("status lacks %q:\n%s", s, out.String())
		}
	}

	out.Reset()
	if code, err := Report(&out, f, e, []Target{testTarget}, Options{}, false); err != nil || code != 0 {
		t.Fatalf("rotate: code %d, %v\n%s", code, err, out.String())
	}
	s, err := Census(f, e, []Target{testTarget})
	if err != nil || s.Remaining() != 0 || len(s.InUse()) != 0 || s.Columns[0].Counts.ByKey[2] != 4 {
		t.Fatalf("census %+v, %v", s, err)
	}
	if !strings.Contains(out.String(), "every value is under key id 2") {
		t.Errorf("output:\n%s", out.String())
	}
}

// Writes by a proxy still on the old key leave the rotation incomplete.
func TestRemainingRowsFailTheRun(t *testing.T) {
	e := engine(2, 1, 2)
	f := seed(t, e, 2)
	added := false
	f.beforeSwap = func(subject string, old []byte) {
		if !added {
			added = true
			f.put(t, e, 1, "000", "late@example.com", "9")
		}
	}
	var out bytes.Buffer
	code, err := Report(&out, f, e, []Target{testTarget}, Options{}, false)
	if err != nil || code != 1 || !strings.Contains(out.String(), "run again") {
		t.Fatalf("code %d, %v\n%s", code, err, out.String())
	}
}

func TestReportSummaryCounts(t *testing.T) {
	e := engine(2, 1, 2)
	f := &fakeStore{unique: map[string]bool{"Email": true}}
	f.put(t, e, 1, "1", "same@example.com", "1")
	f.put(t, e, 2, "2", "Same@example.com", "2")
	f.put(t, e, 1, "3", "other@example.com", "3")
	var out bytes.Buffer
	code, sum, err := ReportSummary(&out, f, e, []Target{testTarget}, Options{}, false)
	if err != nil || code != 1 {
		t.Fatalf("code %d, err %v", code, err)
	}
	// Subject 1's email collides; its phone, and both values of subject 3, are rotated.
	if sum != (Summary{Rotated: 3, Failed: 1, Remaining: 1}) {
		t.Fatalf("summary %+v", sum)
	}
	if code, sum, err := ReportSummary(&out, f, e, []Target{testTarget}, Options{}, true); err != nil || code != 0 || sum.Remaining != 1 || sum.Rotated != 0 {
		t.Fatalf("status only: code %d, summary %+v, err %v", code, sum, err)
	}
}
