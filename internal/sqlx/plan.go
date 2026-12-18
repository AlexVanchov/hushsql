// Package sqlx parses, classifies and rewrites client SQL for protected
// tables (DECISIONS D10, D20–D35) and applies the administrative deny list
// to every statement. It performs no I/O.
package sqlx

import "strings"

const (
	CodeUnsupported  = "HSH001"
	CodeUnknownShape = "HSH002"
	CodeBudget       = "HSH003"
	CodeUnparseable  = "HSH004"
	CodeBadToken     = "HSH005"
	CodeNotPermitted = "HSH006"

	// HiddenSubject is the alias of the subject column added to SELECTs
	// that return sensitive columns.
	HiddenSubject = "__hush_subj"
	// BidxSuffix names a sensitive column's blind-index column.
	BidxSuffix = "__bidx"
	// ReservedVarPrefix starts the names of the session variables the server
	// uses; clients may not reference them.
	ReservedVarPrefix = "__hush"
)

// Reject is a classification refusal. Msg never contains literals.
type Reject struct {
	Code string
	Msg  string
}

func (r *Reject) Error() string { return r.Code + ": " + r.Msg }

func unsupported(msg string) *Reject { return &Reject{Code: CodeUnsupported, Msg: msg} }
func unparseable(msg string) *Reject { return &Reject{Code: CodeUnparseable, Msg: msg} }

// Column is one real column of a protected table, in table order.
type Column struct {
	Name          string
	Type          string // as SHOW COLUMNS reports it, e.g. "bigint unsigned"
	AutoIncrement bool
}

// SchemaFunc returns the columns of a table; schema is empty for the
// session's current database.
type SchemaFunc func(schema, table string) ([]Column, error)

type Action int

const (
	ActionPass    Action = iota // send Plan.Pass
	ActionReject                // answer with Plan.Reject
	ActionRewrite               // execute the plan
	ActionToken                 // SET @subject_token: handled by the proxy, never forwarded
)

type Kind int

const (
	KindOther Kind = iota
	KindSelect
	KindInsert
	KindUpdate
	KindDelete
	KindDDL
	KindSet
	KindUse
	KindSubjectToken
)

// Plan is the outcome of classifying one statement.
type Plan struct {
	Action Action
	Reject *Reject
	Kind   Kind
	Params int // number of client '?' markers

	Shape     string // hex fingerprint (D39); set on every plan
	ShapeText string // literal-free normalized statement

	Tables    []string // protected tables touched (policy names)
	Sensitive []string // "table.column" of sensitive columns touched
	DDL       bool     // invalidates cached schemas

	// Pass is rebuilt from the parser's tokens, never the client's bytes (D184).
	Pass string

	Stmt   *Stmt // single backend statement (select, delete, plain update, DDL)
	Insert *InsertPlan
	Update *UpdatePlan
	Token  *Value // ActionToken: the token value (NULL or '' clears)

	// Indexes names indexes of a protected table the statement drops,
	// renames or hides; the server refuses those over a blind-index column.
	Indexes *IndexCheck
}

// IndexCheck is a lookup the classifier cannot do itself (no I/O).
type IndexCheck struct {
	Schema string // empty: the session's database
	Table  string
	Names  []string
}

// Stmt is one backend statement with '?' placeholders.
type Stmt struct {
	SQL    string
	Parts  []string // SQL split at its placeholders; len(Parts) == len(Args)+1
	Args   []Arg
	Result *Result // set when the result needs masking
}

// Result describes how to rebuild a backend result set: Cols has one entry
// per client-visible column (nil: unchanged), Hidden is the backend index
// of the subject column, which is stripped.
type Result struct {
	Cols   []*Sensitive
	Hidden int
	// Actions is nil or parallel to Cols: a non-nil entry makes that column
	// a SEND_MAIL action over the sensitive column Cols[i] (D41).
	Actions []*MailAction
}

// MailAction is one SEND_MAIL(col, 'tpl'[, json]) select-list item.
type MailAction struct {
	Name     string // client column name
	Template string
	Vars     *Value // nil without a third argument
}

// HasActions reports whether the result holds a SEND_MAIL column.
func (r *Result) HasActions() bool {
	if r == nil {
		return false
	}
	for _, a := range r.Actions {
		if a != nil {
			return true
		}
	}
	return false
}

type Sensitive struct {
	Table     string // policy table name, lower case
	Column    string // policy column name, lower case
	Normalize string
	Mask      string
	Type      string // declared client type
}

type ArgKind int

const (
	ArgParam   ArgKind = iota // client parameter Value.Param, unchanged
	ArgBidx                   // blind index of Value
	ArgCipher                 // ciphertext of Value under the row subject
	ArgSubject                // the current row's subject id
)

// Value is the source of a sensitive value: a client parameter, a literal
// (string, int64 or uint64) or NULL.
type Value struct {
	Param int // client parameter index, -1 if none
	Lit   any
}

func (v Value) IsNull() bool { return v.Param < 0 && v.Lit == nil }

// Resolve returns the literal or the bound client argument.
func (v Value) Resolve(args []any) (any, error) {
	if v.Param < 0 {
		return v.Lit, nil
	}
	if v.Param >= len(args) {
		return nil, unparseable("missing parameter")
	}
	return args[v.Param], nil
}

type Arg struct {
	Kind  ArgKind
	Col   *Sensitive
	Value Value
	// KeyID selects the key of an ArgBidx lookup under a key ring; 0 is
	// the current key.
	KeyID uint32
	// Subject is the subject source of an ArgCipher; nil means the row
	// subject known only at execution (auto-increment id, UPDATE row).
	Subject *Value
}

type SubjectKind int

const (
	SubjectOther SubjectKind = iota
	SubjectInt
	SubjectUint
	SubjectString
)

// Subject describes the subject column of a table for INSERT.
type Subject struct {
	Column        string
	Kind          SubjectKind
	AutoIncrement bool
	Type          string // as SHOW COLUMNS reports it
}

type InsertPlan struct {
	Table   string
	Subject Subject
	Rows    []InsertRow
}

// InsertRow is one client row. With an explicit subject Insert writes the
// ciphertexts directly; otherwise (Subject nil) Insert reserves the row with
// empty ciphertexts and Fill, if set, writes them under the new id (D29).
type InsertRow struct {
	Insert  Stmt
	Subject *Value
	Fill    *Stmt
}

// UpdatePlan is the D30 path for an UPDATE that sets a sensitive column:
// Select locks and returns the subject of each matching row, Row is run once
// per distinct subject.
type UpdatePlan struct {
	Select Stmt
	Row    Stmt
}

// intBits is the storage width of an integer column type.
func intBits(typ string) int {
	t := strings.ToLower(strings.TrimSpace(typ))
	if i := strings.IndexAny(t, "( "); i >= 0 {
		t = t[:i]
	}
	switch t {
	case "tinyint":
		return 8
	case "smallint":
		return 16
	case "mediumint":
		return 24
	case "int", "integer":
		return 32
	}
	return 64
}

func subjectKind(typ string) SubjectKind {
	t := strings.ToLower(strings.TrimSpace(typ))
	if strings.Contains(t, "zerofill") {
		return SubjectOther
	}
	base := t
	if i := strings.IndexAny(base, "( "); i >= 0 {
		base = base[:i]
	}
	switch base {
	case "tinyint", "smallint", "mediumint", "int", "integer", "bigint":
		if strings.Contains(t, "unsigned") {
			return SubjectUint
		}
		return SubjectInt
	case "char", "varchar":
		return SubjectString
	}
	return SubjectOther
}
