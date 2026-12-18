package sqlx

import (
	"reflect"
	"strings"

	"github.com/pingcap/tidb/pkg/parser"
)

// maxTokens bounds the work on one statement.
const maxTokens = 1 << 20

// lexFields locates the token positions the parser's scanner keeps unexported.
type lexFields struct {
	ok              bool
	reader, pos     int // Scanner.r, reader.p
	offset, symbolO int // Pos.Offset, yySymType.offset
}

var lexAt = findLexFields(parser.NewScanner("").Lex)

func findLexFields[T any](func(*T) int) (f lexFields) {
	st := reflect.TypeFor[parser.Scanner]()
	r, ok := st.FieldByName("r")
	if !ok || r.Type.Kind() != reflect.Struct || len(r.Index) != 1 {
		return f
	}
	p, ok := r.Type.FieldByName("p")
	if !ok || p.Type != reflect.TypeFor[parser.Pos]() || len(p.Index) != 1 {
		return f
	}
	o, ok := p.Type.FieldByName("Offset")
	if !ok || o.Type.Kind() != reflect.Int || len(o.Index) != 1 {
		return f
	}
	so, ok := reflect.TypeFor[T]().FieldByName("offset")
	if !ok || so.Type.Kind() != reflect.Int || len(so.Index) != 1 {
		return f
	}
	return lexFields{ok: true, reader: r.Index[0], pos: p.Index[0], offset: o.Index[0], symbolO: so.Index[0]}
}

// span: sql[gap:start] is what the scanner skipped, sql[start:end] the token of this kind.
type span struct{ gap, start, end, kind int }

// lexSpans fails when the token positions cannot be read or make no sense.
func lexSpans(sql string) (spans []span, ok bool) {
	if !lexAt.ok {
		return nil, false
	}
	sc := parser.NewScanner(sql)
	spans, ok = lexWith(sql, sc, sc.Lex)
	if _, errs := sc.Errors(); len(errs) > 0 {
		return nil, false
	}
	return spans, ok
}

func lexWith[T any](sql string, sc *parser.Scanner, lex func(*T) int) ([]span, bool) {
	var v T
	start := reflect.ValueOf(&v).Elem().Field(lexAt.symbolO)
	at := reflect.ValueOf(sc).Elem().Field(lexAt.reader).Field(lexAt.pos).Field(lexAt.offset)
	var spans []span
	prev := 0
	for {
		tok := lex(&v)
		s, e := int(start.Int()), int(at.Int())
		if tok == 0 {
			// The scanner also reports the end at text it cannot read (a final "@@").
			return spans, s == len(sql)
		}
		// No progress or positions out of order: not a token stream to trust.
		if s < prev || e <= s || e > len(sql) || len(spans) >= maxTokens {
			return nil, false
		}
		spans = append(spans, span{gap: prev, start: s, end: e, kind: tok})
		prev = e
	}
}

// tokenText rebuilds a statement from the parser's tokens, so MySQL gets nothing the parser skipped.
func tokenText(sql string) (out string, hint bool, rej *Reject) {
	spans, ok := lexSpans(sql)
	if !ok {
		return "", false, unparseable("statement could not be parsed")
	}
	var b strings.Builder
	b.Grow(len(sql))
	last := byte(0)
	for i, sp := range spans {
		gap, tok := sql[sp.gap:sp.start], sql[sp.start:sp.end]
		switch {
		case i == 0:
		case gap == "":
			// "--", "/*" and "*/" must not form across two tokens.
			if (last == '-' && tok[0] == '-') || (last == '/' && tok[0] == '*') || (last == '*' && tok[0] == '/') {
				b.WriteByte(' ')
			}
		case plainGap(gap):
			b.WriteString(gap)
		default:
			b.WriteByte(' ')
		}
		if strings.HasPrefix(tok, "/*") {
			// The scanner returns a comment as a token only for a hint.
			if !strings.HasPrefix(tok, "/*+") || !strings.HasSuffix(tok, "*/") || !printable(tok, true) {
				return "", false, unparseable("statement could not be parsed")
			}
			l := strings.ToLower(tok)
			for _, h := range cappingHints {
				hint = hint || strings.Contains(l, h)
			}
		} else if !tokenOK(tok, sp.kind) {
			return "", false, unparseable("character not allowed outside quotes")
		}
		// MySQL reads a keyword after a dot and a gap, the parser a name.
		if i > 0 && gap != "" && spans[i-1].kind == '.' && reservedWords[strings.ToUpper(tok)] {
			return "", false, unparseable("statement could not be parsed")
		}
		// The parser skips empty statements: only the end may hold a semicolon.
		if sp.kind == ';' && i != len(spans)-1 {
			return "", false, unparseable("exactly one statement is required")
		}
		b.WriteString(tok)
		last = tok[len(tok)-1]
	}
	return b.String(), hint, nil
}

// Letters: the first word of a token the scanner builds from two (AS OF, MEMBER OF, TO TIMESTAMP).
func plainGap(gap string) bool {
	for i := 0; i < len(gap); i++ {
		c := gap[i]
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

func printable(s string, space bool) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c > 0x7e || c < 0x20 || (c == 0x20 && !space) || c == '#' {
			return false
		}
	}
	return true
}

// reservedWords are the parser's; MySQL's own list differs by a few words, which it answers with a syntax error.
var reservedWords = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range parser.Keywords {
		if k.Reserved {
			m[strings.ToUpper(k.Word)] = true
		}
	}
	return m
}()

// tokenOK: printable ASCII, or quoted from the first quote to the end after a known prefix.
func tokenOK(tok string, kind int) bool {
	// A one-byte kind is that byte: for a bare "@@" the scanner reports the byte after it.
	if kind < 256 && (len(tok) != 1 || int(tok[0]) != kind) {
		return false
	}
	q := strings.IndexAny(tok, "'\"`")
	if q < 0 {
		return printable(tok, false)
	}
	if len(tok) < q+2 || tok[len(tok)-1] != tok[q] {
		return false
	}
	switch pre := tok[:q]; pre {
	case "", "@", "n", "N", "x", "X", "b", "B":
		return true
	default:
		// @@`name`, @@session.`name`
		return strings.HasPrefix(pre, "@@") && printable(pre, false)
	}
}
