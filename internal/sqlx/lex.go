package sqlx

import "strings"

// cappingHints change the statement time limit or other session settings
// for one statement.
var cappingHints = []string{"set_var", "resource_group", "max_execution_time"}

// Byte classes of scanInto.
const (
	classCode    = 0
	classQuoted  = 1
	classComment = 2
)

// scanText rejects text the parser and MySQL may split into tokens
// differently, and optimizer hints that lift the server's limits. Outside
// quotes and comments every byte must be ASCII: the parser takes a lone
// 0xA0 or 0x85 after "--" for a space, MySQL (utf8mb4) for part of a name.
// hint is reported apart so the admin verdict keeps its place (D81).
func scanText(sql string) (rej *Reject, hint bool) { return scanInto(sql, nil) }

// scanInto is scanText; classes, if given, records how each byte was read.
func scanInto(sql string, classes []byte) (rej *Reject, hint bool) {
	mark := func(from, to int, class byte) int {
		for j := from; classes != nil && j < to; j++ {
			classes[j] = class
		}
		return to
	}
	n := len(sql)
	for i := 0; i < n; {
		c := sql[i]
		switch {
		case c == '\'' || c == '"' || c == '`':
			i = mark(i, skipQuoted(sql, i), classQuoted)
		case c == '#':
			i = mark(i, skipLine(sql, i), classComment)
		case c == '-' && i+1 < n && sql[i+1] == '-':
			if i+2 == n {
				mark(i, n, classComment)
				return nil, hint
			}
			switch d := sql[i+2]; {
			case d == ' ' || (d >= '\t' && d <= '\r'):
				i = mark(i, skipLine(sql, i), classComment)
			case d < 0x20 || d == 0x7f:
				// MySQL starts a comment here, the parser does not.
				return unparseable("control character after --"), false
			default:
				// One byte: the second dash can start a comment itself.
				i++
			}
		case c == '/' && i+1 < n && sql[i+1] == '*':
			end := strings.Index(sql[i+2:], "*/")
			body := sql[i+2:]
			next := n
			if end >= 0 {
				body, next = sql[i+2:i+2+end], i+2+end+2
			}
			if strings.HasPrefix(body, "+") {
				l := strings.ToLower(body)
				for _, h := range cappingHints {
					hint = hint || strings.Contains(l, h)
				}
			}
			i = mark(i, next, classComment)
		case c >= 0x80:
			return unparseable("non-ASCII character outside quotes"), false
		default:
			i++
		}
	}
	return nil, hint
}

// skipQuoted returns the index after the string or quoted name starting at
// i. Backslash escapes apply to strings only (NO_BACKSLASH_ESCAPES and
// ANSI_QUOTES are never on, D33).
func skipQuoted(sql string, i int) int {
	q := sql[i]
	for i++; i < len(sql); i++ {
		switch {
		case sql[i] == '\\' && q != '`':
			i++
		case sql[i] == q:
			if i+1 < len(sql) && sql[i+1] == q {
				i++
				continue
			}
			return i + 1
		}
	}
	return len(sql)
}

// skipLine returns the index after the line comment starting at i.
func skipLine(sql string, i int) int {
	if nl := strings.IndexByte(sql[i:], '\n'); nl >= 0 {
		return i + nl + 1
	}
	return len(sql)
}
