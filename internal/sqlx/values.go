package sqlx

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-mysql-org/go-mysql/mysql"
)

// SensitiveBytes converts a sensitive literal or bound parameter to the
// bytes that are encrypted or indexed (D34): strings and bytes as they are,
// integers and floats as decimal strings, nil as NULL. Anything else is
// rejected.
func SensitiveBytes(v any) (b []byte, null bool, err error) {
	switch x := v.(type) {
	case nil:
		return nil, true, nil
	case string:
		return []byte(x), false, nil
	case []byte:
		return x, false, nil
	case mysql.TypedBytes:
		switch x.Type {
		case mysql.MYSQL_TYPE_VARCHAR, mysql.MYSQL_TYPE_VAR_STRING, mysql.MYSQL_TYPE_STRING,
			mysql.MYSQL_TYPE_TINY_BLOB, mysql.MYSQL_TYPE_MEDIUM_BLOB, mysql.MYSQL_TYPE_LONG_BLOB,
			mysql.MYSQL_TYPE_BLOB:
			return x.Bytes, false, nil
		}
		return nil, false, unsupported("parameter type not allowed for a sensitive column")
	case float32:
		return formatFloat(float64(x), 32)
	case float64:
		return formatFloat(x, 64)
	}
	if s, ok := intString(v); ok {
		return []byte(s), false, nil
	}
	return nil, false, unsupported("parameter type not allowed for a sensitive column")
}

func formatFloat(f float64, bits int) ([]byte, bool, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, false, unsupported("parameter value not allowed for a sensitive column")
	}
	return []byte(strconv.FormatFloat(f, 'f', -1, bits)), false, nil
}

func intString(v any) (string, bool) {
	switch x := v.(type) {
	case int:
		return strconv.FormatInt(int64(x), 10), true
	case int8:
		return strconv.FormatInt(int64(x), 10), true
	case int16:
		return strconv.FormatInt(int64(x), 10), true
	case int32:
		return strconv.FormatInt(int64(x), 10), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case uint:
		return strconv.FormatUint(uint64(x), 10), true
	case uint8:
		return strconv.FormatUint(uint64(x), 10), true
	case uint16:
		return strconv.FormatUint(uint64(x), 10), true
	case uint32:
		return strconv.FormatUint(uint64(x), 10), true
	case uint64:
		return strconv.FormatUint(x, 10), true
	}
	return "", false
}

var canonicalInt = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

// CanonicalSubject returns the subject id (D19) of an explicit subject
// value, in the form CAST(column AS CHAR) returns it on read. Values that
// could be stored in another form are rejected.
func CanonicalSubject(s Subject, v any) (string, error) {
	bad := unsupported("subject value not allowed")
	var text string
	switch x := v.(type) {
	case nil:
		return "", bad
	case string:
		text = x
	case []byte:
		text = string(x)
	case mysql.TypedBytes:
		switch x.Type {
		case mysql.MYSQL_TYPE_VARCHAR, mysql.MYSQL_TYPE_VAR_STRING, mysql.MYSQL_TYPE_STRING:
			text = string(x.Bytes)
		default:
			return "", bad
		}
	case float32:
		return integralFloat(s, float64(x))
	case float64:
		return integralFloat(s, x)
	default:
		t, ok := intString(v)
		if !ok {
			return "", bad
		}
		text = t
	}
	switch s.Kind {
	case SubjectInt, SubjectUint:
		if !canonicalInt.MatchString(text) {
			return "", bad
		}
		// The value must fit the column, or a non-strict sql_mode stores
		// another id than the one the ciphertexts are bound to.
		bits := intBits(s.Type)
		if s.Kind == SubjectUint {
			if _, err := strconv.ParseUint(text, 10, bits); err != nil {
				return "", bad
			}
		} else if _, err := strconv.ParseInt(text, 10, bits); err != nil {
			return "", bad
		}
		if text == "0" && s.AutoIncrement {
			return "", bad
		}
		return text, nil
	case SubjectString:
		if text == "" || strings.TrimSpace(text) != text {
			return "", bad
		}
		if n, ok := DeclaredLength(s.Type); ok && utf8.RuneCountInString(text) > n {
			return "", bad
		}
		return text, nil
	}
	return "", bad
}

// integralFloat accepts a float subject (drivers such as mysql2 send every
// number as DOUBLE) only for integer columns and only when it is an exact
// integer within the float's precision.
func integralFloat(s Subject, f float64) (string, error) {
	const limit = 1 << 53
	if (s.Kind != SubjectInt && s.Kind != SubjectUint) || f != math.Trunc(f) || f <= -limit || f >= limit {
		return "", unsupported("subject value not allowed")
	}
	return CanonicalSubject(s, int64(f))
}

var declaredLen = regexp.MustCompile(`^\s*(?:var)?char\s*\(\s*([0-9]+)\s*\)`)

// DeclaredLength returns n for a declared type varchar(n) or char(n).
func DeclaredLength(typ string) (int, bool) {
	m := declaredLen.FindStringSubmatch(strings.ToLower(typ))
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}
