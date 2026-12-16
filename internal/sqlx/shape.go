package sqlx

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"strings"

	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/ast"
	driver "github.com/pingcap/tidb/pkg/parser/test_driver"
)

// TokenVar is the session variable that carries the subject token (D37).
const TokenVar = "subject_token"

const tokenMention = "@" + TokenVar

// ShapeText is the statement with literals replaced by '?', IN-lists
// collapsed, identifiers and keywords lower-cased and comments dropped.
func ShapeText(sql string) string {
	n := parser.NormalizeKeepHint(sql)
	n = " " + n + " "
	n = strings.ReplaceAll(n, " in ( ? ) ", " in ( ... ) ")
	return strings.TrimSpace(n)
}

// Fingerprint is the hex SHA-256 shape (D39) of a statement that may not
// parse.
func Fingerprint(sql string) string {
	return shapeHash(ShapeText(sql), nil)
}

// shapeHash mixes in identifiers the normalized text cannot represent
// unambiguously (quoted names with a backtick, odd user-variable names).
func shapeHash(text string, odd []string) string {
	h := sha256.New()
	h.Write([]byte(text))
	var lp [4]byte
	for _, s := range odd {
		binary.BigEndian.PutUint32(lp[:], uint32(len(s)))
		h.Write(lp[:])
		h.Write([]byte(s))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// mentionsToken reports how many tokens of a shape text name the token
// variable.
func mentionsToken(text string) int {
	n := 0
	for _, f := range strings.Fields(text) {
		if f == tokenMention {
			n++
		}
	}
	return n
}

var ciStrType = reflect.TypeOf(ast.CIStr{})

// oddNames lists identifiers under n that contain a backtick and user
// variables whose names are not plain words.
func oddNames(n ast.Node) []string {
	var out []string
	seen := map[uintptr]bool{}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Ptr:
			if v.IsNil() || seen[v.Pointer()] {
				return
			}
			seen[v.Pointer()] = true
			if v.CanInterface() {
				switch x := v.Interface().(type) {
				case *ast.VariableExpr:
					if !x.IsSystem && !plainWord(x.Name) {
						out = append(out, "@"+x.Name)
					}
				case *ast.VariableAssignment:
					if !x.IsSystem && !plainWord(x.Name) {
						out = append(out, "@"+x.Name)
					}
				}
			}
			walk(v.Elem())
		case reflect.Struct:
			if v.Type() == ciStrType {
				if s := v.Field(0).String(); strings.Contains(s, "`") {
					out = append(out, s)
				}
				return
			}
			t := v.Type()
			for i := 0; i < v.NumField(); i++ {
				if sf := t.Field(i); sf.IsExported() || sf.Anonymous {
					walk(v.Field(i))
				}
			}
		case reflect.Slice, reflect.Array:
			if v.Kind() == reflect.Slice && v.IsNil() {
				return
			}
			k := v.Type().Elem().Kind()
			if k != reflect.Ptr && k != reflect.Interface && k != reflect.Struct && k != reflect.Slice {
				return
			}
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i))
			}
		}
	}
	walk(reflect.ValueOf(n))
	return out
}

func plainWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c == '.') {
			return false
		}
	}
	return true
}

// tokenPlan recognises SET @subject_token = <string literal | ? | NULL>
// (D37); ok is false when stmt is not an assignment of the token.
func tokenPlan(stmt ast.StmtNode) (*Plan, bool, error) {
	s, ok := stmt.(*ast.SetStmt)
	if !ok || len(s.Variables) != 1 {
		return nil, false, nil
	}
	v := s.Variables[0]
	if v.IsSystem || v.IsGlobal || v.IsInstance || !strings.EqualFold(v.Name, TokenVar) {
		return nil, false, nil
	}
	plan := &Plan{Action: ActionToken, Kind: KindSubjectToken, Token: &Value{Param: -1}}
	switch x := v.Value.(type) {
	case *driver.ParamMarkerExpr:
		plan.Params = 1
		plan.Token.Param = 0
	case *driver.ValueExpr:
		switch {
		case x.Kind() == driver.KindNull:
		case plainString(x):
			plan.Token.Lit = x.GetString()
		default:
			return nil, true, unparseable("subject token must be a string literal, a parameter or NULL")
		}
	default:
		return nil, true, unparseable("subject token must be a string literal, a parameter or NULL")
	}
	return plan, true, nil
}
