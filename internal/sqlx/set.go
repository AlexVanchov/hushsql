package sqlx

import (
	"strings"

	"github.com/pingcap/tidb/pkg/parser/ast"
	"github.com/pingcap/tidb/pkg/parser/charset"
	driver "github.com/pingcap/tidb/pkg/parser/test_driver"
)

// allowedCharsets are the client character sets whose lexing the parser
// shares with MySQL (D33).
var allowedCharsets = map[string]bool{
	"utf8mb4": true, "utf8": true, "utf8mb3": true, "latin1": true, "ascii": true, "binary": true,
}

// AllowedCharset reports whether a client character set is allowed (D33).
func AllowedCharset(name string) bool { return allowedCharsets[strings.ToLower(name)] }

var forbiddenModes = map[string]bool{
	"ANSI_QUOTES": true, "NO_BACKSLASH_ESCAPES": true, "PIPES_AS_CONCAT": true, "ANSI": true,
	"HIGH_NOT_PRECEDENCE": true,
}

// checkSet applies D33 and rejects the subject token in any SET that is
// not a lone assignment of it (D37).
func checkSet(s *ast.SetStmt) error {
	for _, v := range s.Variables {
		name := strings.ToLower(v.Name)
		switch {
		case v.Name == ast.SetNames || v.Name == ast.SetCharset:
			if err := checkCharsetValue(v.Value, false); err != nil {
				return err
			}
			if v.ExtendValue != nil {
				if err := checkCharsetValue(v.ExtendValue, true); err != nil {
					return err
				}
			}
		case !v.IsSystem:
			if name == TokenVar {
				return unparseable("subject token must be set on its own")
			}
		case name == "sql_mode":
			if err := checkSQLMode(v.Value); err != nil {
				return err
			}
		case name == "character_set_client" || name == "character_set_connection":
			if err := checkCharsetValue(v.Value, false); err != nil {
				return err
			}
		case name == "collation_connection":
			if err := checkCharsetValue(v.Value, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func literalString(e ast.ExprNode) (string, bool, bool) {
	switch x := e.(type) {
	case *ast.DefaultExpr:
		return "", true, true
	case *driver.ValueExpr:
		if x.Kind() == driver.KindString {
			return x.GetString(), false, true
		}
	case *ast.ColumnNameExpr:
		// SET NAMES utf8mb4 and SET x = ident parse the bare word as a name.
		if x.Name.Table.L == "" && x.Name.Schema.L == "" {
			return x.Name.Name.O, false, true
		}
	}
	return "", false, false
}

func checkCharsetValue(e ast.ExprNode, collation bool) error {
	bad := unparseable("character set not allowed")
	if e == nil {
		return nil
	}
	s, isDefault, ok := literalString(e)
	if !ok {
		return bad
	}
	if isDefault || strings.EqualFold(s, "default") {
		return nil
	}
	if collation {
		col, err := charset.GetCollationByName(s)
		if err != nil || !AllowedCharset(col.CharsetName) {
			return bad
		}
		return nil
	}
	if !AllowedCharset(s) {
		return bad
	}
	return nil
}

func checkSQLMode(e ast.ExprNode) error {
	bad := unparseable("sql_mode value not allowed")
	switch x := e.(type) {
	case *ast.DefaultExpr:
		return nil
	case *driver.ValueExpr:
		if x.Kind() != driver.KindString {
			return bad
		}
		for _, m := range strings.Split(x.GetString(), ",") {
			if forbiddenModes[strings.ToUpper(strings.TrimSpace(m))] {
				return bad
			}
		}
		return nil
	}
	return bad
}
