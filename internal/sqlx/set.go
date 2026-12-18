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

// allowedModes change neither MySQL's reading of a statement nor the parser's, which runs with none.
var allowedModes = map[string]bool{
	"ALLOW_INVALID_DATES": true, "ERROR_FOR_DIVISION_BY_ZERO": true, "NO_AUTO_VALUE_ON_ZERO": true,
	"NO_DIR_IN_CREATE": true, "NO_ENGINE_SUBSTITUTION": true, "NO_UNSIGNED_SUBTRACTION": true,
	"NO_ZERO_DATE": true, "NO_ZERO_IN_DATE": true, "ONLY_FULL_GROUP_BY": true,
	"PAD_CHAR_TO_FULL_LENGTH": true, "STRICT_ALL_TABLES": true, "STRICT_TRANS_TABLES": true,
	"TIME_TRUNCATE_FRACTIONAL": true, "TRADITIONAL": true,
}

// Exact names only: MySQL's own matching follows the collation.
func AllowedSQLMode(v string) bool {
	if v == "" {
		return true
	}
	for _, m := range strings.Split(v, ",") {
		if !allowedModes[strings.ToUpper(m)] {
			return false
		}
	}
	return true
}

// SetsSQLMode reports a SET whose text holds sql_mode: only SET assigns it, and the name cannot be written another way.
func SetsSQLMode(sql string) bool {
	const name = "sql_mode"
	for i := 0; i+len(name) <= len(sql); i++ {
		if sql[i]|0x20 == 's' && strings.EqualFold(sql[i:i+len(name)], name) {
			spans, ok := lexSpans(sql)
			// Text that does not scan is not sent; in doubt the mode is read.
			return !ok || len(spans) == 0 || strings.EqualFold(sql[spans[0].start:spans[0].end], "SET")
		}
	}
	return false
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
		case name == "character_set_results":
			if x, ok := v.Value.(*driver.ValueExpr); ok && x.Kind() == driver.KindNull {
				break
			}
			if err := checkCharsetValue(v.Value, false); err != nil {
				return err
			}
		case name == "collation_connection":
			if err := checkCharsetValue(v.Value, true); err != nil {
				return err
			}
		case name == "innodb_lock_wait_timeout":
			if !intUpTo(v.Value, maxLockWait) {
				return errAdmin
			}
		case !sessionVars[name]:
			// Not on the list: it could lift the statement time limit, grow
			// backend memory or change what the server's own statements do.
			return errAdmin
		}
	}
	return nil
}

// maxLockWait is MySQL's default innodb_lock_wait_timeout: a session may
// shorten its lock waits, not extend them.
const maxLockWait = 50

// sessionVars are the system variables a client may set for its session,
// besides the ones checkSet looks at by value.
var sessionVars = map[string]bool{
	"autocommit": true, "time_zone": true,
	// The parser's names for SET [SESSION] TRANSACTION, then MySQL's own.
	"tx_isolation": true, "tx_isolation_one_shot": true, "tx_read_only": true,
	"transaction_isolation": true, "transaction_read_only": true,
	"foreign_key_checks": true, "sql_safe_updates": true, "sql_notes": true, "sql_quote_show_create": true,
	"wait_timeout": true, "interactive_timeout": true, "net_read_timeout": true, "net_write_timeout": true,
	"group_concat_max_len": true, "lc_time_names": true, "default_week_format": true, "div_precision_increment": true,
}

// intUpTo reports an integer literal in 1..max, or DEFAULT.
func intUpTo(e ast.ExprNode, max int64) bool {
	switch x := e.(type) {
	case *ast.DefaultExpr:
		return true
	case *driver.ValueExpr:
		switch x.Kind() {
		case driver.KindInt64:
			return x.GetInt64() >= 1 && x.GetInt64() <= max
		case driver.KindUint64:
			return x.GetUint64() >= 1 && x.GetUint64() <= uint64(max)
		}
	}
	return false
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
		// The backend's global mode: checked when the session opens and after the statement.
		return nil
	case *driver.ValueExpr:
		if !plainString(x) {
			return bad
		}
		if !AllowedSQLMode(x.GetString()) {
			return bad
		}
		return nil
	}
	return bad
}
