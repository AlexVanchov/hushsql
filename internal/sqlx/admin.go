package sqlx

import (
	"strings"
	"unicode"

	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/ast"
)

// CodeAdmin rejects administrative statements and system schemas. All proxy
// sessions share one backend account, so MySQL's grants do not separate them.
const CodeAdmin = "HSH007"

func admin(msg string) *Reject { return &Reject{Code: CodeAdmin, Msg: msg} }

var errAdmin = admin("administrative statement or system schema not permitted")

const infoSchema = "information_schema"

// deniedSchemas may not be referenced at all.
var deniedSchemas = map[string]bool{"mysql": true, "performance_schema": true, "sys": true}

// infoSchemaTables are the metadata tables clients may read. Tables that
// show other sessions (PROCESSLIST, INNODB_*), stored values
// (COLUMN_STATISTICS) or server files are left out, as is anything unknown.
var infoSchemaTables = map[string]bool{
	"administrable_role_authorizations": true, "applicable_roles": true, "character_sets": true,
	"check_constraints": true, "collation_character_set_applicability": true, "collations": true,
	"column_privileges": true, "columns": true, "columns_extensions": true, "enabled_roles": true,
	"engines": true, "events": true, "key_column_usage": true, "keywords": true, "parameters": true,
	"partitions": true, "referential_constraints": true, "role_column_grants": true,
	"role_routine_grants": true, "role_table_grants": true, "routines": true, "schema_privileges": true,
	"schemata": true, "schemata_extensions": true, "st_geometry_columns": true,
	"st_spatial_reference_systems": true, "st_units_of_measure": true, "statistics": true,
	"table_constraints": true, "table_constraints_extensions": true, "table_privileges": true,
	"tables": true, "tables_extensions": true, "triggers": true, "user_attributes": true,
	"user_privileges": true, "view_routine_usage": true, "view_table_usage": true, "views": true,
}

// deniedBare are denied without a qualifier too, in case the name resolves
// against information_schema.
var deniedBare = map[string]bool{"processlist": true}

// deniedFuncs read server files, wait, or take locks every session of the
// shared backend account can see and block on.
var deniedFuncs = map[string]bool{
	"load_file": true, "sleep": true, "benchmark": true,
	"get_lock": true, "release_lock": true, "release_all_locks": true, "is_free_lock": true, "is_used_lock": true,
	"master_pos_wait": true, "source_pos_wait": true, "wait_for_executed_gtid_set": true,
	"wait_until_sql_thread_after_gtids": true,
}

// tableOptionsAllowed are the table options any table may carry. Left out:
// what reaches files or other servers (CONNECTION, DATA DIRECTORY,
// TABLESPACE, UNION) and anything unknown.
var tableOptionsAllowed = map[ast.TableOptionType]bool{
	ast.TableOptionEngine: true, ast.TableOptionCharset: true, ast.TableOptionCollate: true,
	ast.TableOptionAutoIncrement: true, ast.TableOptionComment: true, ast.TableOptionAvgRowLength: true,
	ast.TableOptionCheckSum: true, ast.TableOptionCompression: true, ast.TableOptionKeyBlockSize: true,
	ast.TableOptionMaxRows: true, ast.TableOptionMinRows: true, ast.TableOptionDelayKeyWrite: true,
	ast.TableOptionRowFormat: true, ast.TableOptionStatsPersistent: true, ast.TableOptionStatsAutoRecalc: true,
	ast.TableOptionStatsSamplePages: true, ast.TableOptionPackKeys: true,
}

// fold lower-cases a name the way MySQL compares system schema names; it
// errs towards matching.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case 'İ', 'ı':
			return 'i'
		case 'ſ':
			return 's'
		}
		return unicode.ToLower(r)
	}, strings.TrimRight(s, " "))
}

// DeniedSchema reports whether statements may not name the schema.
func DeniedSchema(name string) bool { return deniedSchemas[fold(name)] }

// ReservedDatabase reports whether name may not be a session's database:
// unqualified names must never resolve to a system schema.
func ReservedDatabase(name string) bool {
	n := fold(name)
	return deniedSchemas[n] || n == infoSchema
}

// FieldListAllowed reports whether COM_FIELD_LIST may describe the table.
func FieldListAllowed(table string) bool {
	n := fold(table)
	return !deniedBare[n] && !hiddenTables[n] && !strings.Contains(n, ".")
}

var showAllowed = map[ast.ShowStmtType]bool{
	ast.ShowEngines: true, ast.ShowDatabases: true, ast.ShowTables: true, ast.ShowTableStatus: true,
	ast.ShowColumns: true, ast.ShowWarnings: true, ast.ShowErrors: true, ast.ShowCharset: true,
	ast.ShowVariables: true, ast.ShowStatus: true, ast.ShowCollation: true, ast.ShowCreateTable: true,
	ast.ShowCreateView: true, ast.ShowCreateDatabase: true, ast.ShowGrants: true, ast.ShowTriggers: true,
	ast.ShowProcedureStatus: true, ast.ShowFunctionStatus: true, ast.ShowIndex: true, ast.ShowEvents: true,
	ast.ShowPrivileges: true,
}

// stmtAllowed is the list of statement kinds that may reach the backend;
// every other kind is treated as administrative.
func stmtAllowed(stmt ast.StmtNode, depth int) bool {
	switch s := stmt.(type) {
	case *ast.SelectStmt, *ast.SetOprStmt, *ast.InsertStmt, *ast.UpdateStmt, *ast.DeleteStmt, *ast.DoStmt,
		*ast.CreateTableStmt, *ast.AlterTableStmt, *ast.DropTableStmt, *ast.TruncateTableStmt,
		*ast.RenameTableStmt, *ast.CreateIndexStmt, *ast.DropIndexStmt, *ast.CreateViewStmt,
		*ast.BeginStmt, *ast.CommitStmt, *ast.RollbackStmt, *ast.SavepointStmt, *ast.ReleaseSavepointStmt,
		*ast.SetStmt, *ast.AnalyzeTableStmt, *ast.OptimizeTableStmt, *ast.LockTablesStmt, *ast.UnlockTablesStmt:
		return true
	case *ast.UseStmt:
		return !ReservedDatabase(s.DBName)
	case *ast.CreateDatabaseStmt:
		return !ReservedDatabase(s.Name.O)
	case *ast.DropDatabaseStmt:
		return !ReservedDatabase(s.Name.O)
	case *ast.AlterDatabaseStmt:
		return !ReservedDatabase(s.Name.O)
	case *ast.ShowStmt:
		if s.Tp == ast.ShowGrants && (s.User != nil && !s.User.CurrentUser || len(s.Roles) > 0) {
			return false
		}
		return showAllowed[s.Tp]
	case *ast.ExplainStmt:
		if depth > 0 || s.Explore || s.SQLDigest != "" || s.ReplayerFile != "" || s.Stmt == nil {
			return false
		}
		return stmtAllowed(s.Stmt, depth+1)
	}
	return false
}

// adminCheck applies the deny list to one parsed statement, whatever the
// policy protects.
func adminCheck(stmt ast.StmtNode) *Reject {
	if !stmtAllowed(stmt, 0) {
		return errAdmin
	}
	f := collect(stmt)
	if f.global || f.intoFile {
		return errAdmin
	}
	for _, s := range f.schemas {
		if DeniedSchema(s) {
			return errAdmin
		}
	}
	for _, tn := range f.tables {
		name := fold(tn.Name.O)
		switch schema := fold(tn.Schema.O); {
		case schema == infoSchema:
			if !infoSchemaTables[name] {
				return errAdmin
			}
		case schema == "" && deniedBare[name]:
			return errAdmin
		}
	}
	for _, fc := range f.funcs {
		if deniedFuncs[fold(fc.FnName.O)] {
			return errAdmin
		}
	}
	for _, o := range f.tableOpts {
		// InnoDB only: other engines write outside the data directory's
		// transactions (MyISAM, CSV), drop rows (BLACKHOLE) or call out (FEDERATED).
		if !tableOptionsAllowed[o.Tp] || (o.Tp == ast.TableOptionEngine && !strings.EqualFold(o.StrValue, "innodb")) {
			return errAdmin
		}
	}
	return nil
}

// dynamicSQL reports statements whose effect cannot be read from the AST.
func dynamicSQL(stmt ast.StmtNode) bool {
	switch stmt.(type) {
	case *ast.PrepareStmt, *ast.ExecuteStmt, *ast.DeallocateStmt, *ast.CallStmt, *ast.LoadDataStmt,
		*ast.ImportIntoStmt, *ast.ProcedureInfo:
		return true
	}
	return false
}

// Guard is the check for servers without protected tables: the statement
// must parse as one statement the deny list accepts. It returns nil to pass.
func Guard(sql string) (rej *Reject) {
	defer func() {
		if r := recover(); r != nil {
			rej = unparseable("statement could not be classified")
		}
	}()
	if hasVersionComment(sql) {
		return unparseable("version comments are not allowed")
	}
	r, hint := scanText(sql)
	if r != nil {
		return r
	}
	p := parsers.Get().(*parser.Parser)
	stmts, _, err := p.ParseSQL(sql)
	parsers.Put(p)
	if err != nil {
		return unparseable("statement could not be parsed")
	}
	if len(stmts) != 1 {
		return unparseable("exactly one statement is required")
	}
	if dynamicSQL(stmts[0]) {
		return unparseable("statement type is not allowed")
	}
	if s, ok := stmts[0].(*ast.SetStmt); ok {
		if err := checkSet(s); err != nil {
			return err.(*Reject)
		}
	}
	if hint {
		return errAdmin
	}
	return adminCheck(stmts[0])
}
