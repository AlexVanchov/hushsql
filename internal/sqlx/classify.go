package sqlx

import (
	"sort"
	"strings"
	"sync"

	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/ast"
	"github.com/pingcap/tidb/pkg/parser/mysql"
	driver "github.com/pingcap/tidb/pkg/parser/test_driver"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

var parsers = sync.Pool{New: func() any { return parser.New() }}

// Classify parses one client statement and decides how it runs (see Plan).
// A non-nil error is a schema lookup failure, returned unchanged.
func Classify(sql string, pol *policy.Policy, schema SchemaFunc) (plan *Plan, err error) {
	text := ShapeText(sql)
	shape := shapeHash(text, nil)
	var c *classifier
	defer func() {
		if r := recover(); r != nil {
			plan, err = rejectPlan(unparseable("statement could not be classified")), nil
		}
		if plan != nil {
			plan.Shape, plan.ShapeText = shape, text
			if plan.Action == ActionReject && c != nil && c.plan != nil {
				plan.Tables = c.plan.Tables
				for k := range c.sens {
					plan.Sensitive = append(plan.Sensitive, k)
				}
				sort.Strings(plan.Sensitive)
			}
		}
	}()
	if hasVersionComment(sql) {
		return rejectPlan(unparseable("version comments are not allowed")), nil
	}
	clean, hint, r := cleanText(sql)
	if r != nil {
		return rejectPlan(r), nil
	}
	// The shape of the text that runs (D184), not of what the client wrote around it.
	text = ShapeText(shapeSource(sql, clean))
	shape = shapeHash(text, nil)
	stmt, r := parseClean(clean)
	if r != nil {
		return rejectPlan(r), nil
	}
	if odd := oddNames(stmt); len(odd) > 0 {
		shape = shapeHash(text, odd)
	}
	if tp, ok, terr := tokenPlan(stmt); ok {
		if terr != nil {
			return rejectPlan(terr.(*Reject)), nil
		}
		if mentionsToken(text) != 1 {
			return rejectPlan(unparseable("subject token used in an unsupported position")), nil
		}
		return tp, nil
	}
	if mentionsToken(text) > 0 {
		return rejectPlan(unparseable("subject token used in an unsupported position")), nil
	}
	if r := reservedNames(stmt); r != nil {
		return rejectPlan(r), nil
	}
	c = &classifier{pol: pol, schema: schema, stmt: stmt, clean: clean}
	plan, err = c.run()
	if err != nil {
		if r, ok := err.(*Reject); ok {
			return rejectPlan(r), nil
		}
		return nil, err
	}
	if hint {
		return rejectPlan(errAdmin), nil
	}
	if r := adminCheck(stmt); r != nil {
		return rejectPlan(r), nil
	}
	return plan, nil
}

// shapeSource keeps registries learned before D197 valid: text after a final semicolon has always put it into the shape.
func shapeSource(sql, clean string) string {
	if strings.HasSuffix(clean, ";") && !strings.HasSuffix(sql, ";") {
		return clean + " "
	}
	return clean
}

// reservedNames rejects user variables the server uses or that MySQL may
// fold onto them (it compares user variable names accent-insensitively), and
// the table that shows every session's user variables.
// hiddenTables show other sessions' user variables, backend error messages
// or locked index values, which can hold blind indexes.
var hiddenTables = map[string]bool{
	"user_variables_by_thread":       true,
	"events_statements_current":      true,
	"events_statements_history":      true,
	"events_statements_history_long": true,
	"data_locks":                     true,
}

func reservedNames(stmt ast.StmtNode) *Reject {
	f := collect(stmt)
	for _, v := range f.userVars {
		l := strings.TrimRight(strings.ToLower(v), " ") // MySQL ignores trailing spaces in names
		if !isASCII(v) || strings.HasPrefix(l, ReservedVarPrefix) || l == TokenVar {
			return unparseable("user variable name not allowed")
		}
	}
	for _, tn := range f.tables {
		if hiddenTables[tn.Name.L] {
			return unparseable("table not allowed")
		}
	}
	return nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// cleanText is the statement rebuilt from the parser's tokens: what is parsed and passed on (D184).
func cleanText(sql string) (clean string, hint bool, rej *Reject) {
	rej, hint = scanText(sql)
	if rej != nil {
		return "", false, rej
	}
	clean, h, rej := tokenText(sql)
	if rej != nil {
		return "", false, rej
	}
	// The rebuilt text must be its own rebuild: nothing left to skip.
	if again, _, r := tokenText(clean); r != nil || again != clean {
		return "", false, unparseable("statement could not be parsed")
	}
	return clean, hint || h, nil
}

// The parser reuses the list it returns: the statement is taken out before the parser is pooled.
func parseClean(clean string) (ast.StmtNode, *Reject) {
	p := parsers.Get().(*parser.Parser)
	stmts, _, err := p.ParseSQL(clean)
	var stmt ast.StmtNode
	if err == nil && len(stmts) == 1 {
		stmt = stmts[0]
	}
	n := len(stmts)
	parsers.Put(p)
	if err != nil {
		return nil, unparseable("statement could not be parsed")
	}
	if n != 1 {
		return nil, unparseable("exactly one statement is required")
	}
	return stmt, nil
}

func parseOne(sql string) (ast.StmtNode, error) {
	stmt, r := parseClean(sql)
	if r != nil {
		return nil, unparseable("statement could not be rewritten")
	}
	return stmt, nil
}

// plainString reports a string literal without a charset introducer.
func plainString(v *driver.ValueExpr) bool {
	return v.Kind() == driver.KindString && v.Type.GetFlag()&mysql.UnderScoreCharsetFlag == 0
}

func rejectPlan(r *Reject) *Plan { return &Plan{Action: ActionReject, Reject: r} }

func hasVersionComment(sql string) bool {
	for i := 0; i+2 < len(sql); i++ {
		if sql[i] != '/' || sql[i+1] != '*' {
			continue
		}
		switch c := sql[i+2]; c {
		case '!':
			return true
		case 'M', 'm', 'T', 't':
			if i+3 < len(sql) && sql[i+3] == '!' {
				return true
			}
		}
	}
	return false
}

type classifier struct {
	pol    *policy.Policy
	schema SchemaFunc
	stmt   ast.StmtNode
	clean  string // the text that was parsed (cleanText)
	f      *facts
	b      *builder
	plan   *Plan
	// protected tables touched, by policy name
	touched map[string]*policy.Table
	// accepted column references to sensitive or blind-index columns
	accepted map[*ast.ColumnName]bool
	sens     map[string]bool
	// SEND_MAIL calls accepted as select-list actions (D41)
	mailOK map[*ast.FuncCallExpr]bool
}

func (c *classifier) run() (*Plan, error) {
	c.f = collect(c.stmt)
	c.plan = &Plan{Params: len(c.f.params)}
	c.b = newBuilder(c.f.params)
	c.accepted = map[*ast.ColumnName]bool{}
	c.sens = map[string]bool{}
	c.touched = map[string]*policy.Table{}
	c.mailOK = map[*ast.FuncCallExpr]bool{}
	if _, ok := c.stmt.(ast.DDLNode); ok {
		c.plan.DDL = true
		c.plan.Kind = KindDDL
	}

	switch s := c.stmt.(type) {
	case *ast.PrepareStmt, *ast.ExecuteStmt, *ast.DeallocateStmt, *ast.CallStmt, *ast.LoadDataStmt,
		*ast.ImportIntoStmt:
		return nil, unparseable("statement type is not allowed")
	case *ast.SetStmt:
		c.plan.Kind = KindSet
		if err := checkSet(s); err != nil {
			return nil, err
		}
	case *ast.UseStmt:
		c.plan.Kind = KindUse
	case *ast.ProcedureInfo:
		return nil, unparseable("statement type is not allowed")
	case *ast.DropDatabaseStmt, *ast.AlterDatabaseStmt:
		// Would remove or change protected tables without naming one.
		if len(c.pol.Tables) > 0 {
			return nil, errAdmin
		}
	}

	for _, tn := range c.f.tables {
		if t := c.pol.Table(tn.Name.L); t != nil {
			c.touched[strings.ToLower(tn.Name.L)] = t
		}
	}
	if len(c.touched) == 0 {
		if len(c.f.sendMail) > 0 {
			return nil, errSendMail
		}
		c.plan.Action = ActionPass
		c.plan.Pass = c.clean
		return c.plan, nil
	}
	for name := range c.touched {
		c.plan.Tables = append(c.plan.Tables, name)
	}
	sort.Strings(c.plan.Tables)
	c.plan.Action = ActionRewrite

	var err error
	switch s := c.stmt.(type) {
	case *ast.SelectStmt:
		c.plan.Kind = KindSelect
		err = c.selectStmt(s)
	case *ast.SetOprStmt:
		c.plan.Kind = KindSelect
		err = c.otherSelect()
	case *ast.InsertStmt:
		c.plan.Kind = KindInsert
		err = c.insertStmt(s)
	case *ast.UpdateStmt:
		c.plan.Kind = KindUpdate
		err = c.updateStmt(s)
	case *ast.DeleteStmt:
		c.plan.Kind = KindDelete
		err = c.deleteStmt(s)
	case *ast.CreateTableStmt:
		err = c.createTable(s)
	case *ast.DropTableStmt:
		if s.IsView {
			err = unsupported("statement not supported on a protected table")
			break
		}
		err = c.plain()
	case *ast.DropIndexStmt:
		err = c.dropIndex(s)
	case *ast.TruncateTableStmt, *ast.LockTablesStmt:
		err = c.plain()
	case *ast.AlterTableStmt:
		err = c.alterTable(s)
	case *ast.CreateIndexStmt:
		err = c.createIndex(s)
	case *ast.ShowStmt:
		err = c.plain()
	case *ast.ExplainStmt:
		if _, ok := s.Stmt.(*ast.ShowStmt); !ok {
			err = unsupported("statement not supported on a protected table")
			break
		}
		err = c.plain()
	default:
		err = unsupported("statement not supported on a protected table")
	}
	if err != nil {
		return nil, err
	}
	for _, fc := range c.f.sendMail {
		if !c.mailOK[fc] {
			return nil, errSendMail
		}
	}
	for k := range c.sens {
		c.plan.Sensitive = append(c.plan.Sensitive, k)
	}
	sort.Strings(c.plan.Sensitive)
	return c.plan, nil
}

// forbidden reports whether a column name may refer to a sensitive,
// blind-index or hidden column of a touched protected table.
func (c *classifier) forbidden(name string) bool {
	name = strings.ToLower(name)
	if name == HiddenSubject || strings.HasSuffix(name, BidxSuffix) {
		return true
	}
	for _, t := range c.touched {
		if t.Column(name) != nil {
			return true
		}
	}
	return false
}

// scan rejects any reference under n to a sensitive, blind-index or hidden
// column that was not accepted by a rule, and any hidden alias.
func (c *classifier) scan(n ast.Node) error {
	f := collect(n)
	for _, cn := range f.cols {
		if c.forbidden(cn.Name.L) && !c.accepted[cn] {
			return unsupported("sensitive column used in an unsupported position")
		}
	}
	for _, a := range f.aliases {
		if a == HiddenSubject || strings.HasSuffix(a, BidxSuffix) {
			return unsupported("reserved alias")
		}
	}
	return nil
}

// plain re-serializes a statement that needs no rewriting (D24).
func (c *classifier) plain() error {
	if err := c.scan(c.stmt); err != nil {
		return err
	}
	return c.single(c.stmt, nil)
}

func (c *classifier) single(n ast.Node, res *Result) error {
	if err := c.b.replace(n); err != nil {
		return err
	}
	sql, err := restore(n)
	if err != nil {
		return err
	}
	st, err := c.b.finish(sql)
	if err != nil {
		return err
	}
	st.Result = res
	c.plan.Stmt = &st
	return nil
}

// otherSelect is D26: a SELECT that is not simple passes only if it cannot
// return or compare a sensitive column.
func (c *classifier) otherSelect() error {
	if len(c.f.wild) > 0 {
		return unsupported("wildcard over a protected table in a complex query")
	}
	if c.f.natural {
		return unsupported("natural join over a protected table")
	}
	for _, cn := range c.f.cols {
		if c.forbidden(cn.Name.L) {
			return unsupported("sensitive column in a complex query")
		}
	}
	if err := c.checkSelectKinds(c.stmt); err != nil {
		return err
	}
	if err := c.scan(c.stmt); err != nil {
		return err
	}
	return c.single(c.stmt, nil)
}

func (c *classifier) checkSelectKinds(n ast.Node) error {
	var bad bool
	walkSelects(n, func(s *ast.SelectStmt) {
		if s.Kind != ast.SelectStmtKindSelect {
			bad = true
		}
	})
	if bad {
		return unsupported("TABLE or VALUES over a protected table")
	}
	return nil
}

func walkSelects(n ast.Node, fn func(*ast.SelectStmt)) {
	n.Accept(&selectVisitor{fn: fn})
}

type selectVisitor struct{ fn func(*ast.SelectStmt) }

func (v *selectVisitor) Enter(n ast.Node) (ast.Node, bool) {
	if s, ok := n.(*ast.SelectStmt); ok {
		v.fn(s)
	}
	return n, false
}

func (v *selectVisitor) Leave(n ast.Node) (ast.Node, bool) { return n, true }

// singleTable returns the only table of a FROM/UPDATE/DELETE clause.
func singleTable(refs *ast.TableRefsClause) (*ast.TableSource, *ast.TableName, bool) {
	if refs == nil || refs.TableRefs == nil || refs.TableRefs.Right != nil {
		return nil, nil, false
	}
	ts, ok := refs.TableRefs.Left.(*ast.TableSource)
	if !ok {
		return nil, nil, false
	}
	tn, ok := ts.Source.(*ast.TableName)
	if !ok || tn.AsOf != nil || tn.TableSample != nil || len(tn.PartitionNames) > 0 {
		return nil, nil, false
	}
	return ts, tn, true
}

// target is the protected table a statement works on.
type target struct {
	t      *policy.Table
	key    string // policy name, lower case
	tn     *ast.TableName
	qual   string // alias, or table name
	schema string
}

func (c *classifier) target(ts *ast.TableSource, tn *ast.TableName) *target {
	key := strings.ToLower(tn.Name.L)
	t := c.touched[key]
	if t == nil {
		return nil
	}
	q := ts.AsName.L
	if q == "" {
		q = tn.Name.L
	}
	return &target{t: t, key: key, tn: tn, qual: q, schema: tn.Schema.L}
}

// qualOK reports whether a column qualifier refers to the target.
func (tg *target) qualOK(cn *ast.ColumnName) bool {
	if cn.Table.L == "" {
		return cn.Schema.L == ""
	}
	if cn.Table.L != tg.qual {
		return false
	}
	return cn.Schema.L == "" || cn.Schema.L == tg.schema || tg.schema == ""
}

func (tg *target) sensitive(name string) *Sensitive {
	col := tg.t.Column(name)
	if col == nil {
		return nil
	}
	return &Sensitive{
		Table:     tg.key,
		Column:    strings.ToLower(col.Name),
		Normalize: col.Normalize,
		Mask:      col.Mask,
		Type:      col.Type,
	}
}

func (c *classifier) touch(s *Sensitive) {
	c.sens[s.Table+"."+s.Column] = true
}

// sensitiveValue accepts a plain string literal or a client marker as the
// value of a sensitive column; nullOK also accepts NULL.
func (c *classifier) sensitiveValue(e ast.ExprNode, nullOK bool) (Value, bool) {
	switch v := e.(type) {
	case *driver.ParamMarkerExpr:
		return c.b.paramValue(v), true
	case *driver.ValueExpr:
		switch v.Kind() {
		case driver.KindString:
			if !plainString(v) {
				return Value{}, false
			}
			return Value{Param: -1, Lit: v.GetString()}, true
		case driver.KindNull:
			if nullOK {
				return Value{Param: -1}, true
			}
		}
	}
	return Value{}, false
}
