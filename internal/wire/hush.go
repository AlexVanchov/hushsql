package wire

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/audit"
	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/metrics"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
	"github.com/AlexVanchov/hushsql/internal/subject"
)

const (
	fullMask      = "****"
	savepointName = "__hush_sp"
	varPrefix     = "@" + sqlx.ReservedVarPrefix + "_p"
	// utf8mb4_0900_ai_ci, the collation reported for sensitive columns (D35).
	sensitiveCollation = 255
	// maxMailRows caps the messages one SEND_MAIL statement may send.
	maxMailRows = 100
	mailQueued  = "queued"
	mailFailed  = "failed"
)

// Mailer sends SEND_MAIL messages (D41); *actions.Mailer implements it.
type Mailer interface {
	// Send delivers one message, giving up at deadline (zero: none).
	Send(deadline time.Time, to, template string, vars map[string]string) error
	HasTemplate(name string) bool
}

// Options are the M3 components; a nil member turns its feature off
// (no verifier: no token is ever valid; no budgets: nothing is revealed).
type Options struct {
	Verifier *subject.Verifier
	Budgets  *policy.Budgets
	Shapes   *policy.ShapeRegistry
	Audit    *audit.Log
	Now      func() time.Time
	Mailer   Mailer          // nil: every SEND_MAIL row fails
	Approver policy.Approver // nil: policy.NoApproval

	// AuditAttempt writes an "attempt" entry before a statement on a
	// protected table runs; if that fails the statement is not executed.
	AuditAttempt bool
}

// shared is the state common to all sessions of a server.
type shared struct {
	pol *policy.Policy
	cr  *crypt.Engine
	opt Options
	lim policy.Limits
	gen atomic.Uint64 // bumped by every DDL statement (D22)
}

// NewEngineFactory returns the session engine for pol: pass-through when no
// table is protected, else the classifying engine.
func NewEngineFactory(pol *policy.Policy, cr *crypt.Engine, opt Options) EngineFactory {
	if pol == nil || len(pol.Tables) == 0 {
		return PassThrough
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Approver == nil {
		opt.Approver = policy.NoApproval{}
	}
	sh := &shared{pol: pol, cr: cr, opt: opt, lim: pol.Limits.WithDefaults()}
	return func(s *Session) (Engine, error) {
		if cr == nil {
			return nil, mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: no key provider")
		}
		return &hushEngine{sh: sh, sess: s, role: s.Role, be: s.Backend.Conn, cache: map[string][]sqlx.Column{}}, nil
	}
}

type hushEngine struct {
	sh     *shared
	sess   *Session
	role   string
	be     *client.Conn
	cache  map[string][]sqlx.Column
	gen    uint64
	claims *subject.Claims
	stats  revealStats
	mail   *mailRun
}

// mailRun is the state of the running SEND_MAIL statement.
type mailRun struct {
	vars   []map[string]string // per result column
	failed bool
	// The backend deadline does not cover deliveries.
	deadline time.Time
}

// revealStats describe the reveal decisions of the running statement.
type revealStats struct {
	revealed int
	denied   bool // a reveal was refused only for lack of budget
}

type hushStmt struct {
	sql  string
	plan *sqlx.Plan
	gen  uint64
}

func hshErr(r *sqlx.Reject) error {
	return mysql.NewError(mysql.ER_UNKNOWN_ERROR, r.Code+": "+r.Msg)
}

// scrubErr keeps the code and SQL state of a backend error on a protected
// table but drops its message, which can quote stored or blind-index bytes.
func scrubErr(err error) error {
	var me *mysql.MyError
	if errors.As(err, &me) {
		return &mysql.MyError{Code: me.Code, State: me.State, Message: "hushsql: statement on a protected table failed"}
	}
	return err
}

// toClientErr keeps MySQL errors and rejections, and hides everything else.
func toClientErr(err error) error {
	var r *sqlx.Reject
	if errors.As(err, &r) {
		return hshErr(r)
	}
	return err
}

// classify is the one place every statement's classification passes
// through: shapes are checked and rejections audited here.
func (e *hushEngine) classify(sql string) (*sqlx.Plan, error) {
	plan, err := sqlx.Classify(sql, e.sh.pol, e.columns)
	if err != nil {
		return nil, err
	}
	if reg := e.sh.opt.Shapes; reg != nil {
		if reg.Mode() == policy.ShapesEnforce {
			if !reg.Known(e.role, plan.Shape) {
				return plan, e.reject(plan, &sqlx.Reject{Code: sqlx.CodeUnknownShape, Msg: "unknown statement shape"})
			}
		} else if plan.Action != sqlx.ActionReject {
			if err := reg.Learn(e.role, plan.Shape); err != nil {
				slog.Error("shape registry not written", "error", err.Error())
				return nil, errShapes
			}
		}
	}
	if plan.Action == sqlx.ActionReject {
		return plan, e.reject(plan, plan.Reject)
	}
	if r := e.limited(plan); r != nil {
		return plan, e.reject(plan, r)
	}
	if plan.Indexes != nil {
		hit, err := e.blindIndexes(plan.Indexes)
		if err != nil {
			return nil, err
		}
		if hit {
			return plan, e.reject(plan, errIndex)
		}
	}
	return plan, nil
}

var (
	errShapes = mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: shape registry unavailable")
	errAudit  = mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: audit log unavailable")
)

// reject audits a rejection and returns its client error.
func (e *hushEngine) reject(plan *sqlx.Plan, r *sqlx.Reject) error {
	if err := e.audit(plan, "rejected:"+r.Code); err != nil {
		return err
	}
	return hshErr(r)
}

// audit appends one entry for plan; a failure fails the statement.
func (e *hushEngine) audit(plan *sqlx.Plan, outcome string) error {
	var cols []string
	for _, c := range plan.Sensitive {
		if len(plan.Tables) == 1 {
			c = strings.TrimPrefix(c, plan.Tables[0]+".")
		}
		cols = append(cols, c)
	}
	return e.auditCols(plan, outcome, cols)
}

func (e *hushEngine) auditCols(plan *sqlx.Plan, outcome string, cols []string) error {
	l := e.sh.opt.Audit
	if l == nil {
		return nil
	}
	ent := audit.Entry{Role: e.role, Shape: plan.Shape, Table: strings.Join(plan.Tables, ","), Outcome: outcome, Columns: cols}
	if e.claims != nil {
		ent.Subject = e.claims.Sub
	}
	if err := l.Append(ent); err != nil {
		metrics.AuditFailures.Inc()
		slog.Error("audit entry not written", "error", err.Error())
		return errAudit
	}
	return nil
}

// finish audits a statement that touched a protected table (D40, D47).
func (e *hushEngine) finish(plan *sqlx.Plan, r *mysql.Result, err error) (*mysql.Result, error) {
	if err != nil {
		var rj *sqlx.Reject
		if errors.As(err, &rj) {
			return nil, e.reject(plan, rj)
		}
		return nil, e.failed(plan, err)
	}
	if len(plan.Tables) == 0 {
		return r, nil
	}
	if plan.Stmt != nil && plan.Stmt.Result.HasActions() {
		return e.finishMail(plan, r)
	}
	outcome := "ok"
	if plan.Stmt != nil && plan.Stmt.Result != nil {
		outcome = "masked"
		if e.stats.revealed > 0 {
			outcome = "revealed"
		}
	}
	if err := e.audit(plan, outcome); err != nil {
		return nil, err
	}
	if e.stats.denied {
		metrics.BudgetOverruns.Inc()
		if err := e.audit(plan, sqlx.CodeBudget); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// finishMail audits a SEND_MAIL statement (D41, D47): one entry for the
// action columns, plus the usual read entry when ordinary sensitive columns
// were returned with it.
func (e *hushEngine) finishMail(plan *sqlx.Plan, r *mysql.Result) (*mysql.Result, error) {
	res := plan.Stmt.Result
	var acts, reads []string
	for i, c := range res.Cols {
		if c == nil {
			continue
		}
		if res.Actions[i] != nil {
			acts = append(acts, c.Column)
		} else {
			reads = append(reads, c.Column)
		}
	}
	outcome := mailQueued
	if e.mail == nil || e.mail.failed {
		outcome = mailFailed
	}
	if err := e.auditCols(plan, outcome, acts); err != nil {
		return nil, err
	}
	if len(reads) > 0 {
		outcome = "masked"
		if e.stats.revealed > 0 {
			outcome = "revealed"
		}
		if err := e.auditCols(plan, outcome, reads); err != nil {
			return nil, err
		}
	}
	if e.stats.denied {
		if err := e.auditCols(plan, sqlx.CodeBudget, reads); err != nil {
			return nil, err
		}
	}
	return r, nil
}

var (
	errNotPermitted = &sqlx.Reject{Code: sqlx.CodeNotPermitted, Msg: "action not permitted for this role"}
	errNotApproved  = &sqlx.Reject{Code: sqlx.CodeNotPermitted, Msg: "action not approved"}
	errTemplate     = &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "unknown mail template"}
	errMailVars     = &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "mail variables must be a flat JSON object of strings, numbers or booleans"}
	errMailRows     = &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "too many rows for SEND_MAIL"}
)

// startMail checks a SEND_MAIL statement before anything is fetched or
// sent (D41): role action, approval hook, templates and variables.
func (e *hushEngine) startMail(plan *sqlx.Plan, res *sqlx.Result, args []any) error {
	role := e.sh.pol.Roles[e.role]
	if role == nil || !role.Can(policy.ActionSendMail) {
		return errNotPermitted
	}
	var cols []string
	for i, a := range res.Actions {
		if a != nil {
			cols = append(cols, res.Cols[i].Column)
		}
	}
	ap := e.sh.opt.Approver
	if ap == nil {
		ap = policy.NoApproval{}
	}
	req := policy.ApprovalRequest{
		Role:   e.role,
		Action: policy.ActionSendMail,
		Table:  strings.Join(plan.Tables, ","),
		Column: strings.Join(cols, ","),
		Shape:  plan.Shape,
	}
	if ap.Approve(context.Background(), req) != nil {
		return errNotApproved
	}
	run := &mailRun{vars: make([]map[string]string, len(res.Actions))}
	for i, a := range res.Actions {
		if a == nil {
			continue
		}
		if !e.hasTemplate(a.Template) {
			return errTemplate
		}
		if a.Vars != nil {
			if raw, _ := a.Vars.Resolve(args); policy.Over(valueLen(raw), e.sh.lim.MaxMailJSONBytes) {
				return limitReject("mail_json_bytes")
			}
		}
		vars, err := mailVars(a.Vars, args)
		if err != nil {
			return err
		}
		run.vars[i] = vars
	}
	limit := time.Duration(e.sh.lim.StatementTimeout)
	if limit <= 0 {
		limit = time.Duration(policy.DefaultLimits().StatementTimeout)
	}
	run.deadline = time.Now().Add(limit)
	e.mail = run
	return nil
}

func (e *hushEngine) hasTemplate(name string) bool {
	if m := e.sh.opt.Mailer; m != nil {
		return m.HasTemplate(name)
	}
	return e.sh.pol.SMTP.Templates[name] != nil
}

// mailVars decodes the optional JSON argument of SEND_MAIL.
func mailVars(v *sqlx.Value, args []any) (map[string]string, error) {
	out := map[string]string{}
	if v == nil {
		return out, nil
	}
	raw, err := v.Resolve(args)
	if err != nil {
		return nil, err
	}
	var b []byte
	switch x := raw.(type) {
	case string:
		b = []byte(x)
	case []byte:
		b = x
	case mysql.TypedBytes:
		switch x.Type {
		case mysql.MYSQL_TYPE_VARCHAR, mysql.MYSQL_TYPE_VAR_STRING, mysql.MYSQL_TYPE_STRING,
			mysql.MYSQL_TYPE_TINY_BLOB, mysql.MYSQL_TYPE_MEDIUM_BLOB, mysql.MYSQL_TYPE_LONG_BLOB,
			mysql.MYSQL_TYPE_BLOB:
			b = x.Bytes
		default:
			return nil, errMailVars
		}
	default:
		return nil, errMailVars
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, errMailVars
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errMailVars
	}
	for k, val := range obj {
		switch x := val.(type) {
		case string:
			out[k] = x
		case json.Number:
			out[k] = x.String()
		case bool:
			out[k] = strconv.FormatBool(x)
		default:
			return nil, errMailVars
		}
	}
	return out, nil
}

// sendCell decrypts one stored recipient inside the server and sends the
// message; the plaintext never leaves this function.
func (e *hushEngine) sendCell(col *sqlx.Sensitive, act *sqlx.MailAction, i int, subject string, c cell) string {
	m := e.sh.opt.Mailer
	if m != nil && e.mail != nil && !c.null && len(c.val) > 0 && subject != "" && time.Now().Before(e.mail.deadline) {
		if pt, err := e.sh.cr.Decrypt(col.Table, col.Column, subject, c.val); err == nil {
			if m.Send(e.mail.deadline, string(pt), act.Template, e.mail.vars[i]) == nil {
				return mailQueued
			}
		}
	}
	if e.mail != nil {
		e.mail.failed = true
	}
	return mailFailed
}

// setToken is D37: the token is verified here and never forwarded.
func (e *hushEngine) setToken(plan *sqlx.Plan, args []any) (*mysql.Result, error) {
	e.claims = nil
	v, err := plan.Token.Resolve(args)
	if err != nil {
		var rj *sqlx.Reject
		if errors.As(err, &rj) {
			return nil, e.reject(plan, rj)
		}
		return nil, err
	}
	tok := ""
	switch v.(type) {
	case nil, string, []byte, mysql.TypedBytes:
		b, _, err := sqlx.SensitiveBytes(v)
		if err != nil {
			return nil, e.reject(plan, errBadToken)
		}
		tok = string(b)
	default:
		return nil, e.reject(plan, errBadToken)
	}
	if tok != "" {
		c, err := e.sh.opt.Verifier.Verify(tok, e.sh.opt.Now())
		if err != nil {
			return nil, e.reject(plan, errBadToken)
		}
		e.claims = c
	}
	var st uint16
	if e.be.IsAutoCommit() {
		st |= mysql.SERVER_STATUS_AUTOCOMMIT
	}
	if e.be.IsInTransaction() {
		st |= mysql.SERVER_STATUS_IN_TRANS
	}
	return &mysql.Result{Status: st}, nil
}

var errBadToken = &sqlx.Reject{Code: sqlx.CodeBadToken, Msg: "invalid subject token"}

func (e *hushEngine) after(plan *sqlx.Plan) {
	if plan.DDL {
		e.sh.gen.Add(1)
	}
	if plan.Kind == sqlx.KindUse {
		e.DBChanged()
	}
}

// DBChanged drops cached schemas looked up without a schema qualifier.
func (e *hushEngine) DBChanged() {
	e.cache = map[string][]sqlx.Column{}
}

func (e *hushEngine) columns(schema, table string) ([]sqlx.Column, error) {
	if g := e.sh.gen.Load(); g != e.gen {
		e.cache = map[string][]sqlx.Column{}
		e.gen = g
	}
	key := strings.ToLower(schema) + "." + strings.ToLower(table)
	if cols, ok := e.cache[key]; ok {
		return cols, nil
	}
	q := "SHOW COLUMNS FROM " + quoteIdent(table)
	if schema != "" {
		q += " FROM " + quoteIdent(schema)
	}
	r, err := e.be.Execute(q)
	if err != nil {
		return nil, err
	}
	if r.Resultset == nil {
		return nil, mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: schema lookup failed")
	}
	var cols []sqlx.Column
	for i := range r.Values {
		name, err1 := r.GetString(i, 0)
		typ, err2 := r.GetString(i, 1)
		extra, err3 := r.GetString(i, 5)
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: schema lookup failed")
		}
		cols = append(cols, sqlx.Column{
			Name:          name,
			Type:          typ,
			AutoIncrement: strings.Contains(strings.ToLower(extra), "auto_increment"),
		})
	}
	e.cache[key] = cols
	return cols, nil
}

func quoteIdent(s string) string {
	return "`" + strings.ReplaceAll(s, "`", "``") + "`"
}

func (e *hushEngine) Query(sql string) (*mysql.Result, error) {
	plan, err := e.classify(sql)
	if err != nil {
		return nil, err
	}
	switch plan.Action {
	case sqlx.ActionToken:
		return e.setToken(plan, nil)
	case sqlx.ActionPass:
		r, err := e.be.Execute(plan.Pass)
		e.after(plan)
		return r, err
	}
	if err := e.attempt(plan); err != nil {
		return nil, err
	}
	r, err := e.run(plan, nil, true)
	e.after(plan)
	r, err = e.finish(plan, r, err)
	return r, toClientErr(err)
}

// FieldList refuses protected tables: the command is not a statement, so
// it would describe them without a shape or an audit entry of its own.
func (e *hushEngine) FieldList(table, wildcard string) ([]*mysql.Field, error) {
	if t := e.sh.pol.Table(table); t != nil {
		plan := &sqlx.Plan{Tables: []string{strings.ToLower(t.Name)}}
		return nil, e.reject(plan, &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "COM_FIELD_LIST is not supported on a protected table"})
	}
	return e.be.FieldList(table, wildcard)
}

var errIndex = &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "this index of a protected table cannot be changed"}

// blindIndexes reports whether one of the named indexes covers a
// blind-index column: dropping it loses the UNIQUE the client declared.
func (e *hushEngine) blindIndexes(ic *sqlx.IndexCheck) (bool, error) {
	q := "SELECT INDEX_NAME, COLUMN_NAME FROM information_schema.STATISTICS WHERE TABLE_NAME = ? AND TABLE_SCHEMA = "
	args := []any{ic.Table}
	if ic.Schema == "" {
		q += "DATABASE()"
	} else {
		q += "?"
		args = append(args, ic.Schema)
	}
	r, err := e.be.Execute(q, args...)
	if err != nil {
		return false, scrubErr(err)
	}
	if r.Resultset == nil {
		return false, mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: schema lookup failed")
	}
	for i := range r.Values {
		index, err1 := r.GetString(i, 0)
		column, err2 := r.GetString(i, 1)
		if err1 != nil || err2 != nil {
			return false, mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: schema lookup failed")
		}
		if !strings.HasSuffix(strings.ToLower(column), sqlx.BidxSuffix) {
			continue
		}
		for _, n := range ic.Names {
			if strings.EqualFold(n, index) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (e *hushEngine) Prepare(sql string) (*Prepared, error) {
	plan, err := e.classify(sql)
	if err != nil {
		return nil, err
	}
	if plan.Action == sqlx.ActionPass {
		return (&passThrough{be: e.be}).Prepare(plan.Pass)
	}
	h := &hushStmt{sql: sql, plan: plan, gen: e.sh.gen.Load()}
	p := &Prepared{Params: plan.Params, Handle: h}
	if plan.Action == sqlx.ActionToken || plan.Stmt == nil {
		return p, nil
	}
	st, err := e.be.Prepare(plan.Stmt.SQL)
	if err != nil {
		e.clearDiagnostics()
		return nil, scrubErr(err)
	}
	defer st.Close()
	if st.Params != len(plan.Stmt.Args) {
		return nil, hshErr(&sqlx.Reject{Code: sqlx.CodeUnparseable, Msg: "statement could not be prepared"})
	}
	fields := st.RawColumnFields
	if res := plan.Stmt.Result; res != nil {
		if len(fields) != res.Hidden+1 {
			return nil, hshErr(&sqlx.Reject{Code: sqlx.CodeUnparseable, Msg: "statement could not be prepared"})
		}
		out := make([][]byte, 0, res.Hidden)
		for i := 0; i < res.Hidden; i++ {
			if res.Cols[i] == nil {
				out = append(out, fields[i])
				continue
			}
			if a := actionAt(res, i); a != nil {
				out = append(out, actionField(a.Name).Dump())
				continue
			}
			f := &mysql.Field{}
			if err := f.Parse(fields[i]); err != nil {
				return nil, err
			}
			out = append(out, sensitiveField(f, res.Cols[i]).Dump())
		}
		fields = out
	}
	p.Columns = len(fields)
	p.ColumnFields = fields
	return p, nil
}

func (e *hushEngine) Execute(ps *Prepared, args []any) (*mysql.Result, error) {
	h, ok := ps.Handle.(*hushStmt)
	if !ok {
		return (&passThrough{be: e.be}).Execute(ps, args)
	}
	if len(args) != h.plan.Params {
		return nil, mysql.NewDefaultError(mysql.ER_WRONG_ARGUMENTS, "mysqld_stmt_execute")
	}
	plan := h.plan
	if plan.Action == sqlx.ActionToken {
		return e.setToken(plan, args)
	}
	if g := e.sh.gen.Load(); g != h.gen {
		np, err := e.classify(h.sql)
		if err != nil {
			return nil, err
		}
		if np.Action != sqlx.ActionRewrite || np.Params != plan.Params || columnCount(np) != columnCount(plan) {
			return nil, mysql.NewDefaultError(mysql.ER_NEED_REPREPARE)
		}
		h.plan, h.gen, plan = np, g, np
	}
	if err := e.attempt(plan); err != nil {
		return nil, err
	}
	r, err := e.run(plan, args, false)
	e.after(plan)
	r, err = e.finish(plan, r, err)
	return r, toClientErr(err)
}

func columnCount(p *sqlx.Plan) int {
	if p.Stmt == nil || p.Stmt.Result == nil {
		return -1
	}
	return len(p.Stmt.Result.Cols)
}

func (e *hushEngine) CloseStmt(ps *Prepared) error {
	if _, ok := ps.Handle.(*hushStmt); ok {
		return nil
	}
	return (&passThrough{be: e.be}).CloseStmt(ps)
}

func (e *hushEngine) run(plan *sqlx.Plan, args []any, text bool) (*mysql.Result, error) {
	r, err := e.runPlan(plan, args, text)
	if r != nil {
		// The info text would describe the rewritten statements.
		r.StatusMessage = ""
	}
	var me *mysql.MyError
	if errors.As(err, &me) || (err == nil && r != nil && resultWarnings(r) > 0) {
		e.clearDiagnostics()
	}
	return r, scrubErr(err)
}

// clearDiagnostics empties the backend's diagnostics area, so that SHOW
// WARNINGS and SHOW ERRORS cannot return the messages scrubErr drops.
func (e *hushEngine) clearDiagnostics() {
	_, _ = e.be.Execute("DO 0")
}

func (e *hushEngine) runPlan(plan *sqlx.Plan, args []any, text bool) (*mysql.Result, error) {
	e.stats = revealStats{}
	e.mail = nil
	switch {
	case plan.Insert != nil:
		return e.runInsert(plan.Insert, args)
	case plan.Update != nil:
		return e.runUpdate(plan.Update, args)
	case plan.Stmt != nil:
		return e.runStmt(plan, plan.Stmt, args, text)
	}
	return nil, &sqlx.Reject{Code: sqlx.CodeUnparseable, Msg: "statement could not be classified"}
}

func (e *hushEngine) runStmt(plan *sqlx.Plan, st *sqlx.Stmt, args []any, text bool) (*mysql.Result, error) {
	acting := st.Result.HasActions()
	if acting {
		if err := e.startMail(plan, st.Result, args); err != nil {
			return nil, err
		}
	}
	if err := e.check(st.Args, args); err != nil {
		return nil, err
	}
	bargs, err := e.bind(st.Args, args, "")
	if err != nil {
		return nil, err
	}
	var r *mysql.Result
	binaryRows := false
	switch {
	case text && len(bargs) == 0:
		r, err = e.be.Execute(st.SQL)
	case text && plan.Kind == sqlx.KindSelect:
		r, err = e.viaVariables(st, bargs)
	case text:
		r, err = e.be.Execute(st.SQL, bargs...)
	default:
		r, err = e.execBinary(st.SQL, bargs)
		binaryRows = true
	}
	if err != nil {
		return nil, err
	}
	// The rows are already in memory, bounded by the byte limit of the read.
	if r.Resultset != nil && policy.Over(len(r.RowDatas), e.sh.lim.MaxResultRows) {
		return nil, limitReject("result_rows")
	}
	if st.Result != nil && r.Resultset != nil && len(r.Fields) > 0 {
		if acting {
			n := 0
			for _, a := range st.Result.Actions {
				if a != nil {
					n++
				}
			}
			if len(r.RowDatas)*n > maxMailRows {
				return nil, errMailRows
			}
		}
		return e.mask(r, st.Result, binaryRows)
	}
	if acting {
		return nil, &sqlx.Reject{Code: sqlx.CodeUnparseable, Msg: "unexpected result shape"}
	}
	return r, nil
}

func (e *hushEngine) execBinary(sql string, args []any) (*mysql.Result, error) {
	st, err := e.be.Prepare(sql)
	if err != nil {
		return nil, err
	}
	r, err := st.Execute(args...)
	cerr := st.Close()
	if err != nil {
		return nil, err
	}
	if cerr != nil {
		return nil, cerr
	}
	return r, nil
}

// viaVariables runs a text-protocol SELECT that needs binary parameters: the
// parameters go into session variables through a prepared SET, the query
// runs as text so the client gets text rows, and the variables are cleared.
func (e *hushEngine) viaVariables(st *sqlx.Stmt, args []any) (*mysql.Result, error) {
	set := make([]string, len(args))
	clear := make([]string, len(args))
	var q strings.Builder
	for i := range args {
		name := varPrefix + strconv.Itoa(i)
		set[i] = name + "=?"
		clear[i] = name + "=NULL"
		q.WriteString(st.Parts[i])
		q.WriteString(name)
	}
	q.WriteString(st.Parts[len(args)])
	if _, err := e.be.Execute("SET "+strings.Join(set, ","), args...); err != nil {
		return nil, err
	}
	r, qerr := e.be.Execute(q.String())
	_, cerr := e.be.Execute("SET " + strings.Join(clear, ","))
	if qerr != nil {
		return nil, qerr
	}
	if cerr != nil {
		return nil, cerr
	}
	return r, nil
}

// check validates every sensitive value before anything is written.
func (e *hushEngine) check(slots []sqlx.Arg, args []any) error {
	for _, a := range slots {
		if a.Kind != sqlx.ArgBidx && a.Kind != sqlx.ArgCipher {
			continue
		}
		v, err := a.Value.Resolve(args)
		if err != nil {
			return err
		}
		b, null, err := sqlx.SensitiveBytes(v)
		if err != nil || null {
			if err != nil {
				return err
			}
			continue
		}
		if a.Kind == sqlx.ArgCipher {
			if n, ok := sqlx.DeclaredLength(a.Col.Type); ok && utf8.RuneCount(b) > n {
				return &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "value too long for a sensitive column"}
			}
		}
	}
	return nil
}

// bind fills the backend parameters of a statement; subject is the row
// subject used for ciphertexts and ArgSubject.
func (e *hushEngine) bind(slots []sqlx.Arg, args []any, subject string) ([]any, error) {
	out := make([]any, len(slots))
	for i, a := range slots {
		switch a.Kind {
		case sqlx.ArgParam:
			v, err := a.Value.Resolve(args)
			if err != nil {
				return nil, err
			}
			out[i] = v
		case sqlx.ArgSubject:
			if subject == "" {
				return nil, &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "row has no subject"}
			}
			out[i] = subject
		case sqlx.ArgBidx, sqlx.ArgCipher:
			v, err := a.Value.Resolve(args)
			if err != nil {
				return nil, err
			}
			b, null, err := sqlx.SensitiveBytes(v)
			if err != nil {
				return nil, err
			}
			if null {
				out[i] = nil
				continue
			}
			if a.Kind == sqlx.ArgBidx {
				norm, err := crypt.Normalize(a.Col.Normalize, string(b))
				if err != nil {
					return nil, &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "value not allowed for a sensitive column"}
				}
				bidx, err := e.blindIndex(a, []byte(norm))
				if err != nil {
					return nil, errCrypto
				}
				out[i] = bidx
				continue
			}
			if subject == "" {
				return nil, &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "row has no subject"}
			}
			ct, err := e.sh.cr.Encrypt(a.Col.Table, a.Col.Column, subject, b)
			if err != nil {
				return nil, errCrypto
			}
			out[i] = ct
		}
	}
	return out, nil
}

var errCrypto = mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: encryption failed")

type txScope struct {
	savepoint bool
}

// begin opens a transaction, or a savepoint when the client already has
// one open or runs with autocommit off, so its own state is kept.
func (e *hushEngine) begin() (*txScope, error) {
	if e.be.IsInTransaction() || !e.be.IsAutoCommit() {
		if _, err := e.be.Execute("SAVEPOINT " + savepointName); err != nil {
			return nil, err
		}
		return &txScope{savepoint: true}, nil
	}
	if _, err := e.be.Execute("BEGIN"); err != nil {
		return nil, err
	}
	return &txScope{}, nil
}

func (e *hushEngine) commit(tx *txScope) (*mysql.Result, error) {
	if tx.savepoint {
		return e.be.Execute("RELEASE SAVEPOINT " + savepointName)
	}
	return e.be.Execute("COMMIT")
}

func (e *hushEngine) rollback(tx *txScope) {
	if tx.savepoint {
		if _, err := e.be.Execute("ROLLBACK TO SAVEPOINT " + savepointName); err == nil {
			_, _ = e.be.Execute("RELEASE SAVEPOINT " + savepointName)
		}
		return
	}
	_, _ = e.be.Execute("ROLLBACK")
}

// runInsert is D28/D29.
func (e *hushEngine) runInsert(ip *sqlx.InsertPlan, args []any) (*mysql.Result, error) {
	subjects := make([]string, len(ip.Rows))
	for i, row := range ip.Rows {
		if err := e.check(row.Insert.Args, args); err != nil {
			return nil, err
		}
		if row.Fill != nil {
			if err := e.check(row.Fill.Args, args); err != nil {
				return nil, err
			}
		}
		if row.Subject != nil {
			v, err := row.Subject.Resolve(args)
			if err != nil {
				return nil, err
			}
			s, err := sqlx.CanonicalSubject(ip.Subject, v)
			if err != nil {
				return nil, err
			}
			subjects[i] = s
		}
	}
	var tx *txScope
	if len(ip.Rows) > 1 || ip.Rows[0].Fill != nil {
		var err error
		if tx, err = e.begin(); err != nil {
			return nil, err
		}
	}
	res := &mysql.Result{}
	var last *mysql.Result
	err := func() error {
		for i, row := range ip.Rows {
			bargs, err := e.bind(row.Insert.Args, args, subjects[i])
			if err != nil {
				return err
			}
			r, err := e.execBinary(row.Insert.SQL, bargs)
			if err != nil {
				return err
			}
			last = r
			res.AffectedRows += r.AffectedRows
			res.Warnings += r.Warnings
			if res.InsertId == 0 {
				res.InsertId = r.InsertId
			}
			if row.Subject != nil || row.Fill == nil {
				continue
			}
			if r.InsertId == 0 {
				return &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "new row id unknown"}
			}
			bargs, err = e.bind(row.Fill.Args, args, strconv.FormatUint(r.InsertId, 10))
			if err != nil {
				return err
			}
			fr, err := e.execBinary(row.Fill.SQL, bargs)
			if err != nil {
				return err
			}
			if fr.AffectedRows != 1 {
				return &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "new row could not be written"}
			}
			last = fr
		}
		return nil
	}()
	if err != nil {
		if tx != nil {
			e.rollback(tx)
		}
		return nil, err
	}
	if tx != nil {
		if last, err = e.commit(tx); err != nil {
			return nil, err
		}
	}
	res.Status = last.Status
	return res, nil
}

// runUpdate is D30 for an UPDATE that sets a sensitive column.
func (e *hushEngine) runUpdate(up *sqlx.UpdatePlan, args []any) (*mysql.Result, error) {
	if err := e.check(up.Select.Args, args); err != nil {
		return nil, err
	}
	if err := e.check(up.Row.Args, args); err != nil {
		return nil, err
	}
	sargs, err := e.bind(up.Select.Args, args, "")
	if err != nil {
		return nil, err
	}
	tx, err := e.begin()
	if err != nil {
		return nil, err
	}
	res := &mysql.Result{}
	err = func() error {
		r, err := e.execBinary(up.Select.SQL, sargs)
		if err != nil {
			return err
		}
		var subjects []string
		seen := map[string]bool{}
		if r.Resultset != nil {
			for i := range r.Values {
				if r.Values[i][0].Type == mysql.FieldValueTypeNull {
					return &sqlx.Reject{Code: sqlx.CodeUnsupported, Msg: "row has no subject"}
				}
				s, err := r.GetString(i, 0)
				if err != nil {
					return err
				}
				if !seen[s] {
					seen[s] = true
					subjects = append(subjects, s)
				}
			}
		}
		for _, s := range subjects {
			bargs, err := e.bind(up.Row.Args, args, s)
			if err != nil {
				return err
			}
			rr, err := e.execBinary(up.Row.SQL, bargs)
			if err != nil {
				return err
			}
			res.AffectedRows += rr.AffectedRows
			res.Warnings += rr.Warnings
		}
		return nil
	}()
	if err != nil {
		e.rollback(tx)
		return nil, err
	}
	last, err := e.commit(tx)
	if err != nil {
		return nil, err
	}
	res.Status = last.Status
	return res, nil
}

// mask rebuilds a result set: sensitive columns get their declared type and
// a per-cell value from cellValue, the hidden subject column is stripped.
func (e *hushEngine) mask(r *mysql.Result, res *sqlx.Result, binaryRows bool) (*mysql.Result, error) {
	if len(r.Fields) != res.Hidden+1 {
		return nil, &sqlx.Reject{Code: sqlx.CodeUnparseable, Msg: "unexpected result shape"}
	}
	warnings := resultWarnings(r)
	fields := make([]*mysql.Field, res.Hidden)
	for i := range fields {
		if a := actionAt(res, i); a != nil {
			fields[i] = actionField(a.Name)
		} else if res.Cols[i] != nil {
			fields[i] = sensitiveField(r.Fields[i], res.Cols[i])
		} else {
			fields[i] = r.Fields[i]
		}
	}
	split := make([][]cell, len(r.RowDatas))
	for i, rd := range r.RowDatas {
		cells, err := splitRow(rd, r.Fields, binaryRows)
		if err != nil {
			return nil, err
		}
		split[i] = cells
	}
	rows := make([]mysql.RowData, 0, len(r.RowDatas))
	for _, cells := range split {
		subject := ""
		if h := cells[res.Hidden]; !h.null {
			subject = string(h.val)
		}
		out := cells[:res.Hidden]
		for i, col := range res.Cols {
			if col == nil {
				continue
			}
			if a := actionAt(res, i); a != nil {
				out[i] = stringCell(e.sendCell(col, a, i, subject, out[i]))
				continue
			}
			if out[i].null {
				continue
			}
			out[i] = stringCell(e.cellValue(col, subject, out[i].val))
		}
		rows = append(rows, joinRow(out, binaryRows))
	}
	return &mysql.Result{
		Status:   r.Status,
		Warnings: warnings,
		Resultset: &mysql.Resultset{
			Fields:   fields,
			RowDatas: rows,
		},
	}, nil
}

// reveal decides whether a decrypted cell is shown in plaintext (D38): a
// token valid now, its sub equal to the row subject, and a budget unit.
func (e *hushEngine) reveal(col *sqlx.Sensitive, subject string) bool {
	c := e.claims
	if c == nil || !c.ValidAt(e.sh.opt.Now()) {
		return false
	}
	if c.Tbl != "" && !strings.EqualFold(c.Tbl, col.Table) {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(c.Sub), []byte(subject)) != 1 {
		return false
	}
	// Revocation is re-checked at use, like expiry, and before any budget is spent.
	if e.sh.opt.Verifier.Revoked(c, e.sh.opt.Now()) {
		return false
	}
	if !e.takeBudget() {
		e.stats.denied = true
		return false
	}
	e.stats.revealed++
	metrics.Reveals.Inc()
	return true
}

// cellValue returns what the client sees for one stored sensitive cell.
func (e *hushEngine) cellValue(col *sqlx.Sensitive, subject string, stored []byte) string {
	if len(stored) == 0 || subject == "" {
		return fullMask
	}
	pt, err := e.sh.cr.Decrypt(col.Table, col.Column, subject, stored)
	if err != nil {
		return fullMask
	}
	if e.reveal(col, subject) {
		return string(pt)
	}
	metrics.Masks.Inc()
	return policy.Mask(col.Mask, string(pt))
}

// sensitiveField reports a sensitive column as its declared type (D35).
func sensitiveField(f *mysql.Field, col *sqlx.Sensitive) *mysql.Field {
	n, ok := sqlx.DeclaredLength(col.Type)
	if !ok {
		n = 255
	}
	nf := *f
	nf.Data = nil
	nf.Type = mysql.MYSQL_TYPE_VAR_STRING
	nf.Charset = sensitiveCollation
	nf.ColumnLength = uint32(n * 4)
	nf.Flag &^= mysql.BINARY_FLAG | mysql.BLOB_FLAG
	nf.Decimal = 0
	nf.DefaultValue = nil
	nf.DefaultValueLength = 0
	return &nf
}

func actionAt(res *sqlx.Result, i int) *sqlx.MailAction {
	if i < len(res.Actions) {
		return res.Actions[i]
	}
	return nil
}

// actionField describes a SEND_MAIL result column: a computed, never NULL
// VAR_STRING holding "queued" or "failed".
func actionField(name string) *mysql.Field {
	return &mysql.Field{
		Name:         []byte(name),
		Type:         mysql.MYSQL_TYPE_VAR_STRING,
		Charset:      sensitiveCollation,
		ColumnLength: uint32(len(mailQueued) * 4),
		Flag:         mysql.NOT_NULL_FLAG,
	}
}
