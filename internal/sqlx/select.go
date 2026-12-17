package sqlx

import (
	"strings"

	"github.com/pingcap/tidb/pkg/parser/ast"
	"github.com/pingcap/tidb/pkg/parser/opcode"
	driver "github.com/pingcap/tidb/pkg/parser/test_driver"
)

const sendMailName = "send_mail"

var errSendMail = unsupported("SEND_MAIL is allowed only as a select-list item over a sensitive column of a simple SELECT")

// selectStmt handles a SELECT touching a protected table: D25 if simple,
// else D26.
func (c *classifier) selectStmt(s *ast.SelectStmt) error {
	if s.Kind != ast.SelectStmtKindSelect || s.With != nil || s.SelectIntoOpt != nil || c.f.subquery ||
		len(c.touched) != 1 || s.From == nil {
		return c.otherSelect()
	}
	ts, tn, ok := singleTable(s.From)
	if !ok {
		return c.otherSelect()
	}
	tg := c.target(ts, tn)
	if tg == nil {
		return c.otherSelect()
	}
	return c.simpleSelect(s, tg)
}

func (c *classifier) simpleSelect(s *ast.SelectStmt, tg *target) error {
	var (
		fields []*ast.SelectField
		outs   []*Sensitive
		cols   []Column
		loaded bool
		acts   = map[int]*MailAction{}
	)
	for _, fld := range s.Fields.Fields {
		if fld.AsName.L == HiddenSubject || strings.HasSuffix(fld.AsName.L, BidxSuffix) {
			return unsupported("reserved alias")
		}
		if w := fld.WildCard; w != nil {
			if w.Table.L != "" && (w.Table.L != tg.qual || (w.Schema.L != "" && w.Schema.L != tg.schema)) {
				return unsupported("wildcard qualifier does not match the table")
			}
			if w.Table.L == "" && w.Schema.L != "" {
				return unsupported("wildcard qualifier does not match the table")
			}
			if !loaded {
				var err error
				cols, err = c.schema(tg.tn.Schema.O, tg.tn.Name.O)
				if err != nil {
					return err
				}
				if len(cols) == 0 {
					return unsupported("protected table has no columns")
				}
				loaded = true
			}
			for _, col := range cols {
				l := strings.ToLower(col.Name)
				if strings.HasSuffix(l, BidxSuffix) || l == HiddenSubject {
					continue
				}
				cn := &ast.ColumnName{Name: ast.NewCIStr(col.Name)}
				fields = append(fields, &ast.SelectField{Expr: &ast.ColumnNameExpr{Name: cn}})
				sv := tg.sensitive(l)
				if sv != nil {
					c.accepted[cn] = true
					c.touch(sv)
				}
				outs = append(outs, sv)
			}
			continue
		}
		if fc, ok := fld.Expr.(*ast.FuncCallExpr); ok && fc.FnName.L == sendMailName {
			ce, sv, act, err := c.sendMailItem(fc, fld, tg)
			if err != nil {
				return err
			}
			fld.Expr = ce
			acts[len(outs)] = act
			fields = append(fields, fld)
			outs = append(outs, sv)
			continue
		}
		var sv *Sensitive
		if ce, ok := fld.Expr.(*ast.ColumnNameExpr); ok {
			if sv = tg.sensitive(ce.Name.Name.L); sv != nil {
				if !tg.qualOK(ce.Name) {
					return unsupported("column qualifier does not match the table")
				}
				c.accepted[ce.Name] = true
				c.touch(sv)
			}
		}
		fields = append(fields, fld)
		outs = append(outs, sv)
	}
	s.Fields.Fields = fields

	hasSens := false
	aliases := map[string]bool{}
	for i, o := range outs {
		if o == nil {
			continue
		}
		hasSens = true
		if a := fields[i].AsName.L; a != "" {
			aliases[a] = true
		}
	}
	if hasSens {
		if s.Distinct || s.GroupBy != nil || s.Having != nil || len(s.WindowSpecs) > 0 || collect(s.Fields).aggr {
			return unsupported("sensitive column with grouping or aggregation")
		}
	}

	if s.Where != nil {
		w, err := c.rewriteWhere(s.Where, tg)
		if err != nil {
			return err
		}
		s.Where = w
	}

	var by []*ast.ByItem
	if s.OrderBy != nil {
		by = append(by, s.OrderBy.Items...)
	}
	if s.GroupBy != nil {
		by = append(by, s.GroupBy.Items...)
	}
	for _, it := range by {
		if p, ok := it.Expr.(*ast.PositionExpr); ok {
			if p.P != nil {
				if hasSens {
					return unsupported("parameter position with a sensitive column")
				}
				continue
			}
			if p.N >= 1 && p.N <= len(outs) && outs[p.N-1] != nil {
				return unsupported("ordering by a sensitive column")
			}
			continue
		}
		if err := checkAliases(it, aliases); err != nil {
			return err
		}
	}
	if s.Having != nil {
		if err := checkAliases(s.Having, aliases); err != nil {
			return err
		}
	}
	if err := c.scan(s); err != nil {
		return err
	}

	var res *Result
	if hasSens {
		hidden, err := hiddenField(tg.t.Subject)
		if err != nil {
			return err
		}
		s.Fields.Fields = append(s.Fields.Fields, hidden)
		res = &Result{Cols: outs, Hidden: len(outs)}
		if len(acts) > 0 {
			res.Actions = make([]*MailAction, len(outs))
			for i, a := range acts {
				res.Actions[i] = a
			}
		}
	}
	return c.single(s, res)
}

// sendMailItem accepts SEND_MAIL(col, 'tpl'[, 'json' | ?]) as a select-list
// item (D41) and returns the bare column that replaces it.
func (c *classifier) sendMailItem(fc *ast.FuncCallExpr, fld *ast.SelectField, tg *target) (*ast.ColumnNameExpr, *Sensitive, *MailAction, error) {
	if fc.Schema.L != "" || len(fc.Args) < 2 || len(fc.Args) > 3 {
		return nil, nil, nil, errSendMail
	}
	ce, ok := fc.Args[0].(*ast.ColumnNameExpr)
	if !ok || !tg.qualOK(ce.Name) {
		return nil, nil, nil, errSendMail
	}
	sv := tg.sensitive(ce.Name.Name.L)
	if sv == nil {
		return nil, nil, nil, errSendMail
	}
	tv, ok := fc.Args[1].(*driver.ValueExpr)
	if !ok || !plainString(tv) {
		return nil, nil, nil, errSendMail
	}
	act := &MailAction{Name: "SEND_MAIL", Template: tv.GetString()}
	if fld.AsName.O != "" {
		act.Name = fld.AsName.O
	}
	if len(fc.Args) == 3 {
		switch v := fc.Args[2].(type) {
		case *driver.ParamMarkerExpr:
			val := c.b.paramValue(v)
			act.Vars = &val
		case *driver.ValueExpr:
			if !plainString(v) {
				return nil, nil, nil, errSendMail
			}
			act.Vars = &Value{Param: -1, Lit: v.GetString()}
		default:
			return nil, nil, nil, errSendMail
		}
	}
	c.accepted[ce.Name] = true
	c.touch(sv)
	c.mailOK[fc] = true
	return ce, sv, act, nil
}

func checkAliases(n ast.Node, aliases map[string]bool) error {
	if len(aliases) == 0 {
		return nil
	}
	for _, cn := range collect(n).cols {
		if cn.Table.L == "" && aliases[cn.Name.L] {
			return unsupported("sensitive column used in an unsupported position")
		}
	}
	return nil
}

func hiddenField(subject string) (*ast.SelectField, error) {
	st, err := parseOne("SELECT CAST(" + quoteName(subject) + " AS CHAR) AS " + HiddenSubject)
	if err != nil {
		return nil, err
	}
	sel, ok := st.(*ast.SelectStmt)
	if !ok || len(sel.Fields.Fields) != 1 {
		return nil, unparseable("statement could not be rewritten")
	}
	return sel.Fields.Fields[0], nil
}

// rewriteWhere applies D25 to a WHERE tree, returning the rewritten tree.
// Sensitive comparisons become blind-index comparisons; every other use of
// a sensitive column is left for scan to reject.
func (c *classifier) rewriteWhere(e ast.ExprNode, tg *target) (ast.ExprNode, error) {
	switch x := e.(type) {
	case *ast.ParenthesesExpr:
		inner, err := c.rewriteWhere(x.Expr, tg)
		if err != nil {
			return nil, err
		}
		x.Expr = inner
		return x, nil
	case *ast.UnaryOperationExpr:
		if x.Op == opcode.Not || x.Op == opcode.Not2 {
			inner, err := c.rewriteWhere(x.V, tg)
			if err != nil {
				return nil, err
			}
			x.V = inner
		}
		return x, nil
	case *ast.BinaryOperationExpr:
		switch x.Op {
		case opcode.LogicAnd, opcode.LogicOr:
			l, err := c.rewriteWhere(x.L, tg)
			if err != nil {
				return nil, err
			}
			r, err := c.rewriteWhere(x.R, tg)
			if err != nil {
				return nil, err
			}
			x.L, x.R = l, r
			return x, nil
		case opcode.EQ:
			if col, sv := c.sensCol(x.L, tg); col != nil {
				return c.bidxCompare(x, col, sv, x.R), nil
			} else if col, sv := c.sensCol(x.R, tg); col != nil {
				return c.bidxCompare(x, col, sv, x.L), nil
			}
		}
		return x, nil
	case *ast.PatternInExpr:
		if col, sv := c.sensCol(x.Expr, tg); col != nil && x.Sel == nil && len(x.List) > 0 {
			for _, it := range x.List {
				if _, ok := c.sensitiveValue(it, false); !ok {
					return x, nil
				}
			}
			ids := c.lookupIDs()
			var list []ast.ExprNode
			for _, it := range x.List {
				v, _ := c.sensitiveValue(it, false)
				if ids != nil {
					list = append(list, c.lookupList(sv, v, ids)...)
					continue
				}
				c.b.over[it] = Arg{Kind: ArgBidx, Col: sv, Value: v}
			}
			if ids != nil {
				x.List = list
			}
			c.toBidx(col)
		}
		return x, nil
	case *ast.IsNullExpr:
		if col, _ := c.sensCol(x.Expr, tg); col != nil {
			c.accepted[col.Name] = true
		}
		return x, nil
	}
	return e, nil
}

// sensCol returns e as a sensitive column of the target, if it is one.
func (c *classifier) sensCol(e ast.ExprNode, tg *target) (*ast.ColumnNameExpr, *Sensitive) {
	ce, ok := e.(*ast.ColumnNameExpr)
	if !ok || !tg.qualOK(ce.Name) {
		return nil, nil
	}
	sv := tg.sensitive(ce.Name.Name.L)
	if sv == nil {
		return nil, nil
	}
	c.touch(sv)
	return ce, sv
}

// bidxCompare turns an equality into a blind-index comparison; under a key ring it must match any key.
func (c *classifier) bidxCompare(x ast.ExprNode, col *ast.ColumnNameExpr, sv *Sensitive, val ast.ExprNode) ast.ExprNode {
	v, ok := c.sensitiveValue(val, false)
	if !ok {
		return x
	}
	c.toBidx(col)
	if ids := c.lookupIDs(); ids != nil {
		return &ast.ParenthesesExpr{Expr: &ast.PatternInExpr{Expr: col, List: c.lookupList(sv, v, ids)}}
	}
	c.b.over[val] = Arg{Kind: ArgBidx, Col: sv, Value: v}
	return x
}

// toBidx points a sensitive column reference at its blind-index column.
func (c *classifier) toBidx(col *ast.ColumnNameExpr) {
	n := &ast.ColumnName{
		Schema: col.Name.Schema,
		Table:  col.Name.Table,
		Name:   ast.NewCIStr(col.Name.Name.O + BidxSuffix),
	}
	col.Name = n
	c.accepted[n] = true
}
