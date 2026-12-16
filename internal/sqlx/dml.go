package sqlx

import (
	"strings"

	"github.com/pingcap/tidb/pkg/parser/ast"
	"github.com/pingcap/tidb/pkg/parser/mysql"
	driver "github.com/pingcap/tidb/pkg/parser/test_driver"
)

// dmlTarget checks the shape shared by INSERT, UPDATE and DELETE on a
// protected table: one table, no subquery, no CTE, nothing else protected.
func (c *classifier) dmlTarget(refs *ast.TableRefsClause, with *ast.WithClause, returning []*ast.SelectField) (*target, error) {
	if with != nil || len(returning) > 0 || c.f.subquery || len(c.touched) != 1 {
		return nil, unsupported("statement shape not supported on a protected table")
	}
	ts, tn, ok := singleTable(refs)
	if !ok {
		return nil, unsupported("statement shape not supported on a protected table")
	}
	tg := c.target(ts, tn)
	if tg == nil {
		return nil, unsupported("statement shape not supported on a protected table")
	}
	return tg, nil
}

// insertStmt is D28/D29.
func (c *classifier) insertStmt(s *ast.InsertStmt) error {
	tg, err := c.dmlTarget(s.Table, nil, s.Returning)
	if err != nil {
		return err
	}
	if s.IsReplace || s.IgnoreErr || s.Setlist || s.Select != nil || len(s.OnDuplicate) > 0 ||
		len(s.Columns) == 0 || len(s.Lists) == 0 || len(s.PartitionNames) > 0 || s.RowAlias.L != "" ||
		len(s.ColumnAliases) > 0 {
		return unsupported("INSERT form not supported on a protected table")
	}
	subjName := strings.ToLower(tg.t.Subject)
	subjIdx := -1
	sensIdx := map[int]*Sensitive{}
	for i, cn := range s.Columns {
		if !tg.qualOK(cn) {
			return unsupported("column qualifier does not match the table")
		}
		l := cn.Name.L
		if l == HiddenSubject || strings.HasSuffix(l, BidxSuffix) {
			return unsupported("reserved column")
		}
		if sv := tg.sensitive(l); sv != nil {
			sensIdx[i] = sv
			c.accepted[cn] = true
			c.touch(sv)
		}
		if l == subjName {
			subjIdx = i
		}
	}
	if err := c.scan(s); err != nil {
		return err
	}

	cols, err := c.schema(tg.tn.Schema.O, tg.tn.Name.O)
	if err != nil {
		return err
	}
	subj := Subject{Column: tg.t.Subject}
	found := false
	for _, col := range cols {
		if strings.EqualFold(col.Name, tg.t.Subject) {
			subj.Kind = subjectKind(col.Type)
			subj.Type = col.Type
			subj.AutoIncrement = col.AutoIncrement
			found = true
		}
	}
	if !found {
		return unsupported("protected table has no subject column")
	}

	type rowVals struct {
		exprs   []string
		sens    map[int]Value
		subject *Value
	}
	rows := make([]rowVals, 0, len(s.Lists))
	for _, list := range s.Lists {
		if len(list) != len(s.Columns) {
			return unparseable("column count does not match value count")
		}
		rv := rowVals{sens: map[int]Value{}}
		for i, e := range list {
			if sv := sensIdx[i]; sv != nil {
				v, ok := c.sensitiveValue(e, true)
				if !ok {
					return unsupported("sensitive value must be a string literal, NULL or parameter")
				}
				rv.sens[i] = v
				continue
			}
			if i == subjIdx {
				v, auto, ok := c.subjectValue(e)
				if !ok {
					return unsupported("subject value must be a literal or parameter")
				}
				if !auto {
					rv.subject = &v
				}
			}
		}
		if rv.subject == nil && !subj.AutoIncrement {
			return unsupported("subject value required")
		}
		rows = append(rows, rv)
	}
	if err := c.b.replace(s); err != nil {
		return err
	}
	tableSQL, err := restore(s.Table.TableRefs)
	if err != nil {
		return err
	}
	var head []string
	for i, cn := range s.Columns {
		if _, ok := sensIdx[i]; ok {
			continue
		}
		head = append(head, quoteName(cn.Name.O))
	}
	var sensOrder []int
	for i := range s.Columns {
		if sv := sensIdx[i]; sv != nil {
			sensOrder = append(sensOrder, i)
			head = append(head, quoteName(s.Columns[i].Name.O), quoteName(s.Columns[i].Name.O+BidxSuffix))
		}
	}
	prefix := "INSERT"
	switch s.Priority {
	case mysql.LowPriority:
		prefix += " LOW_PRIORITY"
	case mysql.HighPriority:
		prefix += " HIGH_PRIORITY"
	case mysql.DelayedPriority:
		prefix += " DELAYED"
	}
	prefix += " INTO " + tableSQL + " (" + strings.Join(head, ",") + ") VALUES ("

	ip := &InsertPlan{Table: tg.key, Subject: subj}
	for ri, list := range s.Lists {
		rv := rows[ri]
		var vals []string
		for i, e := range list {
			if _, ok := sensIdx[i]; ok {
				continue
			}
			v, err := restore(e)
			if err != nil {
				return err
			}
			vals = append(vals, v)
		}
		var sets []string
		for _, i := range sensOrder {
			sv, v := sensIdx[i], rv.sens[i]
			if v.IsNull() {
				vals = append(vals, "NULL", "NULL")
				continue
			}
			bidx := c.b.sentinel(Arg{Kind: ArgBidx, Col: sv, Value: v})
			if rv.subject != nil {
				vals = append(vals, c.b.sentinel(Arg{Kind: ArgCipher, Col: sv, Value: v, Subject: rv.subject}), bidx)
				continue
			}
			vals = append(vals, "''", bidx)
			sets = append(sets, quoteName(s.Columns[i].Name.O)+"="+c.b.sentinel(Arg{Kind: ArgCipher, Col: sv, Value: v}))
		}
		ins, err := c.b.finish(prefix + strings.Join(vals, ",") + ")")
		if err != nil {
			return err
		}
		row := InsertRow{Insert: ins, Subject: rv.subject}
		if len(sets) > 0 {
			fill, err := c.b.finish("UPDATE " + tableSQL + " SET " + strings.Join(sets, ",") + " WHERE " +
				quoteName(tg.t.Subject) + "=" + c.b.sentinel(Arg{Kind: ArgSubject}))
			if err != nil {
				return err
			}
			row.Fill = &fill
		}
		ip.Rows = append(ip.Rows, row)
	}
	c.plan.Insert = ip
	return nil
}

// subjectValue accepts an integer or plain string literal, a marker, or
// NULL/DEFAULT (auto, D29) as an explicit subject.
func (c *classifier) subjectValue(e ast.ExprNode) (v Value, auto bool, ok bool) {
	switch x := e.(type) {
	case *driver.ParamMarkerExpr:
		return c.b.paramValue(x), false, true
	case *ast.DefaultExpr:
		return Value{}, true, x.Name == nil
	case *driver.ValueExpr:
		switch x.Kind() {
		case driver.KindNull:
			return Value{}, true, true
		case driver.KindInt64:
			if x.Type.GetFlag()&mysql.IsBooleanFlag != 0 {
				return Value{}, false, false
			}
			return Value{Param: -1, Lit: x.GetInt64()}, false, true
		case driver.KindUint64:
			return Value{Param: -1, Lit: x.GetUint64()}, false, true
		case driver.KindString:
			if !plainString(x) {
				return Value{}, false, false
			}
			return Value{Param: -1, Lit: x.GetString()}, false, true
		}
	}
	return Value{}, false, false
}

// updateStmt is D30.
func (c *classifier) updateStmt(s *ast.UpdateStmt) error {
	if s.MultipleTable {
		return unsupported("multi-table UPDATE on a protected table")
	}
	tg, err := c.dmlTarget(s.TableRefs, s.With, s.Returning)
	if err != nil {
		return err
	}
	if s.IgnoreErr {
		return unsupported("UPDATE IGNORE on a protected table")
	}
	subjName := strings.ToLower(tg.t.Subject)
	var sensSets []*ast.Assignment
	var list []*ast.Assignment
	for _, a := range s.List {
		l := a.Column.Name.L
		if !tg.qualOK(a.Column) {
			return unsupported("column qualifier does not match the table")
		}
		if l == subjName {
			return unsupported("subject column cannot be updated")
		}
		if l == HiddenSubject || strings.HasSuffix(l, BidxSuffix) {
			return unsupported("reserved column")
		}
		sv := tg.sensitive(l)
		if sv == nil {
			list = append(list, a)
			continue
		}
		v, ok := c.sensitiveValue(a.Expr, true)
		if !ok {
			return unsupported("sensitive value must be a string literal, NULL or parameter")
		}
		c.accepted[a.Column] = true
		c.touch(sv)
		bcol := &ast.ColumnName{Schema: a.Column.Schema, Table: a.Column.Table, Name: ast.NewCIStr(a.Column.Name.O + BidxSuffix)}
		c.accepted[bcol] = true
		if v.IsNull() {
			list = append(list, a, &ast.Assignment{Column: bcol, Expr: ast.NewValueExpr(nil, "", "")})
			continue
		}
		bidx := ast.NewValueExpr("", "", "")
		c.b.over[bidx] = Arg{Kind: ArgBidx, Col: sv, Value: v}
		c.b.over[a.Expr] = Arg{Kind: ArgCipher, Col: sv, Value: v}
		list = append(list, a, &ast.Assignment{Column: bcol, Expr: bidx})
		sensSets = append(sensSets, a)
	}
	s.List = list
	if s.Where != nil {
		w, err := c.rewriteWhere(s.Where, tg)
		if err != nil {
			return err
		}
		s.Where = w
	}
	if err := c.scan(s); err != nil {
		return err
	}
	if len(sensSets) == 0 {
		return c.single(s, nil)
	}
	if s.Order != nil || s.Limit != nil {
		return unsupported("ORDER BY or LIMIT with a sensitive SET")
	}
	if err := c.b.replace(s); err != nil {
		return err
	}
	tableSQL, err := restore(s.TableRefs.TableRefs)
	if err != nil {
		return err
	}
	where := ""
	if s.Where != nil {
		if where, err = restore(s.Where); err != nil {
			return err
		}
	}
	var sets []string
	for _, a := range s.List {
		r, err := restore(a)
		if err != nil {
			return err
		}
		sets = append(sets, r)
	}
	subj := quoteName(tg.t.Subject)
	sel := "SELECT CAST(" + subj + " AS CHAR) FROM " + tableSQL
	if where != "" {
		sel += " WHERE " + where
	}
	selSt, err := c.b.finish(sel + " FOR UPDATE")
	if err != nil {
		return err
	}
	row := "UPDATE " + tableSQL + " SET " + strings.Join(sets, ",") + " WHERE "
	if where != "" {
		row += "(" + where + ") AND "
	}
	rowSt, err := c.b.finish(row + subj + "=" + c.b.sentinel(Arg{Kind: ArgSubject}))
	if err != nil {
		return err
	}
	c.plan.Update = &UpdatePlan{Select: selSt, Row: rowSt}
	return nil
}

// deleteStmt is D31.
func (c *classifier) deleteStmt(s *ast.DeleteStmt) error {
	if s.IsMultiTable || s.Tables != nil {
		return unsupported("multi-table DELETE on a protected table")
	}
	tg, err := c.dmlTarget(s.TableRefs, s.With, s.Returning)
	if err != nil {
		return err
	}
	if s.Where != nil {
		w, err := c.rewriteWhere(s.Where, tg)
		if err != nil {
			return err
		}
		s.Where = w
	}
	if err := c.scan(s); err != nil {
		return err
	}
	return c.single(s, nil)
}
