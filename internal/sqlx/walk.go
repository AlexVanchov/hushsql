package sqlx

import (
	"reflect"

	"github.com/pingcap/tidb/pkg/parser/ast"
	driver "github.com/pingcap/tidb/pkg/parser/test_driver"
)

// facts lists the nodes of interest anywhere under a node. It is gathered by
// reflection over every exported field, so it does not depend on which
// children a node's Accept visits.
type facts struct {
	tables   []*ast.TableName
	cols     []*ast.ColumnName
	params   []*driver.ParamMarkerExpr
	wild     []*ast.WildCardField
	subquery bool
	aggr     bool
	natural  bool
	sendMail []*ast.FuncCallExpr
	aliases  []string // lower-cased select-field, table and derived-column aliases
	userVars []string // user variable names, as written
}

var (
	tableNameType  = reflect.TypeOf((*ast.TableName)(nil))
	columnNameType = reflect.TypeOf((*ast.ColumnName)(nil))
)

func collect(n any) *facts {
	f := &facts{}
	seen := map[uintptr]bool{}
	f.walk(reflect.ValueOf(n), seen)
	return f
}

func (f *facts) walk(v reflect.Value, seen map[uintptr]bool) {
	switch v.Kind() {
	case reflect.Interface:
		if !v.IsNil() {
			f.walk(v.Elem(), seen)
		}
	case reflect.Ptr:
		if v.IsNil() {
			return
		}
		p := v.Pointer()
		if seen[p] && v.Elem().Kind() == reflect.Struct {
			return
		}
		seen[p] = true
		if v.CanInterface() {
			f.note(v.Interface())
		}
		f.walk(v.Elem(), seen)
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			sf := t.Field(i)
			if !sf.IsExported() && !sf.Anonymous {
				continue
			}
			f.walk(v.Field(i), seen)
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return
		}
		et := v.Type().Elem()
		if et.Kind() != reflect.Ptr && et.Kind() != reflect.Interface && et.Kind() != reflect.Struct && et.Kind() != reflect.Slice {
			return
		}
		for i := 0; i < v.Len(); i++ {
			f.walk(v.Index(i), seen)
		}
	}
}

func (f *facts) note(x any) {
	switch n := x.(type) {
	case *ast.TableName:
		f.tables = append(f.tables, n)
	case *ast.ColumnName:
		f.cols = append(f.cols, n)
	case *driver.ParamMarkerExpr:
		f.params = append(f.params, n)
	case *ast.WildCardField:
		f.wild = append(f.wild, n)
	case *ast.SubqueryExpr, *ast.ExistsSubqueryExpr:
		f.subquery = true
	case *ast.AggregateFuncExpr, *ast.WindowFuncExpr:
		f.aggr = true
	case *ast.FuncCallExpr:
		if n.FnName.L == sendMailName {
			f.sendMail = append(f.sendMail, n)
		}
	case *ast.VariableExpr:
		if !n.IsSystem {
			f.userVars = append(f.userVars, n.Name)
		}
	case *ast.VariableAssignment:
		if !n.IsSystem {
			f.userVars = append(f.userVars, n.Name)
		}
	case *ast.Join:
		if n.NaturalJoin {
			f.natural = true
		}
	case *ast.SelectField:
		if n.AsName.L != "" {
			f.aliases = append(f.aliases, n.AsName.L)
		}
	case *ast.TableSource:
		if n.AsName.L != "" {
			f.aliases = append(f.aliases, n.AsName.L)
		}
		for _, c := range n.ColumnNames {
			f.aliases = append(f.aliases, c.L)
		}
		if _, ok := n.Source.(*ast.TableName); !ok {
			f.subquery = true
		}
	case *ast.CommonTableExpression:
		f.aliases = append(f.aliases, n.Name.L)
		for _, c := range n.ColNameList {
			f.aliases = append(f.aliases, c.L)
		}
	}
}
