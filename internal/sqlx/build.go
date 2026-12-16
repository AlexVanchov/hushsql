package sqlx

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pingcap/tidb/pkg/parser/ast"
	"github.com/pingcap/tidb/pkg/parser/format"
	driver "github.com/pingcap/tidb/pkg/parser/test_driver"
)

const restoreFlags = format.DefaultRestoreFlags | format.RestoreStringEscapeBackslash |
	format.RestoreStringWithoutDefaultCharset

// builder turns parameter markers and sensitive literals into numbered
// sentinel string literals, so that after restoring the AST the order of the
// backend parameters is read off the SQL text itself.
type builder struct {
	nonce  string
	re     *regexp.Regexp
	args   []Arg
	over   map[ast.ExprNode]Arg
	order  map[*driver.ParamMarkerExpr]int
	params int
}

func newBuilder(params []*driver.ParamMarkerExpr) *builder {
	var nb [8]byte
	_, _ = rand.Read(nb[:])
	nonce := hex.EncodeToString(nb[:])
	sorted := append([]*driver.ParamMarkerExpr(nil), params...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Offset < sorted[j].Offset })
	order := make(map[*driver.ParamMarkerExpr]int, len(sorted))
	for i, p := range sorted {
		order[p] = i
	}
	return &builder{
		nonce:  nonce,
		re:     regexp.MustCompile(`'__hushp_` + nonce + `_([0-9]+)__'`),
		over:   map[ast.ExprNode]Arg{},
		order:  order,
		params: len(sorted),
	}
}

func (b *builder) sentinelText(id int) string {
	return "__hushp_" + b.nonce + "_" + strconv.Itoa(id) + "__"
}

// sentinel registers a and returns the SQL literal that stands for it.
func (b *builder) sentinel(a Arg) string {
	b.args = append(b.args, a)
	return "'" + b.sentinelText(len(b.args)-1) + "'"
}

func (b *builder) sentinelExpr(a Arg) ast.ExprNode {
	b.args = append(b.args, a)
	return ast.NewValueExpr(b.sentinelText(len(b.args)-1), "", "")
}

// paramArg is the default slot for client marker p.
func (b *builder) paramArg(p *driver.ParamMarkerExpr) Arg {
	return Arg{Kind: ArgParam, Value: Value{Param: b.order[p]}}
}

// paramValue is the Value of a client marker.
func (b *builder) paramValue(p *driver.ParamMarkerExpr) Value {
	return Value{Param: b.order[p]}
}

type replacer struct {
	b   *builder
	err error
}

func (r *replacer) Enter(n ast.Node) (ast.Node, bool) { return n, false }

func (r *replacer) Leave(n ast.Node) (ast.Node, bool) {
	e, ok := n.(ast.ExprNode)
	if !ok {
		return n, true
	}
	if a, ok := r.b.over[e]; ok {
		delete(r.b.over, e)
		return r.b.sentinelExpr(a), true
	}
	if p, ok := n.(*driver.ParamMarkerExpr); ok {
		return r.b.sentinelExpr(r.b.paramArg(p)), true
	}
	return n, true
}

// replace swaps every marker and overridden literal under n for a sentinel
// and checks that none was missed.
func (b *builder) replace(n ast.Node) error {
	n.Accept(&replacer{b: b})
	f := collect(n)
	if len(f.params) != 0 || len(b.over) != 0 {
		return unparseable("statement could not be rewritten")
	}
	return nil
}

func restore(n ast.Node) (string, error) {
	var sb strings.Builder
	if err := n.Restore(format.NewRestoreCtx(restoreFlags, &sb)); err != nil {
		return "", unparseable("statement could not be rewritten")
	}
	return sb.String(), nil
}

// finish turns SQL text with sentinels into a Stmt.
func (b *builder) finish(sql string) (Stmt, error) {
	var st Stmt
	used := map[int]bool{}
	last := 0
	var sb strings.Builder
	for _, m := range b.re.FindAllStringSubmatchIndex(sql, -1) {
		id, err := strconv.Atoi(sql[m[2]:m[3]])
		if err != nil || id >= len(b.args) || used[id] {
			return Stmt{}, unparseable("statement could not be rewritten")
		}
		used[id] = true
		part := sql[last:m[0]]
		st.Parts = append(st.Parts, part)
		sb.WriteString(part)
		sb.WriteString("?")
		st.Args = append(st.Args, b.args[id])
		last = m[1]
	}
	st.Parts = append(st.Parts, sql[last:])
	sb.WriteString(sql[last:])
	st.SQL = sb.String()
	if strings.Contains(st.SQL, "__hushp_"+b.nonce) {
		return Stmt{}, unparseable("statement could not be rewritten")
	}
	return st, nil
}

func quoteName(s string) string {
	return "`" + strings.ReplaceAll(s, "`", "``") + "`"
}
