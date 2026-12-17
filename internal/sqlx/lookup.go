package sqlx

import "github.com/pingcap/tidb/pkg/parser/ast"

// lookupIDs is nil with one key; with more, rows written before a rotation are indexed under an older key.
func (c *classifier) lookupIDs() []uint32 {
	if c.pol == nil {
		return nil
	}
	if ids := c.pol.Keys.LookupIDs(); len(ids) > 1 {
		return ids
	}
	return nil
}

// lookupList stands for one client value: its blind index under every key id.
func (c *classifier) lookupList(sv *Sensitive, v Value, ids []uint32) []ast.ExprNode {
	out := make([]ast.ExprNode, len(ids))
	for i, id := range ids {
		e := ast.NewValueExpr("", "", "")
		c.b.over[e] = Arg{Kind: ArgBidx, Col: sv, Value: v, KeyID: id}
		out[i] = e
	}
	return out
}
