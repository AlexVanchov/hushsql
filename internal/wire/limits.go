package wire

import (
	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/metrics"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

// limitReject is the HSH008 rejection of a statement on a protected table.
func limitReject(what string) *sqlx.Reject {
	metrics.LimitsHit.Inc(what)
	return &sqlx.Reject{Code: CodeLimit, Msg: "resource limit exceeded: " + limitText[what]}
}

// lookups counts the blind-index values a statement compares with sensitive
// columns. A key ring multiplies them: one per value and key.
func lookups(plan *sqlx.Plan) int {
	n := 0
	count := func(args []sqlx.Arg) {
		for _, a := range args {
			if a.Kind == sqlx.ArgBidx {
				n++
			}
		}
	}
	if plan.Stmt != nil {
		count(plan.Stmt.Args)
	}
	if plan.Update != nil {
		count(plan.Update.Select.Args)
	}
	return n
}

// limited applies the per-statement limits for protected tables.
func (e *hushEngine) limited(plan *sqlx.Plan) *sqlx.Reject {
	if len(plan.Tables) == 0 {
		return nil
	}
	lim := e.sh.lim
	if policy.Over(plan.Params, lim.MaxParameters) {
		return limitReject("parameters")
	}
	if policy.Over(lookups(plan), lim.MaxInList) {
		return limitReject("in_list")
	}
	return nil
}

// valueLen is the size of a string-like statement value, else 0.
func valueLen(v any) int {
	switch x := v.(type) {
	case string:
		return len(x)
	case []byte:
		return len(x)
	case mysql.TypedBytes:
		return len(x.Bytes)
	}
	return 0
}
