package wire

import (
	"errors"
	"strconv"

	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

const outcomeAttempt = "attempt"

// attempt audits a statement on a protected table before it runs, so that
// nothing executes while the audit log cannot be written.
func (e *hushEngine) attempt(plan *sqlx.Plan) error {
	if !e.sh.opt.AuditAttempt || len(plan.Tables) == 0 {
		return nil
	}
	return e.audit(plan, outcomeAttempt)
}

// failed audits a statement on a protected table that ended in an error
// other than a rejection: the MySQL error code only, never the message.
func (e *hushEngine) failed(plan *sqlx.Plan, err error) error {
	if len(plan.Tables) == 0 {
		return err
	}
	outcome := "error"
	var me *mysql.MyError
	if errors.As(err, &me) {
		outcome += ":" + strconv.Itoa(int(me.Code))
	}
	if aerr := e.audit(plan, outcome); aerr != nil {
		return aerr
	}
	return err
}

// takeBudget uses one unit of the counter the role's budget_scope selects.
func (e *hushEngine) takeBudget() bool {
	if e.sess == nil {
		return e.sh.opt.Budgets.Take(e.role)
	}
	return e.sh.opt.Budgets.TakeFor(e.role, e.sess.User, e.sess.ConnID)
}
