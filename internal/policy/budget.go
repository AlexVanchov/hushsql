package policy

import (
	"strconv"
	"sync"
	"time"
)

// Budgets counts plaintext reveals per role in fixed one-minute windows
// shared by all sessions (D38). Unknown roles and budget 0 never grant.
// A role's budget_scope can give each user or session its own counter.
type Budgets struct {
	mu     sync.Mutex
	limits map[string]int
	scopes map[string]string
	maxima map[string]int // role-wide cap for user and session scope
	used   map[string]int
	window int64
	now    func() time.Time
}

func NewBudgets(p *Policy, now func() time.Time) *Budgets {
	if now == nil {
		now = time.Now
	}
	b := &Budgets{limits: map[string]int{}, scopes: map[string]string{}, maxima: map[string]int{}, used: map[string]int{}, now: now}
	if p != nil {
		for name, r := range p.Roles {
			b.limits[name] = r.PlaintextBudget
			b.scopes[name] = r.BudgetScope
			b.maxima[name] = r.BudgetRoleMax
		}
	}
	return b
}

// Take uses one unit of role's budget for the current minute.
func (b *Budgets) Take(role string) bool {
	return b.TakeFor(role, "", 0)
}

// TakeFor uses one unit of the counter the role's budget_scope selects:
// the role's, the user's or the session's.
func (b *Budgets) TakeFor(role, user string, session uint32) bool {
	if b == nil {
		return false
	}
	limit := b.limits[role]
	if limit <= 0 {
		return false
	}
	w := b.now().Unix() / 60
	b.mu.Lock()
	defer b.mu.Unlock()
	if w != b.window {
		b.window = w
		clear(b.used)
	}
	// Names hold no NUL (refused at load), so scoped keys never collide with a role.
	key := role
	switch b.scopes[role] {
	case BudgetScopeUser:
		key = role + "\x00u" + user
	case BudgetScopeSession:
		key = role + "\x00s" + strconv.FormatUint(uint64(session), 10)
	}
	if b.used[key] >= limit {
		return false
	}
	// A new session or another user starts a new counter; the role's
	// maximum is what reconnecting cannot reset.
	if max := b.maxima[role]; key != role && max > 0 {
		if b.used[role] >= max {
			return false
		}
		b.used[role]++
	}
	b.used[key]++
	return true
}
