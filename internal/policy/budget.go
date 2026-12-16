package policy

import (
	"sync"
	"time"
)

// Budgets counts plaintext reveals per role in fixed one-minute windows
// shared by all sessions (D38). Unknown roles and budget 0 never grant.
type Budgets struct {
	mu     sync.Mutex
	limits map[string]int
	used   map[string]int
	window int64
	now    func() time.Time
}

func NewBudgets(p *Policy, now func() time.Time) *Budgets {
	if now == nil {
		now = time.Now
	}
	b := &Budgets{limits: map[string]int{}, used: map[string]int{}, now: now}
	if p != nil {
		for name, r := range p.Roles {
			b.limits[name] = r.PlaintextBudget
		}
	}
	return b
}

// Take uses one unit of role's budget for the current minute.
func (b *Budgets) Take(role string) bool {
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
	if b.used[role] >= limit {
		return false
	}
	b.used[role]++
	return true
}
