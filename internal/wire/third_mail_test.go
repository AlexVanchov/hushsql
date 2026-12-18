package wire

import (
	"errors"
	"testing"
	"time"

	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

// slowMailer holds every delivery until the deadline it was given.
type slowMailer struct {
	calls     int
	deadlines []time.Time
}

func (m *slowMailer) Send(deadline time.Time, _, _ string, _ map[string]string) error {
	m.calls++
	m.deadlines = append(m.deadlines, deadline)
	if deadline.IsZero() {
		time.Sleep(time.Minute)
	}
	time.Sleep(time.Until(deadline))
	return errors.New("timed out")
}

func (m *slowMailer) HasTemplate(string) bool { return true }

// The backend deadline does not cover the deliveries: they have their own,
// counted from the start of the statement.
func TestThirdMailStopsAtTheStatementDeadline(t *testing.T) {
	m := &slowMailer{}
	e := mailEngine(t, "mailer", m, policy.NoApproval{})
	e.sh.lim.StatementTimeout = policy.Duration(300 * time.Millisecond)
	plan := mailPlan(t, "SELECT SEND_MAIL(email, 'welcome') FROM customers")
	start := time.Now()
	if err := e.startMail(plan, plan.Stmt.Result, nil); err != nil {
		t.Fatal(err)
	}
	if d := e.mail.deadline.Sub(start); d <= 0 || d > time.Second {
		t.Fatalf("mail deadline %v after the start", d)
	}
	ct, err := e.sh.cr.Encrypt("customers", "email", "7", []byte("ada@example.test"))
	if err != nil {
		t.Fatal(err)
	}
	col := &sqlx.Sensitive{Table: "customers", Column: "email"}
	for i := 0; i < 100; i++ {
		if got := e.sendCell(col, plan.Stmt.Result.Actions[0], 0, "7", cell{val: ct}); got != mailFailed {
			t.Fatalf("row %d: %q", i, got)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("100 rows held the statement for %v", d)
	}
	if m.calls != 1 || !m.deadlines[0].Equal(e.mail.deadline) {
		t.Errorf("%d deliveries started, deadlines %v", m.calls, m.deadlines)
	}

	// Without a statement timeout the default still bounds the deliveries.
	e.sh.lim.StatementTimeout = -1
	if err := e.startMail(plan, plan.Stmt.Result, nil); err != nil {
		t.Fatal(err)
	}
	if d := time.Until(e.mail.deadline); d <= 0 || d > time.Duration(policy.DefaultLimits().StatementTimeout) {
		t.Errorf("no statement timeout: mail deadline in %v", d)
	}
}
