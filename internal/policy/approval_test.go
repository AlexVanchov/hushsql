package policy

import (
	"context"
	"testing"
)

func TestNoApproval(t *testing.T) {
	var a Approver = NoApproval{}
	if err := a.Approve(context.Background(), ApprovalRequest{Role: "mailer", Action: ActionSendMail}); err != nil {
		t.Fatal(err)
	}
}
