package policy

import "context"

// ApprovalRequest describes one action statement awaiting a second person's
// approval (SPEC §9 M5). It carries no values.
type ApprovalRequest struct {
	Role, Action, Table, Column, Shape string
}

// Approver is the two-person approval hook: a non-nil error denies the
// action.
type Approver interface {
	Approve(ctx context.Context, req ApprovalRequest) error
}

// NoApproval approves every request.
type NoApproval struct{}

func (NoApproval) Approve(context.Context, ApprovalRequest) error { return nil }
