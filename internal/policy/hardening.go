package policy

import (
	"errors"
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	BudgetScopeRole    = "role"
	BudgetScopeUser    = "user"
	BudgetScopeSession = "session"

	AuditSyncNone     = "none"
	AuditSyncInterval = "interval"
	AuditSyncAlways   = "always"

	AuditOnFailureReport = "report"
	AuditOnFailureReject = "reject"
)

// Duration is a YAML duration such as "15m"; zero means not set.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: duration must be a string such as 15m", n.Line)
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil || v <= 0 {
		return fmt.Errorf("line %d: bad duration (want for example 15m)", n.Line)
	}
	// Token lifetimes are compared in whole seconds.
	if v%time.Second != 0 {
		return fmt.Errorf("line %d: bad duration (whole seconds only)", n.Line)
	}
	*d = Duration(v)
	return nil
}

func budgetScope(s string) (string, error) {
	switch s {
	case "":
		return BudgetScopeRole, nil
	case BudgetScopeRole, BudgetScopeUser, BudgetScopeSession:
		return s, nil
	}
	return "", errors.New("budget_scope is not role, user or session")
}

// hardening validates the optional subject_tokens and audit settings and
// fills their defaults, which are today's behaviour.
func (p *Policy) hardening() error {
	st := &p.SubjectTokens
	for _, k := range st.PublicKeys {
		if k == "" {
			return errors.New("policy: subject_tokens.public_keys has an empty path")
		}
	}
	// Token rules without a key would silently check nothing.
	if st.PublicKey == "" && len(st.PublicKeys) == 0 &&
		(st.RequireTbl || st.Audience != "" || st.Issuer != "" || st.MaxLifetime != 0 || st.RevokedFile != "") {
		return errors.New("policy: subject_tokens options need public_key or public_keys")
	}

	a := &p.Audit
	switch a.Sync {
	case "":
		a.Sync = AuditSyncNone
	case AuditSyncNone, AuditSyncInterval, AuditSyncAlways:
	default:
		return errors.New("policy: audit.sync is not none, interval or always")
	}
	switch a.OnFailure {
	case "":
		a.OnFailure = AuditOnFailureReport
	case AuditOnFailureReport, AuditOnFailureReject:
	default:
		return errors.New("policy: audit.on_failure is not report or reject")
	}
	if a.Path == "" && (a.Key != "" || a.Sync != AuditSyncNone || a.OnFailure != AuditOnFailureReport) {
		return errors.New("policy: audit options need audit.path")
	}
	for _, path := range p.Keys.Files() {
		if a.Key != "" && a.Key == path {
			return errors.New("policy: audit.key must not be the data master key file")
		}
	}
	return nil
}
