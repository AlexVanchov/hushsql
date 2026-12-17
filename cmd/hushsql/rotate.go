package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/AlexVanchov/hushsql/internal/audit"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/rotate"
)

const rotateUsage = "hushsql rotate -config <path> [-database <db>] [-table <t>] [-batch <n>] [-dry-run] [-status]"

// rotateCmd exits 0 only when no value is left under another key (or with -status).
func rotateCmd(args []string) {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	cfgPath := fs.String("config", "hushsql.yaml", "path to policy file")
	database := fs.String("database", "", "only this backend schema (default: every schema with a protected table)")
	table := fs.String("table", "", "only this protected table")
	batch := fs.Int("batch", rotate.DefaultBatch, "rows read per round")
	dryRun := fs.Bool("dry-run", false, "decrypt and count, write nothing")
	status := fs.Bool("status", false, "only print the number of values per key id")
	_ = fs.Parse(args)
	if fs.NArg() != 0 || *batch <= 0 {
		usage()
	}
	code, err := runRotate(os.Stdout, *cfgPath, rotate.Filter{Database: *database, Table: *table},
		rotate.Options{Batch: *batch, DryRun: *dryRun, Out: os.Stdout}, *status)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hushsql rotate: %v\n", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func runRotate(w io.Writer, cfgPath string, f rotate.Filter, opt rotate.Options, statusOnly bool) (int, error) {
	pol, bcfg, err := loadConfig(cfgPath)
	if err != nil {
		return 1, err
	}
	if len(pol.Tables) == 0 {
		return 1, fmt.Errorf("the policy protects no table")
	}
	kp, err := newKeyProvider(pol.Keys)
	if err != nil {
		return 1, fmt.Errorf("keys: %w", err)
	}
	eng := crypt.NewEngine(kp)
	conn, err := backend.NewPool(bcfg).Acquire("")
	if err != nil {
		return 1, fmt.Errorf("backend: %w", err)
	}
	defer conn.Release()
	// Each update must commit on its own.
	if _, err := conn.Execute("SET autocommit=1"); err != nil {
		return 1, fmt.Errorf("backend: session setup failed")
	}
	targets, notes, err := rotate.Discover(conn, pol, f)
	if err != nil {
		return 1, err
	}
	for _, n := range notes {
		fmt.Fprintf(w, "note: %s\n", n)
	}
	if len(targets) == 0 {
		return 1, fmt.Errorf("no protected table found on the backend")
	}
	st := &rotate.MySQL{DB: conn}
	if statusOnly || opt.DryRun || pol.Audit.Path == "" {
		return rotate.Report(w, st, eng, targets, opt, statusOnly)
	}
	// Fail closed: without its start entry the run changes nothing.
	rec, err := openRotateAudit(pol)
	if err != nil {
		return 1, fmt.Errorf("audit: %w", err)
	}
	defer rec.close()
	names := make([]string, len(targets))
	for i, t := range targets {
		names[i] = t.String()
	}
	if err := rec.append(names, "rotate:start"); err != nil {
		return 1, fmt.Errorf("audit: %w", err)
	}
	code, sum, rerr := rotate.ReportSummary(w, st, eng, targets, opt, false)
	outcome := "rotate:complete"
	switch {
	case rerr != nil:
		outcome = "rotate:stopped"
	case code != 0:
		outcome = "rotate:incomplete"
	}
	outcome += fmt.Sprintf(" rotated=%d superseded=%d failed=%d remaining=%d", sum.Rotated, sum.Superseded, sum.Failed, sum.Remaining)
	if err := rec.append(names, outcome); err != nil && rerr == nil {
		// The data is rotated; the missing record must not look like success.
		return 1, fmt.Errorf("audit: finish entry not written: %w", err)
	}
	return code, rerr
}

// rotateAuditSuffix names the tool's own chain next to the server's log,
// which has a single writer: the server.
const rotateAuditSuffix = ".rotate"

type rotateAudit struct {
	log    *audit.Log
	unlock func()
}

func openRotateAudit(pol *policy.Policy) (*rotateAudit, error) {
	key, err := auditKey(pol)
	if err != nil {
		return nil, err
	}
	path := pol.Audit.Path + rotateAuditSuffix
	// Two runs at once would interleave their lines and break the chain.
	unlock, err := lockFile(path + ".lock")
	if err != nil {
		return nil, err
	}
	l, err := audit.OpenOptions(path, audit.Options{Key: key, Sync: policy.AuditSyncAlways})
	if err != nil {
		unlock()
		return nil, err
	}
	return &rotateAudit{log: l, unlock: unlock}, nil
}

func (r *rotateAudit) append(tables []string, outcome string) error {
	return r.log.Append(audit.Entry{Role: "rotate", Table: strings.Join(tables, ","), Outcome: outcome})
}

func (r *rotateAudit) close() {
	_ = r.log.Close()
	r.unlock()
}
