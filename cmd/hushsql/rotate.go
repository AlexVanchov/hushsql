package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/audit"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/rotate"
)

const rotateUsage = "hushsql rotate -config <path> [-database <db>] [-table <t>] [-batch <n>] [-lock <path>] [-dry-run] [-status]"

// rotateCmd exits 0 only when no value is left under another key (or with -status).
func rotateCmd(args []string) {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	cfgPath := fs.String("config", "hushsql.yaml", "path to policy file")
	database := fs.String("database", "", "only this backend schema (default: every schema with a protected table)")
	table := fs.String("table", "", "only this protected table")
	batch := fs.Int("batch", rotate.DefaultBatch, "rows read per round")
	dryRun := fs.Bool("dry-run", false, "decrypt and count, write nothing")
	status := fs.Bool("status", false, "only print the number of values per key id")
	lock := fs.String("lock", "", "lock file of a writing run (default: next to the audit log, else next to the shape registry)")
	_ = fs.Parse(args)
	if fs.NArg() != 0 || *batch <= 0 {
		usage()
	}
	code, err := runRotate(os.Stdout, *cfgPath, rotate.Filter{Database: *database, Table: *table},
		rotate.Options{Batch: *batch, DryRun: *dryRun, Out: os.Stdout}, *status, *lock)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hushsql rotate: %v\n", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func runRotate(w io.Writer, cfgPath string, f rotate.Filter, opt rotate.Options, statusOnly bool, lockFlag string) (int, error) {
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
	if !statusOnly && !opt.DryRun {
		// Two writing runs at once would also interleave the lines of the tool's audit chain.
		path, err := rotateLockPath(pol, lockFlag)
		if err != nil {
			return 1, err
		}
		unlock, err := lockFile(path)
		if err != nil {
			return 1, err
		}
		defer unlock()
	}
	bc, err := backend.NewPool(bcfg).Acquire("")
	if err != nil {
		return 1, fmt.Errorf("backend: %w", err)
	}
	defer bc.Release()
	timeout := time.Duration(pol.Limits.StatementTimeout)
	conn := &deadlined{conn: bc, timeout: timeout + rotateDeadlineSlack}
	// Each update must commit on its own; MySQL ends a long SELECT itself.
	setup := []string{"SET autocommit=1"}
	if timeout > 0 {
		setup = append(setup, fmt.Sprintf("SET SESSION max_execution_time=%d", timeout.Milliseconds()))
	}
	for _, q := range setup {
		if _, err := conn.Execute(q); err != nil {
			return 1, fmt.Errorf("backend: session setup failed")
		}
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
	log *audit.Log
}

func openRotateAudit(pol *policy.Policy) (*rotateAudit, error) {
	key, err := auditKey(pol)
	if err != nil {
		return nil, err
	}
	// One writer at a time: runRotate holds the run's lock.
	l, err := audit.OpenOptions(pol.Audit.Path+rotateAuditSuffix, audit.Options{Key: key, Sync: policy.AuditSyncAlways})
	if err != nil {
		return nil, err
	}
	return &rotateAudit{log: l}, nil
}

// rotateLockPath: -lock, else next to the tool's audit chain, else next to the shape registry.
func rotateLockPath(pol *policy.Policy, flag string) (string, error) {
	switch {
	case flag != "":
		return flag, nil
	case pol.Audit.Path != "":
		return pol.Audit.Path + rotateAuditSuffix + ".lock", nil
	case pol.Shapes.File != "":
		return pol.Shapes.File + ".rotate.lock", nil
	}
	return "", errors.New("the policy has no audit.path and no shapes.file to put the lock file next to: name one with -lock <path>")
}

func (r *rotateAudit) append(tables []string, outcome string) error {
	return r.log.Append(audit.Entry{Role: "rotate", Table: strings.Join(tables, ","), Outcome: outcome})
}

func (r *rotateAudit) close() {
	_ = r.log.Close()
}

// deadlined runs every statement of the tool under the backend guard.
type deadlined struct {
	conn    *backend.Conn
	timeout time.Duration
}

func (d *deadlined) Execute(sql string, args ...any) (*mysql.Result, error) {
	var deadline time.Time
	if d.timeout > 0 {
		deadline = time.Now().Add(d.timeout)
	}
	d.conn.Arm(deadline, -1)
	return d.conn.Execute(sql, args...)
}

// rotateDeadlineSlack lets MySQL's own max_execution_time error arrive first.
const rotateDeadlineSlack = 5 * time.Second
