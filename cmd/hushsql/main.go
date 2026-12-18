package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AlexVanchov/hushsql/internal/actions"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/metrics"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/wire"
)

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "keygen":
		if len(args) != 1 {
			usage()
		}
		err = crypt.GenerateKeyFile(args[0])
	case "check":
		checkCmd(args)
	case "healthcheck":
		healthCmd(args)
	case "audit":
		auditCmd(args)
	case "rotate":
		rotateCmd(args)
	case "passwd":
		passwdCmd(args)
	case "version":
		versionCmd()
	default:
		usage()
	}
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage: hushsql [serve] -config <path> | hushsql keygen <path> | "+startupUsage+" | "+auditUsage+" | "+rotateUsage+" | "+prodUsage+" | hushsql version\n")
	os.Exit(2)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "hushsql.yaml", "path to policy file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol, bcfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	setupLog(pol.Log)
	slog.Info("hushsql starting", "version", version, "commit", buildCommit())
	if err := verifyBackend(pol, bcfg); err != nil {
		return err
	}
	var cr *crypt.Engine
	if len(pol.Tables) > 0 {
		kp, err := newKeyProvider(pol.Keys)
		if err != nil {
			return fmt.Errorf("keys: %w", err)
		}
		cr = crypt.NewEngine(kp)
	}
	mode, changed, err := shapesMode(pol.Shapes.Mode, os.Getenv("HUSHSQL_SHAPES_MODE"))
	if err != nil {
		return err
	}
	if changed {
		slog.Warn("shapes.mode overridden by HUSHSQL_SHAPES_MODE", "policy", pol.Shapes.Mode, "mode", mode)
	}
	pol.Shapes.Mode = mode
	opt := wire.Options{Budgets: policy.NewBudgets(pol, nil)}
	if pol.SubjectTokens.PublicKey != "" || len(pol.SubjectTokens.PublicKeys) > 0 {
		if opt.Verifier, err = newVerifier(pol.SubjectTokens); err != nil {
			return fmt.Errorf("subject_tokens: %w", err)
		}
	}
	if pol.SMTP.Host != "" {
		m, err := actions.NewMailer(pol.SMTP)
		if err != nil {
			return fmt.Errorf("smtp: %w", err)
		}
		opt.Mailer = m
	}
	if opt.Shapes, err = policy.OpenShapes(pol.Shapes.File, pol.Shapes.Mode); err != nil {
		return err
	}
	if pol.Audit.Path != "" {
		if opt.Audit, err = openAudit(pol); err != nil {
			return err
		}
		defer opt.Audit.Close()
		opt.AuditAttempt = pol.Audit.OnFailure == policy.AuditOnFailureReject
	}
	opt.Shapes.SetMax(pol.Limits.MaxShapes, metrics.ShapesNotLearned.Inc)
	srv, err := wire.New(pol, backend.NewPool(bcfg), wire.NewEngineFactory(pol, cr, opt))
	if err != nil {
		return err
	}
	onHangup(opt.Verifier, opt.Audit, srv)
	slog.Info("policy loaded", "shapes", pol.Shapes.Mode, "client_tls", clientTLSMode(pol), "backend_tls", pol.Backend.TLS.Mode)
	for _, w := range insecureWarnings(pol) {
		slog.Warn(w)
	}
	ready := &readiness{probe: func() error { return backend.Probe(bcfg, 0) }}
	if opt.Audit != nil {
		ready.auditFailed = opt.Audit.LastAppendFailed
	}
	stopMetrics, err := serveMetrics(pol.Metrics.Listen, ready.check)
	if err != nil {
		return err
	}
	defer stopMetrics()
	ln, err := net.Listen("tcp", pol.Listen)
	if err != nil {
		return err
	}
	slog.Info("listening", "addr", ln.Addr().String())

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err := <-errc:
		return err
	case s := <-sig:
		slog.Info("shutting down", "signal", s.String(), "grace", time.Duration(pol.Shutdown.Grace).String(), "sessions", srv.Sessions())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(pol.Shutdown.Grace))
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		slog.Warn("grace period over, remaining sessions closed")
	}
	return nil
}

func clientTLSMode(pol *policy.Policy) string {
	switch {
	case pol.TLS.Required():
		if pol.TLS.ClientCA != "" {
			return "required, client certificate required"
		}
		return "required"
	case pol.TLS.Enabled():
		return "optional"
	}
	return "off"
}

// insecureWarnings names every escape hatch in use.
func insecureWarnings(pol *policy.Policy) []string {
	var w []string
	if !pol.TLS.Required() {
		w = append(w, "insecure.allow_plaintext_clients: clients may connect without TLS")
	}
	if pol.Backend.TLS.Mode == policy.BackendTLSDisabled {
		w = append(w, "insecure.allow_plaintext_backend: the backend connection is not encrypted")
	}
	if pol.Backend.TLS.Mode == policy.BackendTLSRequired {
		w = append(w, "insecure.allow_unverified_backend: the backend certificate is not verified")
	}
	if pol.Auth.MaxFailures < 0 {
		w = append(w, "insecure.allow_no_lockout: failed logins never lock a source address out")
	}
	if pol.SMTP.Host != "" && !pol.SMTP.Encrypted() {
		w = append(w, "insecure.allow_plaintext_smtp: recipient addresses reach the mail relay unencrypted")
	}
	for _, u := range pol.Users {
		if u.Password != "" {
			w = append(w, "insecure.allow_plaintext_passwords: user passwords are stored in plaintext")
			break
		}
	}
	return w
}

// shapesMode applies HUSHSQL_SHAPES_MODE to the policy's mode. The
// variable can turn enforcement on; turning it off takes the policy file,
// so a stray environment cannot silently drop the protection.
func shapesMode(file, env string) (mode string, changed bool, err error) {
	switch env {
	case "", file:
		return file, false, nil
	case policy.ShapesEnforce:
		return env, true, nil
	case policy.ShapesLearn:
		return "", false, errors.New("HUSHSQL_SHAPES_MODE cannot change shapes.mode from enforce to learn; edit the policy")
	}
	return "", false, errors.New("HUSHSQL_SHAPES_MODE is not learn or enforce")
}
