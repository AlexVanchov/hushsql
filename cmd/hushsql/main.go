package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AlexVanchov/hushsql/internal/actions"
	"github.com/AlexVanchov/hushsql/internal/audit"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/subject"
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
	case "audit":
		if len(args) != 2 || args[0] != "verify" {
			usage()
		}
		n, verr := audit.Verify(args[1])
		if verr != nil {
			fmt.Println(verr)
			os.Exit(1)
		}
		fmt.Printf("OK %d entries\n", n)
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage: hushsql [serve] -config <path> | hushsql keygen <path> | hushsql audit verify <path>\n")
	os.Exit(2)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "hushsql.yaml", "path to policy file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol, err := policy.Load(*cfgPath)
	if err != nil {
		return err
	}
	bcfg, err := backend.ParseDSN(pol.Backend.DSN)
	if err != nil {
		return err
	}
	var cr *crypt.Engine
	if len(pol.Tables) > 0 {
		kp, err := crypt.NewFileProvider(pol.Keys.Path)
		if err != nil {
			return fmt.Errorf("keys: %w", err)
		}
		cr = crypt.NewEngine(kp)
	}
	if m := os.Getenv("HUSHSQL_SHAPES_MODE"); m != "" {
		if m != policy.ShapesLearn && m != policy.ShapesEnforce {
			return fmt.Errorf("HUSHSQL_SHAPES_MODE %q is not learn or enforce", m)
		}
		pol.Shapes.Mode = m
	}
	opt := wire.Options{Budgets: policy.NewBudgets(pol, nil)}
	if pol.SubjectTokens.PublicKey != "" {
		if opt.Verifier, err = subject.NewVerifier(pol.SubjectTokens.PublicKey); err != nil {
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
		if opt.Audit, err = audit.Open(pol.Audit.Path); err != nil {
			return err
		}
		defer opt.Audit.Close()
	}
	srv, err := wire.New(pol, backend.NewPool(bcfg), wire.NewEngineFactory(pol, cr, opt))
	if err != nil {
		return err
	}
	log.Printf("hushsql: shapes %s", pol.Shapes.Mode)
	ln, err := net.Listen("tcp", pol.Listen)
	if err != nil {
		return err
	}
	log.Printf("hushsql listening on %s", ln.Addr())

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err := <-errc:
		return err
	case s := <-sig:
		log.Printf("hushsql: %s, shutting down", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(ctx)
}
