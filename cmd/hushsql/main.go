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

	"github.com/AlexVanchov/hushsql/internal/backend"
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
	default:
		fmt.Fprintf(os.Stderr, "usage: hushsql [serve] -config <path>\n")
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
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
	srv, err := wire.New(pol, backend.NewPool(bcfg), wire.PassThrough)
	if err != nil {
		return err
	}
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
