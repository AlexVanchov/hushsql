package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	"github.com/AlexVanchov/hushsql/internal/actions"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/wire"
)

const startupUsage = "hushsql check -config <path> | hushsql healthcheck [-addr <host:port>]"

// backendWait bounds the start-up wait for an unreachable backend: the
// server does not start without having inspected its account.
const backendWait = 60 * time.Second

// loadConfig reads the policy for serve and check; its errors hold no values.
func loadConfig(path string) (*policy.Policy, backend.Config, error) {
	pol, err := policy.LoadStrict(path)
	if err != nil {
		return nil, backend.Config{}, err
	}
	bcfg, err := backend.ParseDSN(pol.Backend.DSN)
	if err != nil {
		return nil, backend.Config{}, err
	}
	if err := backendTransport(pol, &bcfg); err != nil {
		return nil, backend.Config{}, err
	}
	return pol, bcfg, nil
}

// verifyBackend refuses a backend account that can do more than use its
// application schemas, unless the policy explicitly allows one.
func verifyBackend(pol *policy.Policy, bcfg backend.Config) error {
	if pol.Backend.AllowPrivilegedAccount {
		log.Printf("hushsql: WARNING: backend.allow_privileged_account is set, the backend account's privileges are not checked")
		if bcfg.TLS == nil {
			return nil
		}
		// The server still never listens without an encrypted backend.
		return backend.Probe(bcfg, backendWait)
	}
	if err := backend.VerifyAccount(bcfg, backendWait); err != nil {
		return fmt.Errorf("%w (use an account with schema-level privileges only, or set backend.allow_privileged_account)", err)
	}
	log.Printf("hushsql: backend account holds schema-level privileges only")
	return nil
}

// checkCmd validates a policy file without connecting anywhere.
func checkCmd(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	cfgPath := fs.String("config", "hushsql.yaml", "path to policy file")
	_ = fs.Parse(args)
	pol, _, err := loadConfig(*cfgPath)
	if err == nil && len(pol.Tables) > 0 {
		if _, kerr := newKeyProvider(pol.Keys); kerr != nil {
			err = fmt.Errorf("keys: %w", kerr)
		}
	}
	if err == nil && (pol.SubjectTokens.PublicKey != "" || len(pol.SubjectTokens.PublicKeys) > 0) {
		if _, verr := newVerifier(pol.SubjectTokens); verr != nil {
			err = fmt.Errorf("subject_tokens: %w", verr)
		}
	}
	if err == nil && pol.SMTP.Host != "" {
		// Loads the relay's CA file exactly as serve does; nothing is sent.
		if _, merr := actions.NewMailer(pol.SMTP); merr != nil {
			err = fmt.Errorf("smtp: %w", merr)
		}
	}
	if err == nil {
		// The log itself is not opened: check must not write.
		_, err = auditKey(pol)
	}
	if err == nil {
		// Loads the certificate, key and client CA exactly as serve does.
		if _, werr := wire.New(pol, backend.NewPool(backend.Config{}), nil); werr != nil {
			err = werr
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "hushsql check: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("OK %s\n", *cfgPath)
}

// healthCmd passes when the listener answers with a MySQL handshake packet.
func healthCmd(args []string) {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:3306", "listener address")
	_ = fs.Parse(args)
	if err := handshake(*addr, 2*time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "hushsql healthcheck: %v\n", err)
		os.Exit(1)
	}
}

func handshake(addr string, timeout time.Duration) error {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	// Packet header (length, sequence 0) and the protocol version byte.
	var b [5]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return err
	}
	// An error packet (too many connections) is a live listener too.
	if b[3] != 0 || (b[4] != 10 && b[4] != 0xff) {
		return fmt.Errorf("%s did not send a MySQL handshake", addr)
	}
	return nil
}
