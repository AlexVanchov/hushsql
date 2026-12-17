package main

import (
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AlexVanchov/hushsql/internal/audit"
	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/subject"
	"github.com/AlexVanchov/hushsql/internal/wire"
)

const auditUsage = "hushsql audit verify [-key <path>] [-expect-seq <n> -expect-hash <hex>] [-partial] <log> [<next log> ...]" +
	" | hushsql audit head [-key <path>] <log>"

// loadKeyFile reads a key file under the master key file rules.
func loadKeyFile(path string) ([]byte, error) {
	kp, err := crypt.NewFileProvider(path)
	if err != nil {
		return nil, err
	}
	_, key, err := kp.Current()
	return key, err
}

// newVerifier builds the subject-token verifier from the policy.
func newVerifier(st policy.SubjectTokens) (*subject.Verifier, error) {
	v, err := subject.New(subject.Config{
		PublicKey:    st.PublicKey,
		RotationKeys: st.PublicKeys,
		Options: subject.Options{
			RequireTbl:  st.RequireTbl,
			Audience:    st.Audience,
			Issuer:      st.Issuer,
			MaxLifetime: time.Duration(st.MaxLifetime),
			RevokedFile: st.RevokedFile,
		},
	})
	if err != nil {
		return nil, err
	}
	if len(st.PublicKeys) > 0 {
		// Public key thumbprints: the kid values tokens may name.
		for _, kid := range v.KeyIDs() {
			log.Printf("hushsql: subject token key id %s", kid)
		}
	}
	return v, nil
}

// auditKey loads audit.key (nil when the chain is unkeyed) and refuses one
// that equals a data master key.
func auditKey(pol *policy.Policy) ([]byte, error) {
	if pol.Audit.Key == "" {
		return nil, nil
	}
	key, err := loadKeyFile(pol.Audit.Key)
	if err != nil {
		return nil, fmt.Errorf("audit key: %w", err)
	}
	if len(pol.Keys.Files()) > 0 {
		masters, err := masterKeys(pol.Keys)
		if err != nil {
			return nil, fmt.Errorf("keys: %w", err)
		}
		// One key for both would let the log host decrypt data.
		for _, master := range masters {
			if subtle.ConstantTimeCompare(key, master) == 1 {
				return nil, errors.New("audit key: must differ from the data master key")
			}
		}
	}
	return key, nil
}

// openAudit opens the audit log with the policy's key and sync mode.
func openAudit(pol *policy.Policy) (*audit.Log, error) {
	opt := audit.Options{Sync: pol.Audit.Sync}
	key, err := auditKey(pol)
	if err != nil {
		return nil, err
	}
	if key != nil {
		opt.Key = key
		kid, err := audit.KeyID(key)
		if err != nil {
			return nil, err
		}
		log.Printf("hushsql: audit chain keyed, key id %s", kid)
	}
	return audit.OpenOptions(pol.Audit.Path, opt)
}

// onHangup reopens the audit log (rotation), reloads the revocation file
// and re-reads the TLS certificate on SIGHUP; v and l may be nil.
func onHangup(v *subject.Verifier, l *audit.Log, srv *wire.Server) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	go func() {
		for range c {
			v.Reload()
			if srv.TLSEnabled() {
				// A bad file keeps the certificate in use.
				if err := srv.ReloadTLS(); err != nil {
					slog.Error("SIGHUP: TLS certificate not reloaded, the previous one stays in use", "error", err.Error())
				} else {
					log.Printf("hushsql: SIGHUP: TLS certificate reloaded")
				}
			}
			if l == nil {
				continue
			}
			if err := l.Reopen(); err != nil {
				slog.Error("SIGHUP: audit log not reopened", "error", err.Error())
				continue
			}
			log.Printf("hushsql: SIGHUP: audit log reopened")
		}
	}()
}

// auditCmd runs "audit verify" and "audit head"; it exits 1 on a failed check.
func auditCmd(args []string) {
	if len(args) == 0 || (args[0] != "verify" && args[0] != "head") {
		usage()
	}
	fs := flag.NewFlagSet("audit "+args[0], flag.ContinueOnError)
	keyPath := fs.String("key", "", "audit key file (keyed logs)")
	var expectSeq uint64
	var expectHash string
	var partial bool
	if args[0] == "verify" {
		fs.Uint64Var(&expectSeq, "expect-seq", 0, "sequence number of an externally stored anchor")
		fs.StringVar(&expectHash, "expect-hash", "", "chain value of that anchor")
		fs.BoolVar(&partial, "partial", false, "accept a rotated file that starts after seq 1")
	}
	if fs.Parse(args[1:]) != nil || fs.NArg() == 0 {
		usage()
	}
	fail := func(err error) {
		fmt.Println(err)
		os.Exit(1)
	}
	var key []byte
	if *keyPath != "" {
		var err error
		if key, err = loadKeyFile(*keyPath); err != nil {
			fail(fmt.Errorf("audit key: %w", err))
		}
	}
	if args[0] == "head" {
		if fs.NArg() != 1 {
			usage()
		}
		a, err := audit.Head(fs.Arg(0), key)
		if err != nil {
			fail(err)
		}
		fmt.Printf("%d %s\n", a.Seq, a.Hash)
		return
	}
	opt := audit.VerifyOptions{Key: key, Partial: partial}
	seqSet := false
	fs.Visit(func(f *flag.Flag) { seqSet = seqSet || f.Name == "expect-seq" })
	if seqSet != (expectHash != "") {
		usage()
	}
	if seqSet {
		opt.Expect = &audit.Anchor{Seq: expectSeq, Hash: expectHash}
	}
	rep, err := audit.VerifyFiles(fs.Args(), opt)
	if err != nil {
		fail(err)
	}
	fmt.Printf("OK %d entries\n", rep.Entries)
	if rep.Entries > 0 {
		fmt.Printf("seq %d..%d hash %s\n", rep.FirstSeq, rep.LastSeq, rep.LastHash)
	}
	if rep.KeyID != "" {
		fmt.Printf("chain: hmac-sha256, key id %s\n", rep.KeyID)
	} else {
		fmt.Println("chain: sha256, unkeyed")
	}
	for _, n := range rep.Notes {
		fmt.Printf("note: %s\n", n)
	}
}
