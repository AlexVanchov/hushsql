package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/policy"
)

func TestHandshake(t *testing.T) {
	serve := func(reply []byte) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write(reply)
				c.Close()
			}
		}()
		return ln.Addr().String()
	}
	if err := handshake(serve([]byte{0x4a, 0, 0, 0, 10, '8'}), time.Second); err != nil {
		t.Fatalf("handshake packet refused: %v", err)
	}
	if err := handshake(serve([]byte("HTTP/1.1 200 OK\r\n")), time.Second); err == nil {
		t.Fatal("non-MySQL listener accepted")
	}
	if err := handshake(serve(nil), time.Second); err == nil {
		t.Fatal("silent listener accepted")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if err := handshake(addr, time.Second); err == nil {
		t.Fatal("closed port accepted")
	}
}

func TestVerifyBackendEscapeHatch(t *testing.T) {
	pol := &policy.Policy{Backend: policy.Backend{AllowPrivilegedAccount: true}}
	// No backend is listening: the check must not even connect.
	if err := verifyBackend(pol, backend.Config{Addr: "127.0.0.1:1", User: "root"}); err != nil {
		t.Fatal(err)
	}
}

func TestAuditKeyMustDifferFromMasterKeys(t *testing.T) {
	dir := t.TempDir()
	write := func(name, hexKey string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(hexKey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	k1 := write("master.key", strings.Repeat("11", 32))
	k2 := write("master-2.key", strings.Repeat("22", 32))
	own := write("audit.key", strings.Repeat("33", 32))
	copyOf2 := write("audit-copy.key", strings.Repeat("22", 32))
	keys := policy.Keys{Ring: policy.KeyRing{1: k1, 2: k2}, Current: 2}

	if key, err := auditKey(&policy.Policy{Keys: keys}); err != nil || key != nil {
		t.Fatalf("no audit key: %v, %v", key != nil, err)
	}
	if key, err := auditKey(&policy.Policy{Keys: keys, Audit: policy.Audit{Key: own}}); err != nil || len(key) != 32 {
		t.Fatalf("own key refused: %v", err)
	}
	// Same bytes as ring key 2 under another path.
	if _, err := auditKey(&policy.Policy{Keys: keys, Audit: policy.Audit{Key: copyOf2}}); err == nil {
		t.Fatal("an audit key equal to a ring key was accepted")
	}
	if _, err := auditKey(&policy.Policy{Keys: keys, Audit: policy.Audit{Key: filepath.Join(dir, "missing.key")}}); err == nil {
		t.Fatal("a missing audit key was accepted")
	}
}
