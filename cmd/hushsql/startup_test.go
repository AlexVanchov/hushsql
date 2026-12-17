package main

import (
	"net"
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
