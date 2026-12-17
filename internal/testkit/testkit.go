// Package testkit gives the black-box suites one way to reach the server
// over TLS, verifying its certificate against the test CA.
package testkit

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/go-mysql-org/go-mysql/client"
	gomysql "github.com/go-sql-driver/mysql"
)

const tlsName = "hushsql-test"

func host() string {
	if h := os.Getenv("HUSH_HOST"); h != "" {
		return h
	}
	return "hushsql"
}

// CAConfig verifies a server called serverName against the CA in path.
func CAConfig(path, serverName string) (*tls.Config, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no certificate", path)
	}
	return &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12}, nil
}

// ClientTLS is the configuration for the server under test, or nil when
// HUSH_TLS_CA is not set (a deployment without TLS).
func ClientTLS() *tls.Config {
	path := os.Getenv("HUSH_TLS_CA")
	if path == "" {
		return nil
	}
	cfg, err := CAConfig(path, host())
	if err != nil {
		fmt.Printf("FAIL tls setup: %v\n", err)
		os.Exit(1)
	}
	return cfg
}

// DSNParam registers the configuration with go-sql-driver and returns the
// DSN parameter that selects it ("" without TLS).
func DSNParam() string {
	cfg := ClientTLS()
	if cfg == nil {
		return ""
	}
	if err := gomysql.RegisterTLSConfig(tlsName, cfg); err != nil {
		fmt.Printf("FAIL tls setup: %v\n", err)
		os.Exit(1)
	}
	return "&tls=" + tlsName
}

// Options are the go-mysql client options for the server under test.
func Options() []client.Option {
	return OptionsFor(ClientTLS())
}

// OptionsFor returns the client options for cfg (none when nil).
func OptionsFor(cfg *tls.Config) []client.Option {
	if cfg == nil {
		return nil
	}
	return []client.Option{func(c *client.Conn) error {
		c.SetTLSConfig(cfg.Clone())
		return nil
	}}
}
