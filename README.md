# HushSQL

A MySQL-protocol proxy that encrypts sensitive columns and reveals them only to
the person they belong to.

**Experimental. Unaudited. Not for production use.**

Status: milestone M0 (scaffold); the server is a placeholder.

## Run

Requires Go 1.26, Docker with Compose and BuildKit, and openssl.

    make gate-0

This generates test keys in `deploy/secrets/` (git-ignored), builds, starts
MySQL and HushSQL in the `hushsql` compose project, and prints `GATE 0 PASS`.
Stop with `make down`.
