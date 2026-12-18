# HushSQL

[![CI](https://github.com/AlexVanchov/hushsql/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexVanchov/hushsql/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Experimental. Unaudited. Not for production use.**

Overview page: https://alexvanchov.github.io/hushsql/

HushSQL is a MySQL-protocol proxy written in Go. It sits in front of a real
MySQL 8 and keeps the columns you mark sensitive protected:

1. Sensitive columns are stored encrypted (XChaCha20-Poly1305) with a blind
   index, so exact-match lookups still work.
2. Reads return a mask unless the session carries a signed subject token for
   that row's owner and the role still has plaintext budget.
3. Actions such as `SEND_MAIL` use a value without ever returning it.

## Quick start

Needs Docker with Compose and BuildKit, openssl and Go 1.26.

    make gate-6          # runs gates 0-6: builds, starts the stack, tests, prints GATE 6 PASS
    make up              # or just start the stack (keys are generated in deploy/secrets/)
    make down            # stop and remove containers and volumes

The server container runs as your user (`HUSH_UID`/`HUSH_GID`, set by the Makefile) with a read-only root file system, and connects to MySQL as `hushproxy`, an account with schema-level privileges only (`deploy/mysql-init/`).

No ports are published. The test deployment requires TLS, verifies its backend's certificate and stores only password verifiers; `scripts/gen-keys.sh` creates the test CA and certificates in `deploy/secrets/` (git-ignored). Connect from inside the compose network, verifying the server against the test CA:

    docker compose -f deploy/docker-compose.yml run --rm --no-deps \
      -v "$PWD/deploy/secrets/ca.pem:/ca.pem:ro" mysql \
      mysql -h hushsql --ssl-mode=VERIFY_IDENTITY --ssl-ca=/ca.pem -uapp -papp-test-password hushtest

## Minimal policy

    tables:
      customers:
        subject: id
        sensitive: {email: {normalize: email, mask: email}}
    roles:
      app:    {plaintext_budget: 200/min}
      mailer: {actions: [SEND_MAIL], plaintext_budget: 0}
    users:
      mailer: {password_hash: "CHANGE_ME", role: mailer}   # output of: hushsql passwd
    tls: {cert: ./tls-cert.pem, key: ./tls-key.pem}        # clients must use TLS
    backend:
      dsn: "hushproxy:CHANGE_ME@tcp(127.0.0.1:3306)/"
      tls: {ca: ./backend-ca.pem, mode: verify}

See `hushsql.example.yaml` for a complete file. Send mail with
`SELECT SEND_MAIL(email, 'welcome', '{"name":"Ada"}') FROM customers WHERE id = 1`
(templates come from the policy, the address is never returned).

## Error codes

All are MySQL error 1105 with message prefix `HSHnnn:`.

| Code | Meaning |
|---|---|
| HSH001 | unsupported use of a sensitive column |
| HSH002 | unknown query shape (enforce mode) |
| HSH003 | plaintext budget exceeded (masks returned, audit only) |
| HSH004 | unparseable or unclassifiable statement |
| HSH005 | invalid subject token |
| HSH006 | action not permitted for the role |
| HSH007 | administrative statement or system schema not permitted |
| HSH008 | resource limit exceeded |

`HSH007` applies to every role, with or without protected tables. All proxy sessions share one backend account, so the server refuses what would let one session see or disturb another: the schemas `mysql`, `performance_schema` and `sys`, `information_schema` tables other than schema metadata, `SET GLOBAL`/`PERSIST`, `SHOW PROCESSLIST`, `KILL`, account and server administration, `INTO OUTFILE`, and every statement kind not on the allowed list (queries, DML, table/index/view/database DDL, transactions, session `SET`, `USE`, metadata `SHOW`, `EXPLAIN`). A session's database can never be one of the four system schemas.

`HSH008` names the limit that was reached (statement length, prepared statements, parameters, values compared with a sensitive column, result rows or bytes, `SEND_MAIL` variables, statement timeout). The session goes on, except after a statement timeout or a result over `max_result_bytes`, which end it. Three limits answer with MySQL's own error numbers instead: too many connections is 1040 (with the `HSH008:` text), a packet over `max_packet_bytes` is 1153 and closes the connection, and an address locked out after failed logins gets 1129.

## Transport and logins

- **Clients.** `tls: {cert, key, min_version, require, client_ca}`. With `require: true` (the default once a certificate is set) a client that does not switch to TLS gets error 3159 and nothing else: no password exchange takes place in plaintext. TLS 1.2 is the minimum. `client_ca` additionally demands a client certificate. `SIGHUP` re-reads the certificate and key.
- **Backend.** `backend: {tls: {mode: disabled | required | verify, ca, server_name}}`. With `verify` the server checks MySQL's certificate and host name and refuses to start if that fails.
- **Passwords.** The policy holds argon2id verifiers (`password_hash`), made with `hushsql passwd`, which reads the password from standard input. Clients log in with their normal driver over TLS (the server offers `caching_sha2_password` and checks the password against the verifier). Users with `password_hash` cannot log in without TLS.
- **Failed logins.** Ten failures from one address within a minute lock that address out for a minute (`auth:`). Each failure is logged with user name and address, never the password. Unknown users and wrong passwords get the same answer and cost the same hash.
- **Limits.** The `limits:` section has safe defaults that are on without configuration; `hushsql.example.yaml` lists them.
- **Operations.** `log: {format: json}` for structured logs; `metrics: {listen: "127.0.0.1:9104"}` for `/metrics` (Prometheus text), `/healthz` and `/readyz`; `SIGTERM` lets running statements finish for `shutdown.grace` (default 10s). The metrics listener has no TLS or authentication of its own: keep it on loopback or a private network.

## Start-up checks

The server refuses to start when:

- the backend account holds anything beyond `USAGE` and schema-level data/DDL privileges (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `DROP`, `ALTER`, `INDEX`, `REFERENCES`, `CREATE TEMPORARY TABLES`, `LOCK TABLES`, `CREATE VIEW`, `SHOW VIEW`) on non-system schemas. Roles, grant options and global privileges are refused. `backend: {allow_privileged_account: true}` turns this check off;
- the backend cannot be reached within 60 seconds;
- a policy value still contains `CHANGE_ME`;
- clients may connect without TLS (no `tls` section, or `tls.require: false`), the backend connection is not encrypted, or a user has a plaintext `password:` instead of `password_hash`. Each has an explicit switch for tests under `insecure:` (`allow_plaintext_clients`, `allow_plaintext_backend`, `allow_plaintext_passwords`); a plaintext password must still have 12 characters;
- TLS to the backend is configured and cannot be established (no TLS offered, certificate from another CA or for another name);
- a key file (master key, token public key, audit key, TLS key, CA files) is accessible by group or others, or the TLS certificate and key do not load.

`hushsql check -config <path>` runs the policy, key-file and certificate checks without connecting to MySQL; it also loads the audit key and refuses one that equals a master key. `hushsql version` prints the version and commit a binary was built from. `hushsql healthcheck` passes when the listener answers with a MySQL handshake.

## What leaks by design

- Equal values share a blind index, so equality and frequency are visible to anyone who can read the backing database.
- Masks reveal part of the value (email domain, last four digits).
- Response timing and result sizes are not hidden.

## Known gaps

All proxy sessions share one backend MySQL account. `deploy/` now uses a least-privilege account and the server refuses administrative statements and system schemas (`HSH007`), which closes the general-log attack of the first review. Sessions can still notice each other through row-lock waits, global status counters and table statistics in `information_schema` (named-lock and waiting functions such as `GET_LOCK` and `SLEEP` are rejected, and only a fixed list of session variables can be set). The deny list relies on the TiDB parser reading a statement the way MySQL does. TLS, password verifiers and resource limits exist now, with these limits of their own: results are buffered, not streamed (bounded by `max_result_bytes`); the packet limit lets up to 16 MiB into memory before a larger statement is refused; a statement stopped by the proxy's deadline is killed on the backend on a best-effort basis, so a client must treat its outcome as unknown; the failed-login counter is per address, so clients behind one NAT address share it; the metrics listener has no TLS or authentication. The full list is in `REPORT.md`.

## How this was built

The code was written in one autonomous AI agent run against `SPEC.md`, with the role definitions in `.claude/agents/`. It has had no independent human security review.

## More

- `SPEC.md`: design and gates
- `DECISIONS.md`: design choices, one line each
- `REPORT.md`: test results, known gaps and leaks by design
- `REVIEW-NOTES.md`: findings of the final security review
- `deploy/production/`: compose file, policy template, backend account and systemd unit for operators (validated statically by gate 6, never started by it)

## License

Apache License 2.0, see `LICENSE`.
