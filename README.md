# HushSQL

[![CI](https://github.com/AlexVanchov/hushsql/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexVanchov/hushsql/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Hardened and tested, but not independently audited. Use with real personal data only after your own security review.**

It has never run under real production load. Overview page: https://alexvanchov.github.io/hushsql/

HushSQL is a MySQL-protocol proxy written in Go. It sits in front of a real
MySQL 8 and keeps the columns you mark sensitive protected:

1. **Encrypted at rest.** Sensitive columns are stored encrypted (XChaCha20-Poly1305) with a blind
   index, so exact-match lookups still work. MySQL never sees a key.
2. **No bulk plaintext.** Reads return a mask unless the session carries a signed subject token for
   that row's owner and the role still has plaintext budget.
3. **Use without seeing.** Actions such as `SEND_MAIL` use a value without ever returning it.

Statements on tables you have not marked pass through, subject to the deny list below (`HSH007`).

## Quick start

Needs Docker with Compose and BuildKit, openssl and Go 1.26.

    make gate-6          # runs gates 0-6: builds, starts the stack, tests, prints GATE 6 PASS
    make up              # or just start the stack (keys are generated in deploy/secrets/)
    make down            # stop and remove containers and volumes

`scripts/gen-keys.sh` creates the test keys, a test CA and the certificates in `deploy/secrets/` (git-ignored). The test stack requires TLS from clients, verifies MySQL's certificate, stores only password verifiers and connects to MySQL as `hushproxy`, an account with schema-level privileges only (`deploy/mysql-init/`). The server container runs as your user (`HUSH_UID`/`HUSH_GID`, set by the Makefile) with a read-only root file system.

No ports are published. Connect from inside the compose network and verify the server against the test CA:

    docker compose -f deploy/docker-compose.yml run --rm --no-deps \
      -v "$PWD/deploy/secrets/ca.pem:/ca.pem:ro" mysql \
      mysql -h hushsql --ssl-mode=VERIFY_IDENTITY --ssl-ca=/ca.pem -uapp -papp-test-password hushtest

The test users are `app`, `mailer`, `plain`, `low` and `scoped`; each password is `<user>-test-password`. Without a subject token every sensitive value comes back masked.

## Minimal policy

    listen: ":3306"
    tls: {cert: ./tls-cert.pem, key: ./tls-key.pem}        # clients must use TLS
    backend:
      dsn: "hushproxy:CHANGE_ME@tcp(127.0.0.1:3306)/"      # least-privilege account
      tls: {ca: ./backend-ca.pem, mode: verify}
    keys: {provider: file, path: ./master.key}             # hushsql keygen ./master.key
    subject_tokens: {alg: EdDSA, public_key: ./auth.pub}   # Ed25519 key of your token issuer
    users:
      app:    {password_hash: "CHANGE_ME", role: app}      # output of: hushsql passwd
      mailer: {password_hash: "CHANGE_ME", role: mailer}
    roles:
      app:    {plaintext_budget: 200/min}
      mailer: {actions: [SEND_MAIL], plaintext_budget: 0}
    tables:
      customers:
        subject: id
        sensitive: {email: {normalize: email, mask: email}}
    smtp:                                                  # only for SEND_MAIL
      host: smtp.example.test:587
      tls: starttls                                        # certificate verified; no fallback to plain SMTP
      from: CHANGE_ME
      templates: {welcome: {subject: "Welcome", body: "Hello {{name}}"}}

Replace each `CHANGE_ME`, keep the file and every key and certificate file at mode 600, and run `hushsql check -config <path>`. `hushsql.example.yaml` shows every section; `docs/OPERATIONS.md` explains every option.

A session proves that a person is present with `SET @subject_token = '<JWT>'`. Mail is sent with
`SELECT SEND_MAIL(email, 'welcome', '{"name":"Ada"}') FROM customers WHERE id = 1`
(templates come from the policy, the address is never returned).

## Error codes

All are MySQL error 1105 with message prefix `HSHnnn:`.

| Code | Meaning |
|---|---|
| HSH001 | unsupported use of a sensitive column |
| HSH002 | unknown query shape (enforce mode) |
| HSH003 | plaintext budget exceeded (never sent to a client: masks are returned and the audit log gets the entry) |
| HSH004 | unparseable or unclassifiable statement |
| HSH005 | invalid subject token |
| HSH006 | action not permitted for the role |
| HSH007 | administrative statement or system schema not permitted |
| HSH008 | resource limit exceeded |

`HSH007` applies to every role, with or without protected tables. All proxy sessions share one backend account, so the server refuses what would let one session see or disturb another: the schemas `mysql`, `performance_schema` and `sys`, `information_schema` tables other than schema metadata, `SET GLOBAL`/`PERSIST`, session variables outside a fixed list, `SHOW PROCESSLIST`, `KILL`, account and server administration, `INTO OUTFILE`, lock and waiting functions such as `GET_LOCK` and `SLEEP`, storage engines other than InnoDB, and every statement kind not on the allowed list. While a table is protected, `DROP DATABASE` and `ALTER DATABASE` are refused too.

`HSH008` names the limit that was reached. The session goes on, except after a statement timeout or a result over `max_result_bytes`, which end it. Three limits answer with MySQL's own error numbers instead: too many connections is 1040 (with the `HSH008:` text), a packet over `max_packet_bytes` is 1153 and closes the connection, and an address locked out after failed logins gets 1129. A client that does not switch to TLS gets 3159.

## Command line

| Command | What it does |
|---|---|
| `hushsql [serve] -config <path>` | Runs the proxy. Refuses to start on an unsafe policy, key file or backend account. |
| `hushsql check -config <path>` | Runs the policy, key-file and certificate checks without connecting to MySQL. Prints `OK <path>` or exits 1. |
| `hushsql healthcheck [-addr <host:port>]` | Passes when the listener answers with a MySQL packet (default `127.0.0.1:3306`). |
| `hushsql keygen <path>` | Writes a new 32-byte key, hex-encoded, mode 600. Fails if the file exists. For the master key and the audit key. |
| `hushsql passwd` | Reads a password (at least 12 characters) from standard input and prints its argon2id verifier. |
| `hushsql audit verify [-key <path>] [-expect-seq <n> -expect-hash <hex>] [-partial] <log> [<next log> ...]` | Checks the audit chain, its head file and, if given, an external anchor. |
| `hushsql audit head [-key <path>] <log>` | Verifies the log and prints `<seq> <hash>`, the anchor to store on another host. |
| `hushsql rotate -config <path> [-database <db>] [-table <t>] [-batch <n>] [-lock <path>] [-dry-run] [-status]` | Re-encrypts values under the current master key. Exits 0 only when nothing is left under another key. |
| `hushsql version` | Prints version, commit, Go version and platform. |

The server refuses to start when the backend account holds more than schema-level privileges, when clients or the backend connection could stay in plaintext, when a user has a plaintext `password:`, when a value still says `CHANGE_ME`, when the policy is writable by group or others, or when a key, certificate or CA file is accessible by group or others. The switches that relax these checks for tests are listed in `docs/OPERATIONS.md`.

## Running it for real

Read [docs/OPERATIONS.md](docs/OPERATIONS.md) first: backend account, keys and what to back up, TLS, the policy file reference, subject tokens, the learn and enforce workflow, audit log handling, key rotation, monitoring and a go-live checklist. `deploy/production/` holds a compose file, a policy template with every hardened option on, the SQL for the backend account and a systemd unit. Gate 6 validates that kit statically and never starts it.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## What leaks by design

- Equal values share a blind index, so equality and frequency are visible to anyone who can read the backing database, and any proxy user can test whether a guessed value exists.
- Masks reveal part of the value (email domain, last four characters). NULL stays NULL, and ciphertext length follows plaintext length.
- Response timing and result sizes are not hidden.
- Table and column names, including the `__bidx` columns, are visible in schema metadata.

## Known gaps

The full list is in [REPORT.md](REPORT.md). The ones to know first:

- No independent audit, and no production use so far.
- All proxy sessions share one backend MySQL account. The deny list and the account's grants separate them; row-lock waits, global status counters and table statistics still show other sessions' activity in aggregate.
- Statements are classified with the TiDB parser and executed by MySQL. A statement the two read differently is the main risk class; the second and the third review each found and closed one such case. Statements now reach MySQL rebuilt from the parser's tokens, without comments.
- Results are buffered in memory, not streamed (bounded by `max_result_bytes`).
- There is no tool that encrypts existing plaintext rows. A column becomes sensitive when its table is created through the proxy (see `docs/OPERATIONS.md`, "Migrating an existing table").
- During a master-key rotation a `UNIQUE` index on a sensitive column does not see values still under the old key.
- JOINs or subqueries on sensitive columns, `INSERT … SELECT`, `ON DUPLICATE KEY UPDATE`, `REPLACE` and `ALTER` of sensitive columns are rejected.
- The metrics listener has no TLS or authentication.

## How this was built

The code was written by autonomous AI agent runs against `SPEC.md`, with the role definitions in `.claude/agents/`. It has had no independent human security review.

## Documents

- [docs/OPERATIONS.md](docs/OPERATIONS.md): operator guide and policy file reference
- [SECURITY.md](SECURITY.md): reporting a vulnerability, threat model
- [REPORT.md](REPORT.md): current state, gates, known gaps and leaks by design
- [REVIEW-NOTES.md](REVIEW-NOTES.md): findings of the two security reviews
- [CHANGELOG.md](CHANGELOG.md): changes per version, breaking changes
- [DECISIONS.md](DECISIONS.md): design choices, one line each
- [SPEC.md](SPEC.md): the original build spec
- `deploy/production/`: compose file, policy template, backend account and systemd unit for operators

## Licence

Apache License 2.0, see `LICENSE`.
