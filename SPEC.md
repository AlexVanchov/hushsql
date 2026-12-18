# HushSQL — build spec for an autonomous agent run

> This is the original build spec, kept as a historical record. `REPORT.md` and `docs/OPERATIONS.md` describe the current state.

Binary and package name: `hushsql`. Read this file once, then work from `PROGRESS.md`.

## 1. Goal

A database server that speaks the MySQL wire protocol, stores data in a real MySQL 8 behind it, and enforces three rules on columns marked sensitive:

1. Encrypted at rest; keys never reach the backing MySQL.
2. No bulk plaintext: a row decrypts only for its subject (valid token) or stays masked.
3. Use without seeing: actions (send mail) run inside the server; callers never get the value.

Existing apps connect with any MySQL driver and run unchanged on non-sensitive data.

## 2. Non-goals (do not build)

Own storage engine, replication, clustering, query optimizer, GUI, performance tuning, full MySQL feature parity, any custom cryptographic primitive.

## 3. Run rules

- Work milestones M0→M4 in order. A milestone is done only when its gate passes.
- Gate fails 3 times after fixes → stop, write `REPORT.md` (what works, what fails, why), end the run.
- After M4: write `REPORT.md`, end the run. M5 is interfaces only.
- Fail closed: if the server cannot prove a query is safe for a sensitive column, reject it.
- Never log plaintext, keys or tokens. Constant-time compares for MACs.
- Security tests attack only this project's own server on localhost.
- README must state: experimental, unaudited, not for production.

## 4. Model routing and token rules

Create subagents if the harness supports per-agent models (Claude Code: `.claude/agents/<name>.md`, `model:` in frontmatter). Otherwise run on one model and keep the same roles as phases.

| Agent | Model | Use for |
|---|---|---|
| `lead` | fable (`claude-fable-5-2`) | Orchestration, §6–§8 design decisions, review of every crypto and policy diff, final security review |
| `core` | opus (`claude-opus-5-5`) | `wire`, `sqlx` rewrite, `policy`, `crypt`, `subject`; hard bugs |
| `build` | sonnet (`claude-sonnet-5-5`) | `backend`, `audit`, `actions`, config, tests, Docker, CI, README |
| `runner` | haiku (`claude-haiku-5-5`) | Run tests, grep, lint, summarize failures |

Token rules:
- `lead` writes no code. It delegates one package per task with: files allowed, interface, tests to pass.
- Subagent reports ≤120 words: done / not done, files changed, open issues. No code in reports.
- `runner` returns only failing test names + first error line each.
- Escalate one tier up after 2 failed attempts at a task; never start above the listed tier.
- State lives in files, not context: `DECISIONS.md` (one line per decision), `PROGRESS.md` (milestone checklist). Re-read these, not source files.
- Run independent packages in parallel. No refactors, comments or docs beyond what a gate needs.

## 5. Stack and layout

Go ≥1.22. Backing store: MySQL 8 in Docker. Before coding, `lead` verifies maintenance status of candidate libraries and records the choice:
- Wire protocol server: `go-mysql-org/go-mysql` (server pkg)
- SQL parser: `pingcap/tidb/pkg/parser` or `dolthub/vitess` sqlparser
- Crypto: Go stdlib + `golang.org/x/crypto` only

```
cmd/hushsql/          main, flags
internal/wire/       protocol: handshake, auth, COM_QUERY, COM_STMT_* (binary protocol required)
internal/backend/    pooled connections to MySQL, tx pinning
internal/sqlx/       parse, fingerprint, classify, rewrite
internal/policy/     policy file, masks, budgets, shape registry
internal/crypt/      key provider, AEAD, blind index
internal/subject/    token verification
internal/actions/    SEND_MAIL
internal/audit/      hash-chained log
test/compat/  test/security/  deploy/docker-compose.yml
```

## 6. Policy file (`hushsql.yaml`)

```yaml
backend: {dsn: "..."}
keys: {provider: file, path: ./master.key}      # interface KeyProvider; remote later
subject_tokens: {alg: EdDSA, public_key: ./auth.pub}
tables:
  customers:
    subject: id                                  # column identifying the person
    sensitive:
      email: {normalize: email, mask: email}
      phone: {normalize: digits, mask: last4}
roles:
  app:    {plaintext_budget: 200/min}
  mailer: {actions: [SEND_MAIL], plaintext_budget: 0}
shapes: {mode: learn}                            # learn | enforce
smtp: {host: ..., from: ...}
```

## 7. Crypto

- Keys: master key → HKDF → per (table, column) data key and separate blind-index key → HKDF with subject id → per-row key.
- Value: XChaCha20-Poly1305. Stored bytes: `0x01 | key_id(4) | nonce(24) | ct+tag`. AAD = `table|column|subject_id`.
- Blind index: HMAC-SHA256(bidx_key, normalize(value)) truncated to 16 bytes, stored in `<col>__bidx` (indexed). Known leak: equal values share an index. Document it.
- Backing schema: sensitive column is `VARBINARY`; clients see the declared type.

## 8. Query semantics for sensitive columns

| Client query | Server behaviour |
|---|---|
| INSERT / UPDATE value | Encrypt, write ciphertext + blind index |
| `WHERE col = v`, `IN (...)` | Rewrite to `col__bidx` comparison |
| SELECT col | Fetch subject column (hidden), decrypt only if session token `sub` equals row subject and role budget allows; else return mask |
| `ORDER BY`, `LIKE`, range, functions, JOIN ON, GROUP BY on col | Reject `HSH001` |
| Unknown shape in enforce mode | Reject `HSH002` |
| Budget exceeded | Return masks, audit `HSH003` |
| `SEND_MAIL(col, 'tpl'[, json])` | Decrypt internally, send via SMTP, return `queued` or `failed` |
| Unparseable / unclassifiable | Reject `HSH004` |

- Token: `SET @subject_token='<JWT>'`; claims `sub`, `exp`; valid for the session until changed.
- Errors: MySQL error packet 1105, message prefix `HSHnnn:`.
- Non-sensitive queries pass through byte-for-byte; transactions pinned to one backend connection.
- Audit: JSONL, each line `{ts, role, shape, table, columns, subject, outcome, prev_hash, hash}`; `hushsql audit verify` checks the chain.

## 9. Milestones and gates

**M0 Scaffold.** Repo, compose (MySQL 8 + hushsql), CI script `make gate-N`.
Gate: `make gate-0` builds and starts both containers.

**M1 Pass-through.** Handshake, native password auth, text and binary protocol, transactions.
Gate: compat suite green from 3 drivers (Go `go-sql-driver/mysql`, PHP PDO with real prepares, Node `mysql2`): CRUD, prepared statements, tx commit/rollback, NULLs, multi-row results, 1 MB value. Plus a fresh Laravel app: `migrate` and its default tests pass against hushsql.

**M2 Sensitive columns.** Policy load, encrypt on write, blind-index lookup, mask on read, rejects per §8.
Gate: raw dump of backing MySQL contains no test plaintext (byte search); exact lookup returns the right row; every SELECT without token returns masks; each rejected operation returns `HSH001`; `SELECT *` masks correctly; round-trip via all 3 drivers.

**M3 Presence, budgets, shapes, audit.**
Gate: valid token reveals only its own row; expired, forged or other-subject token reveals nothing; exceeding budget yields masks + audit entry; enforce mode blocks a classic injection payload against a deliberately vulnerable test endpoint; editing one audit line makes `verify` fail.

**M4 Actions.** `SEND_MAIL` with role check.
Gate: `mailer` role sends to a test SMTP sink (correct recipient observed at the sink) while every direct read by that role returns masks; role without the action gets an error.

**M5 Interfaces only.** `KeyProvider` remote implementation stub, two-person approval hook. No gate.

## 10. Final review (`lead`)

Before `REPORT.md`: re-read `crypt`, `subject`, `policy`, and the rewrite paths for bypasses (comments, casing, aliases, subqueries, UNION, multi-statements, prepared-statement parameter typing). Add a failing test for each finding; fix or list it under "Known gaps".

`REPORT.md` sections: Gates passed, Known gaps, Leaks by design (blind index, masks, timing), Decisions, Next steps.
