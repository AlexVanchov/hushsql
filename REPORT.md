# HushSQL state report

Hardened and tested, but not independently audited. Use with real personal data only after your own security review. HushSQL has never run under real production load.

This report describes the code as it is now. The original build ran on 2026-12-16 against `SPEC.md` and was tagged `v0.1.0`; the hardening described below followed. What changed between versions is in `CHANGELOG.md`. How to run the proxy is in `docs/OPERATIONS.md`.

## Gates

Gates are cumulative: `make gate-6` runs gates 0 to 6 in order, from an empty volume, against MySQL 8.4 in Docker. CI runs `make gate-6`, the unit tests with the race detector, and `govulncheck` on every push to `main` and on every pull request. Every suite connects over TLS and verifies the server certificate against the test CA. Proxy cases of gate 5 require the exact `HSH` code, so a refusal by MySQL alone does not pass them.

| Gate | What it runs |
|---|---|
| 0 Scaffold | Removes this project's containers and volumes, generates test keys and certificates, `go build`, `go vet`, builds the images, starts MySQL and the proxy and requires both to be healthy. |
| 1 Pass-through | Unit tests (`go test ./internal/... ./cmd/...`), then the compatibility suites through the proxy: Go `go-sql-driver/mysql`, PHP PDO with real prepares, Node `mysql2` (CRUD, prepared statements, commit and rollback, NULLs, multi-row results, a 1 MB value), and a fresh Laravel app (`migrate` and its default tests). The suites also assert that a plaintext connection and a certificate from another CA are refused. |
| 2 Sensitive columns | Black-box suite `test/security/m2` (encrypt on write, blind-index lookup, masked reads, each rejected operation), a round trip from the three drivers, and a byte search of `mysqldump` and of the MySQL data directory for the test plaintexts, with a positive control. |
| 3 Presence, budgets, shapes, audit | `test/security/m3` in three phases: own-row reveal only; expired, forged and other-subject tokens reveal nothing; budget overrun gives masks and an `HSH003` audit entry; enforce mode blocks injection payloads on a deliberately vulnerable endpoint. Then `hushsql audit verify` with the key, an edited copy of the log that must fail with "hash mismatch", and a byte search of the audit logs, the shape registry and the dump. |
| 4 Actions and first review | `test/security/m4`: `mailer` sends to a mail sink with the right recipient while its direct reads are masks; a role without the action gets `HSH006`. The sink requires STARTTLS and a login, and the proxy verifies its certificate against the test CA. Two more instances must fail to send: one whose relay offers no STARTTLS, one whose relay shows a certificate from another CA (`SEND_MAIL` returns `failed`, the sinks stay empty). Then the first review's bypass probes, `test/security/review`, in learn and enforce mode, each through the text and the binary protocol. |
| 5 Hardened deployment | Container settings (non-root, read-only root, no capabilities, no shell, no published ports); `hushsql check` and start-up refusals (placeholder, short password, loose key file, policy file permissions, plaintext clients or backend, plaintext password, weak hash, wrong backend certificate, privileged backend account); `hushsql passwd`; MySQL's own refusals for the backend account; the black-box suite `test/security/prod` (deny list, TLS, logins and lockout, resource limits, protocol commands, token options and revocation, budgets, the second, third and fourth review's cases, among them a comparison of generated statements with MySQL's own result and a byte-for-byte comparison of string literals written through the server with what MySQL stores); log content; certificate reload on `SIGHUP`; graceful shutdown; the audit chain against a missing or wrong key, a deleted tail and a replaced log (external anchor); audit rotation by `mv` and `SIGHUP`; an audit log that cannot grow. |
| 6 Key rotation and deployment kit | `hushsql rotate` end to end on its own schema: one key, then a ring with key 2 current in enforce mode, `-status`, `-dry-run`, a run with a duplicate, a damaged value and a concurrent proxy write (exit 1), a second run to exit 0, the old key removed; the tool's own audit chain; a byte search of its output and the logs. Then the documented migration of a plaintext table (rename on MySQL, new table and client-side copy through the proxy, three rows). Then static checks of `deploy/production`: `docker compose config`, and `hushsql check` on the template (accepted with variables and key files; refused for an unset variable, a `CHANGE_ME` value, a missing, unterminated or group-writable revocation list, a group-writable policy and a group-readable key). |

Interfaces without a gate: `crypt.RemoteProvider` (a stub) and `policy.Approver` (a hook called once per `SEND_MAIL` statement).

Last full run: 2026-12-18, `make gate-6` from an empty volume, twice in a row, both ending in `GATE 6 PASS` with the same counts. Host Go 1.26.12; server image built with go1.26.12 (`golang:1.26`, pinned by digest); MySQL 8.4.11 (`mysql:8.4`); mail sink mailpit v1.21.8; Docker 28.1.1 with Compose 2.35.1. `go vet ./...` clean, `go test -race ./internal/... ./cmd/...` passes, `govulncheck ./...` reports no vulnerabilities.

| Gate | Result | Counts of that run |
|---|---|---|
| 0 | pass | Build, vet and images; MySQL and proxy healthy. |
| 1 | pass | Unit tests: 308 top-level tests in 13 packages, one of them the exhaustive lexing test (25.7 million statements). Compatibility: 49 checks (44 across Go, PHP PDO and Node, 5 for Laravel). |
| 2 | pass | `security-m2` 99. Driver round trips: Go 25, PHP 20, Node 20. Byte search for 201 patterns: `mysqldump` and data directory clean, control found. |
| 3 | pass | `security-m3`: main 37, learn 1, enforce 8. Audit logs verify; the edited copy is rejected. |
| 4 | pass | `security-m4` 21, over STARTTLS with login. Refused relays: 2 of 2 (no STARTTLS, certificate from another CA). `security-review`: main 383, learn 3, enforce 26. |
| 5 | pass | `security-prod` 93, plus the start-up refusals, log, `SIGHUP`, shutdown and audit steps the script prints one line each for. |
| 6 | pass | Rotation: 9 driver phases and 5 `rotate` runs (75 values under key 1 at the start, none at the end; 2 rows failed on purpose and were fixed), 4 entries in the tool's audit chain, byte search for 46 plaintexts clean. Migration: 1 phase, 3 rows. Kit: compose settings and 8 `hushsql check` cases. |

A count is the number of `PASS` lines a suite printed; the suites differ in how much one line covers. Each gate prints its counts when it runs.

## First review (SPEC §10)

The final review of the original run found six issues. All were fixed; details and tests are in `REVIEW-NOTES.md`.

1. Blind indexes passed through backend session variables were readable by the client and by other proxy sessions.
2. A subject token could be copied into a readable backend variable through an accented variable name.
3. An explicit subject outside the column's range was clamped by MySQL under a non-strict `sql_mode`, leaving rows that never decrypt.
4. Backend error messages, `SHOW WARNINGS` and two `performance_schema` tables echoed blind-index bytes.
5. Tokens were not bound to a table. A `tbl` claim now does that; `require_tbl` makes it mandatory.
6. `last4` showed a four-character value in full.

## Second review (hardening)

A second review, run in a separate context on the hardened server, listed eleven findings, four informational items and one open question. All were checked against the code and fixed (D157–D174).

- **Medium.** `DROP DATABASE`, `ALTER DATABASE` and cascading foreign keys could remove protected rows without an audit entry. A revocation list rewritten in place loaded as a shorter list. `hushsql rotate` ended "rotation complete" while a sensitive column without its index column still held values under the old key.
- **Medium, the open question.** After `--`, the TiDB parser reads a lone 0xA0 or 0x85 byte as white space and sees a comment; MySQL (utf8mb4) does not. A statement built on that was classified as `SELECT 1`, passed through, and returned ciphertext and blind indexes with no audit entry. No plaintext was exposed: the backend holds none. Text outside quotes and comments must now be ASCII.
- **Low.** `sub: <id>` lines revoked nothing; destructive `ALTER` options on protected tables; the statement time limit could be lifted by the client, and waiting and locking functions were allowed; connections that had not logged in could hold every slot; the lockout was checked only at accept; `budget_scope: session` reset on reconnect; policy decode errors quoted part of a value; the policy file's permissions were not checked.
- **Informational.** Decoy timing with other argon2 parameters, `HUSHSQL_SHAPES_MODE` turning enforcement off, a metric label taken from error text, `COM_FIELD_LIST` on a protected table.

## Third review

A third review, again in a separate context, listed eight items; two more defects were found while fixing the first. All were checked against the code and fixed (D183–D195). Details, measurements and tests are in `REVIEW-NOTES.md`.

- **High.** The byte scanner that keeps non-ASCII text out of statements lost track after `--- `, so the second review's parser differential worked again: a statement classified as `SELECT 1` returned ciphertext and blind indexes of a protected table with no audit entry, and statements got past the deny list as far as MySQL. No plaintext was exposed: the backend holds none. Besides the scanner fix, pass-through statements now reach MySQL as text rebuilt from the parser's own tokens, so what the parser skipped is not sent.
- **High, found while testing that fix.** Parsers were pooled in a way that let a connection under load be judged by the statement another connection sent at the same moment. On the unfixed server 9 and 13 of about 2800 denied statements reached the backend in two five-second runs. Present in 0.1.0 as well.
- **Medium.** A mail relay could send replies without limit and hold a `SEND_MAIL` statement far past the statement time limit.
- **Low.** Revocation entries with invisible characters matched nothing; the revocation file's mode and kind were not checked; a failed `QUIT` reported a delivered mail as failed; a few addresses could hold every connection slot before login; text after a trailing `@@` was dropped by the parser (found by the new fuzz target).
- **Informational and checked on request.** Owner of key files; two unsafe settings that passed the strict load; non-ASCII recipients; control characters in names; limiter keys of zoned IPv6 addresses; the audit log path accepting a FIFO; `sql_mode` as an allow-list with a check of the backend's own mode; NUL bytes measured on MySQL 8.4 with no differential found.

## Fourth review

A fourth review, read-only and again in a separate context, read the state after the third review's fixes. It found no critical, high or medium issue and listed four low and two informational items; all six were confirmed and fixed (D196–D201). It also asked for a test of what the rebuilt statement text does to data, which gate 5 now runs (D202). Details, measurements and tests are in `REVIEW-NOTES.md`.

- **Low.** A bare `@@` was passed on to MySQL without the parser having read it (`SELECT 1@@-1`; MySQL answers 1064). The shape of a statement was computed from the client's text, so one statement that runs could have many shapes (fixed, except that text after a final semicolon still changes the shape, kept so that registries learned before stay valid). A comment dropped after a dot made `SELECT a./**/ FROM t` into text the parser reads without a table (MySQL answers 1064). A failing `fstat` on a key file or the revocation list ended the process.
- **Informational.** `SET sql_mode = DEFAULT` took the backend's global mode unchecked if it had changed since the session opened; `SELECT 1 ;;` was sent with both semicolons.
- **The byte comparison.** 233 string literals (every escape, both quote styles, all 256 byte values in four notations, introducers, adjacent strings, four-byte UTF-8, comment text and question marks inside quotes, a 1 MiB literal, a statement of exactly `max_query_bytes`) written as text through the server, read back as HEX directly from MySQL and compared with values written out in the test, then read through the server; prepared statements with `?` in strings, names and comments next to real parameters. No difference was found, before or after the fixes.

## Closed since v0.1.0

- **Backend account.** A least-privilege account in `deploy/`, a start-up check of its grants, and a deny list for administrative statements and system schemas (`HSH007`) for every role. The general-log attack of the first review is refused by the proxy and by MySQL.
- **Transport and logins.** TLS for clients, required by default once configured; verified TLS to MySQL; argon2id password verifiers instead of plaintext passwords; the same cost and answer for unknown users; per-address lockout.
- **Resource limits.** Connections, time, sizes, prepared statements, parameters, IN lists, result rows and bytes, `SEND_MAIL` variables and the shape registry, on by default (`HSH008`).
- **Subject tokens.** `require_tbl`, audience, issuer, maximum lifetime, a revocation list with an end marker, a second verification key with `kid`, re-validation at every reveal.
- **Budgets.** Per-user and per-session scope, with a role-wide maximum.
- **Audit.** Sequence numbers, a keyed chain, a head file, external anchors, rotation, fsync modes, `on_failure: reject`.
- **Key rotation.** A key ring and `hushsql rotate`.
- **Operations.** Structured logs, metrics, health and readiness endpoints, certificate reload, graceful shutdown, `hushsql check`, `healthcheck`, `passwd` and `version`, a non-root `scratch` image, the deployment kit, a release workflow.
- **Protocol.** `COM_RESET_CONNECTION`, `COM_CHANGE_USER`, `CLIENT_FOUND_ROWS`.
- **Second, third and fourth review.** Every finding listed above.
- **Lexing test.** An exhaustive test over short strings of comment, quote and white-space bytes, a fuzz target, and a comparison on MySQL in gate 5 (D187); since the fourth review also a byte-for-byte comparison of string literals written through the server (D202). This was "Next steps" item 2; what it does not cover is under "Parser differential" below.

## Known gaps

- **No independent audit.** No independent human party has reviewed the code. It has not been used in production and has not been load-tested.
- **Parser differential.** Classification uses the TiDB parser; MySQL executes. Version comments, risky `sql_mode` values, client character sets other than utf8mb4, utf8, latin1, ascii and binary, and non-ASCII text outside quotes and comments are rejected to close the known differences. Statements on protected tables are sent re-serialized from the tree; all others are sent as text rebuilt from the parser's tokens, without comments and without the bytes between tokens that the two might read differently (D184). `sql_mode` is an allow-list and the backend's own mode is checked (D188). This is a class of bug, not a single one: the second and the third review each found a case, the fourth found three places where the server passed on text the parser had not read as MySQL does (MySQL answered two with a syntax error and ran the third, a second semicolon), and others may exist. What the rebuild leaves is the text inside tokens: the two lexers still have to agree where a string, a name or a number ends, and the two grammars on what the tokens mean. The lexing test covers strings of up to five bytes over 21 bytes and what a fuzz run of 13 minutes reached, not longer inputs and not the grammar; the byte comparison of D202 covers a fixed list of string literals. A remaining difference could let a pass-through statement read ciphertext and blind indexes or write an unencrypted value into a sensitive column, without an audit entry, or get past the `HSH007` deny list (the backend account's grants would still apply). It cannot reveal plaintext, because the backend holds none.
- **Shared backend account.** All proxy sessions are one MySQL account. Gate 5 prints what remains visible as `INFO` lines:
  - A session can notice another session's row or table lock by waiting for it. A lock can be held as long as its transaction stays open; only the waiting statement is bounded.
  - `SHOW GLOBAL STATUS` counters and `information_schema.TABLES` and `STATISTICS` (row estimates, sizes, `AUTO_INCREMENT`, update times) show other sessions' activity in aggregate. `SHOW GLOBAL VARIABLES` is readable.
  - Every role can read and change every unprotected table in the granted schemas, and run DDL there. Roles restrict plaintext and actions, not SQL. There are no per-role backend accounts.
  - With the grants alone, without the proxy's deny list, sessions of this account can list and kill each other (gate 5 shows this on direct connections).
  - The grant check runs once, at start. `allow_privileged_account: true` turns it off.
- **Blind index.** It leaks equality and frequency by design (see "Leaks by design"). In the text protocol, lookups pass blind indexes through backend session variables for the length of one statement; proxy clients cannot read them, someone with direct backend access can.
- **No backfill for existing plaintext.** A column becomes sensitive only when its table is created through the proxy. There is no tool that encrypts existing rows, and `ALTER` cannot add or convert a sensitive column. The workable path is a new table and a copy through the proxy (`docs/OPERATIONS.md`, "Migrating an existing table"); gate 6 walks it on three rows only.
- **Results are buffered, not streamed.** Up to `max_result_bytes` (64 MiB) per statement in progress is held in proxy memory; with `max_connections` 200 that is the worst case to size for. One protocol packet of up to 16 MiB is buffered before a larger statement is refused. `max_query_bytes` and `max_result_rows` are checked after the data is in memory.
- **Statement deadline.** A statement that runs into the proxy's deadline is killed on the backend on a best-effort basis. If the kill cannot be sent, MySQL may still finish and commit it; the client gets `HSH008` and must treat the outcome as unknown. The same holds for a statement cut off when the shutdown grace period ends (no kill is sent there). A client can read `max_execution_time` but no longer change it.
- **Limits are global.** There are no per-role or per-user overrides. One address may hold 32 connections that have not logged in, and all addresses together half of `max_connections`: enough addresses can still keep new clients from starting a login, though not take the slots of sessions that are logged in; clients behind one NAT address share that count and the lockout.
- **Key rotation.**
  - Uniqueness window: from the moment `current` changes until `rotate` exits 0, a `UNIQUE` index on a sensitive column does not see values still indexed under the old key, so a duplicate can be inserted (D94, D151). `rotate` reports the row and leaves it for the operator.
  - The ring is read at start only. With several instances, each must hold the new key before any makes it current (D99).
  - Removing a key before `rotate -status` shows nothing under it masks those rows for everyone.
  - `rotate` scans in subject and ciphertext order, which needs an index on the subject column to be fast; it was run on tables of tens of rows only. Its statements run under `limits.statement_timeout`; the lock of a writing run only covers runs that use the same lock file.
  - A sensitive column without its `__bidx` column is not rotated; `rotate` counts what it holds and exits 1 while values there are under another key.
- **Budgets.** One unit per revealed cell, in fixed one-minute windows, counted in memory per proxy instance: a restart or a second instance starts new counters. The default scope is the role, so one busy session can use up the role's minute. With `budget_scope: session` a new connection starts a new counter; only `plaintext_budget_role_max` sets a ceiling for the role, and it is optional. There is no per-token budget.
- **Subject tokens.** `require_tbl`, `audience`, `issuer`, `max_lifetime` and `revoked_file` are off by default; without `require_tbl` a token without `tbl` reveals its subject in every protected table. A token is not bound to a proxy user, role or connection. Revocation is a local file the operator has to distribute; while it is missing, malformed, not plain ASCII or writable by group or others every token is refused. There is no tool that issues tokens.
- **Audit.**
  - Unkeyed by default, with `sync: none` and `on_failure: report`. An unkeyed chain detects an edited line, not a rewritten file.
  - Whoever holds the audit key and can write the log and its head can rewrite both. Anchors stored elsewhere show it; storing them and shipping the log off the host are manual.
  - Single writer: one server process per log file. `rotate` writes to a chain of its own (`<path>.rotate`).
  - With `on_failure: reject`, if only the outcome entry cannot be written the statement has run and the client gets the same `audit log unavailable` error as for a statement that did not run.
  - Backend errors are recorded by code only.
  - A trigger or cascading foreign key created on MySQL directly changes protected rows without an entry. So does any other direct access to MySQL.
- **Transport and logins.**
  - The password is sent to the server inside TLS. A client that does not verify the server certificate can be made to send it to someone else.
  - After the first accepted login of a user the server keeps a keyed tag of that password in memory, to skip argon2 on reconnects.
  - The lockout counts per source address (IPv6 per /64). An attacker who can connect from an application's address can lock that address out.
  - Client certificates are an extra requirement, not an identity: they are not mapped to users. There are no CRL or OCSP checks.
  - Only the certificate pair, the revocation list and the audit log file are reloaded on `SIGHUP`. Everything else in the policy needs a restart.
- **Metrics endpoint.** Plain HTTP without authentication. `/readyz` writes nothing: it reports a full disk only after an audit append has failed.
- **`SEND_MAIL` transport.** TLS to the relay with a verified certificate and no fallback (`smtp.tls`); `AUTH PLAIN` is the only login. The relay and every hop after it see recipient addresses and mail content. A send is one attempt within `smtp.timeout` and the statement's time limit: there is no queue and no retry, the statement gets `failed`. Recipient addresses must be ASCII. Without a `ca` the system roots decide, and the `scratch` image has none.
- **Shapes.** Learn mode blocks nothing, and whatever is sent in learn mode becomes allowed. The registry is read at start only. With no protected tables there are no shapes and no audit; the deny list and the parser rules still apply.
- **Feature limits on protected tables** (rejected): JOINs or subqueries that touch a sensitive column, `INSERT … SELECT`, `INSERT … SET`, `ON DUPLICATE KEY UPDATE`, `REPLACE`, `INSERT IGNORE`, sensitive columns other than `VARCHAR`/`CHAR`, `ALTER` of sensitive columns, `RENAME`, views over a protected table, stored routines and triggers, foreign keys that cascade or set NULL, engines other than InnoDB and most table options, dropping, renaming or hiding the primary key or an index on a blind-index column, `COM_FIELD_LIST`.
- **Stricter than MySQL for every table.** One statement per query with at most one semicolon, at its end, no version comments (not inside a string either), comments not passed on to MySQL, a fixed list of `sql_mode` flags, no SQL-level `PREPARE`, `CALL` or `LOAD DATA`, a fixed list of session variables, no `SLEEP`, `GET_LOCK` or similar functions, InnoDB only, no system schemas, unquoted non-ASCII identifiers rejected, server-side cursors off. A table named `processlist` cannot be used without a schema qualifier.
- **Protocol limits.** The OK-packet info string is relayed only for statements that touch no protected table and only to clients that set `CLIENT_SESSION_TRACK`. `SHOW WARNINGS` is empty after a warning on a protected table.
- **Schema metadata is visible.** `SHOW CREATE TABLE` and `information_schema` show the `VARBINARY` columns and the `__bidx` names.
- **String subjects** are length-checked but not character-set-checked: under a non-strict `sql_mode` such a row can end up undecryptable.
- **Keys are files.** The master key is a file on the proxy host, and the backend password is plain text in the policy or its environment. The remote `KeyProvider` is a stub.
- **Deployment kit.** `deploy/production` is checked statically; no gate starts it, and the systemd unit is not executed by any gate. The test compose file runs the server as the invoking user.
- **Index lookups on DDL.** The check that protects blind-index indexes runs at prepare and again after DDL through the proxy; an index created on MySQL directly in between is not seen.
- **Not tested.** Load, upgrades between versions, MySQL versions other than 8.4, drivers other than the four in gate 1. There is no statistical timing test of the login path.
- **TiDB parser is pinned** to a September 2026 commit, because newer ones need Go 1.27. Dependabot ignores the pin, so parser fixes arrive only by hand.

## Leaks by design

- **Blind index.** Equal values (after normalization) share a 16-byte index, so anyone who can read the backing table sees which rows have the same email or phone, and how often. Any proxy role can test whether a guessed value exists with `WHERE col = 'guess'` (equality oracle). The index key is per table and column, not per row.
- **Masks.** Masks are computed from the decrypted value for every reader: `email` shows the part after the last `@`, `last4` shows the last four characters (four of five for a five-character value; values of four or fewer are hidden). NULL stays NULL, so presence of a value is visible. Ciphertext length reveals plaintext length (29 + n + 16 bytes).
- **Timing.** Nothing is constant-time except MAC and subject comparisons. Lookup, decrypt-and-mask and reveal paths differ in duration; `SEND_MAIL` duration depends on SMTP. Row counts and affected-row counts are returned as MySQL reports them.
- **`SEND_MAIL`.** A role with the action can mail any row it can select, up to 100 messages a statement, with content from policy templates and its own JSON values. It never receives the address.
- **Audit and shapes.** The audit log records role, shape, table, column names and subject id for each statement on a protected table; the shape registry stores fingerprints only. Neither holds values or tokens.
- **Subject ids and non-sensitive columns** are stored and returned in plaintext.

## Decisions

All design decisions are in `DECISIONS.md` (D01–D202), one line each. Later entries replace some earlier ones and say so. The ones that shape the system most:

- Libraries: `go-mysql-org/go-mysql` v1.17.0 for both the server and the backend client, the TiDB parser, Go stdlib plus `golang.org/x/crypto` for cryptography, a hand-parsed JWT with `crypto/ed25519`.
- One dedicated backend connection per client session, which covers transaction pinning and session state.
- AAD and HKDF info use length-prefixed fields, not the literal `table|column|subject_id` of the spec, because identifiers may contain `|`.
- Decryption is bound to table, column and subject by the AEAD, so a token can only reveal ciphertext that was encrypted for its own subject, whatever the query looks like.
- Statements on protected tables are sent to MySQL re-serialized from the AST, with sensitive values as binary parameters, never spliced into SQL text.
- Inserts without a subject value (auto-increment) reserve the row, then write the ciphertext, inside a transaction or savepoint.
- Everything not explicitly supported on a protected table is rejected.
- All proxy sessions share one backend account; a deny list and a start-up grant check stand in for per-user accounts (D75–D82).
- Unsafe settings are refused at start, not warned about: TLS, password verifiers, file permissions, placeholders (D83, D106, D168).

## How the run went

- The original run (M0–M4 and the first review) followed SPEC §4: `lead` on Fable for decisions, briefs and review, `core` on Opus, `build` on Sonnet, `runner` on Haiku for the gate-1 run. The `.claude/agents/*.md` role files were written, but that session could not load them; the work ran as general-purpose subagents with the model set per role.
- No official gate run of the original run failed and no task was escalated. Two failures happened inside agents' own runs: the Laravel suite failed once in M1 on a test-harness error, and an M2 gate-2 run failed its byte search on plaintext left in InnoDB files by an earlier run, which is why gates start from an empty volume (D45).
- Deviation from "lead writes no code": the lead made two one-line edits to gate scripts.
- Logging was checked by reading every log call (D58, again for D132); gate 5 also searches the server log for the test passwords and protected values.

The hardening after `v0.1.0` was done in several further agent runs: first the hardening of the proxy itself with gate 5, then the hardened options switched on in `deploy/` with gate 6 and the deployment kit. After that a review pass in a separate context, without the history of the runs that wrote the code, produced the second review's findings, and a further run fixed them. For those fixes the tests were run against the code from before each fix and failed there, with the exceptions listed in `REVIEW-NOTES.md`. That was not done for the gate 5 deny-list cases: they were written together with the deny list and never run against the earlier code, although the attack itself had been verified on that code during the first review. A last run added TLS and a login for the mail relay, the lock and statement deadlines of `rotate`, the `/readyz` audit check, the close after an oversized packet and the migration step of gate 6 (D175–D182). Its unit tests were seen to fail before each change; the policy checks for `smtp` got their tests right after the code and were then shown to fail with the checks switched off. Not run against the earlier code: the gate 4 relay cases, the gate 6 migration step, the stricter 17 MB case of gate 5, and the `hushsql check` step that loads the relay's CA (no test of its own). The third review was again a pass in a separate context, and a further run fixed what it listed (D183–D195), running each test against the earlier code first, with the exceptions listed in `REVIEW-NOTES.md`; the first statement of its first finding and the parser-pool defect were also reproduced on the running server before the fix. The fourth review was a read-only pass of the same kind on the state after those fixes; it found no critical, high or medium issue, and a further run fixed its six low and informational items (D196–D202), again running each test against the earlier code first, with the exceptions listed in `REVIEW-NOTES.md`; its three black-box cases for the fixes failed on a server built from the earlier code. So there have been four review passes in the course of this work. All four were agent passes that started without the history of the runs that wrote the code. None was done by an independent human. All of this is agent work checking agent work. It is not an independent audit.

## Next steps

1. An independent security audit by people who did not build it. Before that, no real personal data without your own review.
2. A differential test of whole statements against MySQL's own lexer and grammar, beyond the short strings and the comment, quote and white-space bytes the present test covers; longer fuzz runs in CI.
3. A backfill path for existing plaintext columns.
4. Streaming of results; per-role limits.
5. Per-role backend accounts, so that MySQL separates roles.
6. A revocation source other than a local file; per-token budgets; binding a token to a proxy user.
7. Shipping the audit log and its anchors off the host automatically.
8. Uniqueness across key ids during a rotation; the remote `KeyProvider`.
9. Mapping client certificates to users; authentication for the metrics listener; a queue with retries for mail.
10. Wider SQL support on protected tables (`ON DUPLICATE KEY UPDATE` and `INSERT … SELECT` are the most likely to be missed by real apps).
11. Load tests and an upgrade test.
