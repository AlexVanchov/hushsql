# HushSQL run report

Experimental, unaudited, not for production. This report covers one autonomous build run on 2026-12-16 against `SPEC.md`.

## Gates passed

Every gate of the original run passed on its first official run. Gates are cumulative (`make gate-6` runs all of them) and start from an empty volume.

| Gate | Result | What ran |
|---|---|---|
| M0 Scaffold | passed | Build, vet, MySQL 8.4 and hushsql containers healthy |
| M1 Pass-through | passed | 37 checks (49 since the suites also assert that plaintext, another CA and a wrong host name are refused): Go `go-sql-driver/mysql`, PHP PDO with real prepares, Node `mysql2` (CRUD, prepared statements, commit/rollback, NULLs, 500-row results, 1 MB value, error 1062), and a fresh Laravel app (`migrate`, default tests, schema asserted on MySQL) |
| M2 Sensitive columns | passed | 99 security checks, round trip from the three drivers (19 + 17 + 17; 25 + 20 + 20 with the TLS checks), byte search of `mysqldump` and of the MySQL data directory for 201 plaintext patterns: none found, positive control found |
| M3 Presence, budgets, shapes, audit | passed | 46 checks: own-row reveal only; expired, forged, `alg: none`, HS256 key-confusion and other-subject tokens reveal nothing; budget overrun gives masks plus an `HSH003` audit line; enforce mode blocks `' OR '1'='1`, `UNION SELECT` and stacked payloads on a vulnerable endpoint; an edited audit line fails `hushsql audit verify` |
| M4 Actions | passed | 21 checks: `mailer` sends to the mail sink with the right recipient; every direct read by `mailer` is a mask, also with a valid token; roles without the action get `HSH006` |
| M5 Interfaces | no gate | `crypt.RemoteProvider` stub, `policy.Approver` hook called once per `SEND_MAIL` statement |
| Final review | passed | 412 black-box probes (`test/security/review`) plus `TestReview*` unit tests, run at the end of gate-4 |
| Gate 5 Hardened deployment | passed | Added after the run above. Gates 0–4 re-run against the least-privilege backend account and the hardened container; then container settings, `hushsql check` and start-up refusals, MySQL's own refusals for the backend account, and 15 black-box cases (`test/security/prod`, about 200 statements, each as four users through the text and the prepared path). Extended since with TLS on both sides, password verifiers, resource limits, protocol commands, metrics, certificate reload and graceful shutdown (D100–D139): every suite of gates 0–4 now connects over TLS and verifies the server certificate. Since gate 6 the deployment under test also has the token rules (`require_tbl`, audience, issuer, 15-minute lifetime, revocation list, second key), a keyed audit chain with `sync: always` and `on_failure: reject` (D140–D147); `test/security/prod` has 78 cases (16 of them from the second review, see "Second review (hardening)" in `REVIEW-NOTES.md`), and the gate script checks the audit chain against a missing or wrong key, a deleted tail, a replaced log (external anchor), rotation by `mv` + SIGHUP and a log that cannot grow |
| Gate 6 Key rotation and deployment kit | passed | Added after gate 5. `hushsql rotate` end to end against MySQL 8.4 on its own schema: one key, then a ring with key 2 current (old rows readable and found, enforce mode keeps the learned shapes), `-status`, `-dry-run`, a run with a duplicate, a damaged value and a concurrent proxy write (exit 1, two rows reported, the rest under key 2), a second run to exit 0, the old key removed; byte search of the tool's output and the logs; then `docker compose config` and `hushsql check` on `deploy/production` |

## Final review findings (all fixed, details in `REVIEW-NOTES.md`)

1. Blind indexes passed through backend session variables were readable by the client and by other proxy sessions. Reserved and non-ASCII variable names and `user_variables_by_thread` are now rejected `HSH004`.
2. A subject token could be copied into a readable backend variable through an accented variable name. Covered by the same rule.
3. An explicit subject outside the column's range was clamped by MySQL under a non-strict `sql_mode`, leaving rows undecryptable. Now checked against the column type.
4. Backend error messages, `SHOW WARNINGS` and two `performance_schema` tables echoed blind-index bytes. Messages on protected tables are now generic (code kept), diagnostics are cleared, the tables are rejected.
5. Tokens were not bound to a table. An optional `tbl` claim now restricts a token to one table.
6. `last4` showed a four-character value in full. Values of four characters or fewer are now fully hidden.

## Known gaps

- **Shared backend account.** Closed in gate 5: `deploy/` uses an account with schema-level privileges only, the server refuses to start with a more privileged one, and administrative statements and system schemas are rejected `HSH007` for every role (D75–D82). The general-log attack, `SHOW PROCESSLIST`, `KILL`, `mysql.*`, `performance_schema.*`, `sys.*` and `INTO OUTFILE` are refused by the server and, independently, by MySQL. What remains, because all proxy sessions are one MySQL account:
  - Sessions can see that another session holds a row or table lock by waiting for it (gate 5 records this). A session can hold such a lock for as long as its transaction stays open; only the waiting statement is bounded, by `innodb_lock_wait_timeout` and `statement_timeout`. Named locks were a second channel: `GET_LOCK`, `IS_USED_LOCK` and the other lock and waiting functions are now rejected `HSH007` (D161).
  - `SHOW GLOBAL STATUS` counters and `information_schema.TABLES`/`STATISTICS` (row estimates, sizes, `AUTO_INCREMENT`, update times) show other sessions' activity in aggregate. `SHOW GLOBAL VARIABLES` is readable.
  - Every role can read and change every unprotected table in the granted schemas, and can run DDL there. Roles restrict plaintext and actions, not SQL.
  - The deny list is enforced on the TiDB parser's reading of a statement (see "Parser differential"). MySQL's grants are the second line: with them alone, without the server's deny list, a session can still list and kill its siblings (gate 5 shows this on direct connections).
  - The grant check runs once, at start. Privileges granted to the account later are not noticed until the next start.
  - `allow_privileged_account: true` turns the start-up check off; the deny list still applies.
- **Subject tokens.** `require_tbl`, `audience`, `issuer`, `max_lifetime`, a revocation list and a second verification key exist and are on in `deploy/` (D59–D62, D140). All are off by default: without `require_tbl` a token without `tbl` reveals the matching subject in every protected table. Revocation is a local file the operator has to distribute; a jti or subject is refused within about a second of the file changing. The file must end with `#end <number of entries>` and has to be replaced by rename, never edited in place: while it is missing, malformed or without that line every token is refused (D163).
- **Audit chain.** Unkeyed by default: then editing a line is detected, rewriting the whole file is not. With `audit.key` (on in `deploy/`) lines carry an HMAC, the head file shows a cut tail, and an anchor stored elsewhere (`audit head`) shows a log replaced together with its head (D64–D69). What remains: whoever holds the audit key and both files can still rewrite them, so the key and the anchors belong on another host. With `on_failure: reject` no statement on a protected table runs without its `attempt` entry; if only the outcome entry cannot be written the statement has run and the client gets the same `audit log unavailable` error as for a statement that did not run (D72, D147). Backend errors are audited by code only. `rotate` writes its entries to a chain of its own (D150).
- **Parser differential.** Classification uses the TiDB parser; MySQL executes. Version comments, risky `sql_mode` values and non-UTF-8/latin1 client character sets are rejected to close the known differences, and protected statements are sent re-serialized. Text outside quotes and comments must be ASCII, because the two disagree on a `--` followed by a lone 0xA0 or 0x85 byte: the parser reads a comment, MySQL (utf8mb4) part of a name (D162). A remaining difference could let a pass-through statement read ciphertext or write an unencrypted value into a sensitive column, or get past the `HSH007` deny list (the backend account's grants would still apply). It cannot reveal plaintext, because the backend never holds any.
- **Schema metadata is visible**: `SHOW CREATE TABLE` and `information_schema` show `VARBINARY` columns and `__bidx` names. `COM_FIELD_LIST` on a protected table is rejected `HSH001` (D170).
- **Key rotation.** A key ring and `hushsql rotate` exist (D88–D99) and gate 6 runs them against MySQL. What remains: from the moment `current` changes until `rotate` exits 0, a `UNIQUE` index on a sensitive column does not see values still indexed under the old key, so a duplicate can be inserted (D94, D151); `rotate` reports that row and leaves it for the operator. The ring is read at start only. `rotate` orders its scan by subject and ciphertext, which needs an index on the subject column to be fast on large tables; it was run on tables of tens of rows only. Removing a key before `rotate -status` shows nothing under it masks those rows for everyone. A sensitive column without its `__bidx` column is not rotated; `rotate` counts what it holds and exits 1 while values there are under another key (D173).
- **Resource limits** (closed in gate 5, D118–D127): connections in total and per user, handshake and idle timeouts, packet and statement size, prepared statements per session, parameters and IN-list length on protected tables, result rows and bytes, `SEND_MAIL` variables, the learn-mode shape registry and statement time all have limits that are on by default; over the limit a client gets `HSH008` (or MySQL's 1040 / 1153). What remains:
  - Results are still buffered whole in proxy memory, now up to `max_result_bytes` (64 MiB) per statement in progress; with `max_connections` 200 that is the worst case to size memory for. There is no streaming.
  - The packet limit is checked on declared lengths before a body is read, but one protocol packet carries up to 16 MiB - 1, so with the default limit that much is buffered before a longer statement is refused. `max_query_bytes` and `max_result_rows` are checked after the data is in memory.
  - A statement that runs into the proxy's deadline is killed on the backend before its socket is closed, on a best-effort basis: if the kill cannot be sent, MySQL may still finish and commit it. The client is told `HSH008` and must treat the outcome as unknown. The same holds for a statement cut off when the shutdown grace period ends (no kill is sent there).
  - `max_execution_time` is a session variable on the backend connection: a client can read it. It can no longer change it: `SET` accepts a fixed list of session variables only, and the `SET_VAR`, `MAX_EXECUTION_TIME` and `RESOURCE_GROUP` hints are rejected `HSH007` (D160). A statement can still use CPU on the backend until the limit ends it.
  - One address may hold 32 connections that have not logged in (`max_unauthenticated_per_source`), and until the login a packet may have 64 KiB (D164). Clients behind one NAT address share that count, as they share the lockout.
  - Limits are global. There are no per-role or per-user overrides.
- **Transport and logins** (closed in gate 5, D100–D117): TLS for clients (required in `deploy/`, plaintext logins refused before any credential exchange), verified TLS to the backend, argon2id password verifiers instead of plaintext passwords, per-address lockout after failed logins. What remains:
  - `password_hash` logins send the password to the server inside TLS (the server asks for `caching_sha2_password` full authentication). A client that does not verify the server certificate can be made to send its password to someone else; every suite in the gates verifies it, a real client has to be configured to.
  - After the first accepted login of a user the server keeps a keyed tag of that password in memory, to skip argon2 on reconnects.
  - The lockout counts per source address (IPv6 per /64): clients behind one NAT address share a counter, and an attacker who can connect from an application's address can lock that address out for the lockout time.
  - Client certificates (`tls.client_ca`) are an extra requirement, not an identity: they are not mapped to users. There are no CRL or OCSP checks. Only the certificate pair is reloaded on SIGHUP.
  - The metrics listener is plain HTTP without authentication.
- **Protocol limits.** `COM_RESET_CONNECTION` and `COM_CHANGE_USER` work (D117, D128), `CLIENT_FOUND_ROWS` is relayed (D129). The OK-packet info string is relayed only for statements that touch no protected table and only to clients that set `CLIENT_SESSION_TRACK` (D130); common drivers that do not set it see an empty info string. Server-side cursors are off. `SHOW WARNINGS` is empty after a warning on a protected table.
- **Feature limits on protected tables** (rejected, by design of this run): JOINs or subqueries that touch a sensitive column, `INSERT … SELECT`, `ON DUPLICATE KEY UPDATE`, `REPLACE`, `INSERT IGNORE`, sensitive columns other than `VARCHAR`/`CHAR`, `ALTER` of sensitive columns, stored routines and triggers; since the second review also foreign keys that cascade or set NULL, engines other than InnoDB and most table options, and dropping, renaming or hiding the primary key or an index on a blind-index column (D158, D159). Unquoted non-ASCII identifiers are rejected for every table (D162).
- **Budgets** are per role by default, so one busy session can use up the role's minute; `budget_scope: user | session` gives each login user or connection its own counter (D63). A new connection starts a new session counter, so with `session` scope the budget limits one connection, not the role: `plaintext_budget_role_max` sets what all users or sessions of the role may reveal per minute together, and without it there is no such ceiling (D166). There is no per-token budget.
- **String subjects** are length-checked but not character-set-checked.
- **With no protected tables** there are no shapes and no audit. The deny list and the parser rules still apply (D82), so statements the parser does not understand are rejected in this mode too.
- **Container.** Closed in gate 5: non-root, read-only root file system, no capabilities, `scratch` image (D85). The compose file runs the server as the invoking user so that it can read the host's mode-600 key files; a deployment should use a dedicated user and a secret store (`deploy/production` runs as uid 65532 with key files as compose secrets). The backend password is plain text in the policy file or its environment; user passwords are stored as verifiers.
- **Stricter than before.** `USE information_schema` (and the other system schemas) is rejected, as are `SHOW PLUGINS`, `SHOW OPEN TABLES`, `SHOW GRANTS FOR <other>`, `LOAD_FILE()` and statement kinds outside the allowed list; `information_schema` tables outside the metadata list are not readable. A table named `processlist` cannot be used without a schema qualifier.
- **TiDB parser is pinned** to a September 2026 commit, because newer ones need Go 1.27.

## Leaks by design

- **Blind index.** Equal values (after normalization) share a 16-byte index, so anyone who can read the backing table sees which rows have the same email or phone, and how often. Any proxy role can test whether a guessed value exists with `WHERE col = 'guess'` (equality oracle). The index key is per table and column, not per row.
- **Masks.** Masks are computed from the decrypted value for every reader: `email` shows the domain, `last4` shows the last four characters (four of five for a five-character value). NULL stays NULL, so presence of a value is visible. Ciphertext length reveals plaintext length (29 + n + 16 bytes).
- **Timing.** Nothing is constant-time except MAC and subject comparisons. Lookup, decrypt-and-mask and reveal paths differ in duration; `SEND_MAIL` duration depends on SMTP. Row counts and affected-row counts are returned as MySQL reports them.
- **`SEND_MAIL`.** A role with the action can mail any row it can select, up to 100 messages a statement, with content from policy templates and its own JSON values. It never receives the address.
- **Audit and shapes.** The audit log records role, shape fingerprint, table, column names and subject id for each statement on a protected table; the shape registry stores fingerprints only. Neither holds values or tokens.

## Decisions

All design decisions are in `DECISIONS.md` (D01–D156), one line each. The ones that shape the system most:

- Libraries: `go-mysql-org/go-mysql` v1.17.0 for both the server and the backend client, the TiDB parser, Go stdlib plus `golang.org/x/crypto` for cryptography, a hand-parsed JWT with `crypto/ed25519`.
- One dedicated backend connection per client session, which covers transaction pinning and session state.
- AAD and HKDF info use length-prefixed fields, not the literal `table|column|subject_id` of the spec, because identifiers may contain `|`.
- Decryption is bound to table, column and subject by the AEAD, so a token can only reveal ciphertext that was encrypted for its own subject, whatever the query looks like.
- Statements on protected tables are sent to MySQL re-serialized from the AST, with sensitive values as binary parameters, never spliced into SQL text.
- Inserts without a subject value (auto-increment) reserve the row, then write the ciphertext, inside a transaction or savepoint.
- Everything not explicitly supported on a protected table is rejected.

## How the run went

- Roles followed SPEC §4: `lead` on Fable (decisions, briefs, review of crypt, subject, policy and rewrite code), `core` on Opus, `build` on Sonnet, `runner` on Haiku for the gate-1 run. Later gate runs were started by the lead directly, with only the summary lines read.
- No official gate run failed and no task was escalated. Two failures happened inside agents' own runs before the official ones: the Laravel suite failed once in M1 on a test-harness error, and an M2 agent's gate-2 run failed its byte search on plaintext left in InnoDB files by a run made before encryption existed, which is why gates now start from an empty volume (D45).
- The `.claude/agents/*.md` role files were written, but this session could not load them; the work ran as general-purpose subagents with the model set per role.
- Logging: the server's own output was checked by reading every log call (D58, again for D132), and gate 5 now also searches the server container's log for the test passwords and protected values. A recovered panic is logged with its Go type and stack trace only, no longer with its value (D133).
- Deviation from "lead writes no code": the lead made two one-line edits to gate scripts (clean volumes at gate start, rebuild of the enforce image).

## Next steps

1. Done in gate 5: least-privilege backend account and a deny list for administrative statements and system schemas. Still open: per-role backend accounts, so that MySQL separates roles.
2. Done: mandatory `tbl`, audience, issuer, lifetime limit, revocation list, per-user and per-session budgets. Still open: a revocation source other than a local file, per-token budgets.
3. Done: keyed audit chain, head file, external anchors. Still open: shipping the log and its anchors off the host automatically.
4. Done: key ring, `hushsql rotate`, gate 6. Still open: uniqueness across key ids during a rotation, the remote `KeyProvider`.
5. Done in gate 5: TLS for clients and for the backend connection, password verifiers, login lockout. Still open: mapping client certificates to users, authentication for the metrics listener.
6. Done in gate 5: resource limits. Still open: streaming of results, per-role limits.
7. Wider SQL support on protected tables (JOINs on non-sensitive columns already pass; `ON DUPLICATE KEY UPDATE` and `INSERT … SELECT` are the most likely to be missed by real apps).
8. An independent audit before any real data goes near it.
