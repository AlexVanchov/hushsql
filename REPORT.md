# HushSQL run report

Experimental, unaudited, not for production. This report covers one autonomous build run on 2026-12-16 against `SPEC.md`.

## Gates passed

Every gate passed on its first official run. Gates are cumulative (`make gate-4` runs all of them) and start from an empty volume.

| Gate | Result | What ran |
|---|---|---|
| M0 Scaffold | passed | Build, vet, MySQL 8.4 and hushsql containers healthy |
| M1 Pass-through | passed | 37 checks: Go `go-sql-driver/mysql`, PHP PDO with real prepares, Node `mysql2` (CRUD, prepared statements, commit/rollback, NULLs, 500-row results, 1 MB value, error 1062), and a fresh Laravel app (`migrate`, default tests, schema asserted on MySQL) |
| M2 Sensitive columns | passed | 99 security checks, round trip from the three drivers (19 + 17 + 17), byte search of `mysqldump` and of the MySQL data directory for 201 plaintext patterns: none found, positive control found |
| M3 Presence, budgets, shapes, audit | passed | 46 checks: own-row reveal only; expired, forged, `alg: none`, HS256 key-confusion and other-subject tokens reveal nothing; budget overrun gives masks plus an `HSH003` audit line; enforce mode blocks `' OR '1'='1`, `UNION SELECT` and stacked payloads on a vulnerable endpoint; an edited audit line fails `hushsql audit verify` |
| M4 Actions | passed | 21 checks: `mailer` sends to the mail sink with the right recipient; every direct read by `mailer` is a mask, also with a valid token; roles without the action get `HSH006` |
| M5 Interfaces | no gate | `crypt.RemoteProvider` stub, `policy.Approver` hook called once per `SEND_MAIL` statement |
| Final review | passed | 411 black-box probes (`test/security/review`) plus `TestReview*` unit tests, run at the end of gate-4 |

## Final review findings (all fixed, details in `REVIEW-NOTES.md`)

1. Blind indexes passed through backend session variables were readable by the client and by other proxy sessions. Reserved and non-ASCII variable names and `user_variables_by_thread` are now rejected `HSH004`.
2. A subject token could be copied into a readable backend variable through an accented variable name. Covered by the same rule.
3. An explicit subject outside the column's range was clamped by MySQL under a non-strict `sql_mode`, leaving rows undecryptable. Now checked against the column type.
4. Backend error messages, `SHOW WARNINGS` and two `performance_schema` tables echoed blind-index bytes. Messages on protected tables are now generic (code kept), diagnostics are cleared, the tables are rejected.
5. Tokens were not bound to a table. An optional `tbl` claim now restricts a token to one table.
6. `last4` showed a four-character value in full. Values of four characters or fewer are now fully hidden.

## Known gaps

- **Backend account privileges.** Clients act with the proxy's backend account, which is root in `deploy/`. A client can run `SET GLOBAL`, read `mysql.*`, or turn on the general log to a table and read other sessions' ciphertexts and blind indexes there. No plaintext is reachable this way, but a deployment needs a least-privilege backend account. This is the most important gap.
- **Tokens without `tbl`** reveal the matching subject in every protected table. No policy setting makes the claim mandatory. There is no revocation and no audience claim.
- **Audit chain is unkeyed.** Editing a line is detected; rewriting the whole file or truncating its tail is not. An audit append that fails after a write returns an error, but the write stays committed. Backend errors on protected statements are not audited.
- **Parser differential.** Classification uses the TiDB parser; MySQL executes. Version comments, risky `sql_mode` values and non-UTF-8/latin1 client character sets are rejected to close the known differences, and protected statements are sent re-serialized. A remaining difference could let a pass-through statement read ciphertext or write an unencrypted value into a sensitive column. It cannot reveal plaintext, because the backend never holds any.
- **Schema metadata is visible**: `SHOW CREATE TABLE`, `information_schema` and `COM_FIELD_LIST` show `VARBINARY` columns and `__bidx` names.
- **Single key version.** The file provider has key id 1 only. Blind indexes use the current key, so key rotation would need a re-index. No rotation tooling.
- **No resource quotas.** Query size, result buffering, prepared-statement count, IN-list length and the learn-mode shape registry are unbounded (the server stayed up in every stress probe).
- **Protocol limits.** No TLS on the client side, no `COM_RESET_CONNECTION` / `COM_CHANGE_USER`, OK-packet info string and `CLIENT_FOUND_ROWS` are not relayed, `SHOW WARNINGS` is empty after a warning on a protected table.
- **Feature limits on protected tables** (rejected, by design of this run): JOINs or subqueries that touch a sensitive column, `INSERT … SELECT`, `ON DUPLICATE KEY UPDATE`, `REPLACE`, `INSERT IGNORE`, sensitive columns other than `VARCHAR`/`CHAR`, `ALTER` of sensitive columns, stored routines and triggers.
- **Budgets** are per role, not per user or token; one busy session can use up the role's minute.
- **String subjects** are length-checked but not character-set-checked.
- **With no protected tables** the server is a plain pass-through: no shapes, no audit.
- **The hushsql container runs as root** so it can read the mode-600 key file.
- **TiDB parser is pinned** to a September 2026 commit, because newer ones need Go 1.27.

## Leaks by design

- **Blind index.** Equal values (after normalization) share a 16-byte index, so anyone who can read the backing table sees which rows have the same email or phone, and how often. Any proxy role can test whether a guessed value exists with `WHERE col = 'guess'` (equality oracle). The index key is per table and column, not per row.
- **Masks.** Masks are computed from the decrypted value for every reader: `email` shows the domain, `last4` shows the last four characters (four of five for a five-character value). NULL stays NULL, so presence of a value is visible. Ciphertext length reveals plaintext length (29 + n + 16 bytes).
- **Timing.** Nothing is constant-time except MAC and subject comparisons. Lookup, decrypt-and-mask and reveal paths differ in duration; `SEND_MAIL` duration depends on SMTP. Row counts and affected-row counts are returned as MySQL reports them.
- **`SEND_MAIL`.** A role with the action can mail any row it can select, up to 100 messages a statement, with content from policy templates and its own JSON values. It never receives the address.
- **Audit and shapes.** The audit log records role, shape fingerprint, table, column names and subject id for each statement on a protected table; the shape registry stores fingerprints only. Neither holds values or tokens.

## Decisions

All design decisions are in `DECISIONS.md` (D01–D58), one line each. The ones that shape the system most:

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
- Logging: the server's own output was checked by reading every log call (D58), not by a byte search of container logs. A panic value is logged with its stack trace and is the one place where unexpected data could appear.
- Deviation from "lead writes no code": the lead made two one-line edits to gate scripts (clean volumes at gate start, rebuild of the enforce image).

## Next steps

1. Least-privilege backend account and a deny-by-default list for system schemas.
2. Mandatory `tbl` (or audience) claim by policy, token revocation, per-user budgets.
3. Keyed audit chain (HMAC with a key outside the log host) and external anchoring.
4. Key rotation: several key ids in the file provider, re-encrypt and re-index tooling, then the remote `KeyProvider`.
5. TLS for clients and for the backend connection; a non-root container.
6. Resource limits: packet size, result streaming, prepared-statement cap, IN-list cap.
7. Wider SQL support on protected tables (JOINs on non-sensitive columns already pass; `ON DUPLICATE KEY UPDATE` and `INSERT … SELECT` are the most likely to be missed by real apps).
8. An independent audit before any real data goes near it.
