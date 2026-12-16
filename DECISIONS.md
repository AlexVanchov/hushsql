# Decisions (one line each; D-numbers are stable)

## Libraries (verified 2026-12-16 via GitHub API: none archived)
- D01 Wire server and backend client: `github.com/go-mysql-org/go-mysql` v1.17.0 (pushed 2026-12-10).
- D02 SQL parser: `github.com/pingcap/tidb/pkg/parser` (pushed 2026-12-16, MySQL dialect, AST restore). `dolthub/vitess` not chosen.
- D03 Crypto: Go stdlib + `golang.org/x/crypto` (chacha20poly1305, hkdf) only. YAML: `gopkg.in/yaml.v3`. JWT parsed by hand with `crypto/ed25519` (no JWT library).
- D04 Go 1.26 toolchain; MySQL image pinned `mysql:8.4`; backend user uses `caching_sha2_password` (go-mysql client supports it).

## Runtime and tests
- D05 Compose project name is fixed `hushsql`; no host ports published; every test runs in a container on the compose network. Never prune, never touch other projects.
- D06 Gates are cumulative: `make gate-N` runs gates 0..N.
- D07 Test keys (master key, Ed25519 token keys) are generated at gate time into git-ignored paths; none are committed.

## Sessions, auth, backend
- D08 Proxy users live in the policy file: `users: {<name>: {password, role}}`. A session's role is its login user's role. Auth is `mysql_native_password`.
- D09 Each client session gets one dedicated backend connection for its whole life (covers tx pinning, session variables, temp tables); `backend.Pool` only caps the count. Closed on disconnect, never reused.
- D10 Multi-statements capability is not advertised; a query that parses to more than one statement is rejected `HSH004`.
- D11 The proxy owns prepared-statement ids. At prepare it parses and classifies; non-protected statements are prepared on the backend and executed there with the client's args.
- D12 Policy extensions beyond SPEC §6: `listen`, `users`, `audit.path`, `shapes.file`, `smtp.templates`, per-column `type` (declared client type, default `varchar(255)`), `${ENV}` expansion in string values.

## Crypto
- D13 Master key file: 32 random bytes, hex-encoded, mode 0600. `key_id` is the master key version (file provider: 1).
- D14 HKDF-SHA256. data key info `hushsql/v1/data` + LP(table) + LP(column); bidx key info `hushsql/v1/bidx` + LP(table) + LP(column); row key = HKDF(data key, info `hushsql/v1/row` + LP(subject)). LP = 4-byte big-endian length prefix.
- D15 AAD is LP(table) + LP(column) + LP(subject), not the literal `table|column|subject_id` of SPEC §7: identifiers may contain `|`, length prefixes are unambiguous. Table and column names are lower-cased first.
- D16 Stored value: `0x01 | key_id(4, big-endian) | nonce(24, crypto/rand) | ct+tag`. Anything else fails decryption; a failed decryption yields the full mask `****`, never an error with detail.
- D17 Blind index: HMAC-SHA256(bidx_key, normalize(value))[:16] in `<col>__bidx BINARY(16)`, indexed. Not per-row, not rotated. NULL value → NULL index.
- D18 Normalizers: `email` = trim + lower-case; `digits` = keep ASCII digits only; `none` = unchanged.
- D19 Subject id is the decimal/string form of the subject column value.

## Schema
- D20 `CREATE TABLE` of a protected table is rewritten: sensitive column → `VARBINARY(4n+45)` (for `varchar(n)`), plus `<col>__bidx BINARY(16)` with an index. A single-column UNIQUE/INDEX on a sensitive column moves to its `__bidx`; a composite index containing one is rejected `HSH001`.
- D21 `ALTER`/`RENAME` touching a sensitive, `__bidx` or subject column of a protected table is rejected `HSH001`; other DDL on it passes. `CREATE VIEW`, `CREATE TABLE … SELECT/LIKE`, triggers over a protected table are rejected `HSH001`.
- D22 The proxy reads column lists of protected tables from the backend (`information_schema`) and caches them per table; invalidated by any DDL through the proxy. `__bidx` columns are hidden from `*`.

## Query rules on protected tables (anything not listed is rejected: fail closed)
- D23 Table match is by bare name, case-insensitive, any schema qualifier.
- D24 Statements touching a protected table are sent to the backend as the re-serialized AST, never the client's bytes, so what runs is what was classified.
- D25 Simple SELECT = one table, no JOIN, subquery, UNION, CTE, derived table, `INTO`. In it a sensitive column may appear only as a bare select-list column (alias allowed, `*` allowed) or in WHERE as `col = v`, `v = col`, `col IN (v…)`, `col IS [NOT] NULL` with v a literal or `?`, combined freely with AND/OR/NOT and other predicates. Anywhere else → `HSH001`.
- D26 Any other SELECT that references a protected table passes through only if it has no wildcard and no column reference whose name equals a sensitive or `__bidx` column of that table (name match, qualifier ignored); else `HSH001`. Such a query can only ever return non-sensitive columns.
- D27 Any client reference to a `__bidx` column, or to the hidden alias `__hush_subj`, is rejected `HSH001`.
- D28 INSERT: column list required, `VALUES` rows only, sensitive values must be a string literal, NULL or `?`. Rejected `HSH001`: `INSERT … SELECT`, `INSERT … SET`, `ON DUPLICATE KEY UPDATE`, `REPLACE`, no column list, expressions as sensitive values.
- D29 INSERT without a subject value (auto-increment): reserve-then-write inside a transaction (savepoint when the client is already in one): insert the row with empty ciphertext and the real blind index, read `LAST_INSERT_ID()`, then update the ciphertext. Multi-row inserts run row by row; the OK packet reports the first id and total rows.
- D30 UPDATE (single table only): WHERE follows D25. If SET touches a sensitive column: `SELECT subject … FOR UPDATE` then one UPDATE per row with that row's key, in a transaction/savepoint. SET on the subject column → `HSH001`. Sensitive SET value must be a string literal, NULL or `?`.
- D31 DELETE (single table only): WHERE follows D25.
- D32 Always rejected `HSH004` while any table is protected: SQL-level `PREPARE/EXECUTE/DEALLOCATE`, `CALL`, `CREATE PROCEDURE/FUNCTION/TRIGGER/EVENT`, `LOAD DATA`, `HANDLER`, any statement the parser cannot parse, any query containing a `/*!` or `/*M!` version comment.
- D33 Parser/server differentials are closed by rejecting `HSH004`: `sql_mode` values containing `ANSI_QUOTES`, `NO_BACKSLASH_ESCAPES`, `PIPES_AS_CONCAT` or `ANSI`, non-literal `sql_mode` values, `SET PERSIST`, and client character sets other than `utf8mb4`, `utf8`, `utf8mb3`, `latin1`, `ascii`, `binary`.
- D34 Sensitive params (prepared statements): string and bytes are used as is, integers and floats become their decimal string, NULL stays NULL; any other type is rejected `HSH001`.
- D35 Result columns of a sensitive column are reported to the client as the declared type (`VAR_STRING`, utf8mb4); the hidden subject column is stripped.

## Presence, masks, budgets, shapes, audit
- D36 Masks are computed from the decrypted value inside the server: `email` → `***@<domain>`, `last4` → `****` + last four characters, `full` (default) → `****`. NULL stays NULL. This is a deliberate partial leak.
- D37 Token: `SET @subject_token = '<JWT>'` (literal or `?`), intercepted and never forwarded; must be the only assignment in its SET. Header `alg` must be exactly `EdDSA`; `sub` and `exp` required; `nbf` honoured; `exp` is re-checked at every decrypt. Invalid token → error `HSH005` and the session token is cleared. `SET @subject_token = NULL` or `''` clears it.
- D38 Reveal needs: token valid now, `sub` equals the row's subject id (constant-time compare), role budget has a unit left. One unit per revealed cell. Budget is per role, shared by its sessions, fixed one-minute window. Budget 0 never reveals. Over budget → masks plus one audit line with outcome `HSH003`.
- D39 Shapes: fingerprint = SHA-256 of the statement with literals replaced by `?`, IN-lists collapsed; registry is per role in `shapes.file`. `learn` records, `enforce` rejects unknown shapes `HSH002`. Applies to every query, not only protected tables.
- D40 Audit: one line per statement that touches a protected table and per rejection. `hash` = SHA-256(prev_hash + canonical JSON of the other fields). The chain is unkeyed (see Known gaps). Shape text has literals stripped; no values are logged.
- D41 `SEND_MAIL(col, 'tpl'[, json])` only as a select-list item of a simple SELECT (D25); needs role action `SEND_MAIL`, else `HSH006`. Recipient must parse as one address; CR/LF rejected; templates come from the policy file and substitute only caller JSON keys (`{{key}}`), never the column value. Returns `queued` or `failed` per row. No token or budget needed; every call is audited.
- D42 Error codes: `HSH001` unsupported use of a sensitive column, `HSH002` unknown shape, `HSH003` budget (audit only), `HSH004` unparseable/unclassifiable, `HSH005` invalid subject token, `HSH006` action not permitted. All as MySQL error 1105, SQLSTATE `HY000`.
- D43 TiDB parser pinned to commit 1869807c5fdb (2026-09-23): newer commits need Go 1.27.
- D44 M1 limits accepted: no TLS on the client side, no COM_RESET_CONNECTION / COM_CHANGE_USER, OK-packet info string and CLIENT_FOUND_ROWS not relayed, results fully buffered.
- D45 Gates are hermetic: gate-0 removes this project's containers and volumes first, so the raw-dump search never sees data from earlier runs.
- D46 M2 stricter-than-planned rules: `/*T!` comments, `HIGH_NOT_PRECEDENCE` and handshake charsets outside D33 → `HSH004`; RENAME, `INSERT/UPDATE IGNORE` and non-VARCHAR/CHAR sensitive columns in CREATE TABLE on protected tables → `HSH001`; an explicit subject value must be in canonical form.
- D47 Audit outcomes: `ok` (write/DDL), `masked`, `revealed`, `HSH003` (over budget), `rejected:HSHnnn`, `queued`/`failed` (actions). `subject` is the session token's `sub` or empty.
- D48 `last4` mask hides values of four characters or fewer entirely.
- D49 M3 behaviour: over budget writes an `HSH003` audit line in addition to the statement's `masked`/`revealed` line; a budget-0 role reading its own row also logs `HSH003`; in enforce mode an unknown shape is rejected `HSH002` before any `HSH001`/`HSH004` verdict.
- D50 With no protected tables in the policy the server is a plain pass-through: no shapes, no audit.
- D51 M4 behaviour: one SEND_MAIL statement may send at most 100 messages (rows × action columns), more → `HSH001` before anything is sent; an unaliased action column is named `SEND_MAIL`; unknown template or non-object JSON → `HSH001`; the approval hook (`policy.Approver`, default `NoApproval`) runs once per SEND_MAIL statement after the role check.

## Final review (see REVIEW-NOTES.md)
- D52 Optional token claim `tbl`: when present the token reveals only in that protected table (compared case-insensitively with the policy table name); empty or non-string `tbl` makes the token invalid (`HSH005`); absent = every table. Extends D37.
- D53 Text-protocol blind-index lookups use backend session variables `@__hush_p<n>` for one statement and reset them to NULL. Any client statement naming a user variable that starts with `__hush` (any case, trailing spaces ignored) or is not ASCII is rejected `HSH004`.
- D54 Statements naming `performance_schema` tables `user_variables_by_thread`, `events_statements_current`, `events_statements_history`, `events_statements_history_long` or `data_locks` are rejected `HSH004`.
- D55 A backend error on a statement touching a protected table keeps its code and SQLSTATE; its message becomes `hushsql: statement on a protected table failed`, and the backend diagnostics area is cleared.
- D56 An explicit subject value must fit the subject column: integer range (signed/unsigned) or `varchar(n)`/`char(n)` length; else `HSH001`.
- D57 `deploy/` policies protect a second table `review_accounts` used only by `test/security/review`.
- D58 Server logs hold start-up lines, shape-registry and audit I/O errors, and a panic value with stack trace; never statement text, values, keys or tokens.
