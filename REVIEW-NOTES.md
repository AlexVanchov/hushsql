# Final security review (SPEC §10): notes

Black-box tests are in `test/security/review` (compose service `security-review`, run at the end of `scripts/gate-4.sh` in three phases: `main`, `learn`, `enforce`). Unit tests are named `TestReview*` in `internal/sqlx`, `internal/wire` and `internal/subject`. Black-box cases are named `phase:case`. Probe groups expand to `group_NN` cases, and each runs through both the text and the binary protocol.

To run the review tests, `deploy/hushsql.yaml` and `deploy/hushsql-enforce.yaml` now protect a second table, `review_accounts`. The tests use their own schema, `hushreview`.

The black-box cases for findings 1–4 were run against the code from before this review, and they failed there. Three leaks were found after that run: the trailing-space variable names, the diagnostics area, and the `performance_schema` tables in finding 3. Manual probes, run before the fixes, showed each of them; the black-box cases now cover them.

## Findings

- **1. Blind indexes readable from session variables.** Severity: medium. Status: fixed.
  - Only blind indexes go through session variables. Text-protocol lookups set `@__hush_p<n>` on the backend for one statement; writes and ciphertexts use binary parameters.
  - A client could read a blind index in its own statement (`SELECT name, @__hush_p0 … WHERE email = '…'`). Another proxy session could read it during the statement through `performance_schema.user_variables_by_thread`.
  - MySQL ignores accents and trailing spaces in user variable names, so `@__hüsh_p0` and `@'__hush_p0 '` name the same variable.
  - Fix: any statement that names one of these is rejected `HSH004`:
    - a user variable starting with `__hush`, in any casing and ignoring trailing spaces;
    - a user variable whose name is not ASCII;
    - the table `user_variables_by_thread`.
  - The variables were already set to NULL after each statement; a test now verifies this.
  - Tests: `TestReviewReservedVariables`, `main:f1_reserved_variables_unreadable`, `main:f1_variables_cleared_after_use`, `main:f1_lookup_still_works_text_and_binary`, `main:statements_04`, `main:statements_50`.
- **1b. Token copied into a readable backend variable.** Severity: low. Status: fixed by the rule in finding 1.
  - `SELECT @subjéct_token := '<jwt>'` reached the backend. MySQL stored the token as `subject_token`, where other sessions can read it.
  - The trailing-space form `` @`subject_token ` `` is now rejected as well, although MySQL refuses assignments to it (3061).
  - Tests: `TestReviewReservedVariables`, `main:tokens_11`, `main:tokens_12`, `main:comments_token_not_forwarded`.
- **2. Explicit subject that does not fit the column.** Severity: medium (integrity and availability; no plaintext exposure). Status: fixed.
  - Two kinds of value were accepted: an integer outside the subject column's range (`3000000000` for `INT`), and a string longer than the column.
  - Clients can set a non-strict `sql_mode`, and MySQL then clamps or truncates such a value. The row is stored under another id than the one its ciphertexts are bound to, so it never decrypts.
  - A value clamped to the type's maximum also exhausts AUTO_INCREMENT: every later insert into the table fails with 1062.
  - Fix: explicit subjects are checked against the column's integer range (signed and unsigned) and against the length of `varchar(n)`/`char(n)`.
  - Many forms were already rejected and now have regression tests: `0`, `'0'`, `'5 '`, `'5abc'`, `true`, `false`, `5.0`, `5e0`, hex and bit literals, introducers, `+5`, `05` and `-0`. Through binary parameters: NULL, invalid UTF-8 bytes, a 1 MB string, a time value and JSON.
  - Tests: `TestReviewSubjectFitsColumn`, `TestCanonicalSubject`, `main:f2_explicit_subject_rejected_forms`, `main:f2_explicit_subject_decrypts_for_stored_id`.
- **3. Backend error messages echo blind-index bytes.** Severity: medium. Status: fixed.
  - Backend errors on protected tables were relayed unchanged. A duplicate key on a UNIQUE index moved to `email__bidx` returns `Duplicate entry '<blind-index bytes>'`, which is a blind-index oracle.
  - The same message stayed readable in three more places:
    - the session's `SHOW ERRORS` and `SHOW WARNINGS` (also after `INSERT IGNORE`);
    - for any other proxy client, `performance_schema.events_statements_*.MESSAGE_TEXT`;
    - for any other proxy client, `performance_schema.data_locks.LOCK_DATA`, which shows locked blind-index values.
  - Fix, in three parts:
    - A backend error on a statement that touches a protected table keeps its error code and SQLSTATE, and its message becomes `hushsql: statement on a protected table failed`. This applies to prepare and execute, in both protocols.
    - After such an error, or a warning, the proxy clears the backend's diagnostics area.
    - Statements that name `events_statements_current`, `events_statements_history`, `events_statements_history_long` or `data_locks` are rejected `HSH004`.
  - Tests: `TestReviewScrubBackendError`, `TestReviewReservedVariables`, `main:f3_duplicate_key_message_scrubbed`, `main:f3_other_backend_errors_scrubbed`.
- **4. Tokens not bound to a table.** Severity: medium. Status: fixed with an optional claim.
  - With two protected tables whose subject ids overlap, a token for `sub=11` revealed row 11 in both.
  - A token with a `tbl` claim now reveals only in that table (case-insensitive). A `tbl` that is empty or not a string makes the token invalid (`HSH005`).
  - A token without `tbl` still reveals in every table (see Known gaps).
  - Tests: `TestReviewTokenTable`, `TestReviewTableClaim`, `main:f4_token_table_binding`.
- **5. Masks from failed decryption.** Severity: none. Status: verified safe; regression tests added.
  - A mask is computed only after decryption under the row's own table, column and subject. These all give `****`: ciphertexts copied to another row, column or table, and tampered, truncated or plaintext cells. `SEND_MAIL` on them returns `failed` and sends nothing.
  - The email mask shows only the part after the last `@`. `last4` hides values of 4 characters or fewer, and shows replacement characters, never raw bytes, for invalid UTF-8.
  - Tests: `TestReviewMaskNeedsDecryption`, `main:f5_masks_need_decryption`.

## Probes already handled (regression tests added)

No other probe from the review list exposed plaintext, ciphertext or blind-index bytes. Each ended in one of three ways: a mask, a rejection (`HSH001`, `HSH002`, `HSH004`, `HSH005` or `HSH006`), or correct behaviour.

The output of every probe is checked for plaintext markers and for the stored ciphertext and blind-index bytes, raw and hex, read straight from the backend. Each probe is followed by a check that the server still answers.

- **Comments.** Tests: `main:comments_*`, `TestReviewProbesRejected`.
  - Forms: `/**/`, `--`, `#`, nested `/* /* */ */`, `/*+ */` hints, `/*!`, `/*M!`, `/*m!` and `/*T!`.
  - Edge cases:
    - `--` followed by `\r`, `\v`, `\f`, `\0`, `\x01` or `\x1a`;
    - NUL bytes;
    - unterminated comments and strings;
    - a comment between `@` and `subject_token`.
- **Casing and quoting.** Tests: `main:casing_*`.
  - Forms:
    - `EMAIL`, `` `Email` ``, schema-qualified names;
    - `EMAİL`, which Go and MySQL both fold to `email`;
    - backticks and spaces inside identifiers;
    - `__bidx` and `__hush_subj` in any casing and as aliases;
    - a table alias that is a sensitive column name or another table's name.
- **Aliases and positions.** Tests: `main:aliases_*`.
  - Forms:
    - `email AS id` and swapped aliases;
    - ORDER BY, GROUP BY and HAVING on an alias of a sensitive column;
    - `ORDER BY 3`;
    - `ORDER BY ?`, which MySQL treats as a constant.
- **Functions and operators** in the select list and in WHERE. Tests: `main:functions_*`.
  - Operators: `IS TRUE`, `<=>`, `COLLATE`, row constructors, `IN (SELECT …)`, REGEXP, SOUNDS LIKE, LIKE and ranges.
  - Functions and clauses: CASE, IF, COALESCE, aggregates, window functions, DISTINCT, MATCH, JSON functions, `INTO @v`, `INTO OUTFILE`.
- **Subqueries and set operations.** Tests: `main:subqueries_*`.
  - Forms:
    - derived tables, with and without column aliases;
    - CTEs, recursive too;
    - UNION, INTERSECT and EXCEPT in both orders;
    - `TABLE` and `VALUES`;
    - LATERAL and PARTITION.
  - Joins: self-joins, NATURAL, USING, STRAIGHT_JOIN, and joins across both protected tables on sensitive or `__bidx` columns.
- **Multi-statement text,** in both protocols and with the client's `multiStatements` flag. Tests: `main:multistmt_*`.
- **Other statement kinds.** Tests: `main:statements_*`.
  - Schema changes:
    - CREATE … AS SELECT or LIKE, and views;
    - ALTER on sensitive, `__bidx` and subject columns;
    - generated columns, defaults and CHECK constraints;
    - ALTER … ORDER BY, indexes and renames.
  - Data statements: INSERT and REPLACE … SELECT, multi-table UPDATE and DELETE, LOAD DATA (LOCAL too), HANDLER.
  - Server-side code: PREPARE, EXECUTE and DEALLOCATE, CALL, triggers, procedures, functions, events.
  - Diagnostics: EXPLAIN (ANALYZE too), ANALYZE, OPTIMIZE, CHECKSUM.
- **Session and parser differentials.** Afterwards the test checks that session and global state is unchanged. Tests: `main:session_*`.
  - `sql_mode`: every listed form of setting it (SESSION, GLOBAL, PERSIST, PERSIST_ONLY, CONCAT, user variables, subqueries, several assignments in one SET, numeric values).
  - Forbidden character sets: through SET NAMES, SET CHARACTER SET, the charset variables and the handshake collation.
- **Prepared-statement parameter typing.** Tests: `main:typing_*`, `main:resource_raw_long_data_and_param_mismatch`.
  - Sensitive parameters of type int, negative, float, bool, NULL, invalid UTF-8, empty, 1 MB, DATETIME, JSON and uint64.
  - Statement lifecycle:
    - reuse across token changes;
    - a token set by a prepared statement, then read by text;
    - re-execution after DDL.
  - Parameter handling:
    - COM_STMT_SEND_LONG_DATA on a sensitive parameter;
    - parameter-count mismatch;
    - unbound and missing values.
- **Tokens.** Tests: `main:tokens_*`, `main:comments_token_not_forwarded`.
  - Forms:
    - introducers, hex and CONCAT;
    - user variables and several assignments;
    - `@Subject_Token`, `@'…'`, `` @`…` ``, `:=` and `SELECT @subject_token := …`;
    - use in WHERE;
    - integer and float token parameters.
  - The test also checks that no token ever reaches a backend session variable.
- **Write paths.** Tests: `main:writes_*`.
  - Values: DEFAULT, expressions, and hex and introducer literals as sensitive values.
  - Statement shapes:
    - value-count mismatches and duplicate column names;
    - the same sensitive column set twice, where ciphertext and blind index stay consistent;
    - `SET name = email` and `SET email = email`;
    - ORDER BY and LIMIT.
  - Transactions:
    - ROLLBACK of a client transaction, checked through protocol status flags;
    - atomic failure of a multi-row reserve-then-write insert, inside and outside a client transaction;
    - concurrent updates of one row.
- **SEND_MAIL.** Tests: `main:sendmail_*`.
  - Call forms: lowercase name, schema-qualified, template as `?`.
  - Columns: `email__bidx`, `phone`, and the `email` column selected alongside (masked).
  - Stored values: an address without `@`, two addresses, extra text, CR/LF.
  - JSON variables:
    - nested, array, duplicate-key and trailing JSON;
    - a 1 MB value;
    - header injection through JSON.
  - Row count: 101 rows.
- **Enforce mode.** Tests: `learn:learn_*`, `enforce:enforce_*`.
  - Run: comment variants of a learned shape, and IN lists of another length (D39).
  - Rejected `HSH002`:
    - OR 1=1, LIMIT, UNION, extra parentheses, `--x`;
    - stacked statements and SLEEP;
    - a column outside the learned shape.
  - Version comments give `HSH002` or `HSH004`.

## Known gaps

- **Backend privileges** (was medium). Closed after the review, in gate 5 (D75–D82); tests are in `test/security/prod` and `internal/sqlx/admin_test.go`.
  - `deploy/` now uses the account `hushproxy`, which has schema-level privileges on the test schemas only. The server refuses to start with a more privileged account.
  - Administrative statements and system schemas are rejected `HSH007` for every role, in both protocols. The general-log attack (`SET GLOBAL general_log = ON, log_output = 'TABLE'`, then reading `mysql.general_log`) fails at the server, and MySQL refuses it to the account as well (1227, 1142). The same holds for `SHOW PROCESSLIST`, `information_schema.processlist`, `KILL`, `mysql.*`, `performance_schema.*`, `sys.*`, `USE mysql`, `INTO OUTFILE` and `LOAD DATA`.
  - The table deny list of findings 1 and 3 still answers `HSH004`; it is now a subset of the system-schema rule.
  - Not re-run: the new black-box cases were not executed against the code from before this change. The attack was verified on that code during the review (see the previous version of this entry).
  - Remaining: all proxy sessions are still one MySQL account. They can signal each other with named locks, notice each other's row locks by waiting, and read aggregate counters and table statistics. The deny list depends on the TiDB parser reading a statement as MySQL does. Details are in `REPORT.md`.
- **Tokens without `tbl`** (low). They still reveal the matching subject in every protected table unless the policy sets `subject_tokens.require_tbl` (added later, on in `deploy/`); without it issuers must set `tbl` when subject ids overlap.
- **String subjects under a non-strict `sql_mode`** (low, integrity only). A value with characters outside the column's character set can be stored as another string, which leaves the row undecryptable. Length and integer range are checked; the character set is not.
- **Masks by design** (low, documented leak, D36/D48). `email` shows the domain. `last4` shows 4 of 5 characters for a 5-character value.
- **Transient blind indexes in backend session variables** (low). Text-protocol lookups still pass blind indexes through `@__hush_p<n>` for the length of one statement. Proxy clients can no longer read them, but anyone with direct backend access can.
- **Lost warnings** (low, usability). After a statement on a protected table returns warnings, `SHOW WARNINGS` is empty. The warning count is still reported.

## Unbounded resources

In every case below, the server stayed up and later connections worked. "INFO" lines in the gate output give the measured outcomes. At the time of the review none of these had a proxy-side quota. Each now has one (`limits:`, D118–D127), and each measured case is a test in `test/security/prod` (`limits:*`) and, where the review suite had a probe, an assertion there (`main:resource_*`, `main:sendmail_json_huge_value`). The original findings are kept below, each followed by what happens now.

- **Prepared statements on protected tables** are held only by the proxy: 100 000 in one session were accepted, in about 23 s. Pass-through statements stop at the backend's `max_prepared_stmt_count` (16 382).
  - Now: 1024 open statements per session (`max_prepared_statements`), protected or not; the next prepare gets `HSH008` and the session goes on. Test: `limits:100k_prepares_capped`.
- **Packet and query size.** The proxy reads and buffers any size. 17 MB queries were accepted, for both protected and pass-through statements. The backend's `max_allowed_packet` applies only after that.
  - Now: a statement over 16 MiB (`max_packet_bytes`) is refused with error 1153 when the header of the packet that would exceed the limit arrives, and the connection is closed; up to 16 MiB - 1 (one protocol packet) is buffered before that. A statement over 4 MiB (`max_query_bytes`) gets `HSH008` after it has been read. Tests: `limits:17MB_query_refused`, `limits:5MB_query_rejected`.
- **Result sets** are fully buffered in proxy memory (D44).
  - Now: still buffered, but the read stops at 64 MiB per statement (`max_result_bytes`, any table; `HSH008`, the session ends), and a result from a protected table may have 100 000 rows (`max_result_rows`, checked after the read; `HSH008`, the session goes on). Tests: `limits:huge_result_bytes_ends_session`, `limits:huge_protected_result_rejected`.
- **Parameters:**
  - up to the protocol limit of 65 535;
  - a 10 000-item IN list on a sensitive column becomes 10 000 session variables or placeholders;
  - statements with 70 000 placeholders are refused by the backend (1390).
  - Now: a statement on a protected table may have 4096 placeholders (`max_parameters`) and compare 1000 values with sensitive columns (`max_in_list`); beyond that `HSH008`. Pass-through statements keep the protocol limit. Tests: `limits:10k_in_list_rejected`, `limits:too_many_parameters_rejected`.
- **SEND_MAIL variables:** a 1 MB JSON value is accepted and queued.
  - Now: the variables argument may have 64 KiB (`max_mail_json_bytes`); beyond that `HSH008` before any row is read, and nothing is sent. Test: `limits:1MB_mail_json_rejected`.
- **The learn-mode shape registry** grows by one entry for each new statement shape.
  - Now: it stops recording at 10 000 shapes (`max_shapes`), logs that once and counts each shape left out; statements still run. Unit test: `TestShapesCap`.
- **Not in the review, added with the limits:** connection counts (200 in total, 100 per user), a login that never completes (10 s), idle sessions (1 h), statement time (`statement_timeout`, 5 m), and a backend that has no free connections (clean error 1040). Tests: `limits:connections_per_user`, `limits:silent_client_dropped_at_handshake`, `limits:statement_timeout`, `limits:backend_exhaustion_is_a_clean_error`; the total and idle limits are unit tests (`TestConnectionLimits`, `TestTimeouts`).
- **Nesting depth is bounded**, so it is not in this list. The parser rejects ASTs deeper than about 10 000 levels with `HSH004`. This was measured up to 1 000 000 levels of parentheses, `NOT`, `+` and `OR` chains, with no crash. At 9 000 levels the backend itself refuses a `+` chain (1436, thread stack).
