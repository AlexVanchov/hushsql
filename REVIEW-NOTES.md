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
  - A token without `tbl` still reveals in every table, unless the policy sets `subject_tokens.require_tbl` (see Known gaps).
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
  - Remaining: all proxy sessions are still one MySQL account. They can notice each other's row locks by waiting, and read aggregate counters and table statistics. Named locks were a further channel until the second review rejected the lock functions (D161). The deny list depends on the TiDB parser reading a statement as MySQL does. Details are in `REPORT.md`.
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

## Second review (hardening)

A second review of the hardened server listed eleven findings, four informational items and one open question. Each was checked against the code first. The black-box cases are in `test/security/prod/second.go` (`second:*`, and `auth:lockout_covers_connections_already_open`); they run in gate 5 with the other `hardened` cases. Unit tests are named `TestSecond*` in `internal/sqlx`, `internal/wire`, `internal/subject`, `internal/policy`, `internal/rotate` and `cmd/hushsql`.

Every test named below was run against the code from before its fix and failed there, with these exceptions: `second:rename_view_and_shadowing_stay_rejected`, `second:teardown` and `TestSecondProtectedTableDDLIsRecorded` passed, because those parts of finding 1 were already handled; `TestSecondShapesModeOverride` and `TestSecondDecoyFollowsVerifierParameters` could not be built before the change, since they call functions it added; the `internal/fsafe` tests were written together with that package; the extension of `budget:session_scope_gives_each_session_its_own`, the two `PRIMARY` probes in `second:destructive_alter_options_rejected_on_protected_tables` (their unit test did fail first) and the new refusal checks in the gate 5 and gate 6 scripts were not run against the old server; `second:index_change_prepared_before_the_table_was_recreated` passed before any change, because a prepared statement is classified again after DDL through the proxy.

### Findings

- **1. Protected rows removed without an audit entry.** Severity: medium. Status: confirmed in part, fixed.
  - Confirmed: `DROP DATABASE` and `ALTER DATABASE` reached the backend (the test account's grants refused them with 1044; a wider grant would not have). `ALTER TABLE <protected> ADD … FOREIGN KEY … ON DELETE CASCADE` was accepted, and `CREATE TABLE` of a protected table did not look at foreign keys at all, so a `DELETE` on the parent table removed protected rows with no entry, also under `on_failure: reject`.
  - Not confirmed: `RENAME TABLE`, a view or a `CREATE TABLE … LIKE`/`AS SELECT` with a protected name, partition and tablespace DDL and generated columns were already `HSH001`; `TRUNCATE` and `DROP TABLE` with several tables already wrote their entries. `CREATE TRIGGER` and events do not parse (`HSH004`).
  - Fix: `DROP`/`ALTER DATABASE` are `HSH007` while a table is protected (D157). Foreign keys of a protected table may only restrict (D158).
  - Remaining: a cascading key or a trigger created on the backend directly is not seen by the proxy.
  - Tests: `TestSecondDatabaseDDL`, `TestSecondForeignKeyActions`, `TestSecondProtectedTableDDLIsRecorded`, `second:database_ddl_rejected_while_tables_are_protected`, `second:cascading_foreign_keys_rejected_on_protected_tables`, `second:rename_view_and_shadowing_stay_rejected`, `second:teardown`.
- **2. Revocation file updated in place.** Severity: medium. Status: confirmed, fixed.
  - A list that was being rewritten in place, or was cut short, loaded as a shorter list: tokens it should have named were accepted until the write finished.
  - Fix: the last line must be `#end <number of entries>`; anything else makes the file unreadable and every token is refused (D163). The kit's instructions, `gen-keys.sh`, the gates and the example policy use the new format and replace the file by rename.
  - Tests: `TestSecondRevocationListNeedsItsEndLine`, `TestSecondPartialRevocationListRefusesEveryToken`, `second:unterminated_or_malformed_revocation_list_refuses_every_token`; gate 6 checks that the kit refuses a list without its end line.
- **3. `sub: <id>` revoked nothing.** Severity: low. Status: confirmed, fixed.
  - A line `sub: 999` was stored as the subject " 999", which no token has. `SUB:999` was stored as a jti.
  - Fix: a malformed line makes the whole file unreadable (D163). A `jti` with white space or control characters, or starting with `sub:` in any case, is refused at verification, so every accepted token can be named by a line.
  - Tests: as for finding 2, and `TestSecondUnlistableJti`.
- **4. Destructive `ALTER` options on protected tables.** Severity: low. Status: confirmed, fixed.
  - `ALTER TABLE <protected> ENGINE=BLACKHOLE` and `ENGINE=MyISAM` reached MySQL, as did `CONVERT TO CHARACTER SET` and `DROP INDEX` of the index on a blind-index column. On the unfixed server `ALTER TABLE review_accounts DROP INDEX sec_uq` removed the `UNIQUE` the client had declared on `email`, and `ENGINE=MyISAM` converted the table.
  - Fix: allow-lists of table options, InnoDB only, and a schema lookup for index names (D159). `CONNECTION`, `DATA DIRECTORY`, `INDEX DIRECTORY`, `TABLESPACE` and other engines are `HSH007` for every table.
  - Remaining: the index lookup runs when a statement is prepared and again after DDL through the proxy; an index created on the backend directly between prepare and execute is not seen.
  - Tests: `TestSecondAlterOptionsOnProtectedTable`, `TestSecondStorageOptions`, `second:destructive_alter_options_rejected_on_protected_tables`, `second:index_change_prepared_before_the_table_was_recreated`, `second:storage_options_rejected_for_every_table`.
- **5. Statement time limit removable; waiting functions.** Severity: low. Status: confirmed, fixed.
  - `SET max_execution_time=0`, `/*+ SET_VAR(max_execution_time=0) */`, `/*+ MAX_EXECUTION_TIME(…) */` and `SELECT SLEEP(…)` were accepted. The proxy's own deadline still ended the statement.
  - Fix: an allow-list of session variables (D160), the three hints rejected, the lock and waiting functions rejected (D161), `SHOW PROFILE(S)` rejected. The four compatibility suites were traced on the backend first: they send only `SET NAMES`, `sql_mode` and `foreign_key_checks`.
  - Tests: `TestSecondSessionVariables`, `TestSecondHints`, `TestSecondDeniedFunctions`, `second:session_variables_outside_the_list_rejected`, `second:waiting_and_locking_functions_rejected`.
- **6. Connections that have not logged in.** Severity: low. Status: confirmed, fixed.
  - One address could hold all `max_connections` slots in the handshake; a handshake packet could declare 16 MiB and the server waited for it; a login that timed out waiting for a hashing slot was counted as a wrong password, so a burst of slow logins could lock an address out.
  - Fix: D164.
  - Tests: `TestSecondUnauthenticatedPerSource`, `TestSecondDefaultUnauthenticatedCap`, `TestSecondHandshakePacketLimit`, `TestSecondBusySlotsAreNotFailedLogins`, `second:handshake_packets_are_small`, `second:unauthenticated_connections_per_source_capped`.
- **7. Lockout checked only at accept.** Severity: low. Status: confirmed, fixed.
  - A connection opened before the lockout logged in during it, and `COM_CHANGE_USER` kept guessing on an open session.
  - Fix: D165.
  - Tests: `TestSecondLockoutCoversOpenConnections`, `auth:lockout_covers_connections_already_open`.
- **8. `budget_scope: session` resets on reconnect.** Severity: low. Status: confirmed, fixed with an optional setting.
  - Fix: `plaintext_budget_role_max` (D166). Without it the behaviour is as before, and `REPORT.md` now says so.
  - Tests: `TestSecondRoleMaximum`, `budget:session_scope_gives_each_session_its_own` (extended: the fifth reveal of the role in a third session is granted, the sixth is a mask).
- **9. Decode errors quote a value.** Severity: low. Status: confirmed, fixed.
  - The YAML library quoted the first seven characters of a scalar it could not convert, and a whole unknown anchor; the package's own duration, budget and scope messages quoted the full value.
  - Fix: D167.
  - Test: `TestSecondDecodeErrorsQuoteNoValue`.
- **10. Policy file permissions.** Severity: low. Status: confirmed, fixed.
  - The policy's mode was never looked at, and key files were checked with `stat` on the path and read later.
  - Fix: D168. In a container the bind-mounted policy keeps its host mode, so the check works there as on a host; the kit's template holds no password and may stay readable.
  - Tests: `TestSecondPolicyFilePermissions`, `internal/fsafe` (`TestReadPrivate`, `TestOpenDenyWrite`); gate 5 (`group-writable policy`, `readable policy with passwords`), gate 6 (kit).
- **11. `hushsql rotate`.** Reviewed; one finding of medium severity (data loss by operator action), two hardening changes. Status: fixed (D173).
  - A sensitive column without its blind-index column was skipped with a note and the run still ended "rotation complete"; retiring the old key then made its values unreadable.
  - Tests: `TestSecondDiscoverKeepsUnindexedColumns`, `TestSecondCountsOfUnindexedColumn`, `TestSecondUnindexedValuesBlockCompletion`, `TestSecondScanWithoutProgressStops`, `TestSecondCurrentKeyChangeStopsTheRun`.

### Informational items

- **Decoy timing with other argon2 parameters.** Fixed (D169). Tests: `TestSecondVerifierParametersMustAgree`, `TestSecondDecoyFollowsVerifierParameters`.
- **`HUSHSQL_SHAPES_MODE` could turn enforcement off silently.** Fixed (D172). Test: `TestSecondShapesModeOverride`.
- **Statement metric label taken from the error text.** Fixed (D171). Test: `TestSecondOutcomeLabels`.
- **`COM_FIELD_LIST` on a protected table.** Now rejected and recorded (D170). Tests: `TestSecondFieldListOfProtectedTable`, `second:field_list_of_a_protected_table_rejected`.

### Open question: `--` followed by a non-breaking space

- Severity: medium. Status: a differential was found and closed.
- Measured on MySQL 8.4: with a utf8mb4 connection `--<A0>x` and `--<85>x` are not comments (MySQL reads `- -` and a name); with latin1 they are. The TiDB parser reads a comment in both cases, and also accepts a lone 0xA0 as white space elsewhere.
- On the unfixed server `SELECT 1 --<A0>x.id, email, email__bidx FROM hushlaravel.review_accounts <A0>x` was classified as `SELECT 1`, passed through, and returned ciphertext and blind indexes with no audit entry. No plaintext: the backend holds none.
- Fix: D162.
- Tests: `TestSecondNonASCIIOutsideQuotes`, `second:non_ascii_outside_quotes_rejected`.

### Changes a client or operator can see

- Rejected now: `SET` of a variable outside the list of D160, the hints `SET_VAR`/`MAX_EXECUTION_TIME`/`RESOURCE_GROUP`, the functions of D161, `SHOW PROFILE(S)`, engines other than InnoDB and the table options outside D159, `DROP`/`ALTER DATABASE` while tables are protected, cascading foreign keys and index changes on protected tables, `COM_FIELD_LIST` on a protected table, unquoted non-ASCII text.
- More than 32 connections from one address in the handshake at once get 1040.
- The revocation file needs its `#end <count>` line; an existing file without it refuses every token until it is replaced.
- The server does not start with a policy that group or others can write, or can read while it holds a password or password verifier; with `password_hash` values of differing argon2 parameters; or with `HUSHSQL_SHAPES_MODE=learn` over `mode: enforce`.
- `hushsql rotate` exits 1 while a sensitive column without an index column holds values under another key.

## Third review

A third review pass, again in a context without the history of the runs that wrote the code, listed eight items. Each was checked against the code first. Two more defects were found while fixing the first one; they are listed after it.

### Findings

- **1. `---<space>` hid code from the text check.** Severity: high. Status: confirmed, fixed.
  - The byte scanner of D162 stepped two bytes over a `--` that starts no comment. In `--- ` it then missed the comment that begins at the second dash, read the rest of the line as code, and took a quote in it as the start of a string. Its picture of the statement no longer matched the parser's or MySQL's, and a 0xA0 byte it placed "inside a string" was in fact in code.
  - Measured on the server before the fix, MySQL 8.4, utf8mb4: `SELECT 1 --- '<LF>1 --<A0>x.id, email, email__bidx FROM <protected table> <A0>x -- '` was accepted and returned 1 row with 3 columns (ciphertext and blind index, as in the second review's open question), with no audit entry. No plaintext: the backend holds none. Only this statement was run on the server. Of the review's other forms, the unit test on the code from before the fix classified four more as plain pass-through statements: one on `mysql.user` (past the deny list; the backend account's grants would still have applied), one that carries a `SET_VAR` hint past the hint check, and the forms with five dashes and with a backtick or double quote. The form with four dashes was already refused.
  - Fix, in three parts. (a) The scanner steps one byte (D183). (b) MySQL no longer gets the client's text. It gets the text rebuilt from the tokens the parser's own scanner returned (D184, D185): what the parser skipped is not sent, so a statement cannot mean one thing to the parser and carry other code for MySQL in a place the parser did not look. (c) A test compares the byte scanner with the parser's scanner on every short string over the bytes that matter, and a fuzz target does the same on arbitrary input (D187).
  - Tests: `TestThirdDashBeforeComment`, `TestThirdTokenTextDropsWhatTheParserSkips`, `TestThirdPassThroughSendsTheParsedText`, `TestThirdLexSeeds`, `TestThirdExhaustive`, `FuzzLexing`; `third:comment_start_after_a_dash_rejected`, `third:mysql_runs_what_the_parser_read`.
- **1a. Statements judged by another connection's statement (found here).** Severity: high. Status: fixed.
  - Parsers are pooled. `Parse` returns a slice the parser reuses, and the parser went back to the pool before the caller had taken the statement out of the slice. Under load a connection could get the tree of the statement another connection parsed at that moment: a denied statement was judged as the other one and sent on, and a plain one was refused. Present since the pool was introduced, in 0.1.0 as well. The race detector did not show it before because no test parsed in parallel.
  - Measured on the server before the fix, 24 connections for five seconds, half sending `SELECT SLEEP(0)` (denied by D161) and half `SELECT 1`: of 2815 denied statements 9 reached the backend and 1 plain statement was refused; a second run gave 13 of 2829 and 5. Which statement a client is judged by was up to timing, so this could not be aimed, but a statement on a protected table could have run without its rewrite.
  - Fix: D186.
  - Tests: `TestThirdStatementsDoNotSwapUnderLoad` (1043 swapped verdicts in two seconds before the fix, and data race reports), `third:statements_judged_by_their_own_text_under_load`.
- **1b. Text after `@@` at the end (found by the fuzz target).** Severity: low. Status: fixed.
  - The parser's scanner reports the end of input at a trailing `@@`: `SELECT* @@` parsed as `SELECT *`. The rebuilt text would have dropped the `@@`; before the rebuild existed, MySQL got it and answered with a syntax error. No way to use it was found.
  - Fix: a statement whose last token does not end where the text ends is `HSH004` (D185). The input is kept in `internal/sqlx/testdata/fuzz/FuzzLexing`.
- **2. Mail relay could hold a statement and feed the server without limit.** Severity: medium. Status: confirmed, fixed.
  - Replies from the relay were read without a byte limit: a relay (or whoever answers at its address before TLS is up) that sends one endless reply line was read for the whole `smtp.timeout`. The test relay delivered 924 MB as a greeting and 1.44 GB after `EHLO` within four seconds. A `SEND_MAIL` statement over 100 rows could take 100 × (dial 10 s + delivery 10 s), far past `limits.statement_timeout`.
  - Fix: D189.
  - Tests: `TestThirdEndlessReplyIsCutOff`, `TestThirdDeadlineBoundsDelivery`, `TestThirdMailStopsAtTheStatementDeadline`.
- **3. Revocation entries that look right and match nothing.** Severity: low. Status: confirmed, fixed.
  - A list that starts with a byte order mark, or an entry with a zero-width space, loaded without error and its entry revoked nothing. `#end 02` was accepted as the count 2.
  - Fix: D190.
  - Tests: `TestThirdRevocationListIsPrintableASCII`, `TestThirdTokenIdsMustBeListable`, `third:revocation_list_printable_ascii_and_not_writable_by_others`.
- **4. Revocation file opened without the checks key files get.** Severity: low. Status: confirmed, fixed.
  - Any mode was accepted (a list everyone can write can be emptied by anyone), a FIFO at the path blocked the lock every token check takes, and `hushsql check` did not look at the file's mode.
  - Fix: D190. `gen-keys.sh` sets mode 600 on the list on every run; the kit's instructions and the gate scripts already wrote it with mode 600.
  - Tests: `TestThirdRevocationFileModeAndKind`, `TestThirdRevocationFileModeChangeIsNoticed`, `TestThirdValidateChecksRevokedFile`; gate 6 (kit: a group-writable list is refused by `hushsql check`).
- **5. A failed `QUIT` reported a delivered mail as failed.** Severity: low. Status: confirmed, fixed.
  - A caller that retries on `failed` would have sent the mail twice.
  - Fix: D189. Test: `TestThirdQuitFailureIsNotAFailedDelivery`.
- **6. A few addresses could hold every connection slot before login.** Severity: low. Status: confirmed, fixed.
  - With 32 per address and 200 in total, seven addresses were enough and nothing was kept for sessions that log in.
  - Fix: `limits.max_unauthenticated` (D192).
  - Tests: `TestThirdUnauthenticatedTotal`, `TestThirdUnauthenticatedDefault`.

### Informational items

- **Owner of key files, symbolic links.** A private file must now be owned by the server's user or by root; links are still followed, and that is documented (D191). Test: `TestThirdTrustedOwner`.
- **`auth.max_failures: -1` and `backend.tls.mode: required` passed the strict load.** Each needs an `insecure.*` switch now and is logged at start (D193). Test: `TestThirdStrictSwitches`.
- **Recipient addresses with non-ASCII or C1 characters.** Refused; the row is `failed` (D189). Test: `TestThirdRecipientMustBeASCII`.
- **Comment in `policy/budget.go` claimed names hold no NUL.** Nothing enforced it. User and role names with a control character are refused at load (D194) and the comment says where. Test: `TestThirdNamesHoldNoControlCharacters`.

### Checked on request

- **`COM_CHANGE_USER` that fails.** The library closes the connection on any failed change of user; the failure counts for the lockout (D165). `TestChangeUser` and `protocol:change_user_reauthenticates` already require that the session does not survive. No change.
- **Limiter keys of zoned IPv6 addresses.** `fe80::1%eth0` and `fe80::2%eth0` were two keys: every link-local neighbour address had its own failure counter and its own share of unauthenticated connections. Fixed (D194). Test: `TestThirdSourceKeyOfZonedAddresses`.
- **`internal/audit` since the second review** (the `LastAppendFailed` flag behind `/readyz`, head file, `Reopen`). The flag is set and read under the log's lock and cleared only by an append that succeeded. One defect in code the change did not touch: `Reopen` accepted a FIFO or device that had been put at the log path after a rotation and would have written every later entry into it, and at start a FIFO at the log or head path blocked for ever. Both paths must be regular files now (D195). Test: `TestThirdLogPathMustBeARegularFile`.
- **NUL bytes** (MySQL 8.4, measured). In code and in `#` or `-- ` comments MySQL answers 1064; inside `/* */` it is accepted by MySQL and the parser alike; in a string it is data; in a backtick name MySQL answers 1064. `SELECT 1<NUL>` runs on MySQL and is `HSH004` at the proxy. `--<0B>` and `--<0C>` start a comment for both, and 0x0B and 0x0C are white space for both. No statement was found that MySQL runs with another meaning than the parser read. Since D184 none of these bytes reach MySQL outside a quoted string or name.
- **`sql_mode`.** The parser runs with no mode set (`TestThirdParserRunsWithoutSQLMode`). `SET sql_mode='IGNORE_SPACE'` was accepted before this review; with it MySQL reads `COUNT (*)` as a call and the parser does not. In the direction found, the proxy refused what MySQL would run; no statement was found that the two read with different meanings, but the deny list was the wrong shape for the job. It is an allow-list now, and the backend's own mode is checked when a session opens (D188). `ANSI_QUOTES`, `NO_BACKSLASH_ESCAPES`, `PIPES_AS_CONCAT` and `ANSI` were already refused in every form tried: numbers, `CONCAT`, hex, introducers, user variables, `SESSION`/`LOCAL`/`GLOBAL`, a backticked variable name, `:=`. Tests: `TestThirdSQLModeAllowList`, `TestThirdBackendSQLModeMustBeOneTheParserShares`, `third:sql_modes_the_parser_does_not_share_rejected`.

### The lexing test

- `TestThirdExhaustive` builds every string of up to five bytes over the 21 bytes `- # / * ! + ' " ` \ space LF CR TAB NUL 0x0B 0x0C 0xA0 a 1 ;` and puts each into six frames (after a statement, before a second line, inside a string, before a quote that a missed comment would open, inside a `WITH`, between two halves of a name): 25,729,836 statements, of which the server accepts 1,966,101. For each accepted one it requires that the statement parses as one statement, that every byte the parser's scanner skipped is one the byte scanner classed as comment or white space, that every byte inside a token is classed as code or quoted text accordingly, and that the rebuilt text holds the same tokens with plain white space between them, is accepted again unchanged and parses to the same tree. On two cores (`GOMAXPROCS=2`) it takes 86 seconds. With the race detector the test stops at four bytes (1,225,230 statements; 32 seconds on two cores). CI runs both: four bytes in the race job, five in gate 1. `HUSH_EXHAUSTIVE_LEN` sets another length.
- With the scanner's old two-byte step put back, this test and `TestThirdLexSeeds` fail ("byte 10 ('-') is skipped for the parser, class 0 for the scanner").
- `FuzzLexing` runs the same check on arbitrary input, seeded with every comment, quote and escape form of these notes and with the review's statements. First run: one finding after 189 seconds (1b above). Second run after that fix: 13 minutes, 4.7 million inputs, 6 workers, nothing found.
- `third:mysql_runs_what_the_parser_read` (gate 5) checks the other side on MySQL 8.4: for every string of up to three of those bytes in two frames, a statement the server accepts must give the result MySQL gives for the statement printed back from the parsed tree: 19,448 statements, about 3,000 accepted. A handful are left out and counted: printed back, an alias written as a string that holds a NUL or a 0xA0 byte is a name MySQL does not take, so there is nothing to compare with. More than eight of those fail the case. The same case checks that result columns of pass-through statements keep MySQL's names.
- What this does not show: that MySQL's lexer and the TiDB scanner agree on token boundaries inside the text that is sent. The rebuilt text removes the places where they were known to differ (comments, white space bytes, non-ASCII and control bytes outside quotes); the quoting rules of strings and names are still read by both.

### Tests seen failing first

Each test of this section was run against the code from before its fix and failed there, with these exceptions:

- `TestThirdDeadlineBoundsDelivery` and `TestThirdMailStopsAtTheStatementDeadline` use the deadline argument the fix added and did not build before it. The missing bound was traced in the code instead.
- `TestThirdTrustedOwner` and `TestThirdTokenTextDropsWhatTheParserSkips` test functions that are new.
- `TestThirdParserRunsWithoutSQLMode` records a property the fix relies on and passed before.
- Of the black-box cases, `third:comment_start_after_a_dash_rejected` and `third:statements_judged_by_their_own_text_under_load` were run against the server from before the fixes and failed there. The other three `third:` cases were written after it and ran only against the fixed server; the unit tests behind them were seen failing.

### Changes a client or operator can see

- MySQL receives the statement without comments (optimizer hints stay), with odd white space as a space, and `1--1` as `1- -1`. Column names of expressions without an alias keep the client's text apart from that. A comment inside an expression no longer shows in such a column name.
- Rejected now (`HSH004`): a comment between the two words of `MEMBER OF`, `AS OF` or `TO TIMESTAMP`; `#`, control bytes and non-ASCII bytes inside an unquoted token; text the parser stops in front of, such as a trailing `@@`; `sql_mode` values outside the list of D188, among them `IGNORE_SPACE` and `REAL_AS_FLOAT`.
- A backend whose global `sql_mode` holds a flag outside that list serves no session.
- `SEND_MAIL`: rows not reached by the statement's time limit are `failed`; a non-ASCII recipient address is `failed`; a relay error at `QUIT` no longer is.
- The revocation list must be printable ASCII, a regular file that group and others cannot write, with a count without leading zeros. With a list in use, a token whose `jti` or `sub` is not printable ASCII is refused.
- The server does not start with `backend.tls.mode: required` or a negative `auth.max_failures` unless the matching `insecure.*` switch is set; with a user or role name that holds a control character; with a key file owned by a user other than its own or root; with an audit log path that is not a regular file.
- Connections that have not logged in are limited to half of `max_connections` in total (`limits.max_unauthenticated`).
- Link-local IPv6 clients share a failure counter per /64 and interface.

## Fourth review

A fourth review pass, read-only and again in a context without the history of the runs that wrote the code, read the state after the third review's fixes. It found no critical, high or medium issue. It listed four low and two informational items and asked for one more test. Each item was checked against the code first; all six were confirmed and fixed.

### Findings

- **1. A bare `@@` was sent to MySQL unread.** Severity: low. Status: confirmed, fixed.
  - For `@@` followed by something that is no name, the parser's scanner returns a token with the text `@@` and the kind of the byte after it. `SELECT 1@@-1` was parsed as `1 - -1` and passed on as written; the same for `1@@+1`, `@@!1` and `@@~1`.
  - Measured on MySQL 8.4: each of the four is answered with error 1064, directly and, before the fix, through the server. No statement was found that MySQL runs.
  - Fix: D196.
  - Tests: `TestFourthBareSystemVariableMarker`, `fourth:bare_system_variable_marker_rejected`.
- **2. The shape was that of the client's text, not of the text that runs.** Severity: low. Status: confirmed, fixed.
  - `SELECT a/*+/**/b FROM t` is sent as `SELECT a b FROM t`, and its shape still held the comment. One statement that runs could have any number of shapes: the registry grows in learn mode, a commented form of a learned statement is `HSH002` in enforce mode, and the audit entry does not name the shape of what ran.
  - Fix: D197, with one exception made on purpose: text after a final semicolon (`SELECT 1; -- c`, `SELECT 1;` and a line break) still puts the semicolon into the shape, as before, so a statement sent with a final semicolon has one of two shapes. Without the exception a registry learned from a client that ends its statements with `;` and a line break would refuse them in enforce mode. Registries learned before stay valid for statements without comments: `TestFourthOrdinaryStatementsKeepTheirShape` compares the old and the new computation on 97 statements, and the registry the gates learn was compared before and after the change (below). The subject token is still taken by the server or the statement refused, with a comment between any two tokens (`TestFourthTokenIsNeverSentOn`, 15 statement forms with 10 kinds of gap at every position).
  - Tests: `TestFourthShapeIsOfTheTextThatRuns`, `TestFourthOrdinaryStatementsKeepTheirShape`, `TestFourthTokenIsNeverSentOn`.
- **3. A dropped comment after a dot made text the parser had refused into text it accepts.** Severity: low. Status: confirmed, fixed.
  - `SELECT a./**/ FROM t` was rebuilt as `SELECT a. FROM t`, which the parser reads as the column `a`.`FROM` with the alias `t`: no table. MySQL reads a keyword after a dot and white space. The same text typed directly was accepted too.
  - Measured on MySQL 8.4: `SELECT a. FROM t` is error 1064, directly and, before the fix, through the server; `SELECT a.FROM t` is error 1109 (a name, as the parser reads it). The gate 5 case runs ten forms of a gap before or after the dot (white space, a comment, a line comment) with two reserved words and two plain names, each a column of the table, through the server and directly, 40 statements: the 14 the server refuses are syntax errors for MySQL, and the 26 it lets through return MySQL's own row. No statement was found that MySQL runs against a table the server did not see.
  - Fix: D198. `t . col`, `t. *` and a quoted name after the gap are still accepted.
  - Tests: `TestFourthReservedWordAfterDotAndGap`, `fourth:reserved_word_after_dot_and_gap_rejected`.
- **4. A failing `fstat` ended the process.** Severity: low. Status: confirmed, fixed.
  - `fsafe.Open` used the file information before it looked at the error. On a stale NFS handle or an I/O error that is a nil pointer; the revocation list is reopened through this function whenever it changes.
  - Fix: D199.
  - Test: `TestFourthFailingStatIsAnError`, through a variable the test replaces; that variable was added first, and the test then ended in the panic.

### Informational items

- **5. `SET sql_mode = DEFAULT` after the backend's global mode changed.** The mode was checked when the session opened; `DEFAULT` takes the global mode of the moment. Status: fixed (D200). Tests: `TestFourthSQLModeIsCheckedAgainAfterSet`, as text and prepared, seven ways to write the assignment; `TestFourthSetsSQLMode`. Not run against MySQL: it would need `SET GLOBAL sql_mode` on the server every other session of the gate uses.
- **6. `SELECT 1 ;;` was sent with both semicolons.** So was `;SELECT 1`. MySQL 8.4 runs `SELECT 1 ;;` (measured through the server before the fix). Status: fixed (D201). Drivers that end a statement with one semicolon are not affected; the compatibility suites pass unchanged. Tests: `TestFourthOneSemicolonAtTheEnd`, `fourth:one_semicolon_at_the_end`.

### The byte comparison (asked for by the review)

- The third review's comparison with MySQL uses strings of up to three bytes. `fourth:literals_arrive_byte_for_byte` (gate 5, D202) checks what the rebuild does to data. It writes 233 literals as text through the server into an unprotected table with `LONGBLOB`, `VARBINARY` and utf8mb4 `LONGTEXT` columns: every backslash escape in both quote styles (`\%` and `\_` keep their backslash), doubled quotes, empty strings, all 256 byte values as `_binary'…'`, `X'…'`, `x'…'` and `0x…`, bit literals, `_binary`, `_utf8mb4` and `_latin1` introducers, `N'…'`, adjacent strings with white space, comments or nothing between them, four-byte UTF-8, text that would be a comment or a hint outside quotes, question marks, a 1 MiB literal in two forms, and one statement of exactly `max_query_bytes` (4,194,304 bytes; one byte more is `HSH008`). Each row is then read as HEX on a direct MySQL connection and compared with the value written out in the test, read again through the server, and each literal is also selected without a table through the server and directly.
- Result: no difference in any row, on the server from before this review's fixes and after them.
- Three literals are refused by the server (`HSH004`) although MySQL takes them: `'/*! x */'` and `'/*M! x */'`, because the version comment check looks at the whole text, quoted or not, and `_utf8mb4'a' 'b'`, which the parser does not read. The case records them as refused. They fail closed.
- `fourth:quoted_names_keep_their_bytes`: 23 column aliases in backticks with spaces, quotes, comment text, a doubled backtick, `?`, `;` and non-ASCII characters come back named as MySQL names them. MySQL keeps names in utf8mb3 and turns a four-byte character into `?`, with and without the server.
- `fourth:placeholders_next_to_question_marks_in_text`: prepared statements with `?` inside strings, a quoted name, block, line and `#` comments next to three real parameters report three parameters and bind them in order; a prepared insert of all 256 byte values and a four-byte character is read back as HEX from MySQL, then through the server.

### The lexing test after these fixes

- `TestThirdExhaustive`, five bytes: 25,729,836 statements, 1,958,731 accepted (1,966,101 before: statements with a semicolon that is not the last token are refused now), none failed. The check also requires that the rebuilt text holds no bare `@@` and no semicolon before its end. The seeds got the statements of this review.
- `FuzzLexing` after the fixes: 6 minutes, 3.0 million inputs, nothing found.
- The shape registry the gates learn (`shapes.json` after gate 6) was compared between a full run of the code from before these fixes and a run after them. Before: 512 shapes for the role `app`, 23, 31, 31 and 2 for the others. After: every one of them again, except one of `app`, `select ? ; ;`, the shape of statements with several semicolons, which are refused now; and 22 more for `app`, in a run that also holds this review's cases.

### Tests seen failing first

Each test of this section was run against the code from before its fix and failed there, with these exceptions:

- `TestFourthOrdinaryStatementsKeepTheirShape` and `TestFourthTokenIsNeverSentOn` hold properties the change must keep. They passed before and pass after.
- `TestFourthSetsSQLMode` tests a function that is new.
- `TestFourthFailingStatIsAnError` needs the variable described above.
- Of the black-box cases, `fourth:bare_system_variable_marker_rejected`, `fourth:reserved_word_after_dot_and_gap_rejected` and `fourth:one_semicolon_at_the_end` were run against the server from before the fixes (a full gate 6 run of that code, which passed) and failed there. The three data cases passed there, as they should: they found nothing to fix.

### Changes a client or operator can see

- Rejected now (`HSH004`): a `@@` that names no variable; a reserved word after a dot and white space or a comment (`a. FROM`); a semicolon anywhere but at the end of the statement, and more than one. MySQL answers the first two with a syntax error; it runs `SELECT 1 ;;`.
- The shape of a statement no longer depends on comments in the client's text, with the one exception of text after a final semicolon (finding 2). A registry in enforce mode accepts a learned statement with a comment added; it no longer holds the commented form as a shape of its own. Shapes of statements without comments are unchanged, so a registry learned before needs no new learn run for them.
- After a `SET` that names `sql_mode` the server reads the backend's mode again (one more round trip). `SHOW WARNINGS` after such a `SET` is empty; the warning count in the reply to the `SET` is unchanged. If the backend's global mode has been changed to one outside the list and the session sets `sql_mode = DEFAULT`, the statement is answered with `HSH004` and the connection is closed.
- A revocation list or key file whose `fstat` fails is an error for that load, not the end of the process.

### Left open

- A statement sent with a final semicolon has one of two shapes, depending on whether text follows the semicolon (finding 2, D197).
- The review asked that a string holding `/*! */` arrives unchanged. It does not arrive at all: the version comment check refuses `/*!`, `/*M!` and `/*T!` anywhere in the text, inside quotes too (`HSH004`). That was so before this review and is not changed in this round; the test's generated data avoids `!` for the same reason.
- `SELECT @ a` (an `@` with an empty name) is accepted; MySQL 8.4 and the parser both read a user variable with an empty name, and MySQL returns NULL. No difference, no change.
- The reserved words of D198 are the parser's. A word reserved only in MySQL passes the server after a dot and a gap and gets MySQL's syntax error.
- What the third review's notes say about the limits of the lexing test still holds: the two lexers have to agree inside tokens, and the grammar is not compared. The byte comparison adds evidence for string literals; it is a fixed list, not a proof.
