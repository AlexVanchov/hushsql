# Changelog

HushSQL is hardened and tested, but not independently audited. Use with real personal data only after your own security review.

## 0.2.0

Released 2026-12-18. Everything after `v0.1.0`: the hardening of the proxy, gates 5 and 6, the deployment kit and the fixes of the second, third and fourth review (`DECISIONS.md` D59–D202, `REVIEW-NOTES.md`).

### Security fixes

- **Comment start after a dash (`--- `).** The scanner that keeps non-ASCII bytes out of statement text lost track after `--- ` and took code for a string. With that the parser differential of the next entry worked again: a statement classified as `SELECT 1` returned ciphertext and blind indexes of a protected table without an audit entry, and statements passed the deny list as far as MySQL. No plaintext was exposed. The scanner is fixed, and statements that are passed through now reach MySQL as text rebuilt from the parser's tokens: comments and whatever else the parser skipped are not sent. (The scanner did not exist in 0.1.0; the differential it guards against does.)
- **Statement judged by another connection's statement.** Under load a connection could get the parse result of a statement another connection sent at the same moment: a denied statement was sent on, a plain one refused. Which one was up to timing. 0.1.0 has the same defect.
- **`sql_mode`.** The list of refused modes is now a list of allowed ones; `IGNORE_SPACE` and `REAL_AS_FLOAT` are refused, and a backend whose global `sql_mode` holds a flag outside the list serves no session.
- **Mail relay.** Replies of the relay are limited to 64 KiB per delivery, and a `SEND_MAIL` statement ends at the statement time limit. A relay error at `QUIT` no longer reports a delivered mail as `failed`. Recipient addresses must be ASCII.
- **Revocation list.** Entries with a byte order mark or a zero-width character matched no token; the list must be printable ASCII now. Its file must be a regular file that group and others cannot write, and `hushsql check` checks it.
- **Connections before login.** All addresses together may hold half of `max_connections` (`limits.max_unauthenticated`); link-local IPv6 clients are counted per /64 and interface.
- **Strict load.** `backend.tls.mode: required` and a negative `auth.max_failures` need `insecure.allow_unverified_backend` and `insecure.allow_no_lockout`. User and role names with control characters are refused. Key files must belong to the server's user or root. The audit log path must be a regular file.
- **Text the parser did not read (fourth review; no critical, high or medium finding).** A bare `@@` (`SELECT 1@@-1`), a reserved word after a dot and white space or a comment (`SELECT a. FROM t`) and a semicolon anywhere but at the end of the statement were passed on to MySQL although the parser read something else or nothing there. MySQL 8.4 answers the first two with a syntax error. All three are `HSH004` now.
- **`SET sql_mode = DEFAULT`.** The backend's mode is read again after every `SET` that names `sql_mode`; a session that ends up in a mode outside the list is closed. `SHOW WARNINGS` after such a `SET` is empty.
- **Failing `fstat`.** An I/O error on an opened key file or revocation list is an error, no longer a nil pointer that ends the process.
- **Parser differential on non-ASCII bytes after `--`.** The TiDB parser read `--` followed by a lone 0xA0 or 0x85 byte as a comment; MySQL with a utf8mb4 connection did not. A statement built on that was classified as `SELECT 1`, passed through, and returned ciphertext and blind indexes of a protected table without an audit entry. No plaintext was exposed, because MySQL holds none. Text outside quoted strings, quoted names and comments must now be ASCII (`HSH004`). 0.1.0 uses the same parser version and has no such check. It was not re-tested; treat it as affected.
- **Protected rows removed without an audit entry.** `DROP DATABASE` and `ALTER DATABASE` reached the backend, and a foreign key with `ON DELETE CASCADE` or `SET NULL` on a protected table let a statement on the parent table delete or rewrite protected rows with no entry. Both are rejected now (`HSH007`, `HSH001`).
- **Shared backend account.** 0.1.0 ran as MySQL `root` in `deploy/`; a client could switch on the general log and read other sessions' ciphertexts and blind indexes. The proxy now checks its account's grants at start and rejects administrative statements and system schemas for every role (`HSH007`).
- **Revocation list read while being written.** A list rewritten in place, or cut short, loaded as a shorter list. The file must now end with `#end <number of entries>`; a malformed file refuses every token. `sub: <id>` with a space used to revoke nothing and is now an error. (Revocation did not exist in 0.1.0.)
- **`hushsql rotate` reported completion too early.** A sensitive column without its blind-index column was skipped, so retiring the old key lost its values. The tool now counts such values and exits 1. (The tool did not exist in 0.1.0.)
- **Destructive `ALTER` options on protected tables.** An `ENGINE=` other than InnoDB, `CONVERT TO CHARACTER SET` and dropping the index of a blind-index column are rejected.
- **Statement time limit.** A client could lift it with `SET max_execution_time`, optimizer hints or `SLEEP`. `SET` now accepts a fixed list of session variables, and the hints and waiting functions are rejected.
- **Logins.** Connections that had not logged in could hold every slot; the lockout was checked only at accept, not for open connections or `COM_CHANGE_USER`. Both are fixed.
- **`SEND_MAIL` sent recipient addresses in clear.** The proxy spoke plain SMTP without login. It now uses TLS to the relay (`smtp.tls: starttls` or `implicit`) with the certificate verified, and sends nothing to a relay that does not offer STARTTLS or whose certificate does not verify.
- **Policy handling.** Decode errors no longer quote part of a value. The policy file's permissions are checked. `HUSHSQL_SHAPES_MODE` can no longer turn `enforce` into `learn`.

### Added

- TLS for clients (`tls`), required by default once configured, with certificate reload on `SIGHUP`; verified TLS to MySQL (`backend.tls`).
- argon2id password verifiers (`users.<name>.password_hash`, `hushsql passwd`), equal cost for unknown users, per-address lockout (`auth`).
- Start-up check of the backend account's grants; deny list `HSH007`.
- Resource limits, on by default (`limits`), with error `HSH008`.
- Subject-token options: `require_tbl`, `audience`, `issuer`, `max_lifetime`, `revoked_file`, `public_keys` with `kid`. Tokens are re-validated at every reveal.
- `budget_scope: role | user | session` and `plaintext_budget_role_max`.
- Audit: sequence numbers, keyed chain (`audit.key`), head file, `hushsql audit head` and `audit verify -key`, `-expect-seq`, `-expect-hash`, `-partial`; rotation by `mv` and `SIGHUP`; `audit.sync`; `audit.on_failure: reject`.
- Master-key ring (`keys.ring`, `keys.current`) and `hushsql rotate`.
- `smtp.tls`, `ca`, `server_name`, `username`, `password` and `timeout`: TLS, certificate verification and `AUTH PLAIN` for the mail relay.
- `hushsql rotate -lock <path>`. A writing run takes a lock file also without an audit log, and its statements run under `limits.statement_timeout`.
- `hushsql check`, `hushsql healthcheck`, `hushsql version`.
- `limits.max_unauthenticated`; `insecure.allow_unverified_backend` and `insecure.allow_no_lockout`.
- A lexing test: exhaustive over short strings, a fuzz target (`FuzzLexing`), and a comparison on MySQL in gate 5.
- Gate 5 writes string literals in every quoting and escape form through the server and compares what MySQL stores byte for byte.
- Structured logs (`log`), metrics with `/healthz` and `/readyz` (`metrics`), graceful shutdown (`shutdown`).
- `COM_RESET_CONNECTION`, `COM_CHANGE_USER`, `CLIENT_FOUND_ROWS`.
- Gates 5 and 6, `govulncheck` in CI, a release workflow, Dependabot.
- `deploy/production/`: compose file, policy template, backend account SQL, systemd unit.
- `docs/OPERATIONS.md`, `SECURITY.md`, this file.

### Changed

- The server image is `scratch` with the static binary, non-root, with a read-only root file system.
- With no protected tables the proxy is no longer a plain pass-through: the parser rules and the deny list still apply.
- `SIGHUP` no longer ends the process. It reloads the certificate and the revocation list and reopens the audit log.
- A recovered panic is logged with its type and stack only, not its value.
- `/readyz` reports `not ready: audit` after an audit append has failed, until one succeeds. It no longer opens the log file.
- After refusing an oversized packet the server reads off the rest of it (up to 64 MiB, for at most five seconds) before it closes, so the client receives error 1153 instead of a connection reset.
- Statements that are passed through reach MySQL without their comments (optimizer hints stay) and with other white space than space, tab and line breaks as a space; `1--1` is sent as `1- -1`.
- The shape of a statement is computed from the text that is sent to MySQL: comments in the client's text no longer change it, except that text after a final semicolon still puts the semicolon into the shape. Shapes of statements without comments are unchanged; a registry learned before stays valid for them.
- Test credentials in `deploy/` are `<user>-test-password`; `make gate-6` replaces `make gate-4` as the full run.

### Breaking changes for a 0.1.0 setup

- **TLS is required.** The server does not start without `tls.cert` and `tls.key`, and clients must connect with TLS. `insecure.allow_plaintext_clients` exists for tests.
- **Password hashes.** A plaintext `users.<name>.password` is refused. Replace it with `password_hash` from `hushsql passwd`. Such users log in over TLS with `caching_sha2_password`. `insecure.allow_plaintext_passwords` exists for tests and then demands at least 12 characters.
- **Backend account check.** The server does not start with `root` or any account that holds more than schema-level privileges. Create the account of `deploy/production/backend-account.sql`. The backend connection must use TLS (`backend.tls`), unless `insecure.allow_plaintext_backend` is set.
- **File permissions.** The policy file must not be writable by group or others, and not readable by them when it holds a password or verifier. Key, certificate and CA files, the token public key included, must have no permission bits for group or others.
- **Mail relay.** With `smtp.host` set the server does not start unless `smtp.tls` is `starttls` or `implicit`. `insecure.allow_plaintext_smtp` exists for tests. The `scratch` image has no system roots: set `smtp.ca`.
- **Placeholders.** A policy value that contains `CHANGE_ME` is refused.
- **`HSH007`.** Statements that passed before are rejected: system schemas, `SHOW PROCESSLIST`, `KILL`, `SET GLOBAL`, `INTO OUTFILE`, account and server administration, statement kinds outside the allowed list, storage engines other than InnoDB, and `DROP`/`ALTER DATABASE` while a table is protected. A session's database cannot be a system schema.
- **Session-variable allow-list.** `SET` of a system variable outside the list of D160 is rejected, for example `max_execution_time`, `sql_select_limit`, `unique_checks` and `optimizer_switch`. `SLEEP`, `BENCHMARK`, `GET_LOCK` and related functions are rejected.
- **`HSH008` and limits.** Limits are on without configuration: for example 1024 prepared statements per session, 4 MiB of statement text, 64 MiB per result, a one-hour idle timeout and a five-minute statement timeout. Check them against your workload.
- **Stricter parsing.** Unquoted non-ASCII identifiers must be quoted with backticks. A statement may end in one semicolon and hold no other. `COM_FIELD_LIST` on a protected table and cascading foreign keys on protected tables are rejected.
- **Revocation file format.** Only for setups that ran an unreleased build with `revoked_file`: the file needs its last line `#end <number of entries>` and must be replaced by rename. It must be printable ASCII and not writable by group or others.
- **`sql_mode`.** Only the flags listed in `docs/OPERATIONS.md` can be set, and the backend's global `sql_mode` must consist of them. MySQL 8.4's default does.
- **Unverified backend TLS, lockout off.** `backend.tls.mode: required` and a negative `auth.max_failures` are refused without their `insecure.*` switch.
- **Key file owner.** Key, certificate and CA files must be owned by the user the server runs as, or by root.
- **Environment.** `HUSHSQL_SHAPES_MODE=learn` over `mode: enforce` stops the start.

Not changed: the format of stored values, the blind index, the token format with `sub` and `exp`, and the `HSH001`–`HSH006` codes. Audit logs written by 0.1.0 still verify and are continued.

## 0.1.0

The original build against `SPEC.md` (milestones M0–M4 and the first review). Experimental.

- MySQL wire protocol proxy in front of MySQL 8: text and binary protocol, transactions, tested with Go, PHP PDO, Node `mysql2` and Laravel.
- Sensitive columns encrypted with XChaCha20-Poly1305 under per-row keys, with a blind index for exact-match lookups.
- Masked reads; reveal only with a signed subject token (EdDSA) for the row's subject and within the role's plaintext budget.
- Query shapes in learn and enforce mode; an unkeyed hash-chained audit log with `hushsql audit verify`.
- `SEND_MAIL` action with a role check.
- Error codes `HSH001`–`HSH006`.
- Known at release: the backend account in `deploy/` was `root`, and there was no TLS, key rotation, token revocation or resource limit.
