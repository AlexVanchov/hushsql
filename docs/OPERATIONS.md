# HushSQL operator guide

**Hardened and tested, but not independently audited. Use with real personal data only after your own security review.** HushSQL has never run under real production load. Read `../REPORT.md` ("Known gaps", "Leaks by design") and `../SECURITY.md` before you plan a deployment.

This guide follows the kit in `../deploy/production/`: a compose file, a policy template, the SQL for the backend account and a systemd unit. The kit is validated statically by gate 6 (`docker compose config`, `hushsql check`); no gate starts it. The systemd unit is not run by any gate.

Contents: [Prerequisites](#prerequisites) · [Backend account](#backend-account) · [Keys](#keys) · [TLS](#tls) · [Users](#users-and-password-verifiers) · [Policy file reference](#policy-file-reference) · [Migrating an existing table](#migrating-an-existing-table) · [Subject tokens](#subject-tokens) · [Shapes](#shapes-learn-then-enforce) · [Audit log](#audit-log) · [Key rotation](#master-key-rotation) · [Monitoring](#monitoring) · [Upgrades](#upgrades-and-rollback) · [Backup](#backup-and-restore) · [Capacity](#capacity-and-limits) · [Incidents](#incident-response) · [Checklist](#go-live-checklist)

## Prerequisites

- A MySQL 8 server that offers TLS. The gates run against MySQL 8.4 only. Tables behind the proxy must be InnoDB; the proxy rejects other engines.
- A service of your own that issues subject tokens (JWT, EdDSA) and holds the Ed25519 signing key. HushSQL only verifies tokens. It has no tool that issues them.
- A host for the proxy, with Docker and Compose or with systemd. The binary is static and needs nothing else.
- A second host for the copy of the audit key and for the audit anchors.
- The binary: `go build ./cmd/hushsql` with Go 1.26, or `make image`, or the artefacts the release workflow builds for a `v*` tag (binaries with `SHA256SUMS`, and an image at `ghcr.io/alexvanchov/hushsql:<tag>`). Pin an image by digest.
- Clients that connect with TLS and verify the proxy's certificate and host name. Every MySQL driver the gates use can do this (Go `go-sql-driver/mysql`, PHP PDO, Node `mysql2`, Laravel).

The proxy accepts the client character sets `utf8mb4`, `utf8`, `utf8mb3`, `latin1`, `ascii` and `binary`, and accepts only `sql_mode` values that do not change how SQL text is read: the empty value, `DEFAULT`, and lists of `ALLOW_INVALID_DATES`, `ERROR_FOR_DIVISION_BY_ZERO`, `NO_AUTO_VALUE_ON_ZERO`, `NO_DIR_IN_CREATE`, `NO_ENGINE_SUBSTITUTION`, `NO_UNSIGNED_SUBTRACTION`, `NO_ZERO_DATE`, `NO_ZERO_IN_DATE`, `ONLY_FULL_GROUP_BY`, `PAD_CHAR_TO_FULL_LENGTH`, `STRICT_ALL_TABLES`, `STRICT_TRANS_TABLES`, `TIME_TRUNCATE_FRACTIONAL` and `TRADITIONAL`. Any other value is `HSH004`, among them `ANSI_QUOTES`, `NO_BACKSLASH_ESCAPES`, `PIPES_AS_CONCAT`, `ANSI`, `HIGH_NOT_PRECEDENCE`, `IGNORE_SPACE` and `REAL_AS_FLOAT`. The backend's own global `sql_mode` must be made of the same flags: the proxy reads it when a session opens and refuses the session otherwise (`HSH004: the backend's sql_mode is not supported`, and one error line in the log). MySQL 8.4's default passes.

Statement text. The proxy sends MySQL the statement as its parser read it: comments are left out (optimizer hints `/*+ ... */` stay), white space other than space, tab and line breaks becomes a space, and `1--1` is sent as `1- -1`. The rest of the text is unchanged, so column names of expressions without an alias are what MySQL gives for the same text. A statement with a NUL byte, a control character or a non-ASCII character outside a quoted string or name is `HSH004`. `SET` accepts a fixed list of session variables (`../DECISIONS.md` D160). Run your application's test suite through the proxy before you rely on it.

## Backend account

Every proxy client acts through one MySQL account. Create it with `../deploy/production/backend-account.sql` as a MySQL administrator:

    CREATE USER 'hushproxy'@'%' IDENTIFIED BY '<password>' REQUIRE SSL;
    GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES
      ON `<app_schema>`.* TO 'hushproxy'@'%';

Name the proxy's address instead of `'%'` where you can. Repeat the `GRANT` for each application schema. DML privileges are enough when schema changes do not go through the proxy; note that a protected table has to be created through the proxy (see [Migrating an existing table](#migrating-an-existing-table)). `hushsql rotate` uses this account and needs `SELECT` and `UPDATE` on the protected tables.

At start the server reads `SHOW GRANTS FOR CURRENT_USER` and refuses to start unless every line is `USAGE ON *.*` or a schema, table or column grant of these privileges on a non-system schema: `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `DROP`, `ALTER`, `INDEX`, `REFERENCES`, `CREATE TEMPORARY TABLES`, `LOCK TABLES`, `CREATE VIEW`, `SHOW VIEW`. It refuses:

- any other privilege on `*.*`, static or dynamic, and `ALL PRIVILEGES`;
- routine, trigger and event privileges;
- `WITH GRANT OPTION`, role grants and `PROXY` grants;
- a database pattern whose wildcards match `mysql`, `performance_schema`, `sys` or `information_schema`;
- any grant line it does not recognise.

The check runs once, at start. A privilege granted later is not noticed until the next start. If MySQL cannot be reached, the server retries for 60 seconds and then exits; a rejected login or a failed TLS handshake ends the start at once. `backend.allow_privileged_account: true` turns the grant check off and logs a warning; do not use it with real data.

## Keys

| Key | Create with | Used for | Where it lives |
|---|---|---|---|
| Master key | `hushsql keygen ./master.key` | Encrypts sensitive values and keys the blind index | Proxy host and your secret backup |
| Audit key | `hushsql keygen ./audit.key` | HMAC of the audit chain and its head file | Proxy host and a second host |
| Token verification key | `openssl pkey -in auth.key -pubout -out auth.pub` | Verifies subject tokens (Ed25519 public key, PEM) | Proxy host |
| Token signing key | `openssl genpkey -algorithm ed25519 -out auth.key` | Signs subject tokens | Your token issuer only, never the proxy host |
| TLS key and certificate | Your CA | Client connections | Proxy host |

`hushsql keygen <path>` writes 32 random bytes, hex-encoded, with mode 600, and fails if the file exists. The audit key must not be the master key: the server compares paths and bytes and refuses to start.

File modes. The server refuses to start when one of these files is not a regular file or has any permission bit for group or others (use mode 600 or 400): master key files, token public keys, the audit key, the TLS certificate and key, `tls.client_ca`, `backend.tls.ca`. Each must be owned by the user the server runs as, or by root: an owner can change the mode back. The policy file and `subject_tokens.revoked_file` must be regular files that group and others cannot write (640 or 644 is accepted, 660 is not); their owner is not checked. The mode is checked on the open file. Symbolic links are followed, because Kubernetes mounts secrets as links: the directory that holds a link must be as closed as the file. The audit log and its head file must be regular files. It must not be readable by them either when a password or password verifier is written into it instead of coming from `${ENV}`. In the compose kit every file in `./secrets` is owned by uid 65532 with mode 600.

What to back up:

| Item | Back up to | If it is lost |
|---|---|---|
| Master key, every key id in use | A secret store or offline medium, apart from the database backups | **Every sensitive value written under that key is unrecoverable. There is no recovery path.** |
| Audit key | A second host | Existing logs can no longer be verified. A new chain has to be started. |
| Audit anchors (`audit head` output) | A second host, appended over time | A log replaced together with its head file cannot be detected. |
| Audit log, its `.head` file, rotated files | Log archive | The record of who read what is gone. |
| Policy file, `.env`, revocation list, `shapes.json` | Configuration backup (the policy and `.env` hold secrets or verifiers) | They have to be rebuilt. Without `shapes.json` enforce mode rejects every statement until shapes are learned again. |
| MySQL data | Your normal database backup | It holds only ciphertext and blind indexes for sensitive columns; it is useless without the master key. |

Keep the master key apart from the database backups. Whoever has both can decrypt everything.

## TLS

Clients. Set `tls.cert` (certificate chain, PEM) and `tls.key`. With a certificate set, `tls.require` defaults to true: a client that stays in plaintext gets MySQL error 3159 as the only answer, before any credential is exchanged. The minimum version is TLS 1.2 (`min_version: "1.3"` raises it). `tls.client_ca` additionally demands a client certificate from that CA. Client certificates are not mapped to users, and there are no CRL or OCSP checks.

Clients must verify the certificate and the host name (`--ssl-mode=VERIFY_IDENTITY` for the `mysql` client). The login sends the password to the server inside TLS, so a client that does not verify the certificate can be made to send its password to someone else.

Certificate reload. `SIGHUP` re-reads the certificate and the key (`systemctl reload hushsql`, or `docker compose kill -s HUP hushsql`). If the new pair does not load, the error is logged (`SIGHUP: TLS certificate not reloaded, the previous one stays in use`) and the old pair stays. `min_version`, `require` and `client_ca` change only at a restart. In the compose kit the certificate is a single-file secret mount: a file replaced by rename is not seen through such a mount, so restart the container after a renewal.

Backend. `backend.tls.mode: verify` checks MySQL's certificate chain and host name against `backend.tls.ca`; `server_name` overrides the name to check, which defaults to the host in the DSN. `required` encrypts without verifying: it is refused unless `insecure.allow_unverified_backend` is set, and then logged as a warning at start. `disabled` is refused unless `insecure.allow_plaintext_backend` is set. A certificate that does not verify ends the start at once. Create the backend account with `REQUIRE SSL` so that MySQL itself refuses it without TLS.

## Users and password verifiers

Proxy users live in the policy. Each has exactly one role. The policy stores an argon2id verifier, never the password:

    hushsql passwd                                  # asks twice on a terminal, no echo
    printf '%s\n' "$PW" | hushsql passwd            # or reads one line from standard input
    docker compose run --rm -T hushsql passwd       # in the kit

The password is never an argument and must have at least 12 characters. The output is a PHC string (`$argon2id$v=19$m=19456,t=2,p=1$...`) for `users.<name>.password_hash`. In a compose `.env` file put it in single quotes, because it contains `$`.

- All verifiers in one policy must use the same argon2id parameters. The server accepts m from 8 MiB to 256 MiB, t from 1 to 10 and p from 1 to 8.
- Users with `password_hash` can log in over TLS only. The server offers `caching_sha2_password` and checks the password against the verifier.
- A plaintext `password:` is refused unless `insecure.allow_plaintext_passwords` is set. That switch is for tests.
- The policy is read at start. Changing a user or a password takes a restart.
- Failed logins are counted per source address (IPv4 address or IPv6 /64; a link-local IPv6 address per /64 and interface). After `auth.max_failures` failures within `auth.failure_window` the address gets error 1129 for `auth.lockout`, also with the right password. Clients behind one NAT address share the counter. Each failure is logged with user name and source, never the password.

## Policy file reference

The policy is one YAML file, read once at start. Unknown fields are errors. A string value may contain `${NAME}`: it is replaced from the environment, and the server does not start while `NAME` is unset or a value still contains `CHANGE_ME`. Durations are written like `15m` or `10s`, in whole seconds, and must be positive. Run `hushsql check -config <path>` after every change; it performs the policy, key-file and certificate checks without connecting to MySQL and without writing anything.

`hushsql.example.yaml` in the repository root shows every section. `deploy/production/hushsql.yaml` is the template of the kit.

### `listen`

| Option | Default | Meaning |
|---|---|---|
| `listen` | `":3306"` | Address the proxy accepts MySQL clients on. |

### `backend`

| Option | Default | Meaning |
|---|---|---|
| `dsn` | required | `user:password@tcp(host:port)/` of the backend account. |
| `allow_privileged_account` | `false` | Skip the start-up check of the account's grants. Logged as a warning. |

### `backend.tls`

| Option | Default | Meaning |
|---|---|---|
| `mode` | `verify` when `ca` is set, else `disabled` | `disabled`, `required` (encrypt, do not verify) or `verify` (chain and host name). |
| `ca` | none | CA file for `verify`. Required with `mode: verify`. |
| `server_name` | host in `dsn` | Name the MySQL certificate must be valid for. |

### `tls`

| Option | Default | Meaning |
|---|---|---|
| `cert` | none | Certificate chain (PEM). `cert` and `key` go together. |
| `key` | none | Private key (PEM). |
| `min_version` | `"1.2"` | `"1.2"` or `"1.3"`. |
| `require` | `true` once `cert` is set | Refuse clients that stay in plaintext (error 3159). |
| `client_ca` | none | Demand a client certificate signed by this CA. |

### `insecure`

Switches for tests. Each one in use is logged as a warning at start. Without them the server refuses the setting they allow.

| Option | Default | Meaning |
|---|---|---|
| `allow_plaintext_clients` | `false` | Start without `tls`, or with `tls.require: false`. |
| `allow_plaintext_backend` | `false` | Start with `backend.tls.mode: disabled`. |
| `allow_plaintext_passwords` | `false` | Accept `users.<name>.password` (at least 12 characters). |
| `allow_plaintext_smtp` | `false` | Start with `smtp.host` set and `smtp.tls: none` or absent. |
| `allow_unverified_backend` | `false` | Start with `backend.tls.mode: required`: encrypted, the certificate not checked. |
| `allow_no_lockout` | `false` | Start with `auth.max_failures` below zero: failed logins never lock an address out. |

### `keys`

| Option | Default | Meaning |
|---|---|---|
| `provider` | `file` | Only `file` is supported. |
| `path` | none | Master key file. It is key id 1. Required when tables are protected, unless `ring` is set. |
| `ring` | none | Map of key id to key file, for rotation. Excludes `path`. At most 16 keys; ids are decimal integers from 1 to 4294967295. |
| `current` | required with `ring` | Key id used for new writes. Must be in the ring. |

### `subject_tokens`

| Option | Default | Meaning |
|---|---|---|
| `alg` | `EdDSA` | Only `EdDSA` is supported. |
| `public_key` | none | Ed25519 public key (PEM `PUBLIC KEY`) of the issuer. Without a key no token is accepted and every read is masked. |
| `public_keys` | none | More issuer keys. A token is valid if one key verifies it; a `kid` header then selects the key. |
| `require_tbl` | `false` | A token without a `tbl` claim is invalid. Off: such a token reveals its subject in every protected table. |
| `audience` | not checked | `aud` (string or array) must contain this value. |
| `issuer` | not checked | `iss` must equal this value. |
| `max_lifetime` | no limit | `exp − iat` may not exceed it. `iat` becomes required. |
| `revoked_file` | none | Revocation list. `jti` becomes required. See [Revocation](#revocation). |

The options from `require_tbl` down need `public_key` or `public_keys`.

### `users`

`users: {<name>: {...}}`. A user has exactly one of `password_hash` and `password`.

| Option | Default | Meaning |
|---|---|---|
| `password_hash` | none | argon2id verifier from `hushsql passwd`. |
| `password` | none | Plaintext password, for tests. Needs `insecure.allow_plaintext_passwords`. |
| `role` | required | A role from `roles`. |

### `roles`

`roles: {<name>: {...}}`.

| Option | Default | Meaning |
|---|---|---|
| `plaintext_budget` | `0` | Cells the role may see in plaintext per minute, as `N` or `N/min`. `0` never reveals. |
| `budget_scope` | `role` | Who shares one counter: `role`, `user` (each login user) or `session` (each connection). |
| `plaintext_budget_role_max` | no cap | With scope `user` or `session`: what the whole role may reveal per minute. At least `plaintext_budget`. Refused with scope `role`. |
| `actions` | none | Actions the role may run. Only `SEND_MAIL` exists. |

Budgets count in fixed one-minute windows and are kept in memory: a restart, and each proxy instance, starts new counters. With scope `session` a new connection starts a new counter, so set `plaintext_budget_role_max` as the ceiling. Roles restrict plaintext and actions. They do not restrict SQL: every role can read and change every unprotected table the backend account can.

### `tables`

`tables: {<table>: {subject: <column>, sensitive: {<column>: {...}}}}`. A table name is matched without its schema, in any letter case, so a policy table name is protected in every schema.

| Option | Default | Meaning |
|---|---|---|
| `subject` | required | Column that identifies the person a row belongs to. A token's `sub` must equal its value. It cannot be sensitive itself. |
| `sensitive.<column>.normalize` | `none` | Form used for the blind index: `none`, `email` (trim, lower-case) or `digits` (ASCII digits only). |
| `sensitive.<column>.mask` | `full` | What a reader without the right sees: `full` (`****`), `email` (`***@domain`) or `last4` (`****` and the last four characters; values of four or fewer are hidden). |
| `sensitive.<column>.type` | `varchar(255)` | Declared type reported to clients; its length is what clients see as the column length. |

### `shapes`

| Option | Default | Meaning |
|---|---|---|
| `mode` | `learn` | `learn` records the shape of each statement per role; `enforce` rejects an unknown shape with `HSH002`. |
| `file` | none (memory only) | JSON file with the learned shapes. Read at start. |

### `audit`

| Option | Default | Meaning |
|---|---|---|
| `path` | none (no audit log) | JSONL file. The head file is `<path>.head`. |
| `key` | none (unkeyed chain) | Audit key file for a keyed chain. Not the master key. |
| `sync` | `none` | `none` (no fsync), `interval` (fsync once a second) or `always` (fsync log and head in every append). |
| `on_failure` | `report` | `report`: the statement runs, a failed entry is an error after the fact. `reject`: see [Audit log](#audit-log). |

`key`, `sync` and `on_failure` need `path`.

### `smtp`

| Option | Default | Meaning |
|---|---|---|
| `host` | none (`SEND_MAIL` returns `failed`) | `host:port` of the mail relay. |
| `tls` | `none` (refused by the server, see below) | `starttls`: upgrade with STARTTLS before anything else is sent. `implicit`: TLS from the first byte (usually port 465). `none`: plain SMTP. |
| `ca` | the system roots | CA file the relay's certificate must chain to. Mode 600. |
| `server_name` | the host in `host` | Name the relay's certificate must carry. |
| `username`, `password` | none (no login) | Login sent with `AUTH PLAIN` after TLS is up. Both or neither; refused with `tls: none`. |
| `timeout` | `10s` | For one delivery, from connect to the relay's answer to the message. A delivery also ends when the relay has sent 64 KiB of replies. |
| `from` | none | Sender address. |
| `templates.<name>.subject`, `.body` | none | Mail templates. `{{key}}` takes values from the caller's JSON argument, never from the column. |

Transport. With `starttls` or `implicit` the relay's certificate chain and name are verified, with TLS 1.2 or later. There is no fallback: a relay that does not offer STARTTLS, refuses it, shows a certificate that does not verify, or does not offer `AUTH PLAIN` when a login is configured, gets no sender, no recipient and no mail. `SEND_MAIL` then returns `failed`, and the server log names the step (`mail not sent`, for example `step=starttls-not-offered`), never an address.

The server refuses to start with `smtp.host` set and `tls: none` or no `tls` at all, unless `insecure.allow_plaintext_smtp` is set: plain SMTP shows recipient addresses and mail content to the network.

`password` counts as a secret in the file: take it from the environment (`password: "${HUSHSQL_SMTP_PASSWORD}"`) or keep the policy at mode 600. The server image is built on `scratch` and holds no system roots, so set `ca` there. `hushsql check` loads the CA file; it does not connect to the relay.

### `limits`

All limits are on by default. `0` or absent means the default. A negative count or size turns that limit off; durations cannot be turned off. Limits are global: there are no per-role or per-user overrides.

| Option | Default | Meaning |
|---|---|---|
| `max_connections` | `200` | Client connections in total. Over it: error 1040 before the handshake. |
| `max_user_connections` | `100` | Connections per user. Checked after login. |
| `max_unauthenticated_per_source` | `32` | Connections of one source address that have not logged in yet. |
| `max_unauthenticated` | half of `max_connections` | Connections of all addresses together that have not logged in yet. Over it: error 1040 before the handshake. The other half stays with sessions that are logged in. |
| `handshake_timeout` | `10s` | Accept to completed login. |
| `idle_timeout` | `1h` | Session without a command. |
| `client_write_timeout` | `1m` | Each write to a client that has stopped reading. |
| `max_packet_bytes` | `16777216` | Statement size by packet headers: error 1153 and the connection ends. At least 1024. Until the login a packet may have 64 KiB. |
| `max_query_bytes` | `4194304` | Statement text, checked after it is read: `HSH008`. |
| `max_prepared_statements` | `1024` | Open prepared statements in one session. |
| `max_parameters` | `4096` | Placeholders in a statement on a protected table. |
| `max_in_list` | `1000` | Values compared with sensitive columns in one statement. Under a key ring each value counts once per key. |
| `max_result_rows` | `100000` | Rows of a result from a protected table. |
| `max_result_bytes` | `67108864` | Bytes read from MySQL for one statement, any table. Over it the session ends. |
| `max_mail_json_bytes` | `65536` | The variables argument of `SEND_MAIL`. |
| `max_shapes` | `10000` | Learn mode stops recording new shapes here. Statements still run. |
| `statement_timeout` | `5m` | Sets `max_execution_time` on the backend session; the proxy ends the session 5 seconds later if the statement is still running. |
| `backend_connect_timeout` | `10s` | Dial, TLS and login to MySQL. |
| `backend_write_timeout` | `30s` | Each write to MySQL. |

### `auth`

| Option | Default | Meaning |
|---|---|---|
| `max_failures` | `10` | Failed logins from one source address before the lockout. A negative value turns the lockout off and needs `insecure.allow_no_lockout`. |
| `failure_window` | `1m` | Window in which they are counted. |
| `lockout` | `1m` | How long the address is refused (error 1129). |

### `log`

| Option | Default | Meaning |
|---|---|---|
| `format` | `text` | `text` or `json`, on standard error. |
| `level` | `info` | `debug`, `info`, `warn` or `error`. |

### `metrics`

| Option | Default | Meaning |
|---|---|---|
| `listen` | off | `host:port` for `/metrics`, `/healthz` and `/readyz`. Plain HTTP without authentication: bind it to loopback or a private network. |

### `shutdown`

| Option | Default | Meaning |
|---|---|---|
| `grace` | `10s` | On `SIGTERM` or `SIGINT`: time for running statements to finish before the remaining sessions are closed. |

### Environment

`HUSHSQL_SHAPES_MODE=enforce` turns a policy with `mode: learn` into enforce mode and logs a warning. It cannot turn `enforce` into `learn`: the server does not start.

## Migrating an existing table

**There is no backfill tool.** HushSQL cannot encrypt plaintext rows that already exist, and it cannot turn a column of an existing table into a sensitive one. This is a limitation of the current version.

What the proxy does:

- `CREATE TABLE` of a table named in the policy, sent through the proxy, is rewritten. A sensitive `VARCHAR(n)` or `CHAR(n)` column becomes `VARBINARY(4n+45)`, and a `<column>__bidx BINARY(16)` column with an index is added. A single-column `UNIQUE` or index on a sensitive column moves to its `__bidx` column. The table must contain the subject column.
- Rejected in `CREATE TABLE` of a protected table (`HSH001`): sensitive columns of another type or with a character set, defaults other than `NULL`, composite indexes that contain a sensitive column, `CREATE TABLE … LIKE` and `… AS SELECT`, partitioning, foreign keys with `CASCADE`, `SET NULL` or `SET DEFAULT`, engines other than InnoDB and most table options.
- `ALTER TABLE` on a protected table passes only when it touches no sensitive, `__bidx` or subject column. Adding a sensitive column to an existing table, changing one, and `RENAME TABLE` from or to a protected name are rejected.
- `INSERT … SELECT` into a protected table is rejected, so MySQL cannot copy the rows for you.

Do not add a table to the policy while it still holds plaintext in the column. This case is not tested. From the code, the proxy would treat the stored values as failed decryptions (masked as `****`), and statements that need the missing `__bidx` column would fail.

The workable path is a copy through the proxy. Gate 6 walks these steps on a table of three rows; test it on a copy of your data first.

1. Stop writes to the table, or plan for a second pass over rows changed during the copy.
2. As a MySQL administrator, directly on MySQL, rename the existing table: `RENAME TABLE customers TO customers_plain`.
3. Add `customers` to the policy with its subject and sensitive columns, and restart the proxy.
4. Through the proxy, run `CREATE TABLE customers (...)` with the column types the application expects. Create it under its final name: table name, column name and subject id are bound into every ciphertext, so a table or column renamed on MySQL afterwards no longer decrypts.
5. With a script of your own, read rows from `customers_plain` (through the proxy or directly: the table is not protected) and insert them through the proxy into `customers`, one `INSERT … VALUES` per row or batch, with an explicit column list and the original subject ids. The proxy encrypts each value. This is a client-side copy: plan time for large tables. The script sees plaintext; run it where that is acceptable.
6. Check row counts, and check lookups and reveals with a test token. On MySQL the sensitive columns are now `VARBINARY` and hold no readable value; a `UNIQUE` key on one sits on its `__bidx` column.
7. Point the application at the proxy.
8. Remove the plaintext: drop `customers_plain` on MySQL. Plaintext written before the migration also remains in binary logs, in old backups and possibly in freed InnoDB pages. Purge the binary logs, expire or destroy the old backups, and rebuild the tablespace if your requirements ask for it. HushSQL does none of this.

To add a sensitive column to a table that is already protected, the same applies: create a new table through the proxy and copy.

## Subject tokens

A subject token says that the person a row belongs to is present. Your issuer signs it. The application passes it to the proxy in the session:

    SET @subject_token = '<JWT>';        -- a literal or a ? parameter; the only assignment in its SET
    SET @subject_token = NULL;           -- clears it

The proxy intercepts the statement; the token never reaches MySQL. An invalid token gets `HSH005` and clears the session's token. The token is checked again at every reveal (`exp`, `nbf`, revocation). A reveal needs a valid token whose `sub` equals the row's subject value, and a unit of the role's plaintext budget.

Format: a compact JWT of at most 8 KiB, signed with Ed25519.

| Part | Required | Rule |
|---|---|---|
| header `alg` | always | Exactly `EdDSA`. |
| header `kid` | no | Honoured only when `public_keys` is set: it must be the RFC 7638 SHA-256 thumbprint of a configured key. The server logs the thumbprints at start (`subject token key id`). |
| header `crit` | never | A token with `crit` is invalid. |
| `sub` | always | A non-empty JSON string: the decimal or string form of the subject column's value. |
| `exp` | always | Expiry, seconds since the epoch. |
| `nbf` | no | Honoured when present. |
| `tbl` | with `require_tbl` | The policy table name (letter case ignored). The token reveals only in that table. |
| `aud` | with `audience` | A string or an array of strings that contains the configured value. |
| `iss` | with `issuer` | Equal to the configured value. |
| `iat` | with `max_lifetime` | `0 ≤ iat ≤ now + 60s`, `iat < exp`, `exp − iat ≤ max_lifetime`. |
| `jti` | with `revoked_file` | A non-empty string of printable ASCII characters without spaces that does not start with `#` or `sub:`. With `revoked_file`, `sub` must be printable ASCII too (spaces allowed inside): the list cannot name anything else. |

Example payload for the kit's settings (`require_tbl`, audience, issuer, `max_lifetime: 15m`, `revoked_file`):

    {
      "sub": "1",
      "tbl": "customers",
      "aud": "hushsql",
      "iss": "https://auth.example.test",
      "iat": 1767225600,
      "exp": 1767226200,
      "jti": "5f0c2a9e-7d1b-4c1e-9f2a-3b6d8e4a1c70"
    }

Rules for the issuer:

- Issue a token only for the person who is authenticated in that request, with a short lifetime. The kit caps it at 15 minutes.
- A token is not bound to a proxy user, a role or a connection. Any proxy user who holds a valid token and has plaintext budget can reveal that subject's row. Treat tokens as bearer secrets and never log them.
- Keep the signing key on the issuer only. To change it, add the new public key under `public_keys`, restart the proxy, switch the issuer, and remove the old key after the last old token has expired.

### Revocation

`revoked_file` names a text file:

    # one entry per line
    5f0c2a9e-7d1b-4c1e-9f2a-3b6d8e4a1c70
    sub:42
    #end 2

- A line is a `jti`, or `sub:<id>` to refuse every token of that subject. Lines that start with `#` are comments. Blank lines are allowed.
- The last line must be `#end <N>`, where N is the number of entry lines. Only blank lines may follow it. An empty list is the single line `#end 0`.
- If the file is missing, larger than 16 MiB, is not a regular file, can be written by group or others, has no end line, a wrong or zero-padded count (`#end 02`), a malformed line (`sub: 7`, `SUB:7`, padding around a jti) or any byte outside printable ASCII (a byte order mark, an accented letter, a zero-width space, also in a comment), the whole file is unreadable and **every token is refused** until a complete file is in place. The server does not start without the file. It logs `revoked_file unreadable, rejecting all subject tokens` once.
- Replace the file atomically. Write the complete new list to a file in the same directory, then rename it over the old one: `mv revoked.txt.new revoked.txt`. Never edit or append in place.
- Write the new file with mode 600 or 640 (`umask 077` or `install -m 600`). With a umask of 002 a new file is group-writable and the list is refused. `hushsql check` reports a list the server would refuse.
- In a container mount the directory, not the file. A single-file bind mount pins the old file, and a renamed list is never seen.
- The server looks at the file at most once a second, when a token is checked, and on `SIGHUP`. A change takes effect within about a second, also for sessions that are already open.
- An entry can be removed once its token has expired. A `sub:` entry refuses new tokens for that subject too, for as long as it is listed.
- The list is a local file on each proxy host. Distributing it is your job.

## Shapes: learn, then enforce

A shape is the fingerprint of a statement with its literals removed and IN lists collapsed. The registry holds the known shapes per role. In enforce mode a statement whose shape is not known for the session's role is rejected with `HSH002` before the other statement checks. That blocks injected SQL that changes the structure of a statement. Shapes apply to every statement, not only those on protected tables. With no protected table in the policy there are no shapes.

1. Start with `shapes: {mode: learn, file: /var/lib/hushsql/shapes.json}` in a staging environment.
2. Run the application's full test suite and every job through the proxy, with each proxy user the application uses. Each new shape is written to the file. Rejected statements are not learned.
3. Review the result: the file maps role names to fingerprints. Watch `hushsql_shapes_not_learned_total`; it counts shapes dropped because the registry reached `limits.max_shapes`.
4. Ship `shapes.json` with the release, set `mode: enforce` and restart. The registry is read at start only.
5. Repeat for every application release that changes its queries. A missing or empty file in enforce mode rejects every statement.

In learn mode nothing is blocked by shape, so learn mode in production gives no injection protection. Do not learn from traffic you do not trust: whatever is sent in learn mode becomes allowed.

## Audit log

With `audit.path` set, the proxy appends one JSON line for every statement that touches a protected table and for every rejection: `seq`, `ts`, `role`, `shape`, `table`, `columns`, `subject`, `outcome`, `kid` (keyed chains), `prev_hash`, `hash`. The log holds no values and no tokens. Outcomes are `ok`, `masked`, `revealed`, `HSH003`, `rejected:HSHnnn`, `queued`, `failed`, `attempt` and `error:<MySQL code>`.

Keyed chain. Without `audit.key` each line carries a SHA-256 over the previous hash and the line: an edited line is detected, a log rewritten as a whole is not. With `audit.key` the hash is an HMAC-SHA256 under a key derived from the audit key. Use a keyed chain. A log is keyed from its first entry or not at all, and opens only with the key that wrote it. To key an existing log or to change the key: stop the server, move the log and its `.head` file away, start (a new chain begins).

Head file. `<path>.head` holds the last sequence number and chain value, with an HMAC when keyed. It shows a log whose tail was cut. The server refuses to start on a log that is shorter than, or different from, its head. Leave the head file in place when you rotate the log. It moves only together with the log, when you start a new chain.

External anchors. Whoever can write both files on the proxy host can put back an older log with its older head. Only a value stored elsewhere shows that. On a schedule, run

    hushsql audit head -key audit.key /var/lib/hushsql/audit.jsonl      # prints: <seq> <hash>

and append the output to a file on another host. Check a log against an anchor with

    hushsql audit verify -key audit.key -expect-seq <seq> -expect-hash <hash> audit.jsonl

Verify. `hushsql audit verify -key <audit.key> <log>` prints `OK <n> entries`, the sequence range, the last hash and the chain type, and exits 1 on any mismatch (`hash mismatch (line was modified)`, `tail is missing`, `log was rewritten`, `wrong audit key`, …). Always pass `-key` for a keyed log: without it the command reports that the log is keyed and fails. Run it from a host that holds a copy of the audit key, on a copy of the log. A log in use may be one entry ahead of its head; that is accepted with a note.

Rotation. Move the file, then send `SIGHUP`:

    mv /var/lib/hushsql/audit.jsonl /var/lib/hushsql/audit.jsonl.1
    systemctl reload hushsql            # or: docker compose kill -s HUP hushsql

The server opens a new file and continues the chain: the next `seq`, linked to the last entry of the moved file. Leave the head file in place. Verify rotated files in order as one chain: `hushsql audit verify -key k audit.jsonl.1 audit.jsonl`. A file that starts after `seq` 1 fails on its own unless you pass `-partial`. `SIGHUP` onto a different, non-empty file is refused and the old file stays in use. Do not use a log rotator's copy-and-truncate mode. A restart also reopens the log.

`sync`. `always` calls fsync on the log and the head for every entry. `interval` does so once a second. `none` leaves it to the operating system: entries can be lost in a crash.

`on_failure: reject`. Every statement on a protected table first writes an entry with outcome `attempt`. If that fails, the statement is not executed and the client gets error 1105 `hushsql: audit log unavailable`, for as long as the log cannot be written. The outcome entry follows the statement. If only that entry fails, the statement has run, the `attempt` entry is the record, and the client gets the same error. So a full disk stops all work on protected tables; monitor disk space. With `report` (the default) the statement runs first and a failed entry is reported afterwards.

One writer. A log file has exactly one writer: one server process. Give each proxy instance its own log. `hushsql rotate` writes its entries to `<path>.rotate`, a chain of its own under the same key; the lock of a writing run (`<path>.rotate.lock`) keeps it to one writer.

What the chain does not give you: whoever holds the audit key and can write the log and the head can rewrite both. Keep the copy of the key and the anchors on another host. Shipping the log off the host is not built in.

## Master-key rotation

The stored format carries the key id of each value. A key ring lets old and new keys work side by side while `hushsql rotate` re-encrypts.

1. Create and back up the new key: `hushsql keygen ./master-2.key`.
2. With more than one proxy instance, first give every instance the ring with the old key still current, and restart each:

       keys: {provider: file, ring: {1: ./master.key, 2: ./master-2.key}, current: 1}

   An instance without the new key masks rows written under it and does not find them.
3. Set `current: 2` on every instance and restart. New writes use key 2. Rows under key 1 still decrypt and are still found: a lookup checks the blind index under every key of the ring. The ring is read at start only.
4. Look first: `hushsql rotate -config <policy> -status` prints the number of values per key id for every column. `-dry-run` decrypts and counts and writes nothing.
5. Run `hushsql rotate -config <policy>`. The proxy stays up. The tool connects straight to MySQL with the backend account, re-encrypts each value under the current key with a fresh nonce and rewrites its blind index, one transaction per value. It can be stopped and run again at any time. `-database` and `-table` narrow the run; `-batch` sets the rows read per round (default 500).
6. If it exits 1, read the `FAILED <table>.<column> subject="…" reason=…` lines, fix those rows through the proxy and run it again. Reasons are `undecryptable`, `unknown-key-id(n)`, `malformed`, `not-normalizable`, `duplicate-in-unique-index` and `concurrent-writes`.
7. When `rotate` exits 0 and `-status` prints `every value is under key id 2`, remove key 1 from the ring (`ring: {2: ./master-2.key}, current: 2`) and restart.
8. Keep the old key in your backup for as long as any database backup holds values under it.

Exit codes of `hushsql rotate`:

| Code | Meaning |
|---|---|
| 0 | Nothing failed and no value is left under another key. Also: `-status`, and a `-dry-run` in which nothing failed. |
| 1 | Rows failed and were left untouched; or values under another key sit in columns the tool does not rotate (a sensitive column without its `__bidx` column, or a table without the subject column); or the proxy wrote under another key meanwhile (run again); or the run stopped on an error; or its audit entry could not be written. |
| 2 | Wrong usage. |

Things to know:

- **Uniqueness window.** From the moment `current` changes until `rotate` exits 0, a `UNIQUE` index on a sensitive column does not see values still indexed under the old key. A duplicate can be inserted. `rotate` reports that row as `duplicate-in-unique-index`, leaves it readable under the old key and exits 1; remove or change one of the two rows through the proxy.
- **Do not remove a key early.** Rows still under a key that left the ring are fully masked for everyone and are not found by lookups.
- `limits.max_in_list` counts each compared value once per key of the ring.
- With `audit.path` set, a real run appends a start and a finish entry to `<audit.path>.rotate`. If the start entry cannot be written, nothing is rotated.
- The tool orders its scan by subject and ciphertext. It needs an index on the subject column to be fast on large tables. Gate 6 runs it on tables of tens of rows only.
- One writing run at a time. A run that is not `-status` or `-dry-run` takes a lock file before it connects and exits 1 if another run holds it: `<audit.path>.rotate.lock`, or without an audit log `<shapes.file>.rotate.lock`, or the path given with `-lock`. With neither setting in the policy, `-lock <path>` is required. The lock covers runs that use the same lock file, so start them from the same policy.
- The tool's statements run under `limits.statement_timeout` like a session's (default `5m`): MySQL ends a `SELECT` that takes longer, and a statement MySQL does not answer within the limit plus five seconds ends the run with exit 1. Run it again; it continues where values are still under another key.
- The tool prints counts, table and column names, subject ids and key ids. It prints no values.

Rotating the audit key and the token keys is described under [Audit log](#audit-log) and [Subject tokens](#subject-tokens).

## Monitoring

Set `metrics.listen` to a loopback or private address. The listener is plain HTTP without authentication.

| Endpoint | Answer |
|---|---|
| `/metrics` | Counters in Prometheus text format. |
| `/healthz` | `200 ok` while the process runs. |
| `/readyz` | `200 ready` when a backend login over the configured transport works and the last audit append did not fail; else `503 not ready: backend` or `503 not ready: audit`. Cached for 2 seconds. |

`/readyz` writes nothing to the audit log. It turns to `503 not ready: audit` after an append has failed (a full disk, a read-only file system) and back once an append succeeds, so a full disk shows with the first statement on a protected table that hits it, not before; keep monitoring disk space. `hushsql healthcheck` (used by the container health check) passes when the SQL listener answers.

Metrics (all counters):

| Metric | Labels | Counts |
|---|---|---|
| `hushsql_connections_total` | | Client connections accepted. |
| `hushsql_connections_rejected_total` | `reason`: `limit`, `user_limit`, `lockout`, `backend_full` | Connections refused before or at login. |
| `hushsql_sessions_total` | `role` | Authenticated sessions. |
| `hushsql_auth_failures_total` | | Failed logins. |
| `hushsql_auth_lockouts_total` | | Source addresses locked out. |
| `hushsql_statements_total` | `outcome`: `ok`, `error`, or an `HSH` code | Statements. |
| `hushsql_reveals_total` | | Sensitive cells returned in plaintext. |
| `hushsql_masks_total` | | Sensitive cells returned masked. |
| `hushsql_budget_overruns_total` | | Statements that ran out of plaintext budget. |
| `hushsql_audit_failures_total` | | Audit entries that could not be written. |
| `hushsql_backend_errors_total` | | Backend connections lost or unavailable. |
| `hushsql_limits_hit_total` | `limit`, for example `connections`, `unauthenticated`, `statement_timeout`, `result_bytes`, `query_bytes`, `prepared_statements` | Resource limits reached. |
| `hushsql_panics_total` | | Recovered session panics. |
| `hushsql_shapes_not_learned_total` | | Shapes not recorded because the registry is full. |

Logs go to standard error, as text or as JSON (`log.format: json`: one object per line with `time`, `level`, `msg` and fixed attributes). Log lines carry fixed messages, configured names, user names, source addresses, counts and the server's own error texts. They never carry statement text, parameter values, passwords, tokens or key material.

What to alert on:

| Signal | Why |
|---|---|
| `hushsql_audit_failures_total` rises, or log `audit entry not written` | The audit log cannot be written. With `on_failure: reject`, statements on protected tables are being refused. |
| Disk space of the audit volume | The cause of most audit failures. |
| `hushsql_auth_failures_total` and `hushsql_auth_lockouts_total` rise; logs `login failed`, `source locked out after failed logins` | Password guessing, or a misconfigured client locking out its own address. |
| `hushsql_limits_hit_total` rises, by `limit` | A client at a limit, or an attempt to exhaust the proxy. |
| `hushsql_connections_rejected_total{reason="backend_full"}`, `hushsql_backend_errors_total`, `/readyz` not 200 | MySQL is unreachable or out of connections. |
| `hushsql_statements_total{outcome="HSH002"}` in enforce mode | An unknown statement shape: a release without its shapes, or injected SQL. |
| `hushsql_statements_total{outcome="HSH007"}`, `{outcome="HSH004"}` | Administrative statements or statements the parser refuses: probing, or an incompatible client. |
| `hushsql_budget_overruns_total`, and the ratio of reveals to masks | A role reading more plaintext than planned. |
| `hushsql_panics_total` above zero | A bug. The session ended, the server went on. Please report it. |
| Log `revoked_file unreadable, rejecting all subject tokens` | No token is accepted until the list is fixed. |
| Log `statement over its deadline could not be killed on the backend` | A timed-out statement may still have committed on MySQL. |
| Start-up warnings that begin with `insecure.` or name `allow_privileged_account` | A test switch is on. |

## Upgrades and rollback

- Read `../CHANGELOG.md` first. 0.2.0 has breaking changes for a 0.1.0 setup.
- Run `hushsql check -config <path>` with the new binary before you restart. The systemd unit does this in `ExecStartPre`.
- Restart with `SIGTERM`: running statements get `shutdown.grace` to finish, then the remaining sessions are closed. A statement cut off at the end of the grace period is not killed on MySQL; the client must treat its outcome as unknown. Set the service manager's stop timeout above `shutdown.grace` (the kit uses 30 s against 20 s).
- Client sessions do not survive a restart. Clients have to reconnect, set their token again and prepare their statements again.
- The format of stored values has not changed since 0.1.0. Values written by 0.1.0 are key id 1.
- An audit log written before sequence numbers existed still verifies and is continued. An unkeyed log cannot be continued as a keyed one: move it away first (see [Audit log](#audit-log)).
- Rollback: keep the previous binary or image digest and the previous policy file. An older binary rejects policy options it does not know, and 0.1.0 knows only key id 1: values written under another key id are masked. Do not expect an older binary to continue an audit log written by a newer one; move the log and its head away first. Roll back before you rotate keys, or not at all.
- No gate tests an upgrade from one version to the next. Test yours in staging with a copy of the data.

## Backup and restore

- **Database.** Back up MySQL as usual. Sensitive columns are ciphertext in the dump. A restore needs the master key with the key id the values were written under.
- **Bound names.** Each ciphertext is bound to its table name, column name and subject id. Restore tables under their original names and with their original subject values. A restored row whose subject id changed does not decrypt.
- **Keys.** Back up every master key that any backup still depends on, apart from the database backups. Test a restore of the key, not only of the data.
- **Audit.** Back up the log, the rotated files and the `.head` file together, and keep the audit key copy and the anchors on another host. After restoring an older log, the server refuses to start if the log is shorter than its head: restore the matching head, and expect the anchors to show the gap.
- **Proxy state.** `shapes.json`, the policy, `.env` and the revocation list. Plaintext budgets and the failed-login counters are in memory only.
- **Restore test.** Restore database, key and policy into a staging proxy, and read one row with a token for its subject.

## Capacity and limits

HushSQL has not been load-tested and there are no performance figures. What follows comes from the design and the defaults.

- **Memory.** Results are buffered whole, up to `max_result_bytes` (64 MiB) per statement in progress. The worst case is `max_connections` × `max_result_bytes`: 200 × 64 MiB with the defaults. The kit limits the container to 2 GiB. Lower `max_connections` or `max_result_bytes`, or raise the memory, so that the product fits.
- **Statement size.** One protocol packet of up to 16 MiB is read into memory before a larger statement is refused.
- **Backend connections.** Each client session holds one MySQL connection for its whole life. MySQL's `max_connections` must cover the proxy's `max_connections`, plus a few for the readiness check, statement kills and `hushsql rotate`.
- **Logins.** At most four argon2 computations run at once, about 19 MiB each with the default parameters. A login that waits five seconds for a slot gets error 1040. After the first accepted login of a user, later logins with the same password skip argon2.
- **Writes.** An `INSERT` without a subject value and an `UPDATE` that sets a sensitive column run row by row inside a transaction. Bulk writes to protected tables are slower than on MySQL directly.
- **Lookups.** `WHERE col = ?` on a sensitive column uses the `__bidx` index. Under a key ring each value is looked up once per key.
- **`SEND_MAIL`.** At most 100 messages per statement, and the whole statement ends at `limits.statement_timeout`: rows not reached by then are `failed`. A recipient address must be ASCII. A message counts as sent when the relay has accepted it; an error at `QUIT` after that does not change the result.
- **Instances.** Several proxy instances can share one MySQL. Budgets, lockout counters and audit logs are per instance; the shape registry and the revocation list are files you distribute.

## Incident response

**Suspected master key compromise.** The key alone decrypts nothing without the ciphertext, and the ciphertext nothing without the key. Assume both are gone if the proxy host was compromised.

1. Rotate: new key, ring, `current`, `hushsql rotate` to exit 0, remove the old key (see [Master-key rotation](#master-key-rotation)).
2. Rotation protects new ciphertext. Copies of the database or of backups that the attacker already holds stay readable with the old key. Treat the data as disclosed and follow your breach process.
3. Destroy backups that hold values under the old key, or accept that the old key still opens them.
4. Rotate the audit key and the backend password too if they were on the same host.

**Suspected token signing key compromise.** The attacker can mint a token for any subject, but still needs a proxy login with plaintext budget to use it.

1. Generate a new issuer key. Replace `public_key` (and `public_keys`) in the policy with the new public key only, and restart the proxy. Tokens signed with the old key are refused from then on.
2. Switch the issuer to the new key.
3. Change the proxy users' passwords if the attacker may have them.
4. Search the audit logs for `revealed` outcomes in the suspect period: each line names role, table, columns and subject.

A single leaked token: add its `jti`, or `sub:<id>`, to the revocation list.

**Audit mismatch** (`audit verify` fails, or an anchor does not match).

1. Do not restart the server and do not edit or move the files. Copy the log, its rotated files and the `.head` file to another host first.
2. Run `hushsql audit verify -key <key> <files in order>` on the copies and note the message: it names the line or says what is missing.
3. Check each stored anchor with `-expect-seq` and `-expect-hash` to find the last point at which the log was still intact.
4. A mismatch means the files were changed outside the server, or storage lost data. Treat the proxy host as compromised until you know which.
5. To go on, move the log and head away and let the server start a new chain. Keep the old files.

**Backend password or proxy user password leaked.** Change the password in MySQL and in the policy or `.env`, or replace the verifier, and restart. A leaked backend password gives direct access to ciphertext, blind indexes and all unprotected data.

Report a vulnerability in HushSQL itself as described in `../SECURITY.md`.

## Go-live checklist

- [ ] Backend account created from `backend-account.sql`, with `REQUIRE SSL`, grants on the application schemas only; `SHOW GRANTS` checked.
- [ ] `backend.allow_privileged_account` and every `insecure.*` switch absent.
- [ ] Master key generated, mode 600, backed up apart from the database backups; restore of the key tested.
- [ ] Audit key generated, different from the master key, copy stored on another host.
- [ ] Token issuer in place; the signing key is not on the proxy host; `require_tbl`, `audience`, `issuer`, `max_lifetime` and `revoked_file` set.
- [ ] Revocation list present, ends with `#end <N>`, replaced by rename; its directory is mounted, not the file.
- [ ] TLS certificate valid for the name clients use; clients verify certificate and host name; renewal procedure tested.
- [ ] Backend TLS in `verify` mode.
- [ ] All users have `password_hash`; no password in the policy file; policy and `.env` modes checked.
- [ ] `hushsql check -config <path>` prints `OK`.
- [ ] Protected tables created through the proxy; no plaintext copy left in old tables, binary logs or backups.
- [ ] Application test suite passes through the proxy; unsupported statements on protected tables found and changed.
- [ ] Shapes learned in staging, `shapes.json` shipped, `mode: enforce`.
- [ ] Audit: keyed, `sync: always`, `on_failure: reject`; rotation by `mv` and `SIGHUP` tested; `audit head` anchors stored on another host on a schedule; `audit verify` run from that host.
- [ ] Plaintext budgets set per role; `plaintext_budget_role_max` set where the scope is `user` or `session`.
- [ ] SQL port reachable only from the application hosts; metrics port on loopback or a private network.
- [ ] Memory sized for `max_connections` × `max_result_bytes`; MySQL `max_connections` above the proxy's.
- [ ] Metrics scraped; alerts for audit failures, failed logins and lockouts, limits hit and backend errors.
- [ ] Backup and restore tested end to end: database, master key, policy, one row revealed with a token.
- [ ] Key rotation rehearsed in staging.
- [ ] Incident steps for key compromise, signing key compromise and audit mismatch read by the people on call.
- [ ] "Known gaps" and "Leaks by design" in `REPORT.md` read and accepted for your data.
- [ ] Independent security review done. This one is yours: HushSQL has had none.
