# Security policy

**HushSQL has not been independently audited.** It is hardened and tested, but no independent human party has reviewed it, and it has never run under real production load. Use it with real personal data only after your own security review.

## Supported versions

Only the latest release gets fixes. There are no backports.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository: open the **Security** tab and choose **Report a vulnerability** (https://github.com/AlexVanchov/hushsql/security/advisories/new).

- Do not open a public issue for a vulnerability, and do not send it by email.
- Include the version or commit (`hushsql version`), the relevant part of the policy without secrets, the statements or steps, and what you saw against what you expected.
- Test only against your own installation. The test stack in `deploy/` is made for this (`make up`).
- There is no bounty and no guaranteed response time.

## Scope

In scope:

- Plaintext, ciphertext or blind-index bytes of a sensitive column returned to a proxy client in a way the documents do not describe.
- A reveal without a valid token for that row's subject, or beyond the role's plaintext budget.
- A statement on a protected table that runs without its audit entry, or a changed audit log that `hushsql audit verify` accepts where the documents say it is detected.
- A statement that the proxy classifies differently from how MySQL executes it (parser differential), including a way past the `HSH007` deny list or past enforce mode.
- Login without the password, a way around the lockout or the TLS requirement, a way to make the server start with a setting it should refuse.
- Passwords, tokens, key material, statement text or protected values in logs, error messages or metrics.
- A crash of the server, or memory or connection use beyond the documented limits.
- Unsafe defaults in `deploy/production/`.

Out of scope:

- What "Leaks by design" and "Known gaps" in `REPORT.md` already describe. A report is still welcome if the effect is worse than described.
- Attacks that need the master key or host access to the proxy (see below).
- The test credentials and test keys of `deploy/`, and the `insecure.*` and `allow_privileged_account` switches doing what they say.
- Vulnerabilities in MySQL or in a dependency without an effect on HushSQL. Report those upstream.

## Threat model summary

HushSQL protects the columns marked sensitive in the policy. Everything else in the database is ordinary MySQL data that every proxy user can read and change. The details are in `SPEC.md` (design), `REPORT.md` (gaps and leaks) and `REVIEW-NOTES.md` (findings).

### An attacker who can read the database

For example through a dump, a backup, a replica or a direct MySQL account.

Can:

- read every non-sensitive column, the subject ids and the schema, including which columns are sensitive (`VARBINARY` columns, `__bidx` names);
- see which rows hold the same sensitive value and how often, because equal values share a blind index (per table and column);
- see the length of each sensitive value from its ciphertext, and whether it is NULL;
- with direct access to a live backend, read the blind indexes of running text-protocol lookups from session variables for the length of one statement.

Cannot:

- decrypt a sensitive value. The master key never reaches MySQL;
- compute the blind index of a guessed value. That needs the master key. (A proxy account can test guesses instead, see below.)

An attacker who can also write to the database can delete or damage rows, and can put an older ciphertext of the same cell back in place: a ciphertext is bound to table, column and subject, not to a version. A ciphertext moved to another row, column or table does not decrypt and shows as `****`. Triggers or cascading foreign keys created on MySQL directly are not seen by the proxy.

### An attacker with a proxy account

A valid user name and password, no subject token.

Can:

- read and change every unprotected table and every non-sensitive column in the schemas granted to the backend account, and run DDL there. Roles restrict plaintext and actions, not SQL;
- read masks of sensitive values: the email domain with `mask: email`, the last four characters with `mask: last4`;
- test whether a guessed value exists with `WHERE col = 'guess'` (equality oracle), and count matches;
- overwrite or delete sensitive values. Writes need no token. They are recorded in the audit log;
- with the `SEND_MAIL` action: send a policy template to any row it can select, up to 100 messages per statement, with its own JSON values. It never receives the address;
- observe timing and result sizes, and aggregate signs of other sessions (row-lock waits, global status counters, table statistics).

Cannot:

- get a sensitive value in plaintext, through any statement form the tests and the three reviews covered;
- reach `mysql`, `performance_schema`, `sys`, the process list, global variables or files on the MySQL host. The proxy rejects these (`HSH007`) and the backend account has no privilege for them;
- in enforce mode, run a statement whose shape was not learned.

All proxy sessions share one MySQL account. Their separation rests on the proxy's deny list and on that account's grants. The deny list depends on the TiDB parser reading a statement the way MySQL does; a difference between the two is the main risk class (`REPORT.md`, "Parser differential"). Statements that are passed through reach MySQL as text rebuilt from the parser's tokens, without comments, which removes the differences found so far; it does not prove there are no others.

### An attacker with a stolen subject token

- A token alone is useless: it has to be presented in a proxy session, which needs a login over TLS.
- With a proxy account whose role has plaintext budget, the token reveals that subject's row, in the table named by `tbl` (in every protected table if `require_tbl` is off and the token has no `tbl`), until it expires or is revoked. It reveals no other subject.
- A token is not bound to a proxy user, a role or a connection.
- Limits: `max_lifetime`, the revocation list (effective within about a second, also for open sessions), the role's budget.

An attacker with the issuer's signing key can mint a token for any subject. The key is not on the proxy host.

### An attacker on the network

- **Client to proxy.** TLS is required by default (TLS 1.2 or later). A client that stays in plaintext is refused before any credential is exchanged. The password travels inside TLS, so a client that does not verify the certificate can be tricked into sending its password, its tokens and its data to someone else.
- **Proxy to MySQL.** With `backend.tls.mode: verify` the connection is encrypted and the server is authenticated; `required` (encrypted, not authenticated) is refused without a test switch. It carries ciphertext for sensitive values, and plaintext for everything else.
- **Proxy to mail relay.** With `smtp.tls: starttls` or `implicit` the relay's certificate is verified (TLS 1.2 or later) before a sender, recipient or login is sent, and there is no fallback to plain SMTP. The relay itself, and every hop after it, sees recipient addresses and mail content. `tls: none` needs `insecure.allow_plaintext_smtp`; whoever can read or change that traffic then sees both.
- **Metrics listener.** Plain HTTP without authentication. It shows counters and role names, no values.
- **Availability.** Connection, size, time and login limits are on by default. Results are buffered in memory up to the limits. An attacker who shares a source address with an application (NAT) can lock that address out by failing logins.

### An attacker with host access to the proxy

HushSQL does not defend against this. The service user, or root on that host, can read the master key, the audit key, the policy with the backend password and the password verifiers, and the memory of the process, where values are in plaintext while they are handled. Together with the database or a backup that is everything. With the audit key and write access to the log and its head file the attacker can also rewrite the audit log; only anchors stored on another host show it.

## What is not protected at all

- Non-sensitive columns and unprotected tables.
- Sensitive values that existed in plaintext before a table was protected (old tables, binary logs, backups).
- Values inside the application, before they are written and after they are revealed.
