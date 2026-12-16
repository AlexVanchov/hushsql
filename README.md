# HushSQL

**Experimental. Unaudited. Not for production use.**

HushSQL is a MySQL-protocol proxy written in Go. It sits in front of a real
MySQL 8 and keeps the columns you mark sensitive protected:

1. Sensitive columns are stored encrypted (XChaCha20-Poly1305) with a blind
   index, so exact-match lookups still work.
2. Reads return a mask unless the session carries a signed subject token for
   that row's owner and the role still has plaintext budget.
3. Actions such as `SEND_MAIL` use a value without ever returning it.

## Quick start

Needs Docker with Compose and BuildKit, openssl and Go 1.26.

    make gate-4          # runs gates 0-4: builds, starts the stack, tests, prints GATE 4 PASS
    make up              # or just start the stack (keys are generated in deploy/secrets/)
    make down            # stop and remove containers and volumes

No ports are published. Connect from inside the compose network:

    docker compose -f deploy/docker-compose.yml run --rm --no-deps mysql \
      mysql -h hushsql -uapp -papp-pass hushtest

## Minimal policy

    tables:
      customers:
        subject: id
        sensitive: {email: {normalize: email, mask: email}}
    roles:
      app:    {plaintext_budget: 200/min}
      mailer: {actions: [SEND_MAIL], plaintext_budget: 0}
    users:
      mailer: {password: CHANGE_ME, role: mailer}

See `hushsql.example.yaml` for a complete file. Send mail with
`SELECT SEND_MAIL(email, 'welcome', '{"name":"Ada"}') FROM customers WHERE id = 1`
(templates come from the policy, the address is never returned).

## Error codes

All are MySQL error 1105 with message prefix `HSHnnn:`.

| Code | Meaning |
|---|---|
| HSH001 | unsupported use of a sensitive column |
| HSH002 | unknown query shape (enforce mode) |
| HSH003 | plaintext budget exceeded (masks returned, audit only) |
| HSH004 | unparseable or unclassifiable statement |
| HSH005 | invalid subject token |
| HSH006 | action not permitted for the role |

## What leaks by design

- Equal values share a blind index, so equality and frequency are visible to anyone who can read the backing database.
- Masks reveal part of the value (email domain, last four digits).
- Response timing and result sizes are not hidden.

## More

`SPEC.md` (design and gates), `DECISIONS.md` (choices and known gaps), `REPORT.md` (final results, written at the end of the run).
