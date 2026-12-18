# Progress

Gate attempts are counted per milestone; 3 failed attempts after fixes ends the run (SPEC §3).

- [x] M0 Scaffold — `make gate-0` (attempts: 1, passed)
- [x] M1 Pass-through — `make gate-1` (attempts: 1, passed)
- [x] M2 Sensitive columns — `make gate-2` (attempts: 1, passed)
- [x] M3 Presence, budgets, shapes, audit — `make gate-3` (attempts: 1, passed)
- [x] M4 Actions — `make gate-4` (attempts: 1, passed)
- [x] M5 Interfaces only (no gate): `crypt.RemoteProvider` stub, `policy.Approver` hook
- [x] Final review (SPEC §10) and `REPORT.md` (final `make gate-4`: passed)

## Hardening after v0.1.0

In the order of the commits. Gates 5 and 6 were added here; `make gate-6` now runs gates 0 to 6.

- [x] H1 Hardened proxy, `make gate-5`: least-privilege backend account and start-up grant check, deny list for administrative statements and system schemas (`HSH007`), TLS for clients and to the backend, argon2id password verifiers and login lockout, resource limits (`HSH008`), token options (`tbl`, audience, issuer, lifetime, revocation, second key), keyed audit chain with head file and anchors, key ring and `hushsql rotate`, logs, metrics, certificate reload, graceful shutdown, hardened container
- [x] H2 Hardened options on in `deploy/`, `make gate-6`: key rotation end to end against MySQL, deployment kit in `deploy/production/`, release workflow, `govulncheck`, Dependabot
- [x] H3 CI on the latest Go 1.26 patch release
- [x] H4 Second review (`REVIEW-NOTES.md`, "Second review (hardening)"): findings fixed, D157–D174
- [x] H5 Documentation pass: `docs/OPERATIONS.md`, `SECURITY.md`, `CHANGELOG.md`, `REPORT.md` rewritten as a state report
- [x] H6 Final package: `SEND_MAIL` over TLS with login, `rotate` lock and statement deadlines, `/readyz` audit check, oversized-packet close, migration step in gate 6, D175–D182
- [ ] Independent security audit (not done)
