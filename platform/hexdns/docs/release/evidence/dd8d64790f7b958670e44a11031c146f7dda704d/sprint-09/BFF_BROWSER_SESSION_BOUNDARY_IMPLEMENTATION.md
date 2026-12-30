# BFF browser session boundary implementation

## Accepted bounded outcome

The console browser no longer treats a bearer token or a Manager URL as a
client-side credential in API mode. The browser calls the same-origin BFF with
`credentials: "same-origin"`; the BFF owns the opaque `HttpOnly`, `Secure`,
`SameSite=Strict`, short-lived session cookie and keeps Keycloak/Manager access
and refresh tokens in encrypted server-side state. API mode rejects absolute or
protocol-relative Manager URLs, while explicit mock mode remains available only
for simulated fixtures.

The Manager API remains intentionally bearer-authenticated behind the BFF. The
browser boundary strips client-supplied bearer headers; the BFF injects the
server-held Manager token over its configured transport. This slice does not
add a second token endpoint, change OAuth providers, or claim certificate
issuance/rotation ownership for HexDNS.

## Implementation evidence

- Commit `de89bec` updates `hexdns-console/src/lib/api/client.ts` and
  `hexdns-console/src/lib/api/auth.tsx` to remove legacy browser bearer keys at
  provider startup/login/logout and to use same-origin credentialed requests.
- `hexdns-console/src/lib/api/config.ts` and `config.test.ts` reject remote
  Manager URLs in API mode; `client.test.ts` covers legacy credential cleanup.
- `hexdns-console/server/bff-session.mjs` remains the server-side session and
  Manager-token transport boundary, with encrypted storage implemented by
  `server/bff-session-store.mjs` and migration
  `services/manager-api/migrations/038_bff_encrypted_session_state.sql`.
- `scripts/dev/frontend-api-smoke.sh`, `scripts/dev/fullstack-smoke.sh`, and
  `scripts/dev/README.md` now keep `VITE_HEXDNS_API_BASE_URL=/` in browser
  builds; `HEXDNS_BFF_MANAGER_URL` stays server-side.

## Validation recorded

- `npm run test:bff` — pass, 101/101.
- `npm run test:ssr-security` — pass, 24 Bun tests plus 6 CSP/Node tests.
- Frontend API build and focused lint — pass (zero errors; one existing warning).
- Shell syntax and `git diff --check` — pass.
- `make secret-scan` — pass.

The implementation checkpoint did not claim the strict clean-target
`HDNS-T0398` gate; PostgreSQL-backed BFF integration also requires the
separately configured `HEXDNS_BFF_TEST_ADMIN_DATABASE_URL` and is not claimed
by that checkpoint.

The current-source confirmation at `999da0dbad97ff4118ed15831f6c6dc070b3d5db`
rebuilt the linux/arm64 Manager and frontend-quality fixtures and passed
`make frontend-quality-all`: fresh PostgreSQL BFF custody 16/16, browser/API/mock
contracts 144/144 with zero skipped/flaky/unexpected tests, build/lint/preparation,
scans and exact cleanup. Retained evidence is
`.hexdns-airgap-work/frontend-quality-evidence/t0395-999da0db-9680.json` with
SHA-256 `f174a673e4f09719997c8d398d8c5bd707605c3a0ba2e3c99dc5ae9cda1684ad`.
This remains same-daemon evidence and does not close `HDNS-T0398`.

## Certificate ownership boundary

Application/workload certificate issuance, renewal, revocation and CA rollover
remain owned by the approved site trust plane, SecureCommKit or HexShield. DNS
01 only publishes temporary `_acme-challenge` TXT intent; it does not rotate the
BFF or Manager certificate. HexDNS reads its configured certificate/key bundles
at startup, so an approved replacement requires the documented staged file,
controlled restart/canary, readiness/auth verification and rollback procedure.
