# BFF account-scoped local-login rate limiting implementation

## Status and scope

This is accepted same-daemon implementation and regression evidence for a bounded part of `HDNS-B0008`. It does not complete the parent defect, replace the Manager's failed-password lockout, qualify a live Keycloak provider, prove trusted-proxy identity or adaptive throttling, or constitute independent QA, UAT, release, production, or GA acceptance. Product status remains **NO-GO / UNVERIFIED**.

Exact implementation source: `0826f4454f918e44433eb8be354acb452e63e113` (`feat(console): throttle local login by account`).

The change adds an account-derived local-login budget that is independent of the existing direct-peer budget. Browser token custody is unchanged: the browser still receives only the short-lived opaque Secure/HttpOnly/SameSite cookie, and Manager/Keycloak credentials remain on the BFF/server side.

## Implemented contract

- A local login must pass both the direct-socket-peer budget and an account-derived budget before the BFF forwards credentials to Manager. Exhausting either budget returns the existing generic no-store `429 BFF_RATE_LIMITED` response with `Retry-After`; a store failure returns the existing generic no-store `503` before credential forwarding.
- The BFF reads the bounded login body once, derives the account identity, reconstructs the request with the same bytes and headers, and then delegates to the existing login path. The limiter does not parse or store the password.
- ASCII usernames are trimmed and lowercased and become `valid:<canonical-name>`. Missing, malformed, oversized, control-bearing, or otherwise invalid account input shares the single `invalid` bucket. Any non-ASCII username shares the conservative `non_ascii` bucket so JavaScript and Go do not silently disagree on Unicode canonicalization.
- The account value is converted to a domain-separated HMAC-SHA-256 alias with the same active/retained private rate-limit keyring. Raw usernames are not stored in PostgreSQL, logs, responses, or evidence.
- Account and direct-peer counters are independent. Requests for the same canonical account from different peers share one account budget, while different accounts from the same peer still share the existing peer budget.
- Production defaults are ten peer attempts per 60 seconds and ten account attempts per five minutes. The API budget remains 600 requests per 60 seconds per opaque session. Every limiter remains bounded to 20,000 keys by default.
- The account limiter counts every local-login request before authentication, including successful attempts. It is an endpoint-abuse budget, not a failed-password-only lockout; the Manager's separate authentication lockout remains authoritative for failed credentials.
- OIDC initiation and bootstrap remain on the direct-peer login budget only because no trusted account identifier exists before the provider callback. Forwarded client-address headers remain untrusted.

## Schema and rollout

Migration `040_bff_account_rate_limits.sql` expands the `bff_rate_limit_state.scope` constraint from `login`/`api` to `login`/`login_account`/`api` in one transaction. Existing rows and indexes are unchanged, and `PUBLIC` receives no privilege. The fixed BFF runtime capability role already has the required CRUD on the table.

Apply migration 040 before deploying the new console image. A new BFF against migration 039 fails closed when it tries to store the new scope; rollback to the prior image leaves the extra allowed scope harmless and does not require destructive schema contraction. No Manager intent, DNS provider, Agent desired state, certificate, PowerDNS record, or serving generation changes.

## Test-first and senior-review evidence

Expected-red tests first proved three missing behaviors: the same account could exceed its budget by changing peers, account-store failure still allowed Manager credential forwarding, and invalid account-limit configuration did not fail startup. A separate senior-review test then proved that JavaScript/Go Unicode normalization could diverge; the conservative shared `non_ascii` bucket was selected until a versioned cross-language canonicalizer is designed.

The fresh PostgreSQL capacity case initially exposed a test-fixture assumption: expiring only the peer scope no longer freed the independent account scope. The corrected test expires and asserts both scopes independently; production capacity behavior was not weakened. Quality-image wiring review also found that the production Compose file read by the static configuration test was absent from the quality build context. The context allowlist, fingerprint and validator coverage now include that exact file.

Negative coverage includes cross-peer account sharing, independent peer/account limits, ASCII case/whitespace equivalence, malformed/invalid/non-ASCII grouping, body preservation, bounded input, generic responses, HMAC non-disclosure, key rotation, store failure before credential forwarding, expiry, capacity and invalid configuration.

## Accepted verification

- Focused BFF/OIDC tests: 44/44 pass.
- Fresh PostgreSQL BFF integration: 11/11 pass, including all 40 migrations, account/peer scope independence, capacity/expiry, HMAC rotation, encrypted custody, one-time transactions, refresh serialization, tamper denial, least privilege and cleanup.
- `make test-unit`: complete Manager and Agent Go suites pass.
- `make test-security`: log redaction, security hardening, audit integrity, compliance, identity and high-confidence secret scanning pass.
- `make test-regression`: complete Manager/Agent tests, 18 API fixtures, live PowerDNS/Unbound/dnsdist DNS paths, governed workflow publication, signed Agent delivery, service health/Manager restart, two-site HA and scheduler QA pass after the required `make lab-up` topology setup. The first invocation stopped before DNS assertions because Unbound was not running; it is rejected as an environment-prerequisite result.
- Scheduler regression `t0370-0826f445-1784259034-33313`: 61/61 scenarios pass across all 40 migrations; retained evidence SHA-256 `900179448bc16d79b3d32d5775f984c4100697e1e59a16d83f591a322b13d6bc`; exact project cleanup reports zero containers, volumes and networks.
- `make frontend-quality-image`: exact quality image `sha256:d37b14a33fabf3182da9204c259d3974919f07b7b1651b6237c431db0855b6ac` approved.
- `make frontend-quality-all`: run `t0395-0826f445-28484` passed all 40 migrations, PostgreSQL BFF 11/11, focused BFF/OIDC 44/44, client/SSR builds, error-page 2/2, CSP/SSR 5/5, lint across 188 files with zero errors and 16 warnings, scans, and 142/142 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes.
- Retained frontend evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-0826f445-28484.json`.
- Retained frontend evidence SHA-256: `9b123e378717ddb677212288b36095cbd5c31dbfa36856e11239d77c8dbac3c6`.
- Source fingerprint: `54b26986ffbf1c71f344bd0f6963b393ecbb46227d0057b4d228b35a2c6c957c`.
- Context SHA-256: `c515c420c012cc6d8baa9b7558b4abb7b6ede80e85c2d2f305743abdad4c7f3b`.
- Manager image: `sha256:bebd327f67ea45e077415621e48cdd3506e188250d2748158ed73f387c777146`.
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- Built-in cleanup found zero exact frontend project containers, networks, volumes, or runner containers, and source remained unchanged.

## Remaining gaps and tradeoffs

- Fixed windows permit boundary bursts and return a precise remaining-window `Retry-After`; a sliding window, token bucket, progressive delay or adaptive policy remains future work.
- The shared `non_ascii` and `invalid` buckets are fail-closed but permit cross-account denial. A versioned, cross-language Unicode canonicalizer is required before separating non-ASCII identities safely.
- Distributed unknown usernames can consume the bounded account-key capacity. Capacity fails closed, which limits memory/database growth but can deny new account keys under attack.
- Direct socket peer is the only trusted network identity. Reverse-proxied users still share one peer budget until an authenticated trusted-proxy contract is accepted.
- The HMAC bridge is source/concurrency tested, but a live multi-replica rolling rotation, common-bridge-set attestation, database failover and load/soak remain unqualified.
- Live Keycloak lifecycle, refresh-token reuse detection, accepted subject-linking/recovery, MFA/step-up, independent security review, QA/UAT, and production acceptance remain open.

## Evidence paths

- `hexdns-console/server/bff-session.mjs`
- `hexdns-console/server/bff-session-store.mjs`
- `hexdns-console/server/bff-session.test.mjs`
- `hexdns-console/server/bff-session-store.test.mjs`
- `hexdns-console/server/bff-session-postgres.test.mjs`
- `deploy/onprem/images/console-server.mjs`
- `deploy/onprem/docker-compose.vm1-management.yml`
- `deploy/onprem/.env.example`
- `hexdns-console/.env.example`
- `services/manager-api/migrations/040_bff_account_rate_limits.sql`
- `services/manager-api/internal/migrate/migrations_test.go`
- `docs/adr/0029-management-console-bff-secure-session.md`
- `docs/operations/IDENTITY_INTEGRATION.md`
