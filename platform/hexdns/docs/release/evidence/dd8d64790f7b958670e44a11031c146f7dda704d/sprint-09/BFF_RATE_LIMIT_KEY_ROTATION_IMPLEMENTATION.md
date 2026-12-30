# BFF rate-limit HMAC-key rotation implementation

## Status and scope

This is accepted same-daemon implementation and regression evidence for a bounded part of `HDNS-B0008`. It does not complete the parent defect, qualify a live Keycloak provider, prove database failover or load behavior, or constitute independent QA, UAT, release, production, or GA acceptance. Product status remains **NO-GO / UNVERIFIED**.

Exact implementation source: `ee01eac9493105f4bc5c60a25717c442f8ca25bd` (`feat(console): preserve rate limits across HMAC rotation`).

The change adds backward-compatible rotation for the private HMAC key that derives PostgreSQL login and authenticated-API rate-limit identifiers. It changes no browser cookie, Manager bearer, Keycloak token, DNS provider, Agent desired state, certificate, or DNS serving generation. Migration 039 already supplies the required projection; no schema change was needed.

## Implemented contract

- The existing private `HEXDNS_BFF_RATE_LIMIT_HASH_KEY_FILE` accepts either the legacy canonical Base64 32-byte key or one single-line JSON object with `activeKeyId` and one to four unique canonical Base64 32-byte keys.
- Key IDs and key material are validated at startup. Missing active keys, duplicate key bytes, malformed IDs, weak/non-canonical values, empty rings, and rings larger than four fail closed.
- The active key is used for the retained counter row. Retained keys are used only to discover aliases during a bounded overlap.
- The handler derives active and retained domain-separated HMAC-SHA-256 aliases for the same direct socket peer or opaque session. Raw peers, cookies, bearer tokens, credentials, and HMAC keys are not stored in PostgreSQL.
- The memory rollback store and PostgreSQL store consolidate active/retained aliases into one active row. Counts are added up to the configured limit and the latest unexpired window is retained, which is deliberately conservative when two aliases have diverged.
- PostgreSQL takes deterministic per-alias transaction advisory locks and row locks before consolidation. When no alias was initially present, it takes the existing per-scope capacity lock and re-reads aliases before admission. That re-read prevents a phase-two legacy single-key replica from inserting a request while a bridge replica waits and then having its count overwritten.
- Opposite active-key order is safe only when replicas carry the same complete bridge set. A deployment with no common retained key cannot coordinate and is operationally forbidden.
- Existing single-key configuration and the single-key store path remain supported.

## Required rotation sequence

1. Upgrade every BFF replica to source containing this keyring implementation while keeping the existing legacy single key.
2. Deploy the same two-key bridge to every replica with the old key active and the new key retained. Do not advance while an old-only replica remains.
3. Deploy the same bridge set to every replica with the new key active and the old key retained. Mixed active order is supported because all replicas lock and consolidate the same aliases.
4. After every replica is new-active, wait at least the longest configured login/API window. Then remove the old key from every replica.

Rollback during steps 2–3 restores the old key as active while retaining the complete bridge set. A direct old-only to new-active rollout, different bridge sets, premature retained-key removal, or a replica with no common key is not supported and can split budgets. Secret files must remain private regular non-symlink files, and the HMAC key must never reuse a session AES key.

## Expected-red and senior review evidence

The initial expected-red focused run produced three intended failures: the keyring parser export did not exist, a rotated handler admitted a request that should have returned `429`, and invalid key arrays were accepted. After implementation, focused BFF/OIDC passed 41/41.

Senior transaction review then registered a mixed phase-two replica race. Before the re-read fix, the PostgreSQL rotation subtest failed because the third request returned `200` instead of `429`. After the fix, twelve repeated concurrent old-only/old-active bridge pairs preserved one budget. The same subtest also verifies opposite active order, one retained row, exact active HMAC selection, and one capacity slot per logical identity.

Additional negative coverage rejects malformed/oversized keyrings, duplicate key bytes, invalid key IDs, simultaneous legacy/keyring handler options, empty or oversized handler arrays, non-Buffer/wrong-size material, and duplicate material. Store failure remains a generic no-store `503` before credentials or tokens reach Manager.

## Accepted verification

- `make quality-self-test`: 123/123 pass after the reviewed-input hash manifest was synchronized.
- `make contract-check`: 190/190 OpenAPI routes, 13/13 version projections, and 11/11 Compose renders pass; the existing non-strict runtime-hardening findings remain separate.
- `make test-unit`: complete Manager and Agent Go suites pass.
- `make fmt-check`: pass.
- `make secret-scan`: no high-confidence findings.
- Final focused BFF/OIDC: 41/41 pass in the approved read-only, network-disabled quality image.
- Final isolated PostgreSQL BFF integration: 9/9 pass, including rotation convergence, mixed phase-two replicas, bounded capacity, database-clock expiry, least privilege, encrypted custody, revocation, one-time callback, refresh serialization, tamper denial, and cleanup.
- `make frontend-quality-image`: exact quality image `sha256:9fb470c23f8b58be3c921184bb004f59d3d252a822a73e019caaa1151f822c72` approved.
- `make frontend-quality-all`: run `t0395-ee01eac9-3264` passed all 39 migrations, PostgreSQL BFF 9/9, focused BFF/OIDC 41/41, client/SSR builds, error-page 2/2, CSP/SSR 5/5, lint across 188 files with zero errors and 16 warnings, scans, and 142/142 browser/API/mock contracts with zero skipped, flaky, or unexpected outcomes.
- Retained evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-ee01eac9-3264.json`.
- Retained evidence SHA-256: `ec4950d1c57cf168e749fcad4bc21ff3a4eacf3afe494e3b7b2be2373bbb88bf`.
- Source fingerprint: `63bc02eca6e6100e19a10282cf14f2aefe590b08fac7c6a263aa3f8441428d01`.
- Context SHA-256: `959bd4a1f7681ffcfde04876a6351c83e5a5b53e00ee52dba459f96af7a72207`.
- Manager image: `sha256:948ae73ad022781533ac424a38a6f72f71050265a24b03ccac7103537c1b70b8`.
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`.
- Built-in and independent cleanup found zero exact-project containers, networks, volumes, or runner containers, and source remained unchanged.

## Remaining gaps

- The four-phase procedure has bounded PostgreSQL concurrency coverage but has not been exercised on a live multi-replica production-like deployment or through database failover.
- Different bridge sets or no-common-key configurations cannot be detected across processes by this local startup parser; deployment orchestration and operator review must prevent them.
- Fixed windows still permit boundary bursts. Trusted-proxy identity, adaptive throttling, progressive delay, account correlation/lockout, and production monitoring remain absent.
- Live Keycloak lifecycle, refresh-token reuse detection, accepted subject-linking/recovery, MFA/step-up, load/soak, independent security review, QA/UAT, and production acceptance remain open.

## Evidence paths

- `hexdns-console/server/bff-session.mjs`
- `hexdns-console/server/bff-session-store.mjs`
- `hexdns-console/server/bff-session.test.mjs`
- `hexdns-console/server/bff-session-store.test.mjs`
- `hexdns-console/server/bff-session-postgres.test.mjs`
- `deploy/onprem/images/console-server.mjs`
- `deploy/onprem/.env.example`
- `services/manager-api/migrations/039_bff_shared_rate_limits.sql`
- `docs/adr/0029-management-console-bff-secure-session.md`
- `docs/operations/IDENTITY_INTEGRATION.md`
