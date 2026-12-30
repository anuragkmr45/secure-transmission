---
title: BFF OIDC Token Binding Validation Evidence
status: in-progress-candidate
scope: OIDC ID-token issued-at and access-token hash validation for HexDNS Version 1
owner_role: Security Engineer
last_reviewed_sha: b94b8b6debab69cebd57349ad271c89b7ad17cf5d
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-FUNC-025, PRD-MAT-010, FRD-MAT-010, NFR-MAT-010, TRD-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF OIDC Token Binding Validation Evidence

## Outcome

Commit `4df1344` strengthens the existing server-only OIDC authorization-code exchange:

- every accepted RS256 ID token must contain an integer `iat` that is not in the future beyond the configured clock skew;
- when the provider supplies `at_hash`, the BFF computes the RS256/SHA-256 access-token hash over the same server-held access token, compares the left 128 bits in canonical base64url form, and uses a timing-safe byte comparison;
- missing `iat`, a mismatched hash, and non-canonical or non-ASCII hash representations all fail with the existing generic invalid-ID-token result;
- the access, refresh, and ID tokens remain exclusively in the BFF session boundary and are never returned to browser JavaScript or local storage.

This closes a deterministic token-response validation gap. It does not qualify a live Keycloak lifecycle, provider signing-key rotation, refresh-token family/reuse detection, independent identity UAT, or production operation.

## Expected-red, review, and correction evidence

- `hexdns-console/server/oidc-client.test.mjs`: expected-red cases first proved that a missing `iat` and a mismatched `at_hash` were accepted.
- `hexdns-console/server/oidc-client.mjs`: `validateIDToken` now enforces `iat` and delegates a present `at_hash` to `matchesAccessTokenHash`.
- Senior review added a forged non-canonical Unicode hash case before acceptance; the final parser restricts the claim to canonical base64url characters before the timing-safe comparison.
- `services/manager-api/internal/api/topology_test.go`: the first exact aggregate exposed duplicate TSIG custody warning values through the browser route crawler. Its expected-red Manager test reproduced two unencrypted keys with duplicate warning text.
- Commit `b94b8b6` corrects the authoritative `getTSIGCustodyStatus` response by deduplicating identical warnings while preserving first-seen order and all numeric custody counts. It does not hide the defect with frontend list indexes.

## Accepted committed-source verification

The accepted aggregate uses exact committed source `b94b8b6debab69cebd57349ad271c89b7ad17cf5d`:

- run: `t0395-b94b8b6d-32714`
- retained evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-b94b8b6d-32714.json`
- retained evidence SHA-256: `e2635ce383c13eff03eff2944f9900b5e0020f928cc880834fb347d909235df1`
- source fingerprint: `7bec760109eb51f1aa9ba941187d57840acdfb0d11510b224584fa6e95669ecd`
- context SHA-256: `8d8fa995e3c912b36f88343949ff1086fe8064bb21871ee45430e1b52d7fe84b`
- quality image: `sha256:9590f874233afe387d170684eaa293596ebc0c9975393a29c35984a3b2d220b5`
- Manager image: `sha256:09e8a116110c02b5c6ad4e82174f65c29849ffd8f2bc5c8af9106d99cc733c23`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`
- all 40 migrations and PostgreSQL BFF integration: 12/12
- focused BFF/OIDC: 55/55
- catastrophic-error and CSP/SSR tests: 2/2 plus 6/6
- browser/API/mock contracts: 143/143 with zero skipped, flaky, or unexpected outcomes
- lint: 188 files, zero errors and 16 warnings
- exact cleanup: zero run-owned containers, networks, volumes, or runners; source unchanged

The prior exact `4df1344` aggregate is rejected: one hydration case required a retry and the route crawler repeatedly reported the duplicate TSIG warning key. After the Manager correction, the final aggregate passed with no retry.

Complete `make test-security` and `make test-regression` also pass at final source. Regression covers Manager/Agent suites, 18 API fixtures, live PowerDNS/Unbound/dnsdist UDP/TCP/refusal behavior, provider create/delete, governed workflow publication, secure signed Agent delivery, service health/restart, two-site HA, and scheduler QA. Scheduler run `t0370-b94b8b6d-1784273487-37069` passed 61/61 scenarios across all 40 migrations; retained evidence SHA-256 is `65e4ed724231036777de5c6a1c2baca1a04c870e89303bb40fde26f5d67eb7a9`. Canonical lab teardown left zero containers and networks; four documented persistent lab database volumes remain intentionally preserved.

## Security disposition and remaining acceptance

Implemented and exercised at bounded scope: required issued-at validation, optional access-token hash binding, canonical claim parsing, generic failure, server-only token custody, existing issuer/audience/authorized-party/nonce/time/signature checks, and exact committed-source regression.

Still open: live Keycloak authorization/refresh/revocation/logout and outage/key-rotation/clock-skew/HA qualification; refresh-token family/reuse detection; accepted subject-linking and recovery; protected proxy/link/HA acceptance; database failover/load/live key-rotation drills; MFA/step-up; independent identity QA/UAT; T0398 initially empty ARM64 target qualification; production/release/GA acceptance.

B0008 remains **In Progress**, T0444 remains **Backlog** on its parent dependency, T0398 remains the sole formal **Blocked** task, and product/release/GA remain **NO-GO / UNVERIFIED**.

## Rollback

Revoke or delete affected BFF sessions and provider grants, deploy the previously accepted BFF build, and require reauthentication. Never restore script-readable browser bearer storage. The OIDC change has no schema or DNS-state mutation. The TSIG response correction changes only warning projection cardinality; it does not change key custody, counts, secrets, or serving state.
