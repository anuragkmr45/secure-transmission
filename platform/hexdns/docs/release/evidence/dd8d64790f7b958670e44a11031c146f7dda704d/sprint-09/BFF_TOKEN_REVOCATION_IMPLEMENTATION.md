---
title: BFF OIDC Token Revocation Evidence
status: in-progress-candidate
scope: Server-held OIDC access and refresh token cleanup for HexDNS Version 1
owner_role: Security Engineer
last_reviewed_sha: bae932a58cc7b6ab23303deb6e4534594ad1d610
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-FUNC-025, PRD-MAT-010, FRD-MAT-010, NFR-MAT-010, TRD-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF OIDC Token Revocation Evidence

## Outcome

Commit `bae932a` adds bounded provider cleanup for the access and refresh tokens already held only by the BFF:

- OIDC discovery may advertise an RFC 7009 `revocation_endpoint`; it must use the configured issuer's scheme and origin and may not contain credentials or a fragment.
- The BFF posts the refresh token and access token separately with their exact `token_type_hint`. Confidential-client authentication remains server-side.
- Both revocation attempts run even when one fails. Provider bodies and status details do not escape; the caller receives only a generic failure.
- If revocation metadata is absent, the existing Keycloak direct-logout refresh-token request remains a compatibility fallback. It is not used when standard revocation is advertised.
- On refresh failure, the shared PostgreSQL session deletion commits before provider revocation is attempted. Provider outage cannot resurrect the local session or expose a browser bearer.

This is deterministic code and same-daemon regression evidence. It is not a live Keycloak lifecycle, refresh-token reuse-detection, independent QA, UAT, or production acceptance result.

## Code and test evidence

- `hexdns-console/server/oidc-client.mjs`: discovery validation and bounded standard/fallback token cleanup.
- `hexdns-console/server/bff-session.mjs`: refresh-failure deletion followed by best-effort provider cleanup.
- `hexdns-console/server/oidc-client.test.mjs`: refresh/access revocation, generic partial failure, cross-origin denial, and metadata-absent fallback.
- `hexdns-console/server/bff-session.test.mjs`: failed refresh passes only current server-held credentials to cleanup.
- `hexdns-console/server/bff-session-postgres.test.mjs`: a live database query inside the revocation callback proves the shared row is already absent.

The accepted committed-source aggregate is:

- source: `bae932a58cc7b6ab23303deb6e4534594ad1d610`
- run: `t0395-bae932a5-12082`
- retained evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-bae932a5-12082.json`
- retained evidence SHA-256: `f883735de208974ff9d101a51c102b14530b2c48ff73ce8dfdf06fa5f65989b3`
- source fingerprint: `c320cd33f294e0baf1715cc24173a89a0acb8bededdc162b0b37ef7186f97834`
- quality image: `sha256:c6334e6bf009fb70a90aed9f7f139792eb1a9cc4b60881501129aacfd788c7e4`
- PostgreSQL BFF: 12/12
- focused BFF/OIDC: 50/50
- error and CSP/SSR: 2/2 plus 6/6
- browser/API/mock contracts: 143/143, zero skipped, flaky, or unexpected
- lint: 188 files, zero errors and 16 warnings
- cleanup: zero run-owned containers, volumes, and networks; unchanged source

Manager/Agent unit tests and the complete security gate passed. The full regression passed PowerDNS/Unbound/dnsdist, governed workflow publication, signed Agent delivery, service health, two-site HA, and scheduler QA 61/61 across all 40 migrations after the documented full-lab prerequisite was started. Scheduler evidence `t0370-2820c3f0-1784269102-7373` has SHA-256 `4bc6b62b68af0bbd06020455719d147899c9654eb60292710d391aa2c9e89421`; it is source-fingerprint-bound to the same reviewed implementation bytes before the code commit.

## Security disposition

Implemented and exercised at bounded scope:

- no token is returned to browser storage, JavaScript, response bodies, or logs;
- discovered provider endpoints cannot redirect tokens across origins;
- access and refresh credentials are independently revoked when supported;
- local revocation remains authoritative and precedes provider I/O on refresh failure;
- cleanup is bounded by the existing OIDC transport timeout and does not reveal provider details;
- legacy direct logout remains only an explicit metadata-absent compatibility path.

Still open:

- live Keycloak login/refresh/logout/revocation, outage, key rotation, clock skew, and HA;
- refresh-token family/reuse detection and an operator-visible compromised-session response;
- accepted subject-linking/recovery, MFA/step-up, independent QA/UAT, and production acceptance;
- T0398 initially empty ARM64 target execution with independent digest and egress-denial evidence.

B0008 remains **In Progress**, T0444 remains **Backlog** because its parent slice is not accepted, and product/release/GA remain **NO-GO / UNVERIFIED**.

## Rollback

Rollback the BFF build, delete/revoke affected shared sessions, revoke provider grants through the identity-provider administration path, and require reauthentication. Never restore script-readable browser bearer storage. This change does not mutate Manager identity bindings, DNS desired state, provider serving state, or Agent files.
