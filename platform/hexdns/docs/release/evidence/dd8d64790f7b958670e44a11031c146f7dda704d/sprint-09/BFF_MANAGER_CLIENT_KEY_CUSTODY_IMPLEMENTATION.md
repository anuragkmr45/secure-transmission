---
title: BFF Manager Client-Key Custody Implementation
status: accepted-bounded
scope: Bounded startup filesystem-custody enforcement for the BFF-to-Manager mTLS client private key in HexDNS Version 1
owner_role: Security Engineer
last_reviewed_sha: 8ebca2514316fc8c35eb9c1a10888695c31af38c
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [PRD-FUNC-001, PRD-MAT-010, FRD-MAT-010, NFR-MAT-010, TRD-MAT-010, GA-MAT-010]
related_adrs: [ADR-0029]
---

# BFF Manager client-key custody

## Outcome and bounded scope

Commit `f5d35959e16467d853b9d0ad45174d9c8e91153e` changes the BFF's Manager mTLS client-private-key read from an unconstrained pathname read to a startup-only descriptor read with no symbolic-link following. The opened descriptor must identify a non-empty regular file no larger than 64 KiB, and its group/other permission bits must all be clear. Native open/stat/read errors are converted to a generic path-free startup error. The descriptor is closed on every success or failure path.

This closes one filesystem-custody defect; it does not complete certificate rotation. The BFF still reads the CA, certificate, and private key only at process startup. The current helper does not locally parse the PEM, prove that the certificate matches the private key, validate the client certificate chain or lifetime, hot reload credentials, revoke an old certificate, or perform CA rollover. The live Manager handshake remains the cryptographic integration check. The site trust plane, SecureCommKit, or HexShield integration—not HexDNS DNS record management—owns production issuance, delivery, renewal, revocation, and CA rollover.

Evidence:
- `hexdns-console/server/bff-session.mjs:948-1035` — complete-pair/HTTPS enforcement, descriptor-based private-key custody checks, generic errors, bounded read, and close
- `hexdns-console/server/bff-session.test.mjs:917-1018` — positive complete-pair case and exposed, symbolic-link, empty, and oversized negative cases
- `deploy/onprem/docker-compose.vm1-management.yml:75-113` — production BFF Manager CA/client-certificate/client-key configuration and read-only TLS mount
- `docs/operations/IDENTITY_INTEGRATION.md` — certificate ownership, startup loading, staged rotation, restart, verification, retirement, CA rollover, and rollback boundary

## Fail-first evidence

The first network-disabled Docker test bind-mounted the current server source into previously accepted immutable quality image `sha256:47b052fb035e8fdc8477d2d95ff83d8ab175493c66e841fc173f758fe1fac7ae`. The complete-pair case passed, while all three new unsafe-custody cases failed because `createManagerTransport` returned normally:

- exposed mode-`0644` private key: expected startup rejection was absent;
- symbolic-link private key: expected startup rejection was absent;
- empty and oversized private key: expected startup rejection was absent.

Result: 1/4 passed and 3/4 failed. This is accepted expected-red development evidence, not a product gate.

## Focused developer verification

After the correction, the identical four-case network-disabled Docker selection passed 4/4. The complete BFF/session-store/OIDC unit set then passed 67/67 with the repository mounted read-only and a bounded no-exec temporary filesystem. One earlier full-unit invocation is rejected: it mounted only `hexdns-console/server`, so the established production-wiring test failed with `ENOENT` for `deploy/onprem/images/console-server.mjs`; the corrected full-layout invocation passed unchanged source.

The two changed files pass the pinned Prettier 3.7.3 and ESLint configuration from the immutable quality image. The serial high-confidence secret scan and `git diff --check` pass. No test was skipped, weakened, or rewritten to accept the old behavior.

## Acceptance gates

Exact reviewed source `8ebca2514316fc8c35eb9c1a10888695c31af38c` passed the supported current-fingerprint gates without changing the implementation:

- `make frontend-quality-image` rebuilt the current Manager and frontend-quality fixtures as `sha256:ef723d8c2fd71f22ccc4bc0d1ce3e56e7dd248e2ab9c29669c183b950c95faa5` and `sha256:ec112bf0fd88b16ae3b078d1003d921789c891d19db6818da0db68d4fd730487`.
- `make frontend-quality-all` run `t0395-8ebca251-52753` passed all 41 migrations, PostgreSQL BFF 14/14, focused BFF/OIDC 67/67, client and SSR builds, error 2/2, CSP/SSR 6/6, lint across 191 files with zero errors and 16 warnings, scans, and 143/143 browser/API/mock contracts with zero skipped, flaky, or unexpected results. Source remained unchanged and exact cleanup was zero; retained JSON SHA-256 is `d546ae02de52e23b53eacf4b10fb78e79795592eb28b168c8321bc8b92f36e23`.
- `make live-oidc-smoke` run `b0008-live-oidc-8ebca251-2947` passed the exact-digest confidential Keycloak/Manager/PostgreSQL lifecycle, including the real mode-`0400` BFF client key, CA-validated Manager mTLS, encrypted server-side token/session custody, refresh, logout/revocation, zero browser bearer/local-storage exposure, and exact cleanup. Retained JSON SHA-256 is `7c3b1fd6faceb5ebe6b5eff27a59624833b7cdb11aa41b5158d69ab3beee802d`.
- `make test-security` passed log-redaction, hardening, audit-integrity, compliance, identity, and secret-scan gates.
- After an earlier environment-only run lost the frontend fixture tag during a Docker restart, the exact pinned fixtures were restored and the unchanged `make test-regression` rerun passed Manager and Agent suites, 18 API fixtures, PowerDNS/Unbound/dnsdist UDP/TCP/refusal, governed workflow publication, signed Agent delivery, service restart/health, two-site HA, and scheduler run `t0370-8ebca251-1784313870-9289` at 61/61 across all 41 migrations. Scheduler evidence SHA-256 is `b106ead03466fa4fbe3d5614030eedd9352dcd2b68f06eb9f26cda3bda7f2aa0`; exact scheduler and final lab cleanup passed.

The initial image-tag/daemon interruptions are rejected environment diagnostics, not product failures. Mutable lab DNS tags, AMD64-emulated Unbound, same-daemon frontend execution, and network-capable fixture acquisition mean these results are bounded development/QA evidence, not clean-target offline, production, release, or GA qualification. UAT is reasoned N/A for this internal startup-only custody guard; browser-visible identity acceptance remains owned by `HDNS-B0008`.

## Recovery and readiness

This change touches no database, session schema, OAuth token, DNS desired state, Agent state, PowerDNS state, or serving generation. A rejected rollout may restore the previous BFF executable and restart the console, but that would remove the new filesystem-custody check and is not a security fix. Operational recovery should instead correct ownership/mode or stage a valid regular private-key file and restart the BFF. Never recover by disabling HTTPS, client-certificate authentication, CA validation, or the BFF browser-session boundary.

`HDNS-B0028` is **Done** at its bounded filesystem-custody scope. The remaining certificate PEM/pair/chain/lifetime checks, production provisioning and rotation, broader independent identity QA/UAT, clean-target `HDNS-T0398` qualification, release, production, and GA remain open; product, release, production, and GA remain **NO-GO / UNVERIFIED**.
