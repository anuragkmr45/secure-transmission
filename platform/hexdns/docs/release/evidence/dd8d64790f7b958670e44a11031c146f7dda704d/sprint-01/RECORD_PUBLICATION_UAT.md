---
title: HexDNS Sprint 01 Manager-backed record-persistence UAT evidence
status: bounded-current-source-uat-accepted
scope: HDNS-T0383 at source commit 914a90afcbeaca3b88c4c514964392af0cefabbb
owner_role: Product Manager
last_reviewed_sha: 914a90afcbeaca3b88c4c514964392af0cefabbb
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-BIZ-002, FRD-DNS-004, FRD-DNS-005, FRD-DNS-006, GA-CONTRACT-001, NFR-OPS-001, PRD-FUNC-007, PRD-UX-006]
related_adrs: [ADR-0022, ADR-0028]
---

# Sprint 01 Manager-backed record-persistence UAT

## Acceptance and claims boundary

HDNS-T0383 is accepted at bounded repository UAT scope. A browser used the supported same-origin BFF login and record drawer against an isolated real Manager process and freshly migrated PostgreSQL database. It created `api A 10.20.30.40` with TTL 300, edited it to `10.20.30.41`, disabled it, and verified each Manager read-back. The journey presented only Manager control-plane persistence and withdrawal wording.

This is an automated, user-directed product journey rather than a separate human live-environment sign-off. It does not prove that ordinary record CRUD creates an approval request, publishes through PowerDNS, activates through an Agent, reloads dnsdist or Unbound, or returns an authoritative client answer. The test expressly proves those publication actions did not occur. Live Keycloak, broad UAT, record-CRUD provider convergence, RC, release, production and GA remain **NO-GO / UNVERIFIED**.

## Defects found and corrected during UAT

The first lab run failed before product assertions because maintained lab wrappers created an administrator but did not pass credentials to Playwright after the BFF removed implicit browser-token fallback. A focused validator failed expected-red. Commit `8ce37f6` now writes the generated username and password to a private temporary directory, applies mode `0600`, passes only file paths into all three maintained lab browser wrappers, and removes the directory during success or failure cleanup.

The live journey then exposed an API collection defect after disabling the only active record: both Manager stores returned a nil slice and the envelope serialized `"data": null`. The new `TestSearchRecordsReturnsEmptyArray` failed expected-red. Commit `5bc16b2` initializes empty record projections in both PostgreSQL and seed stores, so the stable list contract is `[]`; the complete Manager suite passes. Commit `be377d0` narrows the already validated BFF auth-mode value for TypeScript without changing runtime behavior. Commit `8f51e12` adds the final Manager-backed UAT and current record-search assertion.

## Supported live lab journey

Command: `make lab-e2e-smoke`

The final run passed:

- `11/11` API critical cases, including the real Manager/PostgreSQL record UAT;
- `7/7` role-visibility cases;
- `21/21` applicable mock cases, with one opposite-project version-parity case intentionally skipped; and
- exact lab cleanup with no surviving containers.

The UAT uses an API-request context bearer only to create its isolated zone and independently inspect Manager state. The browser itself logs in through the BFF and stores only the opaque session cookie. Browser record mutations carried no `Authorization` header; `localStorage` contained no token, bearer or authorization material. Change-request counts were identical before and after the journey, and the browser issued no `/api/v1/dns/apply` or change-request mutation.

## Exact Docker aggregate

Commands:

```text
make frontend-quality-image
make frontend-quality-all
```

The exact Linux/ARM64 aggregate used an isolated Manager/PostgreSQL fixture and passed client/SSR build, ESLint over 179 files with zero errors and 16 warnings, Playwright preparation, scans, source verification and `142/142` discovered/expected/executed contracts with zero skipped, flaky or unexpected outcomes. The new real UAT passed as test 74.

```text
Run                         t0395-914a90af-8200
Repository HEAD             914a90afcbeaca3b88c4c514964392af0cefabbb
Source fingerprint          ca2879f269a49054039393d507cbed2e743f81abfda64debe05e39c785d1fa79
Quality image               sha256:0cb15ffaa85732aa3f1da6835d7d3d95d78ebb91cb471583b7508e79ee2614d3
Manager image               sha256:bf02e703cab6d4a249c4e98884cec75ff8b525df2a87fe2aec59f2b33100f701
PostgreSQL image            sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777
Evidence SHA-256            7d1cdce6fb0f3656bf5dd1df2c56f4497818a9043165ea09bccc5c9e51c5c3a5
Cleanup                     0 project containers, 0 project volumes, 0 project networks
```

The sanitized local record is `.hexdns-airgap-work/frontend-quality-evidence/t0395-914a90af-8200.json`, mode `0600`. It is a local runtime artifact rather than a tracked release bundle.

## Full repository regression

Command: `make ci`

Fixed source passed all enabled gates: 38 documents plus 12 ADRs, 526 tracker rows, 386/386 traceability, 118/118 validators, 182/182 OpenAPI routes, 13/13 version checks, 11/11 Compose renders, Manager and Agent suites, API fixtures, direct PowerDNS apply/delete, workflow execution, signed desired-state Agent reconciliation, service health, HA, redaction, hardening, audit, compliance, identity, secret scan and exact cleanup. The embedded fresh 23-migration workflow-scheduler run passed 59 scenarios as `t0370-914a90af-1784130947-12281`; retained JSON SHA-256 is `9a0fce73fd0944e766f109c41b808c614961f15bda785b7ac14f9ffc28ae4fcb`.

CI's generic broad-UAT switch remained off. That skip does not replace or invalidate the separately executed exact T0383 case, but it means broad UAT remains open. CI's direct-apply and governed workflow DNS answers exercise separate authorized paths and are not evidence that record CRUD published.

## Security, recovery and defect disposition

- The browser held only the BFF session cookie; sensitive access/refresh tokens remained outside browser JavaScript and local storage.
- Manager authentication/RBAC remained authoritative. Fixed UI visibility checks are convenience controls, not an authorization boundary.
- Malformed, forbidden, conflict and timeout behavior remain covered by T0380–T0382; UAT adds real positive persistence and absence-of-publication proof.
- Disabling the last record now produces a stable empty array. No provider or serving state was changed by record CRUD, so exact disposable-project cleanup is the applicable recovery action.
- HDNS-T0383 and defect HDNS-B0003 are Done at this bounded truthfulness scope. Live record publication is intentionally not part of the defect correction and remains open architecture/product work.
- HDNS-T0398 remains the separately deferred initially empty ARM64 clean-target qualification; this same-daemon run cannot substitute for it.

## Evidence

- `hexdns-console/e2e/specs/record-persistence-uat.spec.ts:25`
- `hexdns-console/e2e/specs/record-publication-truth.spec.ts:179`
- `hexdns-console/server/bff-session.mjs`
- `scripts/dev/lab-e2e-smoke.sh`
- `scripts/dev/lab-e2e-all.sh`
- `scripts/dev/lab-e2e-full-contract.sh`
- `scripts/quality/tests/test_validators.py:4115`
- `services/manager-api/internal/api/server_test.go:123`
- `services/manager-api/internal/store/postgres.go:1013`
- `services/manager-api/internal/store/store.go:1524`

Classification: `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `BOUNDED_UAT`.
