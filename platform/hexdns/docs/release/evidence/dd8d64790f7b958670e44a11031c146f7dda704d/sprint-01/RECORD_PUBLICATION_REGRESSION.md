---
title: HexDNS Sprint 01 stable record-publication regression evidence
status: bounded-current-source-regression-accepted
scope: HDNS-T0382 at source commit 5b8aad19212f04073088af1cbb68c0a4f10b2749
owner_role: QA Lead
last_reviewed_sha: 5b8aad19212f04073088af1cbb68c0a4f10b2749
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-BIZ-002, FRD-DNS-004, FRD-DNS-005, FRD-DNS-006, GA-CONTRACT-001, NFR-OPS-001, PRD-FUNC-007, PRD-UX-006]
related_adrs: [ADR-0022, ADR-0028]
---

# Sprint 01 stable record-publication regression

## Acceptance and claims boundary

HDNS-T0382 is accepted at bounded stable-regression scope. Fixed committed source passed the repository CI gate and the exact pinned frontend aggregate. The record journey continues to report only Manager control-plane persistence, and the broader runtime gates did not weaken API, authorization, audit, workflow, desired-state, Agent, DNS, health, cleanup, or browser assertions.

This evidence does **not** turn ordinary record CRUD into a PowerDNS publication path. The record browser cases intercept Manager routes, and the previously accepted fresh-PostgreSQL record QA uses the process-local mock provider without invoking it. The CI DNS and workflow smokes exercise their own explicit apply/execution paths; they do not prove that a record-drawer CRUD call caused provider publication. Product Manager role UAT, live record-CRUD-to-provider convergence, an authoritative client answer for that CRUD change, release, RC, production, and GA remain **NO-GO / UNVERIFIED**.

## Rejected CI candidate and correction

The first `make ci` candidate at commit `ba05c66` was rejected. Static gates, Manager and Agent suites, API fixtures, DNS, workflow, and secure-Agent gates passed, but `lab-service-health-smoke` failed closed because it enabled desired-state signature verification without providing the Manager signing public key to the Agent. Exact project cleanup for `hexdns_ci_ba05c66e_1784126183_73492` passed.

A focused validator was registered and failed before the correction. Commit `5b8aad1` makes the smoke copy the generated Manager public key into the Agent state mount with mode `0600` and configure `desiredStateSigningPublicKeyFile`. The focused validator and shell syntax then passed. This is a fixture trust-wiring correction; signature verification was not disabled or bypassed.

## Fixed-source repository CI

Command: `make ci`

Source: `5b8aad19212f04073088af1cbb68c0a4f10b2749`

Project: `hexdns_ci_5b8aad19_1784126834_80661`

The accepted run passed:

- canonical documentation, tracker, traceability, validator, OpenAPI, version, Compose, secret, and diff gates;
- complete Manager and Agent unit/build/vet/regression suites and all API contract fixtures;
- real lab PowerDNS direct-apply/delete and dnsdist answer checks, with external recursion refused;
- workflow execution through its separately authorized path and a resulting dnsdist answer;
- secure-Agent enrollment, pinned signed desired-state retrieval, health-gated promotion/reporting, and certificate renewal;
- service-health enrollment, pinned desired-state key verification, DNS probes, health/read-back, and explicit service-reload skip;
- HA, log-redaction, hardening, audit-integrity, compliance, identity, and exact-project cleanup gates; and
- the fresh 23-migration workflow-scheduler QA matrix: 59 scenarios in run `t0370-5b8aad19-1784127314-84132`, retained JSON SHA-256 `3ad438402ffbf9be842ba3f0e6ad7068a7b2d381c5d5633650359d101804dea7`.

The CI gate explicitly skipped UAT. Its PowerDNS and workflow successes are evidence for those dedicated paths only. They are not evidence that Manager record CRUD publishes to DNS.

## Exact frontend aggregate

Commands:

```text
make frontend-quality-image
make frontend-quality-all
```

The pinned Linux/ARM64 aggregate passed client and SSR builds, ESLint over 178 files with zero errors and 16 warnings, browser preparation, artifact and secret scans, version parity, and all `141/141` Playwright contracts with zero skipped, flaky, or unexpected outcomes. The record slice covers truthful Manager-only create/edit/disable outcomes, permission-hidden mutation/apply controls, malformed, forbidden, conflict and timeout behavior, sanitized errors, and zero mutation retry. The BFF cases verify that browser requests remain bearer-free and use the opaque cookie session.

```text
Run                         t0395-5b8aad19-90820
Repository HEAD             5b8aad19212f04073088af1cbb68c0a4f10b2749
Source fingerprint          2fb598a4a9eb2f4f3ac9cd1b7595b1fc1aff8ca6d5f5bcf4c727f669988b6fef
Quality image               sha256:6c468ac98e7f8483a2dbd063c6d162b716620863f9a440ec8f4aad80d6d7bac0
Manager image               sha256:28227e08c0aa0e584c37d660b07bdf41642c133082cc858d0a8cd955c0d17267
PostgreSQL image            sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777
Evidence SHA-256            6c7b7b6cadf3991eb175d1a51a216848f3c66cd551ea6db5d0fd63a3dbbe0dad
Cleanup                     0 project containers, 0 project volumes, 0 project networks
```

The sanitized local record is `.hexdns-airgap-work/frontend-quality-evidence/t0395-5b8aad19-90820.json`. It is a local runtime artifact rather than a tracked release bundle. Independent cleanup verification also found zero labeled resources for both the accepted CI and frontend projects.

## Security, recovery, and promotion classification

- Signature verification stays enabled in service-health; the Manager public key is pinned into the isolated Agent fixture and is not fetched from an untrusted response path.
- Public HTTP authentication/RBAC, strict decoding, audit integrity, BFF browser-token exclusion, secret scans, external-recursion denial, and sanitized record failures remain green.
- No record-CRUD provider or serving state was changed by the focused browser cases. Exact disposable-project cleanup is the applicable recovery action for this regression task.
- HDNS-T0383 is now Ready for an actual Product Manager role journey. Intercepted Playwright evidence and CI's explicit UAT skip cannot satisfy that task.
- HDNS-T0398 remains the separately deferred initially empty ARM64 clean-target qualification. This same-daemon result cannot substitute for it.

## Evidence

- `Makefile:99-102`
- `Makefile:173-180`
- `Makefile:360-407`
- `scripts/dev/lab-service-health-smoke.sh:135-143`
- `scripts/dev/lab-service-health-smoke.sh:203-204`
- `scripts/quality/tests/test_validators.py:4103-4111`
- `hexdns-console/e2e/specs/record-publication-truth.spec.ts:179-436`
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-01/RECORD_PUBLICATION_QA.md`

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIGURATION`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `BOUNDED_REGRESSION`.
