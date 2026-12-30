---
title: HexDNS Sprint 01 workflow action-semantics stable regression
status: bounded-regression-accepted
scope: HDNS-T0377 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [BRD-STK-003, GA-CONTRACT-001, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, PRD-UX-002, PRD-UX-006]
related_adrs: [ADR-0028]
---

# Sprint 01 workflow action-semantics stable regression

## Decision

Independent review accepts HDNS-T0377 at bounded regression scope. The test-first approval/rejection contract, exact current browser artifact and full cross-layer Docker CI all agree. The result prevents the known approval-versus-execution wording and call-isolation defect from returning without weakening Manager, Agent, DNS, audit or security coverage.

This evidence does not claim real-role UAT, clean-target T0398 qualification, provider/serving publication from an approval, production readiness, release readiness or GA.

## Full CI execution

`make ci` exited 0 for isolated Compose project `hexdns_ci_4bac9408_1784034117_44644`. The CI command does not retain stdout, so the results below are observed current-run evidence and not a retained-log claim.

| Gate | Observed result |
|---|---|
| Documentation | 38 documents, 12 ADRs, 0 warnings/errors |
| Tracker/traceability | 526 rows, 70 Done; 386/386 requirement coverage |
| Static validators | 109/109 passed |
| Contracts | OpenAPI routes 179/179; versions 13/13; Compose rendered 11/11 |
| Runtime hardening | 362 findings explicitly retained; independent strict run failed at exactly 362 as expected |
| Unit | complete Manager and Agent Go suites passed in both unit and regression phases |
| API contract | 18 frontend fixtures verified and parsed |
| Integration/regression | DNS, workflow and secure-Agent smokes passed; service-health and HA smokes passed |
| Security | log redaction, hardening, audit integrity, compliance, identity and secret scan passed |
| UAT | explicitly skipped with the supported message; no UAT credit |
| Cleanup | CI and an independent post-run check found 0 project containers, volumes or networks |

The CI harness computes a content/index fingerprint before validation and again in its EXIT trap and fails on drift. It printed that static validators preserved candidate content/index state and exited 0. The immediate post-run fingerprint was `e4853758bdba70d632ae57942a61712c1ba0bc6abdb0604b14e379c91765ae98`.

Evidence:

- `scripts/ci/ci.sh:1-66`
- `Makefile:82-109`
- `scripts/ci/verify-project-cleanup.sh`

Classification: `VERIFIED_TEST`, `VERIFIED_RUNTIME`.

## Browser-regression binding

The separate exact browser aggregate remains bound to the current approval source and test:

| Item | Verified result |
|---|---|
| Request-detail SHA-256 | `d0b6e67a72e9d39c2edaebca72af64ecf426f986bfc622b7c647ee977e937c2d` |
| Browser-test SHA-256 | `fc02f7579cf51464f359ba7b50548e6245346cd5a5162b31789f7ccde53bd09c` |
| Frontend fingerprint | `33b25176dac7e12192a429d3f8cea261261b870a8c0787832f8be4b021bffb00` |
| Quality image | `sha256:d971e683eafb5210bb1b4a4e6bae79bd4a5a06ea6c99a68ffe45dd138a87ccf3`, `linux/arm64`, matching source/context/version labels |
| Run | `t0395-4bac9408-32304`; 40/40 passed, 0 skipped/flaky/unexpected |
| Retained evidence | `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bac9408-32304.json`, mode `0600`, SHA-256 `1c8f3be1bab6c9749798d4dae613f7a5702c8ac858369a0205d1b09ecb7c9abb` |
| Cleanup | independent check found 0 project containers, volumes or networks |

The immutable source baseline contains the old approve-and-execute, queued-execution and requester-notified text. The expected-red candidate baked the new assertions before production changed and failed those assertions; its exit 143 remains classified as deliberate termination after deterministic expected-red, not pass evidence. The current static semantic guard and image-baked browser test pass, forming a meaningful regression rather than an assertion added only after implementation.

Classification: `VERIFIED_TEST`, `VERIFIED_RUNTIME`.

## Security, recovery and remaining work

The regression preserved authoritative Manager RBAC, requester separation, strict body handling, idempotency conflict, audit, redaction and the separate execution guard. Ephemeral lab DNS mutations were created and removed within the isolated project; teardown removed the complete project. This task changed no production source, schema, certificate, desired state or durable serving generation, so product recovery is not applicable.

T0366/T0378 real-role UAT remains open. T0369 owns scheduling/execution UI contradictions; B0024 owns state differentiation; T0444 owns browser-session hardening; B0009/T0385 owns actor parity; T0446 owns retained response replay. The 362 Compose-hardening findings remain a later production gate. T0398 remains blocked/deferred pending a suitable initially empty ARM64 target.

Product, release and GA remain **NO-GO / UNVERIFIED**.
