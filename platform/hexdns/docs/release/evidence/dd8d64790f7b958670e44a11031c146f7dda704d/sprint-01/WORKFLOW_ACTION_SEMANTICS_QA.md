---
title: HexDNS Sprint 01 workflow action-semantics independent QA
status: bounded-qa-accepted
scope: HDNS-T0376 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [BRD-STK-003, GA-CONTRACT-001, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, PRD-UX-002, PRD-UX-006]
related_adrs: [ADR-0028]
---

# Sprint 01 workflow action-semantics independent QA

## Decision

Independent QA accepts HDNS-T0376 at bounded QA/regression scope. Request detail names approval and rejection accurately, sends only the selected note-only decision, and makes no schedule, execute or run-due call. Failure presentation remains sanitized and non-retrying. Authoritative Manager tests cover authentication/RBAC ordering, requester separation, strict input, idempotency conflict and non-mutating failure behavior.

This is not real-role Product Manager UAT, provider/DNS publication proof, offline qualification, production acceptance or GA evidence.

## Browser and artifact verification

QA independently inspected the current route and browser-test bytes, recomputed the frontend quality fingerprint, inspected the quality-image labels and retained JSON, and rechecked exact-project cleanup:

| Item | Verified result |
|---|---|
| Request-detail SHA-256 | `d0b6e67a72e9d39c2edaebca72af64ecf426f986bfc622b7c647ee977e937c2d` |
| Browser-test SHA-256 | `fc02f7579cf51464f359ba7b50548e6245346cd5a5162b31789f7ccde53bd09c` |
| Current fingerprint | `33b25176dac7e12192a429d3f8cea261261b870a8c0787832f8be4b021bffb00` |
| Quality image | `sha256:d971e683eafb5210bb1b4a4e6bae79bd4a5a06ea6c99a68ffe45dd138a87ccf3`, matching fingerprint/context/version/platform labels |
| Retained result | `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bac9408-32304.json`, mode `0600`, SHA-256 `1c8f3be1bab6c9749798d4dae613f7a5702c8ac858369a0205d1b09ecb7c9abb` |
| Contract result | 40 discovered/executed/passed; 0 skipped, flaky or unexpected |
| Cleanup | 0 project containers, volumes or networks; source unchanged |

The request-detail test asserts the exact approval/rejection dialog and outcome text, exact `{note}` bodies, bearer header, distinct idempotency keys, hidden controls for a DNS Operator, sanitized 403/409/500/timeout outcomes, no false success and no automatic retry. Its route interceptor observes approve, reject, schedule, execute and run-due endpoints; the expected call arrays permit only the selected approval or rejection.

Evidence:

- `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts:25-187`
- `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts:254-424`
- `scripts/ci/verify-project-cleanup.sh`

Classification: `VERIFIED_TEST`, `VERIFIED_RUNTIME`.

## Authoritative Manager verification

QA independently ran:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestChangeRequest(SubmitApproveAndExecuteDisabledByDefault|RequesterCannotApproveOwnRequest|DecisionBodyContract|DecisionIdempotencyFailsClosed|DecisionStoreFailureIsRedactedAndNonMutating|DecisionAuthorizationAndHeaderContract|DecisionRequesterSeparationContract|DecisionTerminalStateConflictIsNonMutating)$' -count=1
```

The command exited 0 with `ok hexdns.local/manager-api/internal/api 10.522s`. It selected eight top-level tests plus 50 named subtests: 42 decision-body cases across approval/rejection, four idempotency-reuse cases and four store-failure cases. Together they cover positive decisions, zero-byte/empty/note bodies, malformed/unknown/null/wrong-type/trailing/oversized bodies, authentication and permission ordering, requester separation, terminal conflicts, principal-scoped idempotency, redacted store failures and non-mutation.

The container used the shown read-write repository bind and default Docker networking and downloaded Go dependencies. Source fingerprint remained unchanged, but this command is network-capable focused QA and is not clean/offline T0398 evidence. The first cleanup attempt from a restricted sandbox could not access the Docker socket and is not pass evidence; the authorized host check below passed:

```text
scripts/ci/verify-project-cleanup.sh hexdns_frontend_4bac9408_t0395-4bac9408-32304
```

Classification: `VERIFIED_TEST`.

## Security, recovery and remaining work

Frontend role visibility remains convenience gating. Manager authentication, authoritative RBAC, requester separation, decision-key transaction, audit and separate execution permission/config guards remain the enforcement boundary. This QA task changed no production source, schema, database, provider, certificate, Agent state or DNS-serving generation, so recovery is not applicable.

T0366/T0378 still require a distinct supported real-API role journey. T0369 owns scheduling/execution UI contradictions; B0024 owns loading/API-error/not-found differentiation; T0444 owns browser-session hardening; B0009/T0385 owns actor-contract parity; T0446 owns retained response replay. T0398 remains blocked/deferred pending a suitable initially empty ARM64 target.

Product, release and GA remain **NO-GO / UNVERIFIED**.
