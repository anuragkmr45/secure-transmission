---
title: HexDNS Sprint 01 workflow-decision security-parity evidence
status: bounded-security-and-current-source-runtime-accepted
scope: HDNS-T0367 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Security Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [FRD-WF-005, GA-CONTRACT-001, NFR-MAINT-002, PRD-FUNC-010, TRD-API-004]
related_adrs: [ADR-0028, ADR-0029]
---

# Sprint 01 workflow-decision security parity

## Claims boundary

This record proves the bounded T0367 adversarial security contract for approval and rejection. It proves authoritative authentication/RBAC ordering, requester-principal separation across sessions and owned API tokens, strict decision input, principal-scoped decision-key reuse suppression, terminal-state conflicts, non-mutating controlled failures, audit binding, log/UI redaction, and the affected browser error/role behavior.

It does **not** prove retained idempotent response replay. An exact retry receives `409 CHANGE_REQUEST_DECISION_CONFLICT`, not the first response. Canonical request hashing, method/path binding, response retention, expiration, endpoint-wide coverage, parallel-race proof, process-restart proof, and timeout-after-commit recovery remain T0446. JavaScript-readable local-storage sessions remain T0444. Frontend `permissions` versus Manager `scopes` parity remains B0009/T0385. T0364/T0365/T0366 still own independent QA, stable regression, and role-based UAT.

## Test-first failures

The security tests were written against the prior behavior and reproduced four separate failures before the production corrections were accepted:

- one principal could reuse the same key to append another approval or change approval into rejection;
- a store error containing a fake bearer value was written verbatim to Manager logs;
- self-rejection returned copy saying the requester could not “approve” their request;
- a Manager 500 message containing a fake bearer value was rendered by the console.

The pre-existing body-contract matrix already covered optional/empty bodies, field/type/malformed/trailing failures, exact 32 KiB success, 413 above the bound, and state/audit immutability. T0367 did not weaken or duplicate that contract.

## Accepted behavior

| Boundary | Accepted behavior | Evidence |
|---|---|---|
| Authentication and RBAC | Missing/invalid bearers return 401; DNS Operator, Auditor and App Owner return 403 before oversized input is decoded | `services/manager-api/internal/api/workflow_decision_security_test.go` |
| Requester separation | A requester cannot approve or reject their request through either their session or an API token owned by that user; denied audit binds actor/key without note/token leakage | `services/manager-api/internal/workflow/workflow.go`, `services/manager-api/internal/api/workflow_decision_security_test.go` |
| Decision-key scope | Reuse by one principal across same/different body, same/opposite action, session/API-token credentials, or request state returns one non-mutating workflow conflict; a distinct principal may use the same opaque key | `services/manager-api/internal/api/server_test.go`, `services/manager-api/internal/store/store.go` |
| PostgreSQL transaction | Key reservation, decision insert, request update, audit event and workflow event share one transaction; a conflict rolls the transaction back | `services/manager-api/internal/store/workflow_postgres.go` |
| Migration | Migration 020 creates the principal/key primary key and request index, and deterministically backfills the earliest historical principal/key decision without deleting approvals | `services/manager-api/migrations/020_workflow_decision_idempotency.sql` |
| State parity | Seed and PostgreSQL accept approval only while pending; terminal-state conflicts use `CHANGE_REQUEST_DECISION_CONFLICT` | `services/manager-api/internal/store/store.go`, `services/manager-api/internal/store/workflow_postgres.go`, `services/manager-api/internal/api/server.go` |
| Failure redaction | Store errors produce controlled 500 responses; bearer-shaped text is redacted in logs; state and audit do not change | `services/manager-api/internal/api/server.go`, `services/manager-api/internal/api/workflow_decision_security_test.go` |
| Browser errors | 403, 409, 500 and an accelerated real AbortController timeout render generic copy, no backend secret, no success toast and no retry | `hexdns-console/src/lib/api/client.ts`, `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts` |
| Browser role gate | A DNS Operator sees no decision controls on workflow/request-detail pages and sends no decision request; Manager RBAC remains authoritative | `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts` |
| OpenAPI | Optional note-only body, 400/401/403/404/409/413/500 responses, principal-scoped conflict-only reservation, and the retained-replay boundary are explicit | `services/manager-api/openapi/openapi.yaml` |

## PostgreSQL and DNS lab proof

`make lab-workflow-smoke` started the ordinary lab, applied all 20 Manager migrations to PostgreSQL, created a non-executing critical delete-zone probe, accepted its first approval, and rejected same-principal opposite-action reuse of the same key with `409 CHANGE_REQUEST_DECISION_CONFLICT`. Read-back remained `pending_approval` with exactly one decision, and direct PostgreSQL inspection found exactly one `workflow_decision_keys` row for probe request `55165e20-e3ca-416e-8119-7af50fbbcd41`.

The existing end-to-end workflow then remained green for request `45b6e78f-86e9-42af-920a-48de318079d6`: dnsdist returned `10.20.4.100` and disallowed external recursion returned `REFUSED`. `make lab-down` completed. This proves fresh/current lab migration and ledger behavior; it is not a dedicated historical-duplicate upgrade, rolling mixed-version writer, parallel-race, restart, or timeout-after-commit test.

## Executed evidence

```text
Focused same-key/store-log/self-reject/browser tests before correction  EXPECTED FAIL
Focused Manager decision-security tests after correction                 PASS
Full Manager package suite                                               PASS
Focused Playwright decision contract                                     PASS: 10/10
Focused ESLint and Prettier                                               PASS
Live PostgreSQL lab workflow/ledger probe                                PASS
Independent code/migration/security review                               ACCEPT
Dockerized production build and lint                                     PASS: 156 files, 0 errors, 21 existing warnings
Dockerized browser preparation and artifact scans                        PASS
Dockerized maintained browser aggregate                                  PASS: 40/40, 0 skipped/flaky/unexpected
Independent exact-project cleanup                                        PASS: 0 containers/volumes/networks
```

The accepted current-source aggregate used project `hexdns_frontend_4bac9408_t0395-4bac9408-48888`, source fingerprint `c6b9a651f2c9643a896599019c3a909905422c21a35a92a4ca5441c748080e11`, context SHA-256 `74f522d5e322d91cc23b6728409bf4c8027d0286ebe5bd74ccc0ac6c826607c3`, Manager image `sha256:7be3e4afd6dc9551a7743a65d3c490ad5591d4b3ccab28b20259115ddac3f714`, PostgreSQL image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`, and quality image `sha256:d168696290bf987592cb0cce7f104e9fae5668fdd52c1843575c8455b4b06c0a`.

Sanitized retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bac9408-48888.json`, SHA-256 `7e58b10ca532fd4d9914b8957621ce8d5fb1adac71f7ea556c7bd2ddfa80ee0d`. The run was network-capable on the populated same Docker daemon and therefore does not close deferred clean-target ARM64 task T0398.

## Compatibility and recovery

Migration 020 is additive and the current migration runner applies each ordered file transactionally before Manager startup. Historical approval rows remain unchanged; backfill only chooses the earliest reservation for a duplicate principal/key pair. There is no down migration or proven mixed-version rolling-writer protocol, so production rollout requires quiesced/migrate-before-Manager sequencing.

The correction does not activate, revert, or rewrite PowerDNS, Unbound, dnsdist, Agent desired state, certificate state, or a DNS serving generation. If deployment fails before Manager startup, repair or forward-fix the control-plane migration; do not delete uncertain reservations or replay a DNS side effect.

## Remaining non-passes

- T0446 must implement canonical request identity and retained response replay across every mutation, including concurrency, restart, expiration and timeout-after-commit.
- T0444 must replace/harden the browser local-storage bearer model and close CSRF/CSP/CORS/session/rate-limit requirements.
- B0009/T0385 must reconcile the frontend actor contract with Manager `type`/`scopes`; the browser role gate is convenience evidence only.
- T0364/T0365/T0366 remain independent QA, stable regression and UAT work.
- At this task's closure, request detail conflated loading/API failure/unknown ID and labelled approval “Approve & execute.” B0002/T0375 later corrected the action copy; B0024 state differentiation remains open. See `WORKFLOW_ACTION_SEMANTICS_IMPLEMENTATION.md`.
- Product, release and GA remain **NO-GO / UNVERIFIED**.
