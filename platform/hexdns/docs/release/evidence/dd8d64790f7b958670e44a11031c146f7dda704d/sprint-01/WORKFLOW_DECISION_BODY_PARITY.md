---
title: HexDNS Sprint 01 workflow decision body-parity evidence
status: implementation-and-current-source-docker-aggregate-accepted
scope: HDNS-T0363 and the approval/rejection portion of HDNS-B0005 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [FRD-WF-005, GA-CONTRACT-001, NFR-MAINT-002, PRD-FUNC-010, TRD-API-004]
related_adrs: [ADR-0028, ADR-0029]
---

# Sprint 01 workflow decision body parity

## Claims boundary

This record proves the bounded approval/rejection request-body contract in the Manager and the four console decision call sites at T0363 closure. At that checkpoint it did not prove the request-detail route. The later B0023 route correction and current 33-test aggregate are recorded separately in `REQUEST_DETAIL_ROUTE_PARITY.md`. Neither record proves scheduling parity, truthful action copy, live PostgreSQL behavior, complete workflow UAT, DNS execution, publication, propagation, or production readiness.

The verified body contract is:

- a zero-byte body or `{}` means no note;
- otherwise the body is one JSON object whose only optional field is string `note`;
- whitespace-only input, top-level `null`, null/non-string `note`, legacy `reason`, unknown fields, malformed JSON and trailing values fail with `400 INVALID_JSON`;
- the encoded body is limited to 32 KiB and a larger body fails with `413 REQUEST_BODY_TOO_LARGE`;
- invalid or oversized input changes neither request state nor audit history;
- authorization, `approvals:approve`, idempotency and requester-principal separation remain authoritative server checks;
- approval/rejection records a decision only and never executes or publishes DNS.

## Test-first evidence

The Manager table test was added before the decoder correction. Its first Docker run failed on both endpoints for omitted bodies, trailing objects, trailing garbage, top-level `null`, and `note:null`. After the bounded decoder was implemented, independent review found a whitespace-only false acceptance and missing size bound; that earlier green candidate was rejected and superseded.

The console test was also added before the four call-site edits. Its clean red run failed on exact received `{reason: ...}` bodies versus expected `{note: ...}` bodies. A first dynamic request-detail attempt separately showed that `/requests/:id` renders the parent requests page; that routing defect is not converted into pass evidence here.

## Accepted implementation

| Boundary | Accepted behavior | Evidence |
|---|---|---|
| Manager decoder | Reads at most 32 KiB, accepts only zero bytes as omission, rejects null/whitespace/unknown/malformed/trailing input, and uses no shared mutable state | `services/manager-api/internal/api/server.go` |
| Manager handlers | Approve and reject alone use the optional decoder; mandatory-body endpoints retain the existing decoder | `services/manager-api/internal/api/server.go` |
| Manager failure behavior | Positive and negative matrices cover both endpoints; invalid and oversized bodies preserve request state and exact audit count | `services/manager-api/internal/api/server_test.go` |
| OpenAPI | Optional object body, `note` only, 32 KiB description, 400 and 413 responses | `services/manager-api/openapi/openapi.yaml` |
| Workflow console page | Routed browser test captures exact note-only bodies and nonempty idempotency headers | `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts` |
| Request-detail source | Deterministic source assertion covers its two currently unreachable decision calls | `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts` |
| Stable discovery | The spec is in the API project and maintained `e2e:full-contract` file list | `hexdns-console/playwright.config.ts`, `hexdns-console/package.json` |

## Executed evidence

```text
Manager focused red                         FAIL as expected on the baseline mismatch
Manager focused corrected Docker test       PASS
Manager full Docker package suite            PASS
Console focused red                          FAIL 2/2 solely on reason versus note after isolating the routing defect
Console focused corrected browser test       PASS 2/2
Console focused ESLint                       PASS
Maintained exact-suite discovery              PASS: 32 tests in 8 files
Independent Manager review                   ACCEPT after whitespace/size/audit corrections
Independent frontend review                  ACCEPT with request-detail runtime explicitly excluded
Independent final bounded-closure QA          ACCEPT; security/QA/regression/UAT rows remain open
Dockerized current-source build/lint/prepare  PASS
Dockerized maintained browser aggregate       PASS: 32/32, zero skipped/flaky/unexpected
Artifact/secret scans and project cleanup      PASS
```

The accepted aggregate used project `hexdns_frontend_4bac9408_t0395-4bac9408-25354`, reviewed-source fingerprint `a0e0afd807830c107ca655355bfb094dd7489b5294e9278a2c2653f49ae28bd4`, Manager fixture image `sha256:c987f9e62928f2626f8935f8091482f00adafef9c8db698ae38ee13c16ab740a`, and frontend quality image `sha256:365cd8b86eb7094954c7c9c2b23238470f01bcb152d0ad0319a338b300648f80`. Its sanitized retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bac9408-25354.json`, SHA-256 `70ae7ad08ae82d2cbc7e0c3b10eed082ab0390671e0d901af6daeaf14c3cca5d`; an independent exact-project inventory found no remaining containers, volumes or networks.

The acquisition/build phase downloaded the declared ARM64 PostgreSQL, Bun and Playwright images and spent about 740 seconds installing frozen dependencies. This is current-source Docker QA, not offline/clean-daemon evidence and not a substitute for blocked T0398.

The separate adversarial security closure, independent scenario QA, stable cross-layer regression and role-based UAT remain owned by T0367/T0364/T0365/T0366. The current aggregate pass does not silently close those rows.

## Security, compatibility and recovery

- Permission, idempotency and requester separation ordering is unchanged and remains server-side.
- Invalid bodies are rejected before request lookup or store mutation and add no audit event.
- The body limit bounds memory and persisted-note exposure for these endpoints.
- The frontend correction is a breaking fix only for the previously invalid `reason` payload; the documented/OpenAPI `note` contract is authoritative.
- Reverting this code changes no DNS serving state, but restores a known fail-open/contract defect and must fail the focused tests.
- No database migration, provider operation, certificate, secret, desired state, Agent operation, DNS reload or serving generation is involved.

## Remaining non-passes

- The T0363 checkpoint excluded request-detail runtime; subsequent B0023 evidence now proves the nested route and exact detail-page decision calls without rewriting the historical 32-test T0363 run.
- At this task's closure, request detail still labelled approval as “Approve & execute” even though approval did not execute. B0002/T0375 later corrected that separate defect; see `WORKFLOW_ACTION_SEMANTICS_IMPLEMENTATION.md`.
- Scheduling still sends `scheduled_for` while Manager expects `scheduledFor`.
- Broader authorization, timeout/conflict, regression and user-acceptance evidence remains owned by T0367, T0364, T0365 and T0366.
- Product and GA remain **NO-GO / UNVERIFIED**.
