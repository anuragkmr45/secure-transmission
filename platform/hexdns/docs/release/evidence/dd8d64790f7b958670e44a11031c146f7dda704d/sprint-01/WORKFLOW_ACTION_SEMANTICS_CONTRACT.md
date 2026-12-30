---
title: HexDNS Sprint 01 workflow action-semantics contract
status: bounded-documentation-contract-accepted
scope: HDNS-T0379 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Technical Writer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [BRD-STK-003, GA-CONTRACT-001, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, PRD-UX-002, PRD-UX-006]
related_adrs: [ADR-0004, ADR-0005, ADR-0028]
---

# Sprint 01 workflow action-semantics contract

## Decision

Approval, rejection, scheduling and execution are separate commands. Every console label, confirmation, success message and test must name the command it actually invokes. Approval alone records an approval and may satisfy quorum; it never schedules, executes, calls a DNS provider or proves DNS publication.

This is a documentation and OpenAPI contract freeze for T0379. At the time of that freeze it did not correct executable console behavior or close B0002/T0375, T0366/T0378 UAT, scheduling-field parity, provider cutover, production or GA. The later bounded B0002/T0375 implementation is recorded separately in `WORKFLOW_ACTION_SEMANTICS_IMPLEMENTATION.md`.

## Verified current interface

| Command | Current route guard | Current handler effect | Publication boundary |
|---|---|---|---|
| Approve | `approvals:approve` | strict optional note, requester separation, approval/quorum and audit transaction | no execute/provider call |
| Reject | `approvals:approve` | strict optional note, requester separation, rejection and audit transaction | no execute/provider call |
| Schedule | `dns:apply` | validates future `scheduledFor` and stores schedule metadata | no execute/provider call |
| Run due | `dns:apply` plus scheduler flag | explicitly enumerates due requests and invokes the separate execution path | manual invocation only; no background loop |
| Execute | `dns:apply` plus execution flag | checks quorum/state/staleness and invokes the configured current provider path | distinct mutation; target Agent-only writer cutover remains future work |

Evidence:

- `services/manager-api/internal/api/server.go:483-488`
- `services/manager-api/internal/api/server.go:1023-1354`
- `services/manager-api/internal/config/config.go:145-152`
- `deploy/lab/docker-compose.yml:320`
- `deploy/onprem/docker-compose.vm1-management.yml:39`

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIG`.

The OpenAPI descriptions now state the same no-execute boundary for approve/reject, the no-execute boundary for schedule, and the separate execution guard. A focused static regression first failed against the prior ambiguous descriptions and now binds those four descriptions.

Evidence:

- `services/manager-api/openapi/openapi.yaml:1192-1283`
- `scripts/quality/tests/test_validators.py`

Classification: `VERIFIED_CONFIG`, `VERIFIED_TEST`.

## Preserved executable contradictions

At the T0379 freeze, the workflow page already used distinct approval and execution buttons and endpoints while request detail did not: its dialog said “Approve and execute this change?”, promised immediate or scheduled live-DNS application, confirmed “Approve & execute”, and reported that the request was queued, while the handler called only `/approve`.

The adjacent scheduling UI is also not accepted by this contract: it sends `scheduled_for` rather than Manager `scheduledFor`, exposes scheduling for a pending fixture, hard-codes a displayed window that differs from its payload, and has no background scheduler. Its execute dialog makes snapshot/DC1/DC2/bypass claims that are not established by the current Manager contract. Those scheduling issues remain T0369 and are not silently folded into T0379.

Evidence:

- `hexdns-console/src/routes/_app.workflows.tsx:429-452`
- `hexdns-console/src/routes/_app.workflows.tsx:682-775`
- `hexdns-console/src/routes/_app.requests.$id.tsx:177-215`
- `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts:122-151`

Classification: `CONTRADICTED`, `VERIFIED_CODE`, `VERIFIED_TEST`.

The browser contract at the T0379 freeze asserted the misleading request-detail text; its then-green 40-test aggregate therefore preserved rather than resolved B0002. T0375 was required to replace the label, description and approval-success copy, prove approval emitted exactly one `/approve` call and zero schedule/execute calls, preserve authoritative Manager permission and execution guards, and remove the rejection copy’s unimplemented requester-notification claim.

## Post-contract implementation update

B0002/T0375 later satisfied that bounded executable requirement. The current request-detail source uses approval-only labels and outcomes, the rejection path makes no notification claim, and the maintained intercepted browser contract observes approval, rejection, schedule, execute and run-due routes while permitting only the selected decision call. Exact runtime evidence and independent review are in `WORKFLOW_ACTION_SEMANTICS_IMPLEMENTATION.md`. T0366/T0378 real-API role UAT and T0369 scheduling/execution UI corrections remain open.

## Recovery and acceptance boundary

These documentation/OpenAPI changes mutate no database, provider, certificate, desired state, Agent or DNS serving generation. Reverting them restores an ambiguous public contract and must fail the focused static regression.

T0366/T0378 acceptance requires a distinct real-API role journey after B0002/T0375. The maintained intercepted Playwright contract remains regression evidence, not Product Manager UAT. B0024 loading/API-error/not-found differentiation is outside the bounded known-request action-copy correction unless separately completed.

Product, release and GA remain **NO-GO / UNVERIFIED**.
