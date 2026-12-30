---
title: HexDNS Sprint 01 request-detail route-parity evidence
status: implementation-and-current-source-docker-aggregate-accepted
scope: HDNS-B0023 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [FRD-WF-004, FRD-WF-005, GA-CONTRACT-001, PRD-FUNC-009, PRD-FUNC-010]
related_adrs: [ADR-0029]
---

# Sprint 01 request-detail route parity

## Claims boundary

This record proves the bounded frontend routing correction for `/requests` and `/requests/:id`. It proves that the list renders only on its exact path, the generated nested detail route renders through the parent outlet, list state survives child navigation, an unknown ID remains non-mutating, and the detail page sends the already accepted note-only decision bodies. It does not prove live object-level Manager authorization, truthful approval/execution copy, distinct loading/API-error/not-found presentation, scheduling, complete workflow UAT, DNS execution, production readiness, or offline qualification.

## Test-first evidence

Before the production route edit, the dynamic focused browser suite ran three tests. Direct detail navigation and list-link navigation both failed because the expected detail heading was absent; the independent workflow-page decision test passed. The failure occurred before any decision mutation and reproduced the parent-shadow defect.

The smallest production change imports `Outlet` and `useRouterState` in `hexdns-console/src/routes/_app.requests.tsx`, runs every existing hook unconditionally, and returns the child outlet whenever the pathname is not exactly `/requests`. The generated route tree was already correct and was not edited.

An initially strengthened list-state assertion clicked before React hydration and correctly failed instead of being promoted. The final test uses the repository's established AppShell hydration guard before interaction.

## Accepted behavior

| Boundary | Accepted behavior | Evidence |
|---|---|---|
| Direct navigation | `/requests/CR-E2E-DECISION-CONTRACT` renders the detail heading and decision controls | `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts` |
| List navigation | `/requests` renders the list; its request link reaches the nested child; the breadcrumb returns to the list | `hexdns-console/src/routes/_app.requests.tsx`, `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts` |
| State preservation | The selected `All` tab remains selected across child navigation and return | `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts` |
| Unknown ID | A successfully fetched list without the requested ID shows the existing local `Request not found.` state, exposes no approve/reject controls, and emits no decision request | `hexdns-console/src/routes/_app.requests.$id.tsx`, `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts` |
| Decision contract | Detail approve/reject calls send exact `{note: ...}` bodies and nonempty idempotency keys | `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts` |
| Hook safety | Parent hooks always run before the pathname/outlet branch | `hexdns-console/src/routes/_app.requests.tsx` |

## Executed evidence

```text
Focused browser red before route edit       EXPECTED FAIL: 2 failed, 1 passed
Focused browser after final correction      PASS: 3/3
Focused ESLint                              PASS: zero findings
Local production build                      PASS
Maintained exact-suite discovery            PASS: 33 tests in 8 files
Independent code/test review                ACCEPT
Dockerized build/lint/prepare/scans         PASS
Dockerized maintained browser aggregate     PASS: 33/33, zero skipped/flaky/unexpected
Independent exact-project cleanup           PASS: zero containers/volumes/networks
```

The accepted Docker run used project `hexdns_frontend_4bac9408_t0395-4bac9408-33733`, reviewed-source fingerprint `b891bbdce90ed265c2e7110dc0243235b21f1a05d8e6b3c98b13ceed37dbae8d`, build-context SHA-256 `3aebc8ed3a772003f57f4b792ed74094aca0497ba6aace5bd8e36164f2a9d69c`, Manager fixture image `sha256:c987f9e62928f2626f8935f8091482f00adafef9c8db698ae38ee13c16ab740a`, PostgreSQL fixture image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`, and quality image `sha256:40fe519f25853f2c538e6e3defcb8c010bf15e1a47a9dc03a3c227d3ee0dc168`. Sanitized retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bac9408-33733.json`, SHA-256 `13b3ba72edaa97c626ff24839833eb9dbb141669f6762fa65f63b5613c8aa31f`.

This was a network-capable same-daemon current-source run. It is not clean-daemon/offline ARM64 evidence and does not close T0398.

## Security and recovery

- Manager authentication, RBAC, requester separation, object scope, idempotency, audit, database and DNS behavior are unchanged.
- Frontend capability checks remain convenience gating; Manager authorization is authoritative.
- The unknown-ID assertion proves that this rendered state exposes no decision controls and sends no decision mutation.
- Reverting the parent selection restores a known route defect but changes no database, provider, certificate, Agent, desired state or DNS serving generation.

## Remaining non-passes

- `useChangeRequests` maps loading and API failure to an empty list, so the detail page conflates loading, collection failure and an unknown ID as `Request not found.`; this is tracked separately and is not called an error boundary.
- At this task's closure, the detail dialog still said “Approve & execute” while approval alone was sent. B0002/T0375 later corrected that separate defect; see `WORKFLOW_ACTION_SEMANTICS_IMPLEMENTATION.md`.
- Broader workflow security, QA, regression and UAT remain T0367/T0364/T0365/T0366.
- Product and GA remain **NO-GO / UNVERIFIED**.
