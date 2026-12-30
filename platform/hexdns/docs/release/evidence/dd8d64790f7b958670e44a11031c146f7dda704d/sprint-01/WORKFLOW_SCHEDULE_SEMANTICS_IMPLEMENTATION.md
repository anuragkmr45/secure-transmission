---
title: HexDNS Sprint 01 workflow scheduling and manual-run implementation
status: bounded-dev-accepted
scope: HDNS-B0001 and HDNS-T0369 at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-14
supersedes: []
related_requirements: [FRD-WF-006, GA-CONTRACT-001, NFR-MAINT-002, NFR-OPS-001, PRD-FUNC-010, PRD-FUNC-011, TRD-API-004]
related_adrs: [ADR-0023, ADR-0028]
---

# Sprint 01 workflow scheduling and manual-run implementation

> Historical checkpoint: this document records B0001/T0369 before the durable worker. B0015/commit `098ce27` later replaced manual-only UI copy and added durable scheduling. See `DURABLE_WORKFLOW_SCHEDULER_IMPLEMENTATION.md`; old run identities remain historical evidence only.

## Accepted client correction

The workflow console now exposes Schedule only for an Approved request and sends the exact public `{ "scheduledFor": "<RFC3339>" }` object. Scheduling copy says that the timestamp is persisted without execution and that no background scheduler will run it. Scheduled requests expose Unschedule, whose request has no body. A future Scheduled request cannot be executed early; a bounded timer re-evaluates the due time without requiring navigation, and Execute becomes visible only after the saved time is due. Approved requests retain the separate immediate Execute action. Execute sends no body and its confirmation and success outcome require independent DNS verification rather than claiming bypass, snapshot, topology, provider application or publication.

Approval timeline mapping now reads Manager `approverDisplayName` and `note`, retains compatibility aliases, and maps only an explicit approved decision as approved. This prevents a comment from inflating the displayed approval count. Browser role visibility remains a convenience check; Manager authentication, `dns:apply`, state, time, idempotency-header and feature-flag guards remain authoritative.

Evidence:

- `hexdns-console/src/routes/_app.workflows.tsx:99-188,444-495,714-904`
- `hexdns-console/src/lib/api/queries.ts:415-469`
- `hexdns-console/e2e/specs/workflow-schedule-contract.spec.ts:1-257`
- workflow SHA-256 `e9d8c285370da6c9fc35b43b18d6960d4391706421f820fa3bfbe1a122284509`
- query mapper SHA-256 `3ac783133d0bcba65ce04d731a5f143c06b4ac944527eb7cdddf518216802240`
- browser contract SHA-256 `42bd049ca0457a492c8ff1cff48d89d51f62eee68fee04770b57f3989d84b213`

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`.

## Test-first and superseded candidates

The first Dockerized expected-behavior candidate, project `hexdns_frontend_4bac9408_t0395-4bac9408-66269`, reached the browser suite and failed on four real client contradictions: Pending exposed Schedule, Approved did not expose it, future Scheduled exposed Execute, and Manager approval `note` was not projected. Its fifth failure used Auditor, which cannot visit `/workflows`; that fixture was rejected and replaced with the route-visible non-apply DNS Operator role. The run is meaningful partial expected-red evidence, not a completed aggregate or pass.

Run `t0395-4bac9408-69151` later passed 45/45 but is superseded. Independent code review found that due eligibility advanced only on an unrelated React render, so a page left open could keep Execute hidden after the timestamp arrived. A bounded timer and deterministic Playwright Clock transition test corrected that defect before acceptance.

Classification: `VERIFIED_TEST`.

## Final Docker and Manager evidence

The exact command `make frontend-quality-all` passed for run `t0395-4bac9408-72782` and Compose project `hexdns_frontend_4bac9408_t0395-4bac9408-72782`:

| Check | Result |
|---|---|
| Source fingerprint | `d85a48ae21d7c4f45e3016a5c05ee62009907b0dec349401d30e525aee368418` |
| Build context | `54d24fb0178a3ee284da7f0e718335f05e59fa00f820b72370935811392c6235` |
| Quality image | `sha256:39b5c2055cc6176426879f21cb01b79590d40a620130b4ddca0f478d13fd344b` |
| Manager image | `sha256:7be3e4afd6dc9551a7743a65d3c490ad5591d4b3ccab28b20259115ddac3f714` |
| PostgreSQL image | `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| Build/lint | pass; 75 client JavaScript files; 157 files linted with 0 errors and 21 retained warnings |
| Browser contract | 46 discovered, executed and passed; 0 skipped, flaky or unexpected |
| Focused schedule contract | 6/6 pass, including deterministic no-navigation future-to-due transition |
| Artifact and browser scans | pass before and after the browser run and on retained evidence |
| Source/cleanup | unchanged source; 0 project/runner containers, volumes and networks |

Sanitized retained evidence is `.hexdns-airgap-work/frontend-quality-evidence/t0395-4bac9408-72782.json`, mode `0600`, SHA-256 `e9273295a67034bb4b17eb57a62dcd5d30c9c1efbf71963116085da4efa54a80`. A separate `scripts/ci/verify-project-cleanup.sh` invocation confirmed zero labeled project resources. The complete Manager suite also passed in immutable local `golang:1.22-alpine@sha256:1699c100...` with the repository mounted read-only and build caches confined to ephemeral memory.

Classification: `VERIFIED_RUNTIME`, `VERIFIED_TEST`.

## Security, recovery and acceptance boundary

Three independent reviews accepted the final code, QA evidence and security boundary at bounded Dev scope. The focused browser routes are intercepted. T0373 has since added reproducible fresh-project PostgreSQL schedule persistence, restart survival, due-batch and direct-execution operational evidence through the process-local mock provider. Neither artifact proves DNS publication or a real-role browser journey. T0370 owns endpoint-specific malformed/forbidden/conflict/timeout/failure QA, T0371 owns stable regression, and T0372/T0378 own real-role UAT.

Manager schedule/unschedule idempotency still lacks retained response replay, schedule decoding remains unbounded and does not reject trailing JSON, quorum/stale enforcement remains conditional as documented, browser tokens remain in local storage, and the workflow page still contains separately tracked unsupported audit/rollback evidence. None is claimed closed here.

This client/test correction changes no schema, persisted schedule, provider, desired state, certificate, Agent state or DNS-serving generation. Reverting it restores B0001 and must fail the maintained browser contract; DNS rollback is not applicable.

Product, release and GA remain **NO-GO / UNVERIFIED**.
