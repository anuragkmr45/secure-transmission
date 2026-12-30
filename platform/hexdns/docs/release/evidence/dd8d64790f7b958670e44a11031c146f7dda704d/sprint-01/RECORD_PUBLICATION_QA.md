---
title: HexDNS Sprint 01 record-publication independent QA evidence
status: bounded-current-source-runtime-accepted
scope: HDNS-T0381 at source commit 2cb1044fca7162b58445520fcb0402eadd3451ee
owner_role: QA Lead
last_reviewed_sha: 2cb1044fca7162b58445520fcb0402eadd3451ee
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-BIZ-002, FRD-DNS-004, FRD-DNS-005, FRD-DNS-006, GA-CONTRACT-001, NFR-OPS-001, PRD-FUNC-007, PRD-UX-006]
related_adrs: [ADR-0022, ADR-0028]
---

# Sprint 01 record-publication independent QA

## Claims boundary

This record accepts HDNS-T0381 at a bounded QA scope. A black-box client exercised the public Manager record API against a freshly migrated PostgreSQL database, and the maintained browser aggregate exercised the record drawer's truthful Manager-only outcomes and failure presentation. Together they prove that record CRUD persists control-plane state while remaining separate from workflow creation and DNS apply.

They do not prove PowerDNS or another provider was changed, an Agent activated configuration, dnsdist or Unbound reloaded, a DNS client received the record, or Manager state converged with serving state. The API run used the process-local mock provider without invoking it. The browser cases intercepted Manager routes and were not a live browser-to-PostgreSQL journey. Production, release, RC and GA remain **NO-GO / UNVERIFIED**.

## Review and rejected run

Commits `518a920` and `2cb1044` add and correct the isolated QA harness. The first execution was rejected because the harness expected a soft-disabled value to remain in the active-list projection. The production API intentionally filters disabled values. The corrected committed harness verifies the updated active value before disable, then verifies PostgreSQL soft-disable state and absence from the active list. No product code was changed to make the QA pass.

The harness rejects ambient Compose/image overrides, pins locally approved immutable image IDs, creates a unique project, keeps Manager without a host-published port, uses internal-only networks, and runs the client as non-root with a read-only root filesystem, all capabilities dropped, `no-new-privileges`, and bounded PID/memory/tmpfs settings. Credentials are sent through files and standard input, Manager logs are scanned for generated secrets, the source fingerprint must remain stable, and exact project cleanup must reach zero containers, volumes and networks.

## Fresh PostgreSQL/API matrix

Command: `make lab-record-publication-qa`

| Scenario | Result | Persistence/audit assertion |
|---|---:|---|
| Create, update, active read-back, disable and disabled-list projection | `4` accepted operations/checks | PostgreSQL held the edited TTL/value/owner, then `record_values.disabled=true` and `record_sets.status=disabled`; the active API list omitted the disabled value |
| Malformed create | `1` controlled `400 INVALID_JSON` | Record count unchanged |
| Unauthenticated and read-only create | `2` controlled `401`/`403` | Record count unchanged; two denied audit events observed |
| Duplicate value | `1` controlled `409 DUPLICATE` | Exactly one conflicting value persisted |
| Pre-commit client timeout | `1` timeout, zero retry | Locked transaction committed no timeout record and no successful timeout audit |

The fresh database applied all `23` ordered migrations and included migration 023. Final counts were `2|2|4|0|0|0`: two record sets, two record values, four successful record CRUD audit events, zero change requests, zero configuration versions and zero successful `dns.apply` audits. This is evidence of control-plane separation, not evidence of serving-state publication.

```text
Run                         t0381-2cb1044f-1784125151-62690
Repository HEAD             2cb1044fca7162b58445520fcb0402eadd3451ee
Source fingerprint          2fb598a4a9eb2f4f3ac9cd1b7595b1fc1aff8ca6d5f5bcf4c727f669988b6fef
Manager image               sha256:28227e08c0aa0e584c37d660b07bdf41642c133082cc858d0a8cd955c0d17267
PostgreSQL image            sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777
QA client image             sha256:6c468ac98e7f8483a2dbd063c6d162b716620863f9a440ec8f4aad80d6d7bac0
Evidence SHA-256            b3f94de26072c148c7ec9ebe0dcb7b5277377cbd2d4aefae3985de94b183c00e
Cleanup                     0 containers, 0 volumes, 0 networks
```

The sanitized local record is `.hexdns-airgap-work/record-publication-qa-evidence/t0381-2cb1044f-1784125151-62690.json`. It is a local runtime artifact rather than a tracked release bundle; its digest binds this description to the accepted run.

## Browser and broader regression matrix

The exact committed-source `make frontend-quality-all` aggregate passed client and SSR builds, lint with zero errors, artifact and browser-secret scans, version parity and all `141/141` Playwright cases with zero skipped, flaky or unexpected outcomes. The seven record cases cover Manager-only create/edit/disable wording, permission-hidden mutation/apply controls, sanitized malformed/forbidden/conflict/timeout results, no mutation retry, no raw backend error rendering, BFF cookie-session requests without a browser bearer, and zero intercepted workflow/provider side effects.

```text
Run                         t0395-2cb1044f-63330
Source fingerprint          2fb598a4a9eb2f4f3ac9cd1b7595b1fc1aff8ca6d5f5bcf4c727f669988b6fef
Quality image               sha256:6c468ac98e7f8483a2dbd063c6d162b716620863f9a440ec8f4aad80d6d7bac0
Manager image               sha256:28227e08c0aa0e584c37d660b07bdf41642c133082cc858d0a8cd955c0d17267
PostgreSQL image            sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777
Evidence SHA-256            3903f2033db7eaf8cdb210e78d27a600176b9688157118f2332d018d18886801
Cleanup                     0 project containers, 0 project volumes, 0 project networks
```

The sanitized local record is `.hexdns-airgap-work/frontend-quality-evidence/t0395-2cb1044f-63330.json`. This network-capable same-daemon result is not the separately blocked T0398 initially empty ARM64 clean-target qualification.

## Security and recovery classification

- Authentication and Manager RBAC were exercised through public HTTP for missing, writer and read-only credentials. Browser permission checks remain convenience controls; Manager authorization is authoritative.
- Malformed, forbidden, duplicate and timeout paths made no unintended record mutation. The browser rendered fixed sanitized outcomes and did not retry mutations.
- The accepted timeout proves only cancellation before commit. It does not classify timeout-after-commit ambiguity or retained idempotent response replay.
- The task created only disposable Manager/PostgreSQL state. Exact cleanup is the applicable recovery action; no provider or DNS serving state existed to roll back.
- Stable promotion belongs to T0382 and role-based UAT belongs to T0383. B0003 remains In Progress until those independent stages complete.

## Evidence

- `Makefile:173-174`
- `scripts/dev/lab-record-publication-qa.sh:101-173`
- `scripts/dev/lab-record-publication-qa.sh:289-315`
- `scripts/dev/lab-record-publication-qa.sh:344-428`
- `scripts/dev/lab-record-publication-qa.sh:469-643`
- `hexdns-console/e2e/specs/record-publication-truth.spec.ts:170-436`
- `services/manager-api/internal/api/server.go:764-853`
- `services/manager-api/internal/store/postgres.go:770-921`

Classification: `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `BOUNDED_QA`.
