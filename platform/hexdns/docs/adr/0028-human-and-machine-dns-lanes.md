---
title: Human-Governed and Policy-Preapproved Machine DNS Lanes
status: proposed
scope: HexDNS Version 1 governance and ACME DNS-01 automation
owner_role: Product Manager and Security Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: []
related_requirements: [BRD-MAT-009, PRD-MAT-009, FRD-MAT-009, NFR-MAT-009, TRD-MAT-009, GA-MAT-009, PRD-FUNC-010, PRD-FUNC-011, NFR-OPS-001, GA-CONTRACT-001]
related_adrs: [ADR-0020, ADR-0022, ADR-0023]
---

# ADR 0028: Human-Governed and Policy-Preapproved Machine DNS Lanes

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and implementation evidence remain pending.

## Context

Human workflow approval exists. ACME DNS-01 is correctly narrow—TXT under `_acme-challenge`, bounded TTL, zone-scoped token and automation ownership—but directly synchronizes PowerDNS through Manager. Machine automation must not gain general record rights or become an unfenced second writer.

## Decision

- All ordinary human changes use the governed workflow.
- Within the human lane, approval, rejection, scheduling and execution are distinct authorized commands. Approval alone records quorum evidence and never schedules, executes, calls a provider or claims DNS publication. Scheduling accepts exactly one bounded JSON object containing canonical future `scheduledFor` and atomically persists control-plane timing/history plus a durable job; it still performs no inline provider call. Unschedule, execute and `run-due` accept zero request-body bytes. When scheduler, DNS-execution and worker flags are enabled, Manager may claim the job when due; otherwise an operator uses the authorized `run-due` compatibility scanner or separate due execute operation.
- Schedule and unschedule state transitions fail closed unless the database row is still Approved or Scheduled respectively. Durable jobs use expiring claim tokens, stable execution identity, per-zone order, bounded retry and restart/dead-letter reconciliation. Unexpired claims are not recovered by peer workers, and ambiguous post-start work is not blindly replayed. Execution reserves a globally scoped key and changes the request to Executing only in the same transaction that rechecks status, exact scheduled time and due eligibility. Reuse is a conflict, not retained response replay. Complete retained-result replay remains T0446; claim heartbeat and production worker topology remain open acceptance concerns.
- For schedule, unschedule and execute, the console must treat every mutation response as unverified until a read-only Manager refresh observes the exact expected request state and, for scheduling, the same instant. Network errors, timeouts, 5xx responses and contradictory success envelopes keep only that request's actions locked and trigger no mutation retry. Those locks are intentionally in-memory and do not survive reload or process restart; they are a bounded safety control, not T0446 durability.
- Machine lanes are explicit policy objects defining principal, zones, owner-name pattern, types, TTL, rate, lifetime, idempotency, audit and emergency disable.
- ACME DNS-01 is policy-preapproved without per-challenge human approval but uses complete RRset generations, outbox and the same fenced Agent writer after cutover.
- Cleanup removes only matching automation-owned values and preserves all siblings/manual values.
- Machine principals never receive broad `records:write`, zone, topology, DNSSEC or break-glass permission.
- The ACME client/controller owns order and renewal scheduling, the workload owns private-key generation/storage and certificate installation, and the private CA owns authorization validation and issuance. HexDNS only governs and deploys the temporary challenge TXT lifecycle; workload certificate/key material never enters HexDNS APIs, databases, logs, backups or support bundles.
- Agent identity certificate renewal and Manager/console/DNS-transport TLS rotation are separate lifecycles governed by ADR-0031 and operational service-activation policy. They do not use this workload DNS-01 lane implicitly.

## Migration and recovery

Add automation policy/principal metadata, shadow ACME deployment through the new ledger, compare provider state, then remove its direct provider path. Disabling the lane fails closed for issuance while retaining audited exact cleanup/expiry.

## Verification required

- Prohibited type/name/zone/TTL/permission denial.
- Complete TXT sibling preservation.
- Duplicate present and cleanup idempotency.
- Emergency disable and rate/lifetime enforcement.
- No raw challenge value in logs/evidence.
- No workload certificate or private-key material in HexDNS requests, state, logs, backups or evidence.
