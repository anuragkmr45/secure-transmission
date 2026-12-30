---
title: HexDNS V1 Control-Plane Intent and Agent-Only Normal Writer
status: proposed
scope: HexDNS Version 1 DNS mutation authority
owner_role: Principal Architect
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: [ADR-0002 provider-writer clauses, ADR-0003 direct-apply clauses, ADR-0004 provider-execution clauses]
related_requirements: [BRD-MAT-001, PRD-MAT-001, FRD-MAT-001, NFR-MAT-001, TRD-MAT-001, GA-MAT-001]
related_adrs: [ADR-0021, ADR-0023, ADR-0024]
---

# ADR 0020: HexDNS V1 Control-Plane Intent and Agent-Only Normal Writer

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and implementation evidence remain pending.

## Context

At `dd8d647`, Manager workflow execution, `/dns/apply`, and ACME DNS-01 provider synchronization can call PowerDNS. The Agent processes node configuration through `poll-once` and is not the normal record writer. Multiple normal writer paths prevent durable ordering, partition-safe ownership and unambiguous recovery.

Evidence:

- `services/manager-api/internal/api/server.go:1203-1352`
- `services/manager-api/internal/api/server.go:1970-2031`
- `services/manager-api/internal/api/acme_dns01.go:471-502`
- `services/agent/cmd/hexdns-agent/main.go:206-347`

## Decision

HexDNS V1 will evolve in place so that:

- Manager owns validation, policy, approval, audit, immutable desired state and deployment coordination.
- A node-scoped, zone-authorized and fenced Agent is the only normal writer of local hidden-primary serving state after cutover.
- Manager normal direct PowerDNS mutation is disabled after canary parity, and the central Manager does not regain a PowerDNS API credential or route for break glass.
- Emergency mutation uses the same node-local Agent/writer-gateway boundary as normal work. A separately authorized Manager or offline recovery authority may issue a signed, expiring, zone-scoped break-glass envelope after step-up/dual-control approval, but neither it nor a node operator calls PowerDNS directly.
- The node-local gateway accepts break glass only under the current recovery epoch and an exclusive zone epoch/lease/fence after normal claims are quiesced. It durably records the actor, authority, reason, scope, TTL, before/after hashes and result, then requires independent reconciliation.
- ACME DNS-01 remains a policy-preapproved intent lane but uses the same fenced Agent delivery boundary after cutover.

## Consequences

The Agent protocol, runtime, persistence and authorization become production-critical. Manager/PowerDNS network access can be reduced. Existing provider code remains during migration and testing but is not the target normal writer.

## Migration and recovery

Use shadow and canary modes before disabling Manager writes. Break glass cannot create a second writer: it is a distinct authorization mode on the same node-local mutation gateway and cannot run concurrently with a normal Agent claim. If the gateway, current fence or signed emergency authority is unavailable, mutation is denied while existing DNS continues serving. Recovery creates a newer generation; it does not reactivate an old writer or decrement generation/serial.

## Verification required

- Manager direct mutation denied after cutover.
- Central Manager and operator identities have no PowerDNS credential or network path; normal and emergency calls are both observable at the node-local gateway.
- Agent mutation limited to signed assigned zones.
- Two-writer and stale-writer tests fail closed.
- Break-glass overlap, expiry, wrong-zone, stale-fence and direct-provider-bypass tests fail closed and retain immutable evidence.
- Manager outage leaves last-verified DNS serving.
- ACME principal remains unable to mutate non-challenge data.
