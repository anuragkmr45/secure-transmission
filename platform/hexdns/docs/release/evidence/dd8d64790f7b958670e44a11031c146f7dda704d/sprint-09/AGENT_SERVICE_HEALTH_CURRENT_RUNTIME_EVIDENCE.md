---
title: Current Agent service-health runtime smoke
status: current-source runtime evidence
source_sha: 4daf67d98129310ac53014a32e9009214fa3cc2e
scope: Agent service-health, signed desired-state key pinning, immutable delivery ledger, active claim restart behavior, claim renewal, and fail-closed apply-result reports
owner_role: QA Engineer
last_reviewed_sha: 4daf67d98129310ac53014a32e9009214fa3cc2e
last_reviewed_date: 2026-07-27
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_SERVICE_HEALTH_SMOKE_IMPLEMENTATION.md
related_requirements: GA-DNS-004;NFR-SEC-007
related_adrs: ADR-0023;ADR-0028
---

# Current Agent Service-Health Runtime Smoke

## Result

The supported sequence `make lab-up`, `make lab-service-health-smoke`, and
`make lab-down` passed at committed source
`4daf67d98129310ac53014a32e9009214fa3cc2e`.

The smoke verified migration `027_node_desired_state_deliveries.sql` backfill
and append-only guards, ran current Manager migrations, started Manager API with
dev-local CA and desired-state signing, pinned the Manager desired-state
verification key for the Agent, enrolled node
`9d9ac82b-8939-4b03-a36f-c3ba42a88b75`, promoted
`slice13-service-health-1785160388` through a health-gated Agent apply, restarted
Manager API with an active desired-state claim, verified retained delivery
idempotency after replacement, and verified unissued plus mismatched apply
reports fail closed.

## Evidence

Observed smoke output included:

- `lab-service-health-smoke: verifying migration 027 upgrade backfill and append-only guards`
- `lab-service-health-smoke: starting Manager API with dev-local CA and desired-state signing`
- `lab-service-health-smoke: pinning the Manager desired-state verification key for the Agent`
- `lab-service-health-smoke: agent enrolled node 9d9ac82b-8939-4b03-a36f-c3ba42a88b75`
- `lab-service-health-smoke: restarting Manager API with an active desired-state claim`
- `lab-service-health-smoke: config slice13-service-health-1785160388 promoted; its retained delivery remained idempotent after replacement, while unissued and mismatched reports failed closed`
- `lab-service-health-smoke: PASS`

The smoke also verified these runtime invariants through public Manager/Agent
paths and PostgreSQL checks:

- Manager node health retained passed `healthGateStatus`, `dnsProbeStatus`, and
  `validationStatus`.
- Node health retained the issued desired-state delivery identity.
- Agent local state did not retain claim material after Manager acknowledgement.
- Two issued desired-state delivery ledger rows were retained.
- The delivery ledger rejected update attempts.
- A live desired-state claim remained unstealable after Manager restart.
- Claim renewal returned a bounded authoritative lease window.
- Mismatched apply-result reports failed closed instead of mutating the active
  delivery.

## Cleanup

After preserving this evidence summary, `make lab-down` removed the run-owned
lab containers and `lab_lab` network. The remaining named volumes
`lab_manager-db-data` and `lab_pdns-db-data` were removed explicitly.
Post-cleanup audits found no project-scoped lab/HexDNS containers, volumes or
images, and no audited transient workspace artifacts.

## Scope Limits

This is bounded same-daemon ARM64 Docker lab evidence. It does not prove live
production mTLS reconnect, revocation distribution, CA rollover,
signing-key custody/rotation ceremony, workload-certificate lifecycle,
multi-replica continuity, production service reload, independent QA/UAT,
release, or GA.
