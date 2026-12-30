---
title: Agent service-health smoke
status: bounded-runtime-evidence
scope: Current-source desired-state delivery, restart continuity, and apply-result idempotency
owner_role: QA Engineer
last_reviewed_sha: c845000
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-MAT-008, NFR-OPS-004]
related_adrs: [ADR-0011, ADR-0027]
---

# Agent service-health smoke

## Outcome

The documented `make lab-up` → `make lab-service-health-smoke` →
`make lab-down` sequence passed against the current source. The smoke applied
the migration backfill, started the Manager with a dev-local desired-state
signing key, pinned that public verification key for the Agent, enrolled a
node, restarted the Manager while a desired-state claim was active, promoted a
configuration, and verified that the retained delivery stayed idempotent while
unissued and mismatched apply-result reports were rejected.

## Evidence

Evidence:

- `scripts/dev/lab-service-health-smoke.sh:64-85` — verifies the migration
  backfill and append-only delivery/audit protections before starting the
  runtime path.
- `scripts/dev/lab-service-health-smoke.sh:180-246` — starts the Manager,
  pins the desired-state verification key, and enrolls the Agent node.
- `scripts/dev/lab-service-health-smoke.sh:300-343` — restarts the Manager
  with an active claim and checks retained delivery state.
- `scripts/dev/lab-service-health-smoke.sh:450-485` — rejects unissued and
  mismatched apply reports and prints the bounded PASS result.

## Verification

- `make lab-up` — pass; lab containers and network started. The expected
  linux/amd64 Unbound image warning was emitted on the linux/arm64 host.
- `make lab-service-health-smoke` — pass; configuration
  `slice13-service-health-1784412599` was promoted and restart/idempotency
  checks passed.
- `make lab-down` — pass; lab containers and network were removed.

## Boundary and remaining qualification

This is current-source laboratory evidence. The default service controller
still skips real daemon reload unless explicitly enabled. The smoke does not
prove effective PowerDNS, Unbound, or dnsdist activation, an independent DNS
client answer, production mTLS reconnect, writer fencing, multi-node failover,
rollback resistance, clean-target ARM64 qualification, UAT, or production
acceptance. `HDNS-B0012` and `HDNS-B0013` therefore remain **In Progress**;
product, release, production, and GA remain **NO-GO / UNVERIFIED**.
