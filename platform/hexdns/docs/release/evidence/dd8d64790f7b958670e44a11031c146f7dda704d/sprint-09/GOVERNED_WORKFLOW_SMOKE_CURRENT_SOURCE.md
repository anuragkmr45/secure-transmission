---
title: Current-source governed DNS workflow smoke
status: bounded-runtime-evidence
scope: Change-request decision separation, approved workflow execution, DNS read-back, and air-gap refusal
owner_role: QA Engineer
last_reviewed_sha: b2d9729
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [PRD-FUNC-007, PRD-FUNC-011, TRD-API-003]
related_adrs: [ADR-0022, ADR-0024]
---

# Current-source governed DNS workflow smoke

## Outcome

The documented `make lab-up` → `make lab-workflow-smoke` → `make lab-down`
sequence passed against the current source. The smoke proved that a change
request is created and approved through separate workflow decisions, a reused
decision key is rejected, the approved A-record workflow reaches dnsdist and
returns the expected answer, and an external name remains `REFUSED` under the
strict air-gap policy.

## Evidence

Evidence:

- `scripts/dev/lab-workflow-smoke.sh:1-90` — starts the isolated Manager and
  requires the lab data-plane services.
- `scripts/dev/lab-workflow-smoke.sh:175-290` — creates the governed request,
  exercises decision-key reuse denial, and submits/approves the change.
- `scripts/dev/lab-workflow-smoke.sh:300-430` — executes the approved change,
  queries dnsdist, and verifies external recursion refusal.
- `services/manager-api/internal/api/server.go:1450-1690` — separates
  workflow decision, execution, ambiguous provider outcomes, and persisted
  recovery state.

## Verification

- `make lab-up` — pass; the lab data-plane and Manager dependencies started.
- `make lab-workflow-smoke` — pass; decision-key reuse failed closed, the
  request was created, the workflow-applied record answered through dnsdist,
  and `example.com A` returned `REFUSED`.
- `make lab-down` — pass; lab containers and network were removed.

## Boundary and remaining qualification

This is bounded laboratory workflow evidence. It does not prove Agent-only
publication, PowerDNS multi-RRset serving atomicity, durable response replay
across all API mutations, multi-node writer fencing, independent DNS
observation, HA/failover, DNSSEC, clean-target ARM64 qualification, UAT, or
production acceptance. Product, release, production, and GA remain
**NO-GO / UNVERIFIED**.
