---
title: Agent time-synchronization preflight detection
status: bounded-implementation
scope: Report whether a supported local time service reports synchronization before Agent operations
owner_role: Platform Engineer
last_reviewed_sha: 13dfa99
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0027]
---

# Agent time-synchronization preflight detection

## Outcome

The Agent preflight now performs a read-only, timeout-bounded synchronization
probe. It prefers `timedatectl show --property=NTPSynchronized --value` and
falls back to `chronyc tracking` when `timedatectl` is unavailable. A positive
report is a pass; an explicit unsynchronized report or an unavailable/failed
probe is a warning. The check does not configure a time source, change the
clock, or claim trusted-time or production certificate validity.

## Evidence

Evidence:

- `services/agent/internal/preflight/preflight.go:32-40` — includes the
  operational time-sync check in the default preflight set.
- `services/agent/internal/preflight/preflight.go:188-235` — resolves the
  supported local tools, limits each command to two seconds, parses only safe
  status values, and avoids returning command output in the check detail.
- `services/agent/internal/preflight/preflight_test.go:36-74` — covers positive
  and negative `timedatectl` results, output-redaction behavior, aligned
  `chronyc` spacing, and unsynchronized/unavailable chrony results.

## Dockerized verification

- `make test-agent` — pass for every Agent package.
- Dockerized Go 1.22 `gofmt` on the changed files — pass.
- `git diff --check` — pass.

## Boundary and remaining qualification

This is a local operational signal only. It does not establish a trusted time
authority, configure NTP/chrony, prove clock accuracy, or replace independent
certificate, DNSSEC, TLS, outage, or production qualification. B0012 remains
**In Progress** and clean-target `HDNS-T0398` remains deferred/**Blocked**.
