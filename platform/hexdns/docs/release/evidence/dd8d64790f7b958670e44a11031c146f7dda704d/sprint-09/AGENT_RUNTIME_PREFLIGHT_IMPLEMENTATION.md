---
title: Agent runtime-mode preflight detection
status: bounded-implementation
scope: Report whether the Agent is running in a detected container or systemd environment
owner_role: Platform Engineer
last_reviewed_sha: a423caf
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0027]
---

# Agent runtime-mode preflight detection

## Outcome

Commit `a423caf` replaces the Agent preflight runtime-mode placeholder with a
truthful detection boundary. The check reports a pass when a container marker
or environment is present, or when systemd is PID 1. It warns when `systemctl`
is installed but PID 1 is another supervisor, and when neither runtime can be
identified. A detected runtime is not treated as proof that PowerDNS, Unbound,
or dnsdist is healthy or that service activation is permitted.

## Evidence

Evidence:

- `services/agent/internal/preflight/preflight.go:45-56` — includes runtime
  detection in the Agent configuration preflight checks.
- `services/agent/internal/preflight/preflight.go:149-187` — detects Docker/
  containerd markers and environment, reads `/proc/1/comm`, checks for
  `systemctl`, and returns pass/warn results without claiming activation.
- `services/agent/internal/preflight/preflight_test.go:5-34` — covers container,
  systemd PID 1, mismatched systemd supervisor, and unknown-runtime outcomes.

## Dockerized verification

- Focused Go 1.22 `go test ./internal/preflight` — pass.
- Dockerized `gofmt` on the changed Agent files and `git diff --check` — pass.

## Boundary and remaining qualification

This check is operational preflight evidence only. It does not enable service
reload, infer root privileges, validate daemon configuration, prove DNS serving
continuity, or replace independent outage/restart qualification. B0012 remains
**In Progress** and clean-target `HDNS-T0398` remains deferred/**Blocked**.
