---
title: Agent preflight data-directory custody
status: bounded-implementation
scope: Prevent the writable-directory preflight probe from following symlinked paths
owner_role: Platform Engineer
last_reviewed_sha: e0136cd
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0027]
---

# Agent preflight data-directory custody

## Outcome

The Agent preflight writable-directory check now validates every existing path
component before and after directory creation. A symlink or non-directory
component fails closed before the temporary probe file is created, keeping
preflight behavior aligned with the Agent's state-file custody boundary.

## Evidence

Evidence:

- `services/agent/internal/preflight/preflight.go:120-164` — validates the
  configured state path before `MkdirAll`, revalidates it after creation, and
  rejects symlinked/non-directory ancestors with `Lstat`.
- `services/agent/internal/preflight/preflight_test.go:78-112` — proves a
  symlinked state path is rejected without writing through to the real target,
  and a new directory receives and removes a temporary probe successfully.
- `services/agent/internal/state/state.go:126-150` — existing state persistence
  applies the same fail-closed ancestor policy; this slice keeps preflight from
  reporting a misleading writable result before persistence begins.

## Dockerized verification

- `make test-agent` — pass for every Agent package.
- Dockerized Go 1.22 `gofmt` on the changed files — pass.
- `git diff --check` — pass.

## Boundary and remaining qualification

This is local preflight path custody only. It does not prove disk-capacity
policy, privileged filesystem race resistance, service activation, effective
DNS-daemon health, production permissions, or independent runtime acceptance.
B0012 remains **In Progress** and clean-target `HDNS-T0398` remains deferred/
**Blocked**.
