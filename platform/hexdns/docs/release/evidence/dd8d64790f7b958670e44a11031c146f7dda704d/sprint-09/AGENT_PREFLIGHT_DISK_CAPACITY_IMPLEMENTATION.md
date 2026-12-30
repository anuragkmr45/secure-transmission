---
title: Agent preflight disk-capacity policy
status: bounded-implementation
scope: Fail closed when the Agent host has less than the repository-defined minimum free disk
owner_role: Platform Engineer
last_reviewed_sha: 33e03f2
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0027]
---

# Agent preflight disk-capacity policy

## Outcome

The Agent preflight now measures filesystem free space and fails closed below
1 GiB. The threshold matches the existing `hexdns_disk_free_bytes <
1073741824` operational alert in `deploy/observability/prometheus/alerts.yml`.
If the filesystem probe itself is unavailable, preflight reports an explicit
warning rather than claiming a pass.

## Evidence

Evidence:

- `services/agent/internal/preflight/preflight.go:21-27` — defines the 1 GiB
  minimum policy.
- `services/agent/internal/preflight/preflight.go:35-43` — includes the
  policy-backed disk check in the default preflight sequence.
- `services/agent/internal/preflight/preflight.go:105-131` — measures free
  blocks with `Statfs`, fails below the threshold, and reports unavailable
  capacity without exposing command output.
- `services/agent/internal/preflight/preflight_test.go:78-90` — covers the
  below-threshold failure and exact-threshold pass boundary.
- `deploy/observability/prometheus/alerts.yml:135-139` — existing operational
  low-disk alert uses the same 1 GiB boundary.

## Dockerized verification

- `make test-agent` — pass for every Agent package.
- Dockerized Go 1.22 `gofmt` on the changed files — pass.
- `git diff --check` — pass.

## Boundary and remaining qualification

This is a local preflight threshold, not a complete capacity model. It does
not prove inode exhaustion, write amplification, CPU/memory sizing, service
activation, DNS serving continuity, independent QA/UAT, or production
acceptance. B0012 remains **In Progress**.

## State-volume correction — commit `865ca47`

The configured Agent `StateDir` may be mounted separately from the process
working directory. Commit `865ca47` makes `Run(config.Config)` replace the
generic working-directory probe with `DiskSpaceAt(cfg.StateDir)`. If the state
directory has not been created yet, the probe walks to the nearest existing
ancestor and measures that filesystem; it rejects symlink path components
without following them. The lightweight health endpoint retains its existing
working-directory probe because it has no state-directory configuration.

Evidence:

- `services/agent/internal/preflight/preflight.go:48-57` — configured
  `StateDir` replaces the generic disk check in Agent preflight.
- `services/agent/internal/preflight/preflight.go:109-160` — path-specific
  capacity probe and existing-ancestor resolution reject symlink traversal.
- `services/agent/internal/preflight/preflight_test.go:92-124` — tests cover
  an existing configured path, an uncreated state path, and a symlinked path.

Verification:

- Dockerized Go 1.22 `make test-agent` — pass for every Agent package.
- `make test` — pass for Manager and Agent packages.
- `make lint` — pass for Manager and Agent vet.
- Dockerized formatting and `git diff --check` — pass.

This correction makes the threshold target the Agent persistence volume; it
does not prove inode exhaustion, effective daemon activation, DNS serving
continuity, independent observation, rollback fencing, UAT, or production
acceptance.
