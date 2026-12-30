---
title: Agent staged-configuration custody and durable activation
status: bounded-implementation
scope: Reject unsafe generation identifiers, symlinked staged trees and partial or non-durable activation
owner_role: Security Engineer
last_reviewed_sha: 91beca4
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-SEC-006, NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0027, ADR-0031]
---

# Agent staged-configuration path custody hardening

## Outcome

Commits `7882b4e`, `ad234e9` and `91beca4` make the Agent treat a desired-state `ConfigVersion` as an identifier
than a filesystem path. Rendering rejects empty, traversal, separator,
whitespace-padded and overlong versions before creating a staged directory.
Staged roots and their existing ancestors are checked with `Lstat`; symlinked
or non-directory ancestors fail closed. Rendered paths are constrained to
relative paths below the generation directory, and existing manifest/config
files must be regular non-symlink files.

Promotion applies the same version validation before filesystem access, rejects
symlinked apply roots, manifests and staged trees, and refuses non-regular
configuration entries during the copy. It copies into a validated temporary
generation and swaps that directory into `active` with one same-filesystem
rename. The staged files and directories are synchronized before promotion,
and the apply-root metadata boundary is synchronized after the swap or
restoration. The last-known-good marker is also synchronized. If the copy
fails, `active` is untouched; if the final swap fails, the prior active
generation is restored. This avoids exposing a partially copied or merely
acknowledged-but-not-durable serving tree and removes the temporary generation
after success or failure.

## Evidence

Evidence:

- `services/agent/internal/renderer/renderer.go:139-267` — validates the
  staged root, generation identifier, relative rendered paths, directory
  ancestors and manifest/config file custody before writing.
- `services/agent/internal/renderer/renderer.go:232-292` — exposes
  `ValidateConfigVersion`, constrains relative paths and rejects symlinked or
  non-directory ancestors.
- `services/agent/internal/apply/apply.go:30-113` — validates the generation
  identifier, synchronizes a temporary generation, atomically swaps it into
  `active`, synchronizes the apply-root boundary and restores/synchronizes the
  prior active tree if the swap fails.
- `services/agent/internal/apply/apply.go:83-254` — validates markers,
  manifests, managed directories and copied entries; symlinked or non-regular
  configuration files are rejected.
- `services/agent/internal/renderer/renderer_test.go:63-120` — proves unsafe
  generation identifiers and symlinked staged ancestors/files cannot redirect
  writes.
- `services/agent/internal/apply/apply.go:291-407` — rejects symlinked or
  non-regular entries during durability synchronization and synchronizes the
  last-known-good marker.
- `services/agent/internal/apply/apply_test.go:78-202` — proves unsafe
  versions, symlinked roots/trees, failed-copy restoration, temporary-tree
  cleanup and symlink rejection during synchronization fail closed.

Material hashes at the reviewed source commit are recorded in the synchronized
execution state after commit.

## Dockerized verification

- Focused Agent renderer, apply and reconciliation packages pass under Go 1.22.
- `make test-agent` passes all Agent packages, including command, renderer,
  apply, state, mTLS and reconciliation tests.
- Full `make test` passes Manager and Agent suites after the durability change.
- Dockerized `go vet ./...` in `services/agent` passes.
- `make fmt-check` passes.

## Boundary and remaining qualification

This is Agent local staged-state custody and activation recovery. It does not
provide rollback-resistant fencing against a privileged local actor, effective
PowerDNS/Unbound/dnsdist daemon read-back, service reload success, mandatory
production mTLS/signing, independent outage/restart QA, or DNS serving
continuity. The broader B0012/B0013 activation and production gaps remain open.
