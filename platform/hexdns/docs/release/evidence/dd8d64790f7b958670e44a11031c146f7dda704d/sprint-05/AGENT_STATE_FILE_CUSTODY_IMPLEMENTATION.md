---
title: Agent persisted-state file custody hardening
status: bounded-implementation
scope: Reject symlinked and non-regular Agent state files before JSON parsing
owner_role: Security Engineer
last_reviewed_sha: 0c3596470aad9eb7cc5a646720ebe5e021783b77
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-SEC-006, NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0007, ADR-0027]
---

# Agent persisted-state file custody hardening

## Outcome

Commit `a58d0bc` makes the Agent reject a missing-state replacement that is a
symbolic link or another non-regular file before it parses any JSON. Commit
`fefd6bc` extends that boundary to the configured state directory, and
`0c35964` validates every existing ancestor path component: `Load` and `Save`
reject symlinks or regular files before reading or writing state. The existing
atomic `Save` path replaces a state-file symlink rather than following it.
Together these checks prevent a malicious or misconfigured path from
redirecting the Agent to arbitrary local content and keep desired-state
high-water and last-known-good records inside the configured state boundary.

## Evidence

Evidence:

- `services/agent/internal/state/state.go:46-144` — validates every existing
  state-directory path component with `Lstat`, then rejects symlink/non-regular
  state paths before `ReadFile`; `Save` validates before and after directory
  creation.
- `services/agent/internal/state/state_test.go:111-205` — proves symlinked
  state-file, symlinked state-directory, symlinked ancestor, and regular-file
  directory paths fail closed without altering or writing the target.
- `services/agent/internal/state/state_test.go:12-69` — existing round-trip
  coverage proves a normal mode-0600 state file still loads unchanged.

Dockerized `make test-agent` passes all Agent packages, including the state
directory-custody regressions. Dockerized formatting and `git diff --check`
pass.

The exact current-source frontend quality aggregate at commit `4ae0045` also
passes the cross-component browser boundary checks:

- Run `t0395-4ae00451-73072` on the shared `linux/arm64` daemon.
- PostgreSQL BFF custody `16/16`; build, lint, artifact and secret scans pass;
  browser/API/mock contracts are `144/144` with zero skipped, flaky or
  unexpected outcomes.
- Manager image
  `sha256:c2c2b3a391bfe5521d8070eef29e6023620226c8a00a7236dbaadd2c7f147ec3`;
  frontend-quality image
  `sha256:b50026a33dc58da54aeeeb018845edd8fbe10ff0121f2d94d2c6d82b920d35cd`;
  source fingerprint
  `7022f9cf35ae4a53cf8eb46387103ac2519f803f939ff297a8ae1df6459cb52a`.
- Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-4ae00451-73072.json`
  with SHA-256
  `2677ee64fe7c462fa5aa1669333058e01b4c0052f8369a4190ec32705ba86661`;
  project containers, networks and volumes were cleaned up.

This is same-daemon ARM64 evidence, not clean-target `HDNS-T0398` qualification
or independent egress-attestation evidence.

## Boundary and remaining qualification

This is local file-custody hardening only. It does not make a privileged local
operator unable to delete or replace the entire state directory, provide an
HSM-backed monotonic counter, or close the separate production mTLS, desired-
state signing, PowerDNS writer-fence, independent observation, outage/restart
and UAT gaps tracked under B0013/B0011.
