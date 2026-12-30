---
title: Agent certificate ancestor custody hardening
status: bounded-implementation
scope: Reject symlinked or non-directory ancestors during node-identity certificate reads and writes
owner_role: Security Engineer
last_reviewed_sha: 1eb9637
last_reviewed_date: 2026-07-19
supersedes: []
related_requirements: [NFR-SEC-006, NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0007, ADR-0027, ADR-0031]
---

# Agent certificate ancestor custody hardening

## Outcome

Commit `1eb9637` adds a fail-closed directory-custody boundary to the Agent
node-identity certificate lifecycle. The generation pointer, legacy bundle,
direct certificate/CA reads, private-key reads, expiry inspection, rotation
journal, generation allocation and atomic replacement now reject a symlinked or
non-directory existing ancestor. Directory creation is checked both before and
after `MkdirAll`, so a replacement race cannot silently redirect certificate
material into a symlink target.

The final certificate path may be absent while a first rotation is staged; the
existing atomic replacement and generation-pointer checks remain unchanged.
Normal default paths and explicit direct-file compatibility paths continue to
work when their parent directories are ordinary directories.

## Evidence

Evidence:

- `services/agent/internal/mtls/mtls.go:117-180` — validates the pointer,
  legacy-bundle and generation-directory ancestors before resolving an active
  certificate generation.
- `services/agent/internal/mtls/mtls.go:206-277` — validates direct node
  certificate and Manager CA read paths before fallback reads.
- `services/agent/internal/mtls/mtls.go:543-671` — validates generation
  allocation, rotation-journal removal and both phases of atomic directory
  custody; `validateDirectoryAncestors` rejects symlinks and non-directories.
- `services/agent/internal/mtls/mtls.go:711-768` — applies the same boundary to
  private-key creation/read and certificate expiry inspection.
- `services/agent/internal/mtls/mtls_test.go:217-263` — proves active
  generation lookup and certificate rotation fail closed when `certs/` is a
  symlink, without writing through to the target directory.
- `services/agent/internal/mtls/mtls_test.go:73-214` — existing normal bundle,
  traversal, symlink-target, recovery and atomic-activation tests remain in the
  same package.

Material hashes at reviewed source `1eb9637`:

- `services/agent/internal/mtls/mtls.go` SHA-256
  `fc962242cda15bfe83dd3e56ee6648c60a8dfb2a1198d21f3b8e5d53d34aa2e4`.
- `services/agent/internal/mtls/mtls_test.go` SHA-256
  `b9510af858e9e976b446879ff68f5e6b2360c73bc6fb87c10f406dc147489678`.

Dockerized verification:

- `make test-agent` — all Agent packages pass, including the mTLS package.
- `make test` — Dockerized Manager and Agent packages all pass after the
  certificate-custody change; Manager API and store tests remain green.
- `make fmt-check` — Dockerized Go formatting check passes.
- Dockerized `go vet ./...` in `services/agent` passes.
- `git diff --check` passes.

## Boundary and remaining qualification

This is local file-custody hardening for Agent node-identity material. It does
not make mTLS mandatory for every deployment, prove a live production
handshake/reconnect or CA rollover, choose a key-reuse/rotation policy, provide
HSM custody, retire workload certificates, or close the broader B0013/B0012
activation, fencing, independent-observation, UAT and production-acceptance
gaps. Application certificates remain owned by SecureCommKit/HexShield or the
approved site trust plane; HexDNS DNS-01 only carries temporary `_acme-challenge`
TXT proof.
