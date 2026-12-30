---
title: Agent node-identity key rotation during certificate renewal
status: bounded-implementation
scope: Opt-in replacement of the Agent private key with atomic certificate/key activation and recovery
owner_role: Security Engineer
last_reviewed_sha: d55828d
last_reviewed_date: 2026-07-19
related_requirements: [NFR-SEC-002, NFR-MAT-008, GA-MAT-008]
related_adrs: [ADR-0027, ADR-0031]
---

# Agent node-identity key rotation

## Outcome

The Agent renewal path can now rotate its node private key without making a
failed renewal unusable. `HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED` is
disabled by default. When enabled, renewal generates a fresh ECDSA P-256 key
in memory, submits a CSR for that key, and commits the matching key and
certificate together. The existing key and certificate remain active when the
Manager request, certificate validation, mTLS reconnect probe, or state
metadata persistence fails.

## Evidence

Evidence:

- `services/agent/internal/mtls/mtls.go:307-337` — separates in-memory key/CSR generation from the active key file.
- `services/agent/internal/mtls/mtls.go:342-565` — validates the replacement pair, journals the prior key, atomically writes the key and certificate generation, and preserves the previous pair on rollback.
- `services/agent/internal/mtls/mtls.go:567-650` — restores the previous key during interrupted pointer, bundle, or split-file recovery.
- `services/agent/cmd/hexdns-agent/main.go:1138-1159` — selects key rotation only when the explicit configuration flag is enabled.
- `services/agent/internal/config/config.go:68,258-261` — defines the JSON and environment configuration boundary.
- `services/agent/internal/mtls/mtls_test.go` — proves a replacement key is different and remains a usable client identity after atomic activation.
- `services/agent/internal/config/config_test.go` — proves the option is disabled by default, can be explicitly enabled with renewal, and rejects key rotation without renewal.

## Dockerized verification

- `make fmt-check` — pass.
- `make test-agent` — pass for every Agent package, including the key-rotation and recovery tests.
- `git diff --check` — pass.

## Renewal dependency guard

Commit `d55828d` makes the documented dependency executable: Agent startup now
rejects `certificateKeyRotationEnabled=true` unless
`certificateRenewalEnabled=true`. The expected-red configuration case failed
before the guard and passes after it; the focused configuration tests and the
full Dockerized Agent suite pass. On-prem defaults remain both flags `false`.

## Boundary and remaining qualification

This is a bounded Agent node-identity control, not application/workload
certificate issuance. SecureCommKit/HexShield or the approved site trust plane
still owns workload certificate generation, installation, renewal, revocation,
and CA rollover. The implementation does not claim HSM/KMS custody, live
production mTLS reconnect, multi-node key propagation, or independent UAT;
B0013 remains **In Progress**.
