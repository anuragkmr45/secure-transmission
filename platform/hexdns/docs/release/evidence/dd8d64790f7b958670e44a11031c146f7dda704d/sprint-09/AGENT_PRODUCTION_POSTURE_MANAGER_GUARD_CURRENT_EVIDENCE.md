---
title: Agent production posture Manager guard evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013]
---

# Agent Production Posture Manager Guard Evidence

Source commit: `356cf2b2ad65e3b0d28564e46aff0f315fb15332`

## Summary

Manager Agent heartbeat ingestion now rejects heartbeats that claim
`metadata.runtimeProfile="production"` while omitting or disabling the
production security posture that the Agent production config requires.

The guard keeps legacy heartbeats without production posture metadata accepted,
but a production posture claim must now report:

- `expectedEnvironment="production"`
- `authMode="mtls"`
- `requireMTLS=true`
- `verifyDesiredStateSignature=true`
- `desiredStateExpiryEnforced=true`
- `requireZoneDeliveryFences=true`
- `nodeCredentialRotationEnabled=true`
- `certificateRenewalEnabled=true`
- `certificateKeyRotationEnabled=true`
- `desiredStateSigningPublicKeyConfigured=true`

The Manager OpenAPI heartbeat metadata description now documents the same
conditional production-posture rule. Because Manager OpenAPI is HexShield
integration-candidate reviewed material, the candidate manifest was repinned to
source commit `356cf2b2ad65e3b0d28564e46aff0f315fb15332` with
the reviewed candidate identity timestamp `generated_at=2026-07-27T09:16:14Z`.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `716781804c1e80f096222213159bb88a3a2ef531b7d0c0d16543893888187f74` |
| `services/manager-api/internal/api/server_test.go` | `4d2be013dc3339bcda19dd521e06ab940d8ad5b5825bf0408be90333a0c226d3` |
| `services/manager-api/openapi/openapi.yaml` | `a4d54d52b7e5cc197014eefc0b32e0b1191659a6a64701cbc116c8d826528ede` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Passed before the source commit:

- `docker run --rm -v "$PWD":/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/api -run TestAgentHeartbeatRejectsUnsupportedSecurityPostureMetadata -count=1`
- `make test-manager`
- `make tracker-check`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

Passed after candidate manifest and reviewed-material synchronization:

- `make contract-check-strict`
- `make docs-check`
- `make tracker-check`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Remaining Gates

This is bounded Manager validation and contract evidence only. It does not prove
live production mTLS reconnect, revocation distribution, signing-key custody or
rotation ceremony, CA rollover, workload-certificate lifecycle, multi-replica
continuity, independent QA/UAT, release, or GA readiness. `HDNS-B0013` remains
In Progress.
