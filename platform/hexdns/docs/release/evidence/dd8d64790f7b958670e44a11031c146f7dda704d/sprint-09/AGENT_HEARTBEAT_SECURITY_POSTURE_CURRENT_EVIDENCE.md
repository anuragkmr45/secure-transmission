---
title: Agent heartbeat security posture evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013]
---

# Agent Heartbeat Security Posture Evidence

Current source `ccf8b796d17b3a8745b46019768c0175e2d7114d` adds non-secret
Agent security posture metadata to every heartbeat.

The heartbeat metadata now reports:

- `runtimeProfile`
- `expectedEnvironment`
- `authMode`
- `requireMTLS`
- `allowInsecureHTTP`
- `verifyDesiredStateSignature`
- `desiredStateExpiryEnforced`
- `requireZoneDeliveryFences`
- `zoneWriterEnabled`
- `nodeCredentialRotationEnabled`
- `certificateRenewalEnabled`
- `certificateKeyRotationEnabled`
- `nodeCredentialFileConfigured`
- `desiredStateSigningPublicKeyConfigured`

The values are modes and booleans only. The heartbeat does not include node
credentials, private keys, certificate material, signing keys, or filesystem
paths for credential or signing-key files.

## Verification

- PASS: Dockerized focused Agent regression:
  `go test ./cmd/hexdns-agent -run TestEnrollmentAndHeartbeatUseInjectedBuildIdentity -count=1 -v`
- PASS: `make test-agent`
- PASS: `make fmt-check`
- PASS: `make secret-scan`
- PASS: `git diff --check`

## Remaining Gates

This is bounded Agent observability evidence only. It does not prove live
production mTLS reconnect, revocation distribution, signing-key custody or
rotation ceremony, CA rollover, workload-certificate lifecycle, multi-replica
continuity, independent QA/UAT, release, or GA readiness. `HDNS-B0013` remains
In Progress.
