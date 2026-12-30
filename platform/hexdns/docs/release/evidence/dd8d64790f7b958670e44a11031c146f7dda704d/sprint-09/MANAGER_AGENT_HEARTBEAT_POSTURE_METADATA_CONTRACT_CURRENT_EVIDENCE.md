---
title: Manager Agent heartbeat posture metadata contract evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013]
---

# Manager Agent Heartbeat Posture Metadata Contract Evidence

Current source `736ae696f52aa48f37030ed51cad4e4c1e6446c3` makes the
Manager fail closed when Agent heartbeat posture metadata drifts from the
reviewed non-secret contract.

The Manager now rejects heartbeat metadata before storage when:

- a metadata key is not in the reviewed Agent heartbeat posture set
- `serviceController`, `runtimeProfile`, `expectedEnvironment`, or `authMode`
  is not an exact supported string value
- a posture flag is not a JSON boolean

The route regression also verifies that a rejected `nodeCredential` metadata key
does not expose the submitted value in the response and does not mutate retained
node health. A valid production posture metadata payload is retained exactly.

## Verification

- PASS: Dockerized focused Manager API regression:
  `go test ./internal/api -run TestAgentHeartbeatRejectsUnsupportedSecurityPostureMetadata -count=1 -v`
- PASS: `make test-manager`
- PASS: `make fmt-check`
- PASS: `make secret-scan`
- PASS: `git diff --check`

## Remaining Gates

This is bounded Manager API validation evidence only. It does not prove live
production mTLS reconnect, revocation distribution, signing-key custody or
rotation ceremony, CA rollover, workload-certificate lifecycle, multi-replica
continuity, independent QA/UAT, release, or GA readiness. `HDNS-B0013` remains
In Progress.
