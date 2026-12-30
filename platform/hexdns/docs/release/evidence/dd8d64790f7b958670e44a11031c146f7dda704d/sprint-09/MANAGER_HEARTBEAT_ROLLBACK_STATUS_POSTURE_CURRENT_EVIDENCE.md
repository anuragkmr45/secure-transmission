---
title: Manager heartbeat rollback status posture evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Manager Heartbeat Rollback Status Posture Evidence

Source commit: `265dd13b555373d156a6d4d13c9c1e10b01e7417`

## Summary

Manager heartbeat ingestion now rejects production heartbeat summaries that
claim rollback action outcomes (`succeeded`, `failed`, or `recovered`) unless
the production metadata also proves automatic rollback posture:
`applyEnabled=true`, `autoRollbackEnabled=true`, and
`allowRollbackEnabled=true`.

This prevents durable Manager node-health evidence from recording a production
rollback success, failure, or recovery status when the same heartbeat says
automatic rollback is not enabled.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `fefba3150185e166709eb855633fc88232306f86d9bb80cafdd37975ee7ca4b6` |
| `services/manager-api/internal/api/server_test.go` | `c1980fd29337791ef3c532db0094481048721953679a6e286c51ca3e98258258` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestAgentHeartbeatRejectsProductionRollbackStatusWithoutRollbackPosture -count=1 -v` failed because Manager accepted and stored a production heartbeat with `rollbackStatus="succeeded"` while `autoRollbackEnabled=false`.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestAgentHeartbeatRejects(ProductionRollbackStatusWithoutRollbackPosture|UnsupportedSecurityPostureMetadata|UnsupportedSummaryStatuses)' -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Cleanup

Post-source cleanup audit found no audited transient workspace artifacts and no
project-scoped `hexdns`, `lab`, `manager-api`, `acme`, or `hexshield` Docker
containers, volumes, networks, or images.

## Remaining Gates

This is bounded Manager heartbeat status/posture truth hardening only. It does
not prove live production Agent mTLS reconnect behavior, external signing-key
custody or rotation, CA rollover, production service manager or rollback drill
behavior, independent QA/UAT, clean-target `HDNS-T0398`, release, production
acceptance, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
