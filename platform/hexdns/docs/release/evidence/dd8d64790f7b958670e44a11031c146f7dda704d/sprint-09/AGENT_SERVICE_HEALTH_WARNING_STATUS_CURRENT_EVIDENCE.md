---
title: Agent service health warning status evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Agent Service Health Warning Status Evidence

Source commit: `70ba79088780bd4c83ecf2d3129482cbd1395fdf`

## Summary

Manager Agent telemetry validation now accepts `warning` for Agent service-health
items, matching the already-published Manager OpenAPI
`AgentHeartbeatServiceHealthStatus` enum.

Both Agent telemetry ingestion routes retain the warning status:

- `POST /api/v1/agent/heartbeat`
- `POST /api/v1/agent/service-health`

Unsupported, missing, padded, malformed, and control-character-bearing service
health inputs remain rejected before node health state is mutated.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `5e0379cf30cc6f5d3b34e02fdcc2e7f2337f21aa5db7afadff2a5a782b1404c0` |
| `services/manager-api/internal/api/server_test.go` | `16706ea50bee5761e730c5b416eab1fea11cbf839f7d2149c368a84c99d2bb1d` |

## Verification

- `docker run --rm -v "$PWD":/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestAgentHeartbeatRejectsUnsupportedServiceHealthStatus|TestAgentServiceHealthRejectsUnsupportedStatus' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Remaining Gates

This is bounded Manager runtime/OpenAPI parity evidence only. It does not prove
live production mTLS/reconnect, revocation distribution, signing-key custody or
rotation ceremony, CA rollover, workload-certificate lifecycle, multi-replica
continuity, independent QA/UAT, release, or GA readiness. `HDNS-B0013` remains
In Progress.
