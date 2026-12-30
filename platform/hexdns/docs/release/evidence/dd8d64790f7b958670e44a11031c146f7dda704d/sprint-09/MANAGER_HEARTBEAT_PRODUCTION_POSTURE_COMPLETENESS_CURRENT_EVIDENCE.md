---
title: Manager heartbeat production posture completeness evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Manager Heartbeat Production Posture Completeness Evidence

Source commit: `a26743b8005a2da8a44f8148bac605c9476f4015`

## Summary

Manager heartbeat ingestion now requires complete production guarded-apply
posture when production metadata reports `applyEnabled=true`,
`zoneWriterEnabled=true`, or `serviceReloadEnabled=true`. Production service
reload posture must include `serviceController=systemd`. Production apply or
zone-writer posture must include `healthGateEnabled=true`,
`dnsProbesEnabled=true`, `requireDNSProbeSuccess=true`, and
`healthGateFailOnProbeError=true`.

This closes a telemetry-truth gap where a malformed or partial production
heartbeat could omit required health/probe/controller posture fields and still
mutate retained node health.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `05ac74274b0643acb5d850fe575ea68535eccd56f919cdfeb6db8079d2b396db` |
| `services/manager-api/internal/api/server_test.go` | `934fd26ed67e84c2c670b63364655d35133a1d9588af0bae49d9341149deff6a` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestAgentHeartbeatRejectsUnsupportedSecurityPostureMetadata -count=1 -v` failed because production reload without `serviceController`, production apply without `healthGateEnabled`, production apply without `requireDNSProbeSuccess`, and production apply without `healthGateFailOnProbeError` were accepted and mutated node health.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestAgentHeartbeatRejectsUnsupportedSecurityPostureMetadata -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `hexdns`, `lab`, `manager-api`, `acme`, or `hexshield` Docker
containers, volumes, networks, or images.

## Remaining Gates

This is bounded Manager heartbeat posture validation hardening only. It does
not prove live production Agent mTLS reconnect behavior, external signing-key
custody or rotation, CA rollover, production service manager or rollback drill
behavior, independent QA/UAT, clean-target `HDNS-T0398`, release, production
acceptance, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
