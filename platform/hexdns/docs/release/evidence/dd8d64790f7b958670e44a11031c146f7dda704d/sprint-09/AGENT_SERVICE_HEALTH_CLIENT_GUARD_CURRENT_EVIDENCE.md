# Agent Service Health Client Guard Evidence

updated_at: 2026-07-30T08:35:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: 6912b9015a2e4834793e51b6f724d511f47a6240

## Summary

The Agent service-health client now rejects malformed service-health entries before building or sending Manager service-health requests. Heartbeat requests also reject malformed embedded service-health entries before the Manager heartbeat request is built or sent. Oversized entry sets, missing or malformed service names, unsupported statuses, malformed details, and non-canonical `checkedAt` timestamps fail locally with `ErrInvalidServiceHealth` for direct service-health reports and `ErrInvalidHeartbeat` for heartbeat reports. Missing or malformed node credentials still fail first with `ErrInvalidNodeCredential`.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `b6b2c885d0ba6f605911e4508358d46e07a8ceae4cf807f5671afa4b1ffcce8b`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `c35377e5198f29a8c5763004289c05d889af82f902a06b125cce5e1013c8b45a`

## Verification

- Expected-red focused Dockerized Agent service-health regression failed before implementation because malformed service-health entries reached Manager and returned Manager response parsing errors instead of local `ErrInvalidServiceHealth` or `ErrInvalidHeartbeat`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestServiceHealthRejectsMalformedEntriesBeforeRequest|TestHeartbeatRejectsMalformedServiceHealthBeforeRequest)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestServiceHealthRejectsMalformedEntriesBeforeRequest|TestHeartbeatRejectsMalformedServiceHealthBeforeRequest|TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent enrollment files.
- Cleanup after the source commit found no generated cache/test files and no project-scoped HexDNS Docker containers, volumes, or networks.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test service-health and heartbeat-embedded service-health report hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
