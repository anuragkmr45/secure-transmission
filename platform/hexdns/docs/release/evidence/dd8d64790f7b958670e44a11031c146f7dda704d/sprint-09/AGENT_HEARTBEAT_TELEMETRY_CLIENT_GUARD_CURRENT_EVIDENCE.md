# Agent Heartbeat Telemetry Client Guard Evidence

updated_at: 2026-07-30T08:50:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: 93723393beb5bdfeb7e2d9fe7e5583f5e60d80a8

## Summary

The Agent heartbeat client now rejects malformed heartbeat telemetry before building or sending Manager heartbeat requests. Padded or control-bearing host, role, warning, error, version, timestamp, certificate fingerprint, summary status, and security-posture metadata values fail locally with `ErrInvalidHeartbeat`. Missing or malformed node credentials still fail first with `ErrInvalidNodeCredential`, and the existing node identity and embedded service-health guards remain in force.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `278d9d30f9a78c44f645fc0eae88f003547db22770b943f450bfb77d41e326ef`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `db732500970f566d3c6774311f0914aa4939a544f7303ab38dd7ec038a909d29`

## Verification

- Expected-red focused Dockerized Agent heartbeat telemetry regression failed before implementation because malformed telemetry reached Manager and returned Manager response parsing errors instead of local `ErrInvalidHeartbeat`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestHeartbeatRejectsMalformedTelemetryBeforeRequest$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestHeartbeatRejectsMalformedTelemetryBeforeRequest|TestHeartbeatRejectsMalformedNodeIdentityBeforeRequest|TestHeartbeatRejectsMalformedServiceHealthBeforeRequest|TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent enrollment files.
- Cleanup after the source commit found no generated cache/test files and no project-scoped HexDNS Docker containers, volumes, or networks.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test heartbeat telemetry hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
