# Agent Heartbeat Node ID Client Guard Evidence

updated_at: 2026-07-30T07:50:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: 3c3e7f525c96216774ebe1bc11a66c6b8bc6848c

## Summary

The Agent heartbeat client now rejects malformed heartbeat `nodeId` values before building or sending the Manager heartbeat request. Missing, padded, control-bearing, slash/path-like, replacement-rune and overlong node identities fail locally with `ErrInvalidHeartbeat`. Missing or malformed node credentials still fail first with `ErrInvalidNodeCredential`.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `4389dcc7d55cb92351378f166e68b96c6a67dc56f85e487956ce403b10bfa4dd`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `7874e5809723f3cb480a13766b9a85c743513954f8c4878ce82e8e8606e296e8`

## Verification

- Expected-red focused Dockerized Agent heartbeat regression failed before implementation because malformed heartbeat node identities reached Manager and returned Manager response parsing errors instead of local `ErrInvalidHeartbeat`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestHeartbeatRejectsMalformedNodeIdentityBeforeRequest$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestHeartbeatRejectsMalformedNodeIdentityBeforeRequest|TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest|TestClientRejectsManagerRedirectBeforeReplayingRequest|TestClientAcceptsRootManagerURLPathCompatibility)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent enrollment files.
- Cleanup after the source commit found no generated cache/test files and no project-scoped HexDNS Docker containers, volumes, or networks.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test heartbeat request hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
