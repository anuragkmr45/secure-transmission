# Agent Preflight Node ID Client Guard Evidence

updated_at: 2026-07-30T08:05:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: f95955834919b09e7e7042125e7a09e7fa03ca83

## Summary

The Agent preflight client now rejects malformed preflight `nodeId` values before building or sending the Manager preflight request. Missing, padded, control-bearing, slash/path-like, replacement-rune and overlong node identities fail locally with `ErrInvalidPreflight`. Missing or malformed node credentials still fail first with `ErrInvalidNodeCredential`.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `9d413a2ba86881776d795b1e5a9d11775f14f4be2432ccdf2e78adc8f19dd407`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `9c81f21c66229bcdee05149edc028ff8f22b79c667b86ac9477edafffaee20d6`

## Verification

- Expected-red focused Dockerized Agent preflight regression failed before implementation because malformed preflight node identities reached Manager and returned Manager response parsing errors instead of local `ErrInvalidPreflight`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestPreflightRejectsMalformedNodeIdentityBeforeRequest$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestPreflightRejectsMalformedNodeIdentityBeforeRequest|TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent enrollment files.
- Cleanup after the source commit found no generated cache/test files and no project-scoped HexDNS Docker containers, volumes, or networks.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test preflight request hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
