# Agent Preflight Checks Client Guard Evidence

updated_at: 2026-07-30T09:05:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: b5f2ac66b987d4d2061ba158046e85999a6f4ddc

## Summary

The Agent preflight client now rejects malformed preflight check payloads before building or sending Manager preflight requests. Missing or oversized check lists, missing or malformed check names, unsupported `pass`/`warn`/`fail` status or severity values, and malformed details fail locally with `ErrInvalidPreflight`. Missing or malformed node credentials still fail first with `ErrInvalidNodeCredential`, and the existing node identity guard remains in force.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `2a4402dc438a9eb8a44175c282a56ba5ed8dd5130bfc6f140387b258edd52556`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `d13b110483c41fba9afc4638a78c64a5432f2b609c4f38e0e74faf57531dfb1d`

## Verification

- Expected-red focused Dockerized Agent preflight checks regression failed before implementation because malformed checks reached Manager and returned Manager response parsing errors instead of local `ErrInvalidPreflight`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestPreflightRejectsMalformedChecksBeforeRequest$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestPreflightRejectsMalformedChecksBeforeRequest|TestPreflightRejectsMalformedNodeIdentityBeforeRequest|TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent enrollment files.
- Cleanup after the source commit found no generated cache/test files and no project-scoped HexDNS Docker containers, volumes, or networks.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test preflight check payload hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
