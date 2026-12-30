# Agent Config Apply Result Client Guard Evidence

updated_at: 2026-07-30T08:20:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: 2229bd71b7055fc9331aa684f9fa0e51b9ffa755

## Summary

The Agent config-apply client now rejects malformed report envelopes before building or sending the Manager config-apply-result request. Malformed delivery identities, claim-token/delivery binding, config versions, top-level and metadata statuses, certificate fingerprints, timestamps, and shallow result evidence fields fail locally with `ErrInvalidConfigApplyResult`. Missing or malformed node credentials still fail first with `ErrInvalidNodeCredential`.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `a7f5500e6ff45ffa961ba73efd792549f1eb2ef81188be89ecd808c07dc5f261`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `e66913b42d7808270ff3a98a4a1028d5859214520d657d0ce159df405b4f4e74`

## Verification

- Expected-red focused Dockerized Agent config-apply regression failed before implementation because malformed config-apply reports reached Manager and returned Manager response parsing errors instead of local `ErrInvalidConfigApplyResult`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestConfigApplyResultRejectsMalformedReportBeforeRequest$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestConfigApplyResultRejectsMalformedReportBeforeRequest|TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest)$' -count=1`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent enrollment files.
- Cleanup after the source commit found no generated cache/test files and no project-scoped HexDNS Docker containers, volumes, or networks.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test config-apply report hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
