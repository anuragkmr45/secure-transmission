# Agent Enrollment Token Client Guard Evidence

updated_at: 2026-07-30T07:05:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: 636c4e62a7d0913d5d704840009cf08cae00ca3e

## Summary

The Agent enrollment client now rejects malformed enrollment tokens before building or sending the Manager enrollment request. Missing, padded, control-bearing, replacement-rune, invalid-UTF-8 and overlong enrollment tokens fail locally with `ErrInvalidEnrollmentToken`.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `b69acd549fe41f045ff725198aae5fb5a3b455951b3fd056ea1b4786ef50a537`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `39b9d4fccbe7b34468c13af37df7313310e6e7714c3768e72767811c35144a8d`

## Verification

- Expected-red focused Dockerized Agent enrollment regression failed before implementation because malformed enrollment tokens reached Manager and returned Manager response parsing errors instead of local `ErrInvalidEnrollmentToken`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestEnrollRejectsMalformedEnrollmentTokenBeforeRequest$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestEnrollRejectsMalformedEnrollmentTokenBeforeRequest|TestEnrollRejectsMalformedManagerNodeCredential|TestEnrollRejectsMalformedManagerNodeIdentity|TestEnrollRejectsMalformedManagerCredentialPrefix|TestEnrollRejectsMalformedOptionalManagerCertificateMetadata|TestEnrollRejectsMalformedCredentialExpiry|TestEnrollRequiresCredentialExpiry|TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent enrollment files.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test enrollment-token hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
