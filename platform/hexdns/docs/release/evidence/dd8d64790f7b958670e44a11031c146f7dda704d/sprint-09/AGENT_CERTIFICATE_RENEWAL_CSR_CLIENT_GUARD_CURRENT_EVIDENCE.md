# Agent Certificate Renewal CSR Client Guard Evidence

updated_at: 2026-07-30T07:20:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: 9b50bd2e97dea13222ca76d4fe7d51d5cd9c26fb

## Summary

The Agent certificate-renewal client now rejects missing or whitespace-only certificate signing requests before building or sending the Manager renewal request. Empty, spaces-only, and tab/newline-only CSR payloads fail locally with `ErrInvalidCertificateRenewRequest`. Authenticated calls still reject malformed or missing node credentials first with `ErrInvalidNodeCredential`.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `2846e85ea248a02453cd5f61150a69d239316a29c866c0959cdcea0036ce0875`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `861f64cc5061c3b476aee2c6e6fdf5eb6c1123609410cf6f74140819fa7a2945`

## Verification

- Expected-red focused Dockerized Agent renewal regression failed before implementation because missing CSR values reached Manager and returned Manager response parsing errors instead of local `ErrInvalidCertificateRenewRequest`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestRenewCertificateRejectsMissingCSRBeforeRequest$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestRenewCertificateRejectsMissingCSRBeforeRequest|TestRenewCertificateRequiresCompleteManagerMetadata|TestRenewCertificateRejectsMalformedManagerFingerprint|TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent enrollment files.
- Cleanup after the source commit found no generated cache/test files and no project-scoped HexDNS Docker containers, volumes, or networks.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test certificate-renewal request hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
