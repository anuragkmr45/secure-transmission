# Agent Certificate Renewal CSR PEM Client Guard Evidence

updated_at: 2026-07-30T09:20:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: 002a87b8aaca8549cb7fce388a4a9871496e671f

## Summary

The Agent certificate-renewal client now rejects malformed CSR PEM payloads before building or sending Manager certificate-renewal requests. Empty, whitespace-only, non-PEM, wrong PEM type, invalid CSR DER, trailing-block, oversized, and bad-signature CSR values fail locally with `ErrInvalidCertificateRenewRequest`. Missing or malformed node credentials still fail first with `ErrInvalidNodeCredential`, and Manager renewal response metadata validation continues to require complete certificate, CA, fingerprint, and canonical expiry fields.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `578295315df613bc2c88c1b03b181a998ec5713866c2cc74f47a5c2f8e90a0ac`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `684cc6ab0774f8aba5431146796634598530a2a94808318522d8bc1a262afd7b`

## Verification

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestRenewCertificateRejectsMalformedCSRBeforeRequest|TestRenewCertificateRejectsMissingCSRBeforeRequest|TestRenewCertificateRequiresCompleteManagerMetadata|TestRenewCertificateRejectsMalformedManagerFingerprint|TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent enrollment files.
- Cleanup after the source commit found no generated cache/test files and no project-scoped HexDNS Docker containers, volumes, or networks.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test certificate-renewal CSR request hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
