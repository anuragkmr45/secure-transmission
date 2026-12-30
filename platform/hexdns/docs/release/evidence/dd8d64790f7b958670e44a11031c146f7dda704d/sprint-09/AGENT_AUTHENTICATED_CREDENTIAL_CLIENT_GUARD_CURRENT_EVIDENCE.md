# Agent Authenticated Credential Client Guard Evidence

updated_at: 2026-07-30T06:25:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: 49d24c4595a8b9280d7165dbd9e87dbf74e531d8

## Summary

The Agent enrollment client now rejects missing node credentials before any authenticated Manager request is built or sent. Credential rotation, desired-state claim, claim renewal, heartbeat, preflight, config-apply result, service-health, and certificate-renewal calls all use a shared authenticated request wrapper that requires `ValidNodeCredential` before reaching the HTTP boundary.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `90280a077d41c6e48e42c436621db40bdf2a76086a5c1b89f0caf587285190c6`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `adf931f600fd224f904cbda1ce9bb0680ed8b55edbc865d8adf24296e991af4d`

## Verification

- Expected-red focused Dockerized Agent enrollment regression failed before implementation because empty credentials reached each authenticated Manager endpoint and returned Manager response parsing errors instead of local `ErrInvalidNodeCredential`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest|TestClientRejectsMalformedNodeCredentialBeforeRequest|TestRotateCredentialUsesBodylessBearerContract|TestDesiredStateUsesLeasedClaimContract|TestRenewCertificateRequiresCompleteManagerMetadata)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed enrollment files.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
