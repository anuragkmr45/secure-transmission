# Agent Claim Renewal Credential Priority Evidence

updated_at: 2026-07-30T07:35:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: f1445d33f2a5200797ac1c0b192093775f59fa67

## Summary

The Agent desired-state claim renewal client now rejects missing or malformed node credentials before validating renewal claim request identity and before building or sending the Manager renewal request. A missing credential with a malformed renewal request now fails locally with `ErrInvalidNodeCredential` instead of the claim-renewal request error.

## Reviewed Material

- `services/agent/internal/enrollment/enrollment.go` SHA-256 `49631c27ca83a81bc5a5ebcdf287e48acd38e5da7db245dc2756dab3ac055a37`
- `services/agent/internal/enrollment/enrollment_test.go` SHA-256 `82a939da874ab1cb463d2ad74cf707150b1d26fecf6df7f6da54be824fb3a661`

## Verification

- Expected-red focused Dockerized Agent renewal-claim regression failed before implementation because malformed claim identity won before missing credential and returned `ErrInvalidDesiredStateRenewal`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestRenewDesiredStateClaimRejectsMissingCredentialBeforeMalformedRequest$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestRenewDesiredStateClaimRejectsMissingCredentialBeforeMalformedRequest|TestRenewDesiredStateClaimRejectsMalformedClaimIdentity|TestRenewDesiredStateClaimUsesOpaqueNodeAuthenticatedContract|TestRenewDesiredStateClaimTagsInvalidManagerRenewal|TestClientRejectsMissingNodeCredentialBeforeAuthenticatedRequest)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, active-index validation, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent enrollment files.
- Cleanup after the source commit found no generated cache/test files and no project-scoped HexDNS Docker containers, volumes, or networks.

## Limits

This is bounded HDNS-B0013/S005 Agent client source-test authenticated renewal request hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
