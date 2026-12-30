# Manager Agent Enrollment Request Metadata Guard Current Evidence

updated_at: 2026-07-30T12:05:00+05:30

## Scope

- Tracker rows: `HDNS-B0013`, `HDNS-S005`
- Source commit: `6e8dd391925f4b6a7c0fd7bc3addcdfcc12b0886`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `4df2f33ec94722f9acfe26622777c911bc215820dcbfda133798a13c62abd8d4` |
| `services/manager-api/internal/api/server_test.go` | `546f6c4d18e1eba8c5e9ebebe1c02d6ff155a237f07788481b933f77030346a2` |
| `services/manager-api/internal/api/agent_apply_result_idempotency_test.go` | `0c13123dda3efb0b5f46a8fd324b5827bb16625d862fcdb549c5fef1f10a85eb` |

## Behavior

The Manager `POST /api/v1/agent/enroll` API now rejects malformed direct
Agent enrollment request metadata before node credential generation, optional
CSR signing, store enrollment, audit mutation, or one-time enrollment token
consumption.

The boundary now exact-validates hostname, site, role values, duplicate roles,
management IP, Agent version and optional CSR PEM. Optional fields remain
optional. Optional CSR PEM must be one signed certificate request with no
trailing PEM material.

## Verification

- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestAgentEnrollRejectsMalformedRequestMetadataBeforeTokenUse$' -count=1 -v`
- Adjacent Dockerized Manager API enrollment/certificate/signature subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestNodeEnrollmentTokenAndAgentEnrollOneTimeUse|TestAgentEnrollRejectsDuplicateJSONBeforeTokenUse|TestAgentEnrollRejectsUnsupportedQueryBeforeTokenUse|TestAgentEnrollRejectsMalformedEnrollmentTokenBeforeUse|TestAgentEnrollRejectsMalformedRequestMetadataBeforeTokenUse|TestNodeCertificateEnrollmentAndRenewalBindCSRToNodeHostname|TestSignedDesiredStateApplyResultRequiresVerifiedSignatureStatus)$' -count=1 -v`
- Manager subsystem regression passes:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`
- `make docs-check` failed before this evidence sync only because reviewed material hashes changed for the three reviewed Manager API files listed above.
- Cleanup audit found no transient repo cache/test artifacts and no project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-B0013` / `HDNS-S005` Manager API source-test hardening
only. It does not prove live production Agent mTLS enrollment or reconnect,
revocation distribution, signing-key custody or rotation, CA rollover ceremony,
rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior,
independent DNS observation, clean-target `HDNS-T0398`, external acceptance,
UAT, release, production, or GA readiness.
