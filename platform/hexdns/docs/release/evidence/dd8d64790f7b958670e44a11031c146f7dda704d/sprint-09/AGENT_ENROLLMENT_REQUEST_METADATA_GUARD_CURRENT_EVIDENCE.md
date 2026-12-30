# Agent Enrollment Request Metadata Guard Current Evidence

updated_at: 2026-07-30T11:05:00+05:30

## Scope

- Tracker rows: `HDNS-B0013`, `HDNS-S005`
- Source commit: `c4aaf0b666f039ced062819f44e607af18ff9fe1`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/enrollment/enrollment.go` | `2bac01d44626742137ff88b5a9bb19e8d9bd32790cfc07aba680dfea5a7c9423` |
| `services/agent/internal/enrollment/enrollment_test.go` | `43145685c08e4404f9c272777bccdd1dd13fa05301c6138b3c2bdd58b7961c1c` |

## Behavior

The Agent enrollment client now rejects malformed outbound enrollment request
metadata before constructing or sending the Manager request. Enrollment tokens
still fail distinctly with `ErrInvalidEnrollmentToken`; malformed hostname,
role, site, management IP, Agent version and optional CSR PEM values now fail
locally with `ErrInvalidEnrollmentRequest`.

Optional fields remain optional for existing bearer enrollment compatibility.
When optional CSR PEM is present, it must parse as a single signed certificate
request with no trailing PEM material.

## Verification

- Expected-red focused Dockerized Agent enrollment regression failed before implementation because malformed hostname, role, site, management IP, Agent version and optional CSR PEM values reached Manager and returned response parsing errors instead of local `ErrInvalidEnrollmentRequest`.
- Focused Dockerized enrollment request/response regressions pass:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestEnrollRejectsMalformedRequestMetadataBeforeRequest|TestEnrollRejectsMalformedEnrollmentTokenBeforeRequest|TestEnrollRejectsMalformedManagerCertificateMaterial|TestEnrollAcceptsBoundManagerCertificateMaterial|TestEnrollRejectsMalformedCredentialExpiry)$' -count=1 -v`
- Adjacent Dockerized Agent enrollment package passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1`
- Agent subsystem regression passes:
  - `make test-agent`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `make tracker-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make contract-check-strict`
- `make docs-check` failed before this evidence sync only because reviewed material hashes changed for the two reviewed Agent files listed above.
- Cleanup audit found no transient repo cache/test artifacts and no project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-B0013` / `HDNS-S005` Agent client source-test hardening
only. It does not prove live production Agent mTLS enrollment or reconnect,
revocation distribution, signing-key custody or rotation, CA rollover ceremony,
rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior,
independent DNS observation, clean-target `HDNS-T0398`, external acceptance,
UAT, release, production, or GA readiness.
