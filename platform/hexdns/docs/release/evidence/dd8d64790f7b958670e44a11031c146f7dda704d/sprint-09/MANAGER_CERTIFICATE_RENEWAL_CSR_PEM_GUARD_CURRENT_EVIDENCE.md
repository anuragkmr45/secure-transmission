# Manager Certificate Renewal CSR PEM Guard Current Evidence

updated_at: 2026-07-30T12:35:00+05:30

## Scope

- Tracker rows: `HDNS-B0013`, `HDNS-S005`
- Source commit: `7012dd9df2799db3608e33b21ac432fe991cdae1`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `c720c4835bfa05eabcafa8d19cd3ca2b7bd0bdf22f5141afc9b9dbc20a6e2d8b` |
| `services/manager-api/internal/api/node_certificate_security_test.go` | `3fedb9e8aca93261ca69aaa0c735dcebbae9746965bd4a2df357333cccc3714f` |

## Behavior

The Manager certificate-renewal API now rejects malformed CSR PEM before
active-certificate renewal signing or certificate metadata mutation. A renewal
CSR must be exactly one signed `CERTIFICATE REQUEST` PEM block with no trailing
PEM material. Missing CSR values still return `CSR_REQUIRED`, and caller-chosen
SAN/identity mismatches still fail during identity-bound signing.

## Verification

- Focused Dockerized Manager certificate-security regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestNodeCertificateEnrollmentAndRenewalBindCSRToNodeHostname$' -count=1 -v`
- Adjacent Dockerized Manager API enrollment/certificate subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestNodeCertificateEnrollmentAndRenewalBindCSRToNodeHostname|TestAgentEnrollRejectsMalformedRequestMetadataBeforeTokenUse|TestAgentEnrollRejectsMalformedEnrollmentTokenBeforeUse|TestNodeEnrollmentTokenAndAgentEnrollOneTimeUse)$' -count=1 -v`
- Manager subsystem regression passes:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`
- `make docs-check` failed before this evidence sync only because reviewed material hashes changed for the two reviewed Manager API files listed above.
- Cleanup audit found no transient repo cache/test artifacts and no project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-B0013` / `HDNS-S005` Manager API source-test hardening
only. It does not prove live production Agent mTLS reconnect, revocation
distribution, signing-key custody or rotation, CA rollover ceremony,
rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior,
independent DNS observation, clean-target `HDNS-T0398`, external acceptance,
UAT, release, production, or GA readiness.
