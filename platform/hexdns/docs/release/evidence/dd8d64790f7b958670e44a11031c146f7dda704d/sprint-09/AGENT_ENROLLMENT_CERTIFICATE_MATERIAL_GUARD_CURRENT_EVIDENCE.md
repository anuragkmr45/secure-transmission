# Agent Enrollment Certificate Material Guard Current Evidence

updated_at: 2026-07-30T10:35:00+05:30

## Scope

- Tracker rows: `HDNS-B0013`, `HDNS-S005`
- Source commit: `a9e70d5c2dab2ceaf935b228f61f3dd70627886f`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/enrollment/enrollment.go` | `84ccb59fc8f3ee559bab605aebcd977af61108dd9e38a7c0988b68b972f2e308` |
| `services/agent/internal/enrollment/enrollment_test.go` | `df1ef1ba0be21af8f9b13dc68da03bdfe29cfe43336a29b62da67dcd6ba1c511` |
| `services/agent/cmd/hexdns-agent/certificate_reconnect_test.go` | `f781265ba1b24697d460270e61d8d1a83759e7d558778501bf717d089334c4ae` |

## Behavior

The Agent enrollment client now applies the same certificate-material binding to
optional Manager-supplied enrollment certificates that certificate renewal uses.
When enrollment includes certificate material, `nodeCertificate` must parse as
exactly one certificate, `caCertificate` must parse as one or more signing CA
certificates, `certificateFingerprint` must match the enrolled leaf certificate
SHA-256 fingerprint, and `certificateExpiresAt` must match the enrolled leaf
`NotAfter` timestamp in canonical UTC RFC3339Nano form.

Bearer enrollment responses with no certificate material remain valid. Valid CA
rollover bundles remain accepted.

## Verification

- Expected-red focused Dockerized Agent enrollment regression failed before implementation because malformed node certificate PEM, malformed CA certificate PEM, non-CA CA material, fingerprint mismatch, expiry mismatch and a trailing node certificate block all returned success from `Client.Enroll`.
- Focused Dockerized enrollment and renewal certificate material regressions pass:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestEnrollRejectsMalformedManagerCertificateMaterial|TestEnrollAcceptsBoundManagerCertificateMaterial|TestEnrollRejectsMalformedOptionalManagerCertificateMetadata|TestRenewCertificateRejectsMalformedManagerCertificateMaterial|TestRenewCertificateAcceptsBoundManagerCertificateMaterial)$' -count=1 -v`
- Focused command-level enrollment activation regression passes after the reusable client rejects mismatched certificate metadata before state persistence or certificate activation:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run '^TestEnrollRejectsMismatchedCertificateMetadataBeforeActivation$' -count=1 -v`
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
- `make docs-check` failed before this evidence sync only because reviewed material hashes changed for the three reviewed Agent files listed above.
- Cleanup audit found no transient repo cache/test artifacts and no project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-B0013` / `HDNS-S005` Agent client source-test hardening
only. It does not prove live production Agent mTLS enrollment or reconnect,
revocation distribution, signing-key custody or rotation, CA rollover ceremony,
rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior,
independent DNS observation, clean-target `HDNS-T0398`, external acceptance,
UAT, release, production, or GA readiness.
