# Agent Certificate Renewal Response Material Guard Current Evidence

updated_at: 2026-07-30T10:05:00+05:30

## Scope

- Tracker rows: `HDNS-B0013`, `HDNS-S005`
- Source commit: `1eeaeaae9495457dda48e8d2f102f9b23226d9bb`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/enrollment/enrollment.go` | `5775861f1da6fa4a5a5954d7e0715be59b20863826fb525bdb80945b4b664ff9` |
| `services/agent/internal/enrollment/enrollment_test.go` | `f4f387da2d4b5a4d7389396eaaea5cbc4ee133a6ab1e3f92565aa15db0be5bd3` |
| `services/agent/cmd/hexdns-agent/certificate_reconnect_test.go` | `a9e8829079f547cf7b9f193c34ab76bce0f09c1aff23ec3be61608dddd0674e0` |

## Behavior

The Agent certificate-renewal client now rejects Manager renewal responses whose
certificate material does not bind to the returned metadata. `nodeCertificate`
must parse as exactly one certificate, `caCertificate` must parse as one or more
signing CA certificates, `certificateFingerprint` must match the renewed leaf
certificate SHA-256 fingerprint, and `certificateExpiresAt` must match the
renewed leaf `NotAfter` timestamp in canonical UTC RFC3339Nano form.

The positive rollover case remains supported: a valid CA certificate bundle is
accepted, while the renewed node certificate remains single-leaf.

## Verification

- Expected-red focused Dockerized Agent enrollment regression failed before implementation because malformed node certificate PEM, malformed CA certificate PEM, non-CA CA material, fingerprint mismatch, expiry mismatch and a trailing node certificate block all returned success from `Client.RenewCertificate`.
- Focused Dockerized renewal response material, CSR PEM, missing CSR, fingerprint and metadata regressions pass:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestRenewCertificateRejectsMalformedManagerCertificateMaterial|TestRenewCertificateAcceptsBoundManagerCertificateMaterial|TestRenewCertificateRejectsMalformedManagerFingerprint|TestRenewCertificateRequiresCompleteManagerMetadata|TestRenewCertificateRejectsMalformedCSRBeforeRequest|TestRenewCertificateRejectsMissingCSRBeforeRequest)$' -count=1 -v`
- Focused command-level renewal activation regressions pass after the reusable client rejects mismatched certificate metadata before reconnect activation:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run '^(TestRenewAgentCertificateRejectsMismatchedManagerMetadataBeforeActivation|TestRenewAgentCertificateAcceptsNewNodeCAWithCurrentManagerTrust)$' -count=1 -v`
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
only. It does not prove live production Agent mTLS reconnect, revocation
distribution, signing-key custody or rotation, CA rollover ceremony,
rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior,
independent DNS observation, clean-target `HDNS-T0398`, external acceptance,
UAT, release, production, or GA readiness.
