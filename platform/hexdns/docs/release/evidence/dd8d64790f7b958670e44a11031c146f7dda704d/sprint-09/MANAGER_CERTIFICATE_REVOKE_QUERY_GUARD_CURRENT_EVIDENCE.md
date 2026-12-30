# Manager Certificate Revoke Query Guard Current Evidence

updated_at: 2026-07-30T14:50:00+05:30

## Scope

- Tracker rows: `HDNS-B0013`, `HDNS-S005`
- Source commit: `dd436f1fd3f93670e5016bc383c73fcb74b923d3`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `a6ac605337923ee42167457ce07dd0dae148afc1edf5ee624c116d0f6fbb4a73` |
| `services/manager-api/internal/api/node_certificate_revocation_test.go` | `e569522d829c03142e23f0a322ec96bc25fd95edd1eb4b049db677773d1d2770` |

## Behavior

The Manager node certificate overlap revocation API now rejects unsupported
query parameters before requiring an idempotency key, decoding the request body
or inspecting certificate fingerprint material. Query-supplied certificate
fingerprints receive `INVALID_QUERY_PARAMETER`, are not reflected in the
response and do not produce a revocation audit or certificate identity
mutation.

Valid body-based overlap revocation still requires `Idempotency-Key`, human
authorization and a canonical uppercase SHA-256 certificate fingerprint.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the
  handler change because query-bearing revocation without `Idempotency-Key`
  returned `IDEMPOTENCY_KEY_REQUIRED` instead of `INVALID_QUERY_PARAMETER`.
- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestNodeCertificateOverlapRevocationRejectsMalformedFingerprintAliases$' -count=1 -v`
- Adjacent Dockerized Manager certificate subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestNodeCertificateOverlapRevocation|TestAgentCertificateRenew)' -count=1 -v`
- Manager subsystem regression passes:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`
- `make docs-check` failed before this evidence sync only because reviewed
  material hashes changed for the two reviewed Manager API files listed above.
- Cleanup audit found no transient repo cache/test artifacts and no
  project-scoped HexDNS Docker containers, volumes or networks.

## Limits

This is bounded `HDNS-B0013` / `HDNS-S005` Manager API source-test hardening
only. It does not prove live production Agent mTLS reconnect, revocation
distribution, signing-key custody or rotation, CA rollover ceremony,
rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior,
independent DNS observation, clean-target `HDNS-T0398`, external acceptance,
UAT, release, production or GA readiness.
