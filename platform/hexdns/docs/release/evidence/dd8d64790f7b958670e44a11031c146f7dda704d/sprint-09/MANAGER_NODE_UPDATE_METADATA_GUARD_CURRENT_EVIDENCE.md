# Manager Node Update Metadata Guard Current Evidence

updated_at: 2026-07-30T13:35:00+05:30

## Scope

- Tracker rows: `HDNS-B0013`, `HDNS-S005`
- Source commit: `92393c7b63e1532ed92540a1ef08904584852e6d`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `d170f547ee70e1a615cea60d007bb8eadccfa4801ea43b90811d5426fafb5ad6` |
| `services/manager-api/internal/api/server_test.go` | `08a67abe1c73a0f11236243bf6e1583c3754eb19952e71d88aa29501cae9bccd` |

## Behavior

The Manager node update API now rejects malformed non-empty `site` and
`managementIp` changes before store mutation or update audit. Site updates
must be trimmed, non-control, valid UTF-8 bounded text. Management IP updates
must be exact parseable IP addresses, with unspecified, multicast, padded,
control-bearing or non-canonical values rejected.

Existing valid site and management IP updates continue to work after malformed
metadata rejection. Empty optional values remain available for explicit
metadata clearing.

## Verification

- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestUpdateNodeRejectsMalformedSiteAndManagementIPBeforeMetadataMutation$' -count=1 -v`
- Adjacent Dockerized Manager node update/enrollment subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestUpdateNodeRejectsMalformedSiteAndManagementIPBeforeMetadataMutation|TestUpdateNodeRejectsMalformedHostnameBeforeMetadataMutation|TestUpdateNodeRejectsDuplicateJSONBeforeMetadataMutation|TestAgentEnrollRejectsMalformedRequestMetadataBeforeTokenUse)$' -count=1 -v`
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
only. It does not validate broader node role semantics, status transition
policy, live production Agent mTLS reconnect, revocation distribution, signing
key custody or rotation, CA rollover ceremony, rollback-resistant multi-replica
Agent state, production PowerDNS/VIP behavior, independent DNS observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness.
