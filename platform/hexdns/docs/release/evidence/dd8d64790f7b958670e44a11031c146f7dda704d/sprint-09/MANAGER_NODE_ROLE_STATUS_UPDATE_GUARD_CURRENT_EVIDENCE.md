# Manager Node Role Status Update Guard Current Evidence

updated_at: 2026-07-30T14:05:00+05:30

## Scope

- Tracker rows: `HDNS-B0013`, `HDNS-S005`
- Source commit: `ce1e92e5df5deb3539e3907614d5f3e05487ca73`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `bbfc53ea5ed1b7f12baddaa2993e2ec9e4b5f055d6dc36739a0580386d355bf2` |
| `services/manager-api/internal/api/server_test.go` | `a86d2592ed6fa37d35bfcb47e03395dfa9926a63af890185fda5ed007820e99b` |

## Behavior

The Manager node update API now rejects malformed `roles` and `status` changes
before store mutation or update audit. Role updates must use only the existing
node role enum values, including `manager`, and must not contain duplicate
entries or more than 32 entries. Status updates must use one of the existing
node status enum values.

This is exactness hardening only. It preserves valid role updates, including
`manager`, and valid status updates, including `disabled`, after malformed
role/status rejections.

## Verification

- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestUpdateNodeRejectsMalformedRolesAndStatusBeforeMetadataMutation$' -count=1 -v`
- Adjacent Dockerized Manager node update/enrollment subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestUpdateNodeRejectsMalformedRolesAndStatusBeforeMetadataMutation|TestUpdateNodeRejectsMalformedSiteAndManagementIPBeforeMetadataMutation|TestUpdateNodeRejectsMalformedHostnameBeforeMetadataMutation|TestUpdateNodeRejectsDuplicateJSONBeforeMetadataMutation|TestAgentEnrollRejectsMalformedRequestMetadataBeforeTokenUse)$' -count=1 -v`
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
only. It does not change node role/status transition policy, prove live
production Agent mTLS reconnect, revocation distribution, signing key custody
or rotation, CA rollover ceremony, rollback-resistant multi-replica Agent
state, production PowerDNS/VIP behavior, independent DNS observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness.
