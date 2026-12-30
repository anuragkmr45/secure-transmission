# Manager Node Hostname Update Guard Current Evidence

updated_at: 2026-07-30T13:05:00+05:30

## Scope

- Tracker rows: `HDNS-B0013`, `HDNS-S005`
- Source commit: `958d496e8db8df9766567bc0b6384ebf7fbce22d`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/node.go` | `862f830e14fc267d8abb9f9d28c6b05b423448366ac5c876e586ea5b977b38f5` |
| `services/manager-api/internal/api/server_test.go` | `639860d26ce309152ff42f3aa80f23b829cd6013ec3df516132d52c859d4e26b` |

## Behavior

The Manager node update API now rejects malformed hostname changes before
store mutation or update audit. Hostname updates must use the same exact DNS
identity shape enforced for Agent enrollment: trimmed, lowercase, no wildcard,
no empty labels, valid DNS label lengths and no control or replacement
characters.

Existing valid node updates continue to work after malformed hostname rejection.

## Verification

- Focused Dockerized Manager API regression passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^TestUpdateNodeRejectsMalformedHostnameBeforeMetadataMutation$' -count=1 -v`
- Adjacent Dockerized Manager node update/enrollment subset passes:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestUpdateNodeRejectsMalformedHostnameBeforeMetadataMutation|TestUpdateNodeRejectsDuplicateJSONBeforeMetadataMutation|TestNodeEnrollmentTokenAndAgentEnrollOneTimeUse|TestAgentEnrollRejectsMalformedRequestMetadataBeforeTokenUse)$' -count=1 -v`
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
