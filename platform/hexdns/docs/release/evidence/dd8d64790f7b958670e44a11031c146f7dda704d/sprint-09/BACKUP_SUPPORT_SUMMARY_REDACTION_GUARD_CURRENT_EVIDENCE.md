# Backup/Support Summary Redaction Guard Evidence

Source commit: `c55155b8962b7b49cc75c6f3b71a8794a96bbda9`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Support bundle generation now applies the same backup and support-bundle artifact metadata redaction used by Manager list/detail API responses before writing `summary/backups.json` and `summary/support-bundles.json`.

Unreadable retained backup/support rows are therefore summarized without local archive paths, manifest paths, checksums, inline manifests, support redaction-policy metadata, or suspect row sizes. Durable row identity and lifecycle fields remain available for operator support correlation.

## Verification

- Expected-red focused Dockerized regression failed before implementation because a generated support bundle `summary/backups.json` entry leaked a retained unreadable backup row local archive path and raw artifact metadata.
- Focused Dockerized regression passes after implementation:
  - `TestSupportBundleSummaryRedactsUnreadableArtifactMetadata`
- Adjacent Dockerized Manager API subset passes:
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
- HexShield integration candidate checker passes unchanged with SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`.

## Source Hashes

- `services/manager-api/internal/api/backup.go`: `526129e4be54a8008086eb229efe85b972fd18147eb1b882840a442ce687eb06`
- `services/manager-api/internal/api/backup_test.go`: `a1289a4087a855fb3f9bf550e83ccf8e00fa8ea8c5641a39b9dd7ee10c838b3d`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle summary redaction hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
