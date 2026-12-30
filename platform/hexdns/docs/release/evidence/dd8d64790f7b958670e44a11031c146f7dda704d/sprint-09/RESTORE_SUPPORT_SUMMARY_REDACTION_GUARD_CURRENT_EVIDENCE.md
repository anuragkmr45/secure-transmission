# Restore Support Summary Redaction Guard Evidence

Source commit: `afd2c83237de37bdb0e3c2f66bcd46bd67b8b5ff`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Support bundle generation now writes a bounded restore-job projection to `summary/restores.json` instead of raw retained restore rows.

The projection preserves restore identity, status, timestamps, destructive-gate booleans, artifact counts, and allow-listed restore step status pairs. It drops free-form restore plan/result strings, restore warnings, messages, compatibility text, raw step descriptions, and unrecognized retained step names before they can enter generated support archives.

## Verification

- Expected-red focused Dockerized regression failed before implementation because generated `summary/restores.json` exposed raw restore plan/result structure and free-form retained restore text.
- Focused Dockerized regression passes after implementation:
  - `TestSupportBundleRestoreSummaryDropsFreeformPlanAndResultText`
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

- `services/manager-api/internal/api/backup.go`: `90bee731a8ec56f8a77f6c733ce6ec126fcb859a311d8bb3e4103f2d2c22d512`
- `services/manager-api/internal/api/backup_test.go`: `fb9275ce5d4cd0a980aadc7db5159ca777b67a18c6efda422628a3d32d1a55f0`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle restore-summary redaction hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
