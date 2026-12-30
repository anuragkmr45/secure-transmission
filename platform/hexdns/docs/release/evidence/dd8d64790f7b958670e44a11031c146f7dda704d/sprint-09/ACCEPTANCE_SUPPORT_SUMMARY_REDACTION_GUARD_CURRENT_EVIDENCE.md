# Acceptance Support Summary Redaction Guard Evidence

Source commit: `15264be5a7fb7725cf04a8fd935447aba9166636`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Support bundle generation now writes a bounded acceptance-run projection to `observability/acceptance-runs.json` instead of raw retained acceptance-run rows.

The projection preserves durable acceptance run identity, run number, allow-listed status, started-by ID, start/completion timestamps, summary key count, check count, allow-listed check status counts, and lifecycle timestamps. It drops retained artifact paths, raw summary maps, check arrays, check names, check messages, check metadata, and unrecognized retained check status strings before they can enter generated support archives.

## Verification

- Expected-red focused Dockerized regression failed before implementation because generated `observability/acceptance-runs.json` exposed retained raw acceptance-run structure including `summary`, `checks`, `artifactPath`, check names, messages, and metadata.
- Focused Dockerized regression passes after implementation:
  - `TestSupportBundleAcceptanceRunSummaryDropsFreeformRunText`
- Adjacent Dockerized Manager API subset passes:
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle|Acceptance|Ops)' -count=1 -v`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
- HexShield integration candidate checker passes unchanged with SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`.

## Source Hashes

- `services/manager-api/internal/api/backup.go`: `2c6dfd26061517528e9241ccb94d5713eb64fcccb735bb88a6398538b85cfa23`
- `services/manager-api/internal/api/backup_test.go`: `e66f5db599caea72f9e61189a8516e3ce946e9b5a05b18fd1329d7525b3d8d23`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle acceptance-run summary redaction hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
