# Deployment Support Summary Redaction Guard Evidence

Source commit: `eba7caaefe381b748adc28e6ff67b91dcacdb8e3`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Support bundle generation now writes a bounded deployment-plan projection to `summary/deployment-plans.json` instead of raw retained deployment plan rows.

The projection preserves durable deployment identity, plan number, environment, topology version, inventory hash, bundle version, status, risk, validation status/risk/finding counts, wave and step counts, allow-listed action/status counts, rollback counts, acceptance gate/check counts, simulation status/counts, lifecycle timestamps, and creator ID. It drops retained plan names, validation finding text, wave and step names/descriptions, preconditions, expected results, rollback strategy/warnings, acceptance gate names/check strings, simulation messages, simulation metadata, and raw simulation summary values before they can enter generated support archives.

## Verification

- Expected-red focused Dockerized regression failed before implementation because generated `summary/deployment-plans.json` exposed retained raw deployment structure including `name`, `validationResult`, `waves`, `rollbackPlan`, `acceptanceGates`, `simulationResult`, and nested metadata.
- Focused Dockerized regression passes after implementation:
  - `TestSupportBundleDeploymentSummaryDropsFreeformPlanText`
- Adjacent Dockerized Manager API subset passes:
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle|Deployment)' -count=1 -v`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
- HexShield integration candidate checker passes unchanged with SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`.

## Source Hashes

- `services/manager-api/internal/api/backup.go`: `a0fb783f254f648b873803d5ac2b109365cec4bd8ffc765acd17a823ff99fcae`
- `services/manager-api/internal/api/backup_test.go`: `b15579c35a5b7f6d38157a765c518e4e2d2837aa58dca54ae18ca69ae49667dc`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle deployment-summary redaction hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
