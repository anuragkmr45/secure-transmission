# Node Support Summary Redaction Guard Evidence

Source commit: `1e491f7faf9cc4452a96e7af361a5a7c47b4a3c2`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Support bundle generation now writes bounded node and service-health projections to `summary/nodes.json` and `summary/service-health.json` instead of raw retained node inventory and node-health rows.

The projections preserve durable node identity, roles, status, agent/config/last-known-good versions, heartbeat and certificate lifecycle fields, certificate fingerprint, direct and heartbeat service counts/status counts, heartbeat summary status fields and warning/error/metadata counts, preflight counts/status/severity counts, and config-apply counts/status counts. They drop retained hostnames, site names, management IPs, certificate subjects, heartbeat warning/error text, telemetry metadata, service names/details, preflight check names/details, and raw config-apply result maps before they can enter generated support archives.

## Verification

- Expected-red focused Dockerized regression failed before implementation because generated `summary/nodes.json` exposed retained raw node identity fields and generated `summary/service-health.json` exposed retained raw heartbeat, service-health, and preflight telemetry structure.
- Focused Dockerized regression passes after implementation:
  - `TestSupportBundleNodeHealthSummaryDropsFreeformTelemetryText`
- Adjacent Dockerized Manager API subset passes:
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle|Node|AgentHeartbeat|AgentServiceHealth)' -count=1 -v`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
- HexShield integration candidate checker passes unchanged with SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`.

## Source Hashes

- `services/manager-api/internal/api/backup.go`: `aee0df9a0c6e8ebf908c0030836382d91cf2772808b53acf64cc4be799964d2a`
- `services/manager-api/internal/api/backup_test.go`: `a761f973a62d303d1e923fdbd0b5f0e4be619f28f6672becbde2998e9dbd6ecd`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle node/service-health summary redaction hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
