# Secure DNS Support Summary Redaction Guard Evidence

Source commit: `479406e6061982a6acec91534eef1b4ba89ed048`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Support bundle generation now writes a bounded Secure DNS projection to `summary/secure-dns.json` instead of raw retained Secure DNS policy, listener, certificate, and probe rows.

The projection preserves planning and status fields such as IDs, names, protocols, listener address/port, certificate public identity, probe status, support flag, latency, and timestamps. It drops local certificate/key/CA file paths, listener route path, Secure DNS warnings, and free-form probe messages before they can enter generated support archives.

## Verification

- Expected-red focused Dockerized regression failed before implementation because generated `summary/secure-dns.json` exposed Secure DNS local cert/CA paths, listener path, warnings, and probe message text.
- Focused Dockerized regression passes after implementation:
  - `TestSupportBundleSecureDNSSummaryDropsLocalPathsAndFreeformText`
- Adjacent Dockerized Manager API subset passes:
  - `go test ./internal/api -run 'Test(SecureDNS|Backup|Restore|SupportBundle)' -count=1 -v`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
- HexShield integration candidate checker passes unchanged with SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`.

## Source Hashes

- `services/manager-api/internal/api/backup.go`: `4356f4d80e96a544217ccf4f8c45d42a3c99e561e52bcd52b198c14143102f76`
- `services/manager-api/internal/api/backup_test.go`: `0024608a5f32e89bea079752c7bd24e054d8fc53dd0f3ac3c5f754a688ec24a2`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle Secure DNS summary redaction hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
