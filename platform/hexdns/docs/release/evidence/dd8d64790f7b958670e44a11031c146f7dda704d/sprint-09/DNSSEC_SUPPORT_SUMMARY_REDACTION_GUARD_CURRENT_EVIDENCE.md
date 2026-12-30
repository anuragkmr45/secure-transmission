# DNSSEC Support Summary Redaction Guard Evidence

Source commit: `9d66604cf25a95bd1ef683dc0f53ff719e63423a`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Support bundle generation now writes a bounded DNSSEC status projection to `summary/dnssec-status.json` instead of raw retained DNSSEC zone status rows.

The projection preserves durable DNSSEC operational state including zone ID, enabled/signed/provider-supported booleans, allow-listed provider status, trust-anchor publication, key count, allow-listed validation status, last validation time, warning count, and update time. It drops retained zone names, warning text, provider message text carried through warnings, and unrecognized retained provider/validation status strings before they can enter generated support archives.

## Verification

- Expected-red focused Dockerized regression failed before implementation because generated `summary/dnssec-status.json` exposed retained raw DNSSEC status structure including `zoneName` and `warnings`.
- Focused Dockerized regression passes after implementation:
  - `TestSupportBundleDNSSECStatusSummaryDropsFreeformStatusText`
- Adjacent Dockerized Manager API subset passes:
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle|DNSSEC)' -count=1 -v`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
- HexShield integration candidate checker passes unchanged with SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`.

## Source Hashes

- `services/manager-api/internal/api/backup.go`: `150a70d5b8033d337fe581f60b185cb6c3cd00bcf81469c5d6dc74d002be128a`
- `services/manager-api/internal/api/backup_test.go`: `73e2054c9cb82fdb879cb29516d6244ebcebdeef0b7b0dcb74c69116fb5f8912`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle DNSSEC status summary redaction hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
