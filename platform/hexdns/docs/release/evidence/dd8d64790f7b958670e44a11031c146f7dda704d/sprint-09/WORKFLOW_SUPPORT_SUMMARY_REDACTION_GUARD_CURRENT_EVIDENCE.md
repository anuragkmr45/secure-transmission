# Workflow Support Summary Redaction Guard Evidence

Source commit: `8cced8a60185e0b76f62de86da927c1de334011b`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Support bundle generation now writes a bounded workflow change-request projection to `summary/change-requests.json` instead of raw retained workflow rows.

The projection preserves durable workflow identity, request number, status, risk, requester IDs, approver ID, zone identity, item count, allow-listed operation counts, approval and execution summary counts, rollback summary counts, lifecycle timestamps, rollback eligibility, and stale-diff status. It drops free-form request text and raw workflow material including title, description, reason, ticket reference, requester display name, raw items, record payloads, validation details, approval notes, execution messages, and rollback result details before they can enter generated support archives.

## Verification

- Expected-red focused Dockerized regression failed before implementation because generated `summary/change-requests.json` exposed retained request title, description, reason, ticket reference, requester display text, and raw item payload/record data.
- Focused Dockerized regression passes after implementation:
  - `TestSupportBundleWorkflowSummaryDropsFreeformRequestText`
- Adjacent Dockerized Manager API subset passes:
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle|ChangeRequest|Workflow)' -count=1 -v`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
- HexShield integration candidate checker passes unchanged with SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`.

## Source Hashes

- `services/manager-api/internal/api/backup.go`: `329d8f1992b7d5ea204ccc0e538fa2f4249d529427e41e47930efbd67ad7e1f0`
- `services/manager-api/internal/api/backup_test.go`: `5565cc03e7f58290c8d060e12b94167f85e660ad85405262f758cebab46e62e1`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle workflow-summary redaction hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
