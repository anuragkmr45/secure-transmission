# Restore Recovery Metadata Preflight Evidence

Source commit: `56ab9b50883fceff1c5e11fc34ccc64b24db414d`

## Scope

Manager restore rehearsal now returns structured
`RestoreResult.recoveryMetadataPreflight` evidence in addition to the existing
`replaySafetyPreflight`.

The new preflight records whether each required recovery metadata artifact is
present, whether the post-restore reconciliation policy's required controls,
destructive blockers and destructive restore proofs were verified, and whether
the overall recovery metadata preflight is `passed` or `blocked`.

Terminal successful dry-run restore-job persistence now requires passed recovery
metadata preflight proof. A successful retained restore row can no longer rely
only on archive checksum and artifact-count evidence.

## Verification

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api ./internal/store -run 'TestRehearseRestoreArchiveReportsRecoveryMetadataPreflight|TestRehearseRestoreArchiveFailsInvalidPostRestoreReconciliationPolicy|TestRestoreCreateWhenEnabledRunsArchiveRehearsal|TestRestoreCreateRejectsInvalidRecoveryMetadataBeforeRehearsal|TestSeedRestoreJobRejectsSucceededWithoutVerifiedRehearsalProof|TestSeedRestoreJobUpdateRejectsTerminalStatusMutation'`
- `make test-manager`
- `make fmt-check`
- `git diff --check`
- `make secret-scan`
- `make contract-check-strict` after repinning `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` to the source commit because `services/manager-api/openapi/openapi.yaml` is candidate material.

`make docs-check` failed before this evidence sync only on reviewed-hash drift
for the seven touched source/schema/test files; the current evidence sync records
those updated hashes.

## Remaining

This is bounded Manager restore evidence hardening only. PostgreSQL/WAL PITR
restore, destructive isolated restore target execution, recovery epoch
assignment, post-restore Manager/PowerDNS reconciliation execution, stale-writer
rejection after restored database state, forward recovery generation, production
backup custody, clean-target HDNS-T0398, external acceptance, UAT, release and
GA remain open.
