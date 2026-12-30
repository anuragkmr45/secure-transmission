# Backup Encryption Status Truth Model Evidence

## Scope

Bounded HDNS-CODEX-M4 Manager backup-encryption status hardening.

Source commit `dec367682c841f914235ff474435b4bd71dc5082` makes backup encryption policy status fail closed when the configured key-file path is whitespace-only or when the encryption mode is unsupported. Compliance, ops metrics and backup warnings no longer report unusable backup encryption as `configured`.

## Changed Runtime Truth

- `file-key` and `dev-auto` modes require a non-blank key-file path after trimming.
- Whitespace-only key paths now report `status=non_compliant` and `keyFileConfigured=false`.
- Unsupported backup encryption modes now report `status=non_compliant` with an unsupported-mode warning instead of falling through to `configured`.
- Valid `file-key` and `dev-auto` foundations with a non-blank key-file path still report `configured`.
- Disabled required encryption still reports `non_compliant`; disabled optional encryption still reports `warning`.

## Verification

- Expected-red focused Dockerized `go test ./internal/security -run TestBackupEncryptionPolicyRejectsUnusableConfiguration -count=1 -v` failed before implementation because whitespace `file-key` returned `status=configured`.
- Focused Dockerized `go test ./internal/security -run 'TestBackupEncryptionPolicy(RejectsUnusableConfiguration)?$' -count=1 -v` passed after implementation.
- Adjacent Dockerized `go test ./internal/api -run 'Test(AuditIntegrityAndCompliance|ComplianceSummaryMFAEnabledRemainsReadinessPlaceholder|OpsAndComplianceExposeDesiredStateSigningKeyLifecycle)' -count=1 -v` passed.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed unchanged.

## Artifact Hashes

- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`
- `services/manager-api/internal/security/security.go` SHA-256 `5f48be1e6c0d004d1a6bc032615a74a522795dbd57606058c293c7aaab56c123`
- `services/manager-api/internal/security/security_test.go` SHA-256 `c205b32ac0229d68402a49e5f7bd3bfc783db39d1e0d20b6902288f8ab45413e`

## Remaining Boundaries

This is bounded status truth-model evidence only. It does not prove production backup-key custody, escrow, rotation, HSM/KMS integration, encrypted restore acceptance, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
