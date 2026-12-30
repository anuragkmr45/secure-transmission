# Restore Policy List Text Guard Current Evidence

Date: 2026-07-30

Source commit: `6f5fabb417181fa027bf49b3475b10b6743b29b8`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Scope

This bounded HDNS-B0014/S005 slice tightens Manager restore archive rehearsal
for recovery policy metadata.

`metadata/agent-journal-backup-policy.json` and
`metadata/post-restore-reconciliation-policy.json` already had to list the
required node-local artifacts and post-restore controls. The validator now also
requires every supplied list entry to be canonical restore-policy text: non-empty,
un-padded, printable, and bounded in length. Malformed extra entries can no
longer ride beside all required controls and still produce a successful restore
rehearsal.

This remains rehearsal/preflight hardening only. It does not claim
PostgreSQL/WAL PITR restore, destructive isolated restore target execution,
recovery epoch assignment, post-restore Manager/PowerDNS reconciliation,
stale-writer rejection after restored database state, forward recovery
generation, production backup custody, clean-target HDNS-T0398, external
acceptance, UAT, release, or GA.

## Reviewed Source Hashes

- `services/manager-api/internal/backup/backup.go` sha256 `6fef19e9979ce297ebad5661e3750cba8c798a0579e1e8424bb7d9fe6c33720a`
- `services/manager-api/internal/backup/backup_test.go` sha256 `cab909e53e79935d5ab06b9f0dec4fc9bc67500b262b32b98a09e0c91e64223d`

## Expected-Red Regression

Command:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run '^TestRehearseRestoreArchiveFailsMalformedRecoveryPolicyListEntries$' -count=1 -v
```

Result before implementation: failed as expected because restore archive
rehearsal succeeded when both recovery policy lists contained all required
entries plus a malformed extra string.

## Verification

Focused restore policy list regression:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run '^TestRehearseRestoreArchiveFailsMalformedRecoveryPolicyListEntries$' -count=1 -v
```

Result: passed.

Adjacent backup package and Manager subsystem gates:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1
make test-manager
```

Result: passed.

Source gates before evidence sync:

```text
make fmt-check
make tracker-check
make secret-scan
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
make docs-check
```

Result: all passed except `make docs-check`, which failed only on expected
reviewed-hash drift for the two touched backup package files before this
evidence sync.

## Cleanup

Post-source cleanup audit found no generated Python cache, coverage output,
`.DS_Store`, Go test binaries, or project-scoped HexDNS Docker containers,
volumes, or networks.
