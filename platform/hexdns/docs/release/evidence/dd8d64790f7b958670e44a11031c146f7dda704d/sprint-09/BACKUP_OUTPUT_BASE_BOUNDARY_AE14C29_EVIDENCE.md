# Backup output base-name boundary — ae14c29

## Scope

Commit `ae14c29` closes the adjacent output-path boundary in the backup writer.
The archive base name is now required to be one clean relative filename
component before the output directory is created. Absolute paths, Windows drive
paths, separators, dot segments, and NUL bytes fail closed. This prevents a
caller-controlled base name from escaping the configured backup or support
bundle directory.

This is a path-safety correction. It does not enable restore execution, replace
database-native backup/PITR, provide encrypted production custody, reconcile
PowerDNS state, or prove disaster-recovery failover.

## Implementation evidence

Evidence:

- `services/manager-api/internal/backup/backup.go:44-55` validates the base name
  before `MkdirAll` and before opening the archive.
- `services/manager-api/internal/backup/backup.go:292-303` canonicalizes and
  rejects separators, absolute/volume paths, dot segments, and NUL bytes.
- `services/manager-api/internal/backup/backup_test.go:101-130` verifies all
  unsafe base-name classes produce no output files.

## Verification

Evidence:

- Dockerized focused test: `go test ./internal/backup -count=1` passed.
- Dockerized `make test-manager` passed all Manager packages.
- `git diff --check` passed; reviewed source hashes are synchronized in the
  execution state.

## Remaining backup boundary

Restore remains plan-only and `CanExecute=false`. Production still requires
encrypted backup custody, database-native backup/PITR, restore rehearsal,
PowerDNS reconciliation, service recovery, independent DR evidence, and
operator approval before destructive restore execution is enabled.
