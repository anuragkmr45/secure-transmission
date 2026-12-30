# Backup archive entry boundary — 099ed28

## Scope

Commit `099ed28` hardens the backup archive writer against unsafe entry names.
Absolute paths, Windows drive paths, backslash traversal, dot segments, NUL
bytes, and duplicate canonical names now fail before the archive is opened.
The previous behavior stripped `../` and silently skipped invalid entries,
which could produce a successful-looking archive missing requested content.

This is an archive-input safety correction. It does not implement destructive
restore execution, PowerDNS PostgreSQL restore, encrypted production custody,
pgBackRest/WAL/PITR, or disaster-recovery failover.

## Implementation evidence

Evidence:

- `services/manager-api/internal/backup/backup.go:46-63` validates every entry
  and rejects duplicate canonical names before creating the tarball.
- `services/manager-api/internal/backup/backup.go:264-286` rejects absolute,
  Windows-volume, backslash, NUL, `.` and `..` path forms and returns a clean
  relative archive name only.
- `services/manager-api/internal/backup/backup_test.go:57-98` covers POSIX,
  Windows, dot-segment, NUL, and duplicate-name cases and verifies no unsafe
  archive is created.

## Verification

Evidence:

- Focused Dockerized test:
  `go test ./internal/backup -run 'TestWriteArchive|TestSanitize' -count=1`
  passed.
- Dockerized `make test-manager` passed all Manager packages, including
  `internal/backup`.
- `make fmt-check`, `make lint`, and strict OpenAPI/version/Compose checks
  passed at the surrounding checkpoint; Compose rendered 11/11 profiles with
  the documented 364 non-strict hardening findings.

## Remaining backup boundary

Restore remains plan-only and `CanExecute=false`. Production still requires
encrypted backup custody, database-native backup/PITR, restore rehearsal,
PowerDNS reconciliation, service recovery, independent DR evidence, and
operator approval before destructive restore execution is enabled.
