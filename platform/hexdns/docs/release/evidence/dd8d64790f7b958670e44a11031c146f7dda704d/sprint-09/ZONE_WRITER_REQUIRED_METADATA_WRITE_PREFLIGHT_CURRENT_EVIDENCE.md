# Zone Writer Required Metadata Write Preflight Evidence

Date: 2026-07-28

Source commit: `0578d45dc997574202d28e27f9a981e3f6fc8fb7`

## Scope

This slice tightens the Agent PowerDNS writer strict native metadata guard. When `RequireAuthorityMetadata=true`, the writer now verifies both metadata read support and metadata write permission before any RRset `PATCH`.

The preflight performs a no-op `PUT` to `HEXDNS-WRITER-FENCE`: it rewrites the current marker when one exists, or writes an empty metadata value when no marker exists. A metadata write denial now returns `ErrGatewayRejected` with a zero applied result before serving-state mutation.

This is bounded Agent writer source/test evidence only. It is not a PowerDNS-native renewable compare-and-swap lease, split-brain-proof authority-token proof across hosts, production PowerDNS compatibility proof, production VIP/observer proof, independent UAT, release, or GA evidence.

## Reviewed Files

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/writer/powerdns_backend.go` | `7bd1e7c7ef4350ff9e4f6b39961ce8bf96478c3b586855054b3ff501727ea35b` |
| `services/agent/internal/writer/contract_test.go` | `525899d77d937f686606849c99950af7abf3d588d1af33da01c30905890ac534` |

## Verification

Passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run 'TestPowerDNSBackend(RequiresAuthorityMarkerMetadataBeforePatch|RequiresAuthorityMarkerMetadataWriteBeforePatch|RequiresAuthorityMarkerMetadataOnRead|WritesAuthorityMarkerCommentAndMetadataWhenEnabled|ComparesAuthorityMarkerBeforePatch|RejectsMismatchedAuthorityMarkerMetadata|RejectsUntypedAuthorityMarkerMetadata|TreatsMissingAuthorityMarkerMetadataAsAbsent|FallsBackWhenAuthorityMarkerMetadataIsUnsupported)' -count=1 -v
make test-agent
python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
```

Cleanup audit:

```text
docker ps -a --format '{{.Names}} {{.Image}} {{.Status}}' | rg -i '(^|[ _-])(hexdns|lab_)|hexdns|lab_' || true
docker volume ls --format '{{.Name}}' | rg -i '(^|[ _-])(hexdns|lab_)|hexdns|lab_' || true
docker image ls --format '{{.Repository}}:{{.Tag}} {{.ID}}' | rg -i '(^|[/: _-])(hexdns|lab_)|hexdns|lab_' || true
find . \( -name '__pycache__' -o -name '*.pyc' -o -name '.pytest_cache' -o -name 'coverage.out' -o -name 'tmp' \) -print
```

The cleanup audit found no project-scoped HexDNS/lab containers, volumes or images and no generated Python cache or temporary files to remove.

## Remaining Gates

`HDNS-B0011` remains In Progress. Remaining evidence still includes PowerDNS-native renewable compare-and-swap lease semantics, split-brain-proof authority-token proof across hosts, production PowerDNS/PostgreSQL compatibility, production VIP/independent observer evidence, independent UAT, release, and GA.
