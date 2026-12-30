# Zone Writer Required Metadata Preflight Readback Evidence

Date: 2026-07-28

Source commit: `fe273e05547759e40701c7237f0400ff31dd5da1`

## Scope

This slice hardens the Agent PowerDNS writer strict native metadata guard. When `RequireAuthorityMetadata=true`, the writer now verifies the metadata state after its required no-op metadata write and before any RRset `PATCH`.

If PowerDNS accepts the metadata preflight write but drops or changes the current `HEXDNS-WRITER-FENCE` marker, the writer returns `ErrGatewayRejected` with a zero applied result before serving-state mutation. This prevents a lossy or misleading metadata endpoint from being treated as proof that native writer-fence metadata is usable.

This is bounded Agent writer source/test evidence only. It is not a PowerDNS-native renewable compare-and-swap lease, split-brain-proof authority-token proof across hosts, production PowerDNS compatibility proof, production VIP/observer proof, independent UAT, release, or GA evidence.

## Reviewed Files

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/writer/powerdns_backend.go` | `824415f42ab63cd3fc5f00cc0e255aa31a77590e25f230192587af7c6cdd9af4` |
| `services/agent/internal/writer/contract_test.go` | `2e22184beab3ac7f999dcf7edf56f1504f655dbf8863d5f920c70550ef46e502` |

## Verification

Passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run 'TestPowerDNSBackend(RequiresAuthorityMarkerMetadataBeforePatch|RequiresAuthorityMarkerMetadataWriteBeforePatch|RequiresAuthorityMarkerMetadataWriteReadbackBeforePatch|RequiresAuthorityMarkerMetadataOnRead|WritesAuthorityMarkerCommentAndMetadataWhenEnabled|ComparesAuthorityMarkerBeforePatch)' -count=1 -v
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
