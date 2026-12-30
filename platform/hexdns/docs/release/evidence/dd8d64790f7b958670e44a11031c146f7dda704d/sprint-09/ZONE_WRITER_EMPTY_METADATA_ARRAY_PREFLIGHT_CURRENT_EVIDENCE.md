# Zone Writer Empty Metadata Array Preflight Evidence

Date: 2026-07-28

Source commit: `f73d3697e7fbf40e0e28abf6e2f94c28dd4c84dc`

## Scope

This slice hardens the Agent PowerDNS writer strict native metadata preflight. When `RequireAuthorityMetadata=true` and no current `HEXDNS-WRITER-FENCE` marker exists, the required no-op metadata write now encodes the empty metadata value as a JSON array:

```json
{"kind":"HEXDNS-WRITER-FENCE","metadata":[]}
```

The writer no longer emits `metadata:null` for the empty preflight write. This keeps the PowerDNS metadata API request shape explicit and array-typed before any RRset `PATCH`.

This is bounded Agent writer source/test evidence only. It is not a PowerDNS-native renewable compare-and-swap lease, split-brain-proof authority-token proof across hosts, production PowerDNS compatibility proof, production VIP/observer proof, independent UAT, release, or GA evidence.

## Reviewed Files

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/writer/powerdns_backend.go` | `300ea356f0c61ea1bc07c10ab713565ffe8ffdd33d1a1c3ab356dda12aa9898e` |
| `services/agent/internal/writer/contract_test.go` | `5af9f7010c9db3e648b525e5b0efaea0441e5f819e1bab30cd0cad975ab01e54` |

## Verification

Passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run 'TestPowerDNSBackend(RequiresAuthorityMarkerMetadataBeforePatch|RequiresAuthorityMarkerMetadataWriteBeforePatch|RequiresAuthorityMarkerMetadataWriteReadbackBeforePatch|RequiresAuthorityMarkerMetadataOnRead)' -count=1 -v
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
