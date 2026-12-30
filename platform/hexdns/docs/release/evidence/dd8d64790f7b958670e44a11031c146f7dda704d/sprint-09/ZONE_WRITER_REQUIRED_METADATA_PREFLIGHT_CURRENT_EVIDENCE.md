# Zone Writer Required Metadata Preflight Evidence

Date: 2026-07-28

Source commit: `1f185439221ff2f3edeb5b6c443c0f8f82a7f30b`

## Scope

This slice hardens the Agent PowerDNS writer when production configuration requires native `HEXDNS-WRITER-FENCE` metadata.

Before this change, `RequireAuthorityMetadata=true` could discover unsupported PowerDNS metadata only after the RRset `PATCH` had already succeeded, returning a post-apply error with DNS serving state changed. The writer now performs a required metadata endpoint preflight before any RRset patch. Unsupported or invalid required metadata fails with `ErrGatewayRejected` and zero applied result before mutation.

This is bounded Agent writer source/test evidence only. It is not a PowerDNS-native renewable compare-and-swap lease, split-brain-proof authority-token proof across hosts, production PowerDNS compatibility proof, production VIP/observer proof, independent UAT, release, or GA evidence.

## Reviewed Files

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/writer/powerdns_backend.go` | `2da923f4c1c9466e0f19b7e8cfb05e19da3e7467f1bf15dda409b019db9b8d6b` |
| `services/agent/internal/writer/contract_test.go` | `aa963623744b67c9549cd6809bbc267b549ffb5f0fcbd92e962ca32f0df4a4dc` |

## Verification

Passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run 'TestPowerDNSBackend(RequiresAuthorityMarkerMetadataBeforePatch|RequiresAuthorityMarkerMetadataOnRead|WritesAuthorityMarkerCommentAndMetadataWhenEnabled|ComparesAuthorityMarkerBeforePatch|RejectsMismatchedAuthorityMarkerMetadata|RejectsUntypedAuthorityMarkerMetadata|TreatsMissingAuthorityMarkerMetadataAsAbsent|FallsBackWhenAuthorityMarkerMetadataIsUnsupported)' -count=1 -v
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
