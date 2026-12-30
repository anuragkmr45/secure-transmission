# Zone Writer Committed Replay Readback Evidence

Date: 2026-07-28

Source commit: `d2014777cfc336f3b34086a71816930d0edc5c87`

## Scope

This slice tightens the Agent zone-writer durable fence store. A committed idempotent replay no longer returns a stored success solely from local fence state. Before returning replay success, the writer now re-reads the backend serving state, derives SOA serial evidence, verifies the complete RRset matches the replayed request, and rejects if the backend state or observed SOA serial does not match the committed result.

This prevents a restored stale fence snapshot from falsely acknowledging an older generation after the backend has advanced. It does not mutate provider state during replay.

This is bounded Agent writer source/test evidence only. It is not a PowerDNS-native renewable compare-and-swap lease, split-brain-proof authority-token proof across hosts, production PowerDNS/PostgreSQL acceptance, production VIP/observer proof, independent UAT, release, or GA evidence.

## Reviewed Files

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/writer/fence_store.go` | `4c637f4404f08bd6d718141bcb9f697ae53a37d9871f7c1e655186464d693652` |
| `services/agent/internal/writer/contract_test.go` | `6d4d41d237db3bc4ccd1be3a300c275be02a0a4ac172b682cd462be55b84ad4e` |

## Verification

Passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run 'TestDurableFenceStore(ReplaysSuccessAndRejectsStaleAfterRestart|RejectsRestoredOldGenerationBeforeMutation|AllowsCommittedReplayWithMatchingAuthorityMarker|RejectsCommittedReplayWithMismatchedAuthorityMarker|RejectsCommittedReplayWithMissingAuthorityMarker|MigratesLegacyV1FenceVersionBinding|MigratesLegacyV2DesiredSOASerial|RejectsReplayWithMismatchedPersistedSOASerial)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -count=1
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
find . \( -name '__pycache__' -o -name '*.pyc' -o -name '.pytest_cache' -o -name 'coverage.out' -o -name 'tmp' -o -name '.hexdns-lab' \) -print
```

The cleanup audit found no project-scoped HexDNS/lab containers, volumes, images, `.hexdns-lab` artifacts, Python caches, `coverage.out`, or `tmp` directories.

## Remaining Gates

`HDNS-B0011` remains In Progress. Remaining evidence still includes PowerDNS-native renewable compare-and-swap lease semantics, split-brain-proof authority-token proof across hosts, production PowerDNS/PostgreSQL compatibility, production VIP/independent observer evidence, clean-target `HDNS-T0398`, independent UAT, release, and GA.
