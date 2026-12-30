---
title: Agent writer committed SOA sentinel guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0011, HDNS-B0013, HDNS-S005]
---

# Agent Writer Committed SOA Sentinel Guard Evidence

Source commit: `baff415743da895a50111439134939c94ddf4677`

## Summary

The durable Agent writer fence store now rejects current-version committed fence
state that uses the reserved legacy unknown desired-SOA sentinel as retained
committed SOA proof.

The sentinel remains reserved for legacy unresolved state migration behavior.
Committed fences must retain a concrete observed SOA serial so replay, advance
and authority-marker decisions cannot be based on an untrustworthy legacy
placeholder.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/writer/fence_store.go` | `817b57b04fef55ce712164b1d9cd4d8805a1e814f0059fdbec20406713a975e8` |
| `services/agent/internal/writer/contract_test.go` | `329b970147026b1402cb567ba3106d1a51873085bfd6a7fe2acba7587cb45854` |

## Verification

Expected-red before the guard:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run '^TestDurableFenceStoreRejectsCommittedStateWithLegacyUnknownDesiredSOASerial$' -count=1 -v` failed because `NewDurableFenceStore` accepted the malformed committed sentinel row.

Passed after the guard:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run '^(TestDurableFenceStoreRejectsCommittedStateWithLegacyUnknownDesiredSOASerial|TestDurableFenceStoreRejectsLegacyUnresolvedForwardRecoveryWithoutDesiredSOASerial|TestDurableFenceStoreMigratesLegacyV2DesiredSOASerial|TestDurableFenceStoreRejectsUnresolvedStateWithoutDesiredSOASerial)$' -count=1 -v`
- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run 'Test(DurableFenceStore(Rejects|Migrates|Commits|Recovers|Quarantines|Replays|RejectsForward|RejectsUnresolved|RejectsCommitted)|UnixSocketServer(Recovers|Rejects|Replays))' -count=1`
- `make test-agent`
- `make fmt-check`
- `make tracker-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`
- `make contract-check-strict`

`make docs-check` failed before this evidence sync only because the reviewed
material hashes for the two touched Agent writer files were stale.

## Remaining Gates

This is bounded Agent writer source-test hardening only. It does not prove
PowerDNS-native renewable compare-and-swap writer enforcement,
split-brain-proof authority-token evidence, production PowerDNS compatibility,
production VIP or independent observer evidence, live production Agent mTLS
reconnect, signing-key custody or rotation, CA rollover, revocation
distribution, rollback-resistant multi-replica state, clean-target
`HDNS-T0398`, external acceptance, independent UAT, release, production, or GA
readiness. `HDNS-B0011`, `HDNS-B0013`, and `HDNS-S005` remain In Progress.
