---
title: Agent writer unresolved SOA sentinel guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0011, HDNS-B0013, HDNS-S005]
---

# Agent Writer Unresolved SOA Sentinel Guard Evidence

Source commit: `59eb4cf5bec09d65291744a06cbc8d508f49ae2a`

## Summary

The durable Agent writer fence loader now distinguishes a legacy migrated
unknown desired-SOA sentinel from an already-current fence-state file carrying
that reserved sentinel.

Legacy unresolved v1/v2 fence rows with no desired-SOA serial can still load
for exact read-only recovery. Current-version unresolved rows using the legacy
unknown desired-SOA sentinel are rejected during load, and save validation does
not allow migrated sentinel rows to be re-persisted as current-version state.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/writer/fence_store.go` | `502563e651d03693fd1fdd629d579cc8e99f6e56367cfcd1ec277aa7343e2402` |
| `services/agent/internal/writer/contract_test.go` | `1f559b3de06d97d56df253c2233c3fc29db789d1e36659548e177fd123fb22f0` |

## Verification

Expected-red before the guard:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run '^TestDurableFenceStoreRejectsCurrentUnresolvedStateWithLegacyUnknownDesiredSOASerial$' -count=1 -v` failed because `NewDurableFenceStore` accepted current-version unresolved state with the legacy unknown desired-SOA sentinel.

Passed after the guard:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run '^(TestDurableFenceStoreRejectsCurrentUnresolvedStateWithLegacyUnknownDesiredSOASerial|TestDurableFenceStoreRejectsCommittedStateWithLegacyUnknownDesiredSOASerial|TestDurableFenceStoreRejectsLegacyUnresolvedForwardRecoveryWithoutDesiredSOASerial|TestDurableFenceStoreMigratesLegacyV2DesiredSOASerial|TestDurableFenceStoreRejectsUnresolvedStateWithoutDesiredSOASerial)$' -count=1 -v`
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
