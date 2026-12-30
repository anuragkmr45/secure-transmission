---
title: Agent writer unresolved retry SOA proof evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0011, HDNS-B0013, HDNS-S005]
---

# Agent Writer Unresolved Retry SOA Proof Evidence

Source commit: `f1400125f73fcfcab0a5ee9519ed2c2d6b39ebfd`

## Summary

Agent writer exact read-only recovery for an unresolved durable fence now binds
the retained desired-SOA serial proof to the retried request before recovery is
allowed.

Before this change, an already-current unresolved fence file could retain the
same delivery identity and desired-state hash but carry a mismatched
`desiredSOASerial`. If the backend did not expose authority-marker readback,
`CanRecoverUnresolved` treated the retry as recoverable and `Replace` could
perform read-only recovery from exact RRset readback. The retry path now
requires the retained desired-SOA proof to equal the retried request SOA serial,
except for internally marked legacy v1/v2 migrated unknown-SOA rows that remain
allowed only for their existing exact recovery compatibility path.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/writer/fence_store.go` | `5a397029083805eefd19990ba72877a490e78a623f3ac1faaa12f2b5a45d505b` |
| `services/agent/internal/writer/contract_test.go` | `50ce74b2abbc12c866bbec851ac1b450cd03e26934a9d18dec903be55af19376` |

## Verification

Expected-red before the guard:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run '^TestDurableFenceStoreRejectsUnresolvedRetryWithMismatchedDesiredSOASerial$' -count=1 -v` failed because `CanRecoverUnresolved` returned `true` for a current unresolved fence whose retained desired-SOA proof did not match the retried request.

Passed after the guard:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/writer -run '^(TestDurableFenceStoreRejectsUnresolvedRetryWithMismatchedDesiredSOASerial|TestDurableFenceStoreRejectsCurrentUnresolvedStateWithLegacyUnknownDesiredSOASerial|TestDurableFenceStoreRejectsCommittedStateWithLegacyUnknownDesiredSOASerial|TestDurableFenceStoreRejectsLegacyUnresolvedForwardRecoveryWithoutDesiredSOASerial|TestDurableFenceStoreMigratesLegacyV2DesiredSOASerial|TestUnixSocketServerRecoversExpiredUnresolvedFenceByExactReadback)$' -count=1 -v`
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
