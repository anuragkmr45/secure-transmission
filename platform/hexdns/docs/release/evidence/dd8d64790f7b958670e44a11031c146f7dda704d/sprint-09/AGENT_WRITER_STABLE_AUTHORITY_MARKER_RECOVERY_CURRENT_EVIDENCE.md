# Agent Writer Stable Authority-Marker Recovery Evidence

Source commit: `23aeaaee6a7c4eafc201e65017453cbc252039cf`

Scope: bounded HDNS-B0011/B0013/S005 Agent writer source-test hardening.

## Behavior

Agent writer read-only committed replay, exact unresolved recovery, and forward recovery now require backend authority-marker evidence to remain stable across the serving-state read before returning or persisting read-only success. A marker-aware backend that reports the expected marker before read-back but a different marker afterward is rejected with `ErrGatewayRejected` before any backend mutation and before a recovered/committed fence is saved.

This narrows a split-brain authority-token gap in the existing bounded writer gateway. It is not PowerDNS-native renewable compare-and-swap lease enforcement and does not claim production PowerDNS/VIP/independent observer evidence.

## Reviewed Material

- `services/agent/internal/writer/fence_store.go`
  - SHA-256: `61c0d3be441db8e2ea7a5356cb9fa0a89597ad5bc6695abff854c5bf09b9129d`
- `services/agent/internal/writer/contract_test.go`
  - SHA-256: `56470ffb5b3798e7ec409f3410dd2fae3e01aa3e11c4f097a04e81e538708ccf`

## Verification

- Expected-red focused Dockerized Agent writer regression failed before implementation because committed replay, unresolved recovery, and forward recovery accepted an authority marker that changed after the first marker read:
  - `TestDurableFenceStoreRejectsCommittedReplayWhenAuthorityMarkerChangesDuringReadback`
  - `TestDurableFenceStoreRejectsUnresolvedRecoveryWhenAuthorityMarkerChangesDuringReadback`
  - `TestDurableFenceStoreRejectsForwardRecoveryWhenAuthorityMarkerChangesDuringReadback`
- Focused Dockerized stable-marker regression and adjacent marker-aware replay/recovery tests pass.
- Adjacent Dockerized Agent writer durable-fence recovery/load/replay subset passes.
- `make test-agent` passes.
- Source gates pass before evidence sync:
  - `make fmt-check`
  - `make tracker-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make contract-check-strict`
- `make docs-check` fails before this evidence sync only on reviewed-hash drift for the two reviewed Agent writer files.

## Remaining Gates

HDNS-B0011, HDNS-B0013, and HDNS-S005 remain In Progress. Remaining gates include PowerDNS-native renewable compare-and-swap writer enforcement, split-brain authority-token proof across hosts, production PowerDNS/VIP/independent observer evidence, production Agent mTLS/signing lifecycle, rollback-resistant multi-replica Agent state, clean-target HDNS-T0398, external acceptance, UAT, release, and GA.
