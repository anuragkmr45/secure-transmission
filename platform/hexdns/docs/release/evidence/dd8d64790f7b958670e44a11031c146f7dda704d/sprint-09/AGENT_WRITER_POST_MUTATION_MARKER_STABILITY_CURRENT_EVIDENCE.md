# Agent Writer Post-Mutation Marker Stability Evidence

Source commit: `8c7b6de2d3107f7bfca1e19e37300c9fb1c4098c`

Scope: bounded HDNS-B0011/B0013/S005 Agent writer source-test hardening.

## Behavior

The durable Agent writer fence store now verifies the backend authority marker for the newly committed writer request after marker-aware replacement succeeds and again after independent serving-state readback. Repairable readback-mismatch recovery uses the same marker checks before committing recovered success.

If the marker is missing, mismatched, or changes after replacement, the store quarantines the pending fence as uncertain and returns `ErrGatewayRejected` instead of persisting a committed fence from RRset readback alone. Backends with no marker read support retain the existing portable path; marker-readable backends remain required to provide compare-at-replace support before mutation.

## Reviewed Material

- `services/agent/internal/writer/fence_store.go`
  - SHA-256: `ceccc313caef08d6e760cc86258cf33b6ab9692f72fa8ed2280cf2a64a754411`
- `services/agent/internal/writer/contract_test.go`
  - SHA-256: `af1790b72a344138aff0e759bb0069c650852663cc407679da66979d7b961dec`

## Verification

- Expected-red focused Dockerized Agent writer regression failed before implementation because `TestDurableFenceStoreRejectsCommittedMutationWhenAuthorityMarkerDriftsAfterReplace` returned success with a drifted post-replace marker.
- Focused Dockerized marker-stability subset passes after post-replace marker verification.
- Full Dockerized Agent writer package passes.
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
