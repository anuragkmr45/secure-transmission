# Agent Writer Marker Compare Required Evidence

Source commit: `12fc0d40582feb5ee317ec847d606c337a0365e7`

Scope: bounded HDNS-B0011/B0013/S005 Agent writer source-test hardening.

## Behavior

The durable Agent writer fence store now fails closed before backend mutation when a backend exposes authority-marker read support but does not implement compare-at-replace support. This prevents the store from treating a non-atomic marker precheck as sufficient authority-token protection before an empty-fence or advancing writer mutation.

Backends with no authority-marker support retain the existing portable path. The production PowerDNS backend continues through `replaceAfterAuthorityMarker`, where the marker expectation is checked inside the backend replacement path before PATCH.

## Reviewed Material

- `services/agent/internal/writer/fence_store.go`
  - SHA-256: `5c6b05c5600e3a4ee58bdaa44dae38790edbbb23cc3d7cd315f64719bf50c634`
- `services/agent/internal/writer/contract_test.go`
  - SHA-256: `283c358c09b6166a7918188aa910e20a779f1d7be365ed7101e9b8704a3e1a9c`

## Verification

- Expected-red focused Dockerized Agent writer regression failed before implementation because `TestDurableFenceStoreRejectsMarkerReaderWithoutCompareBeforeMutation` accepted a marker-reader-only backend and reached `Replace` after one non-atomic marker read.
- Focused Dockerized marker-compare regression and adjacent marker-aware mutation/replay/recovery tests pass.
- Adjacent Dockerized Agent writer durable-fence and PowerDNS authority-marker subset passes.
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
