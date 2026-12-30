---
title: HexShield DNS-01 cleanup-stale evidence contract
status: current-worktree evidence
updated: 2026-07-28
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# HexShield DNS-01 Cleanup-Stale Evidence Contract

Source commit `48bc8f2a3cd5760f485986bb6c231e8a94eb7cc5` makes the
HexShield v1 DNS-01 cleanup-stale response contract require explicit
non-secret evidence for both stale Agent cleanup-intent results and terminal
no-op results.

## Change

- `DNS01CleanupStaleResult` in the packaged OpenAPI and DNS-01 result JSON
  Schema now requires `evidence`.
- The cleanup-stale intent-recorded fixture now carries
  `source=manager-durable-cleanup-intent`, `providerAbsenceProof=pending`,
  `exactTXTMatchRequired=true`, and `siblingTXTPreservation=true`.
- The cleanup-stale no-op fixture now carries `source=manager-store`, making
  the no-op durable Manager state explicit without claiming provider cleanup or
  authoritative DNS absence.
- `check_hexshield_contract_candidate.py` now fails closed if cleanup-stale
  fixtures omit evidence, include unreviewed evidence fields, leak TXT values,
  or claim provider/authoritative cleanup proof.
- The HexShield integration-candidate manifest is repinned to
  `48bc8f2a3cd5760f485986bb6c231e8a94eb7cc5`.

## Reviewed Hashes

| Artifact | SHA-256 |
| --- | --- |
| `contracts/hexdns-hexshield/v1/openapi.yaml` | `8d7ff982b52f83b86eb995b48f3d0f191cbc726dd8187fa50d9883c559aba417` |
| `contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json` | `630ed0296ef77b5d4c8d31e4b56052c723d1af5fa2eec2d6e4e05f91b475cd53` |
| `contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-response-intent-recorded.json` | `3845f2417dee0c6ffcdadb67e8be5f5c82a9a93e3a20409bfc334b41a469ab39` |
| `contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-response-no-stale-intents.json` | `762c7ab3f872e83ec14b2a231ebf4d7e5a4f2917c460f93e91ffe46893e3ec0d` |
| `scripts/quality/check_hexshield_contract_candidate.py` | `e3f716e42450d300bb62e4b6c4cfae790b59e5eca94724ff5e315dcd3c8a446e` |
| `scripts/quality/tests/test_validators.py` | `36f7405c8c47cdecb65808bd2ceec19de3a2593a11d1913ebefa5bb83d4944ce` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

Fixture bundle SHA-256:
`d4741d237d15e3615901518938536e1c3fd5890b057f22bf33cf8acab3bc5546`.

## Verification

Executed in this worktree:

```bash
python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_dns01_result_contracts_pin_status_vocabularies -v
python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_dns01_cleanup_stale_fixture_preserves_agent_intent_truth_model -v
python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_dns01_result_contracts_reject_unknown_members -v
python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
```

The integration-candidate checker failed before manifest repin only because
`hexdns_commit_sha` was stale for the changed contract material paths. It
passed after the manifest and reviewed checker hash constants were refreshed.

`python3 -m pytest ...` was not available because this environment has no
`pytest` module; the equivalent focused `unittest` tests above passed.

## Cleanup

The focused `unittest` run created `scripts/quality/tests/__pycache__`; it was
removed before the source commit. No project-scoped HexDNS/lab Docker
containers, volumes, or images were present during the cleanup audit.

## Remaining Gates

This is bounded HexShield contract package and static-validator evidence only.
It does not prove production DNS/VIP behavior, independent production
authoritative observation, clean-target HDNS-T0398 frontend qualification,
external HexShield acceptance, UAT, release, production, or GA readiness.
HDNS-S005 and HDNS-B0018 remain In Progress.
