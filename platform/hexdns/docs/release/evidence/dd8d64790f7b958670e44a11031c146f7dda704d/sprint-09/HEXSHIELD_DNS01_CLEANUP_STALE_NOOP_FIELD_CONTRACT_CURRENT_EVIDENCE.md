---
title: HexShield DNS-01 cleanup-stale no-op field contract evidence
status: current-worktree evidence
updated: 2026-07-27
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# HexShield DNS-01 Cleanup-Stale No-Op Field Contract

Source commit `f04ee0db55f2172a34570eca4aa1be818dd46fe7` updates the
packaged HexShield v1 OpenAPI cleanup-stale result fields so generated clients
can distinguish retryable Agent cleanup work from terminal no-op cleanup-stale
results.

## Change

- `DNS01CleanupStaleResult.providerStatus` now documents that
  `cleanup_intent_recorded` means durable Agent cleanup work was recorded, while
  `no_stale_intents` is terminal no-op state with `retryable=false`.
- The same field states that neither status is provider cleanup proof or
  authoritative DNS absence proof.
- `DNS01CleanupStaleResult.retryable` now documents that the terminal
  `no_stale_intents` no-op returns false.
- `scripts/quality/tests/test_validators.py` now asserts those packaged OpenAPI
  field descriptions.
- `check_hexshield_contract_candidate.py` and
  `HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` now pin the refreshed package
  OpenAPI hash and generated timestamp; the manifest is repinned to
  `f04ee0db55f2172a34570eca4aa1be818dd46fe7`.

## Reviewed Hashes

- `contracts/hexdns-hexshield/v1/openapi.yaml` SHA-256:
  `b3f7b3970dec8fbb81f7459a8a3a96999e6b924d9fba9ad251a79afa78207c92`
- `scripts/quality/check_hexshield_contract_candidate.py` SHA-256:
  `519a91ecd4d6c2f34a547dcd350445f54a0705df03c11e5a460a9d984a1c0f35`
- `scripts/quality/tests/test_validators.py` SHA-256:
  `f021ab85c4a43c0bc57e4ac8778c08e800ce37a66cc1f49057a6baf182814514`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
  SHA-256:
  `f101365b2756f85a1a9969448ae63b7a07bd84d6874f3abdeabc3d778ea3815f`

## Verification

Executed in this worktree:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_openapi_contracts_pin_status_vocabularies -v
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py
python3 scripts/quality/check_openapi_routes.py
make fmt-check
make secret-scan
git diff --check
```

The candidate checker failed before the source commit only because
`hexdns_commit_sha` was stale for `contracts/hexdns-hexshield/v1/openapi.yaml`;
it passed after the manifest was repinned.

## Cleanup

No repository cache/build directories were present for removal. No
`com.docker.compose.project=hexdns` containers or volumes were present, and no
project-named HexDNS/HexShield images were found before the source commit.

## Remaining Gates

This is bounded HexShield packaged OpenAPI and validator evidence only. It is
not production DNS/VIP/independent observation, clean-target HDNS-T0398,
external acceptance, UAT, release, production, or GA readiness. HDNS-B0018
remains In Progress.
