---
title: HexShield DNS-01 cleanup-stale no-op schema contract evidence
status: current-worktree evidence
updated: 2026-07-27
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# HexShield DNS-01 Cleanup-Stale No-Op Schema Contract

Source commit `3fac04516ba10518d5df7eff5dfdeeb7cb812d7e` updates the
packaged HexShield DNS-01 result JSON Schema so schema-only clients receive the
same cleanup-stale no-op truth boundary as the packaged OpenAPI contract.

## Change

- `cleanupStaleResult.providerStatus` now documents that
  `cleanup_intent_recorded` is durable Agent cleanup work, while
  `no_stale_intents` is terminal no-op state with `retryable=false`.
- The same schema field states that neither status is provider cleanup proof or
  authoritative DNS absence proof.
- `cleanupStaleResult.retryable` now documents that terminal
  `no_stale_intents` no-op results return false.
- `scripts/quality/tests/test_validators.py` now asserts those JSON Schema field
  descriptions.
- `check_hexshield_contract_candidate.py` and
  `HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` now pin the refreshed
  `dns01-results.schema.json` hash and generated timestamp; the manifest is
  repinned to `3fac04516ba10518d5df7eff5dfdeeb7cb812d7e`.

## Reviewed Hashes

- `contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json` SHA-256:
  `a74b86c53711c24589688f62244dc257218e87a0e3e64a0fda7a808f6d66310b`
- `scripts/quality/check_hexshield_contract_candidate.py` SHA-256:
  `a8897d87d2d04ce77930086595103f06ab9ac7f01e3a1cd5d4617f6855c8349f`
- `scripts/quality/tests/test_validators.py` SHA-256:
  `112257bebf3718d376d0a9c3b71e82351dc9e23d982961dc9e6bb5d2b7fe5ed1`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
  SHA-256:
  `2199683926860662f8880343c8e20219ce344b69df590bd1e00a0250978c5e36`

## Verification

Executed in this worktree:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_result_contracts_pin_status_vocabularies -v
python3 -m json.tool contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
```

The candidate checker failed before the source commit only because
`hexdns_commit_sha` was stale for
`contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json`; it passed
after the manifest was repinned.

## Cleanup

No repository cache/build directories were present for removal. No
`com.docker.compose.project=hexdns` containers or volumes were present, and no
project-named HexDNS/HexShield images were found before the source commit.

## Remaining Gates

This is bounded HexShield packaged JSON Schema and validator evidence only. It
is not production DNS/VIP/independent observation, clean-target HDNS-T0398,
external acceptance, UAT, release, production, or GA readiness. HDNS-B0018
remains In Progress.
