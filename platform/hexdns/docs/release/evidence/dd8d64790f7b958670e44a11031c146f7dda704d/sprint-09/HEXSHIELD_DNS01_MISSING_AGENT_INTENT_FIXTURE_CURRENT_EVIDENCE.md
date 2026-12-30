# HexShield DNS-01 Missing Agent Intent Fixture Evidence

Date: 2026-07-27

Status: bounded HexShield contract fixture evidence. `HDNS-B0018` remains In Progress.

## Source

- Source commit: `f3a8e21ee444fb5940ffba9b0212a19532c18ab3`
- Fixture: `contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-missing-agent-intent.json`
- Contract behavior: authoritative DNS observation is recorded, but propagation success is false when retained Agent intent proof is absent.
- Result shape: `authoritativeObserved=true`, `propagated=false`, `retryable=false`, `failureCode=ACME_DNS01_INTENT_NOT_OBSERVED`.

## Reviewed Material

```text
28e4b42d5861ae1058889a75590e48c5d1b073838a159ade819a08eed80ae1bf  contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-missing-agent-intent.json
3ab28d637197875d72d968979b51f69c59ab3e859dda5968cbf844e866f4cc66  scripts/quality/check_hexshield_contract_candidate.py
b14306e4721a3c605bbc463d4c90e4a51ccebb791dcec6b21450bf37d39e36e5  evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
```

## Verification

```text
Expected-red fixture guard:
python3 scripts/quality/check_hexshield_contract_candidate.py
Result before fixture addition: failed because dns01-check-response-missing-agent-intent.json was missing from fixture_hashes.

Expected-red source pin:
python3 scripts/quality/check_hexshield_contract_candidate.py
Result after contract commit and before manifest repin: failed because hexdns_commit_sha was stale for contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-missing-agent-intent.json.

Passing gates:
python3 scripts/quality/check_hexshield_contract_candidate.py
make contract-check-strict
make fmt-check
make secret-scan
git diff --check
Result: pass.
```

## Scope

This proves static HexShield contract fixture and validator coverage only. It does not add production DNS/VIP evidence, production independent observer evidence, clean-target `HDNS-T0398`, external HexShield/SecureCommKit acceptance, UAT, release, or GA proof.
