# HexShield DNS-01 Cleanup Observed Fixture Evidence

Date: 2026-07-27

Status: bounded HexShield contract package and static-validator evidence. `HDNS-B0018` remains In Progress.

## Source

- Source commit: `40072f7cbd15912856be007547a044def6a6e95c`
- Fixture: `contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-response-cleaned.json`
- Fixture SHA-256: `4875ffe026c7cbaced79a122b16067c6ab39bff9d23fb9878d5fdcc5958fafce`
- DNS-01 result schema SHA-256: `630ed0296ef77b5d4c8d31e4b56052c723d1af5fa2eec2d6e4e05f91b475cd53`
- Fixture bundle SHA-256: `d4741d237d15e3615901518938536e1c3fd5890b057f22bf33cf8acab3bc5546`
- Candidate manifest SHA-256 after repin: `845f5e9e96f43d3026e7654dcd9eb029653ae0347a554bf210279b1b44e112e5`

## Contract Boundary

`RequestDNS01Cleanup` now has a terminal HexShield fixture for `providerStatus=cleanup_observed`.

The fixture and validator require:

- `retryable=false`
- retained intent audit reference binding
- exact TXT match and sibling TXT preservation indicators
- `providerAbsenceProof=observed`
- `authoritativeAbsenceProof=observed`
- no raw TXT value disclosure

This fixture represents Agent cleanup delivery plus request-time absence proof. It does not prove certificate issuance, external acceptance, production VIP behavior, or GA readiness.

## Verification

```text
Expected-red:
python3 scripts/quality/check_hexshield_contract_candidate.py
Result before fixture addition: failed because the reviewed fixture index was missing contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-response-cleaned.json.

Focused pass:
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_dns01_record_result_fixture_preserves_intent_recorded_truth_model -v
python3 -m json.tool contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-response-cleaned.json
python3 -m json.tool contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json
Result: pass.

Expected stale gate before evidence sync:
python3 scripts/quality/check_hexshield_contract_candidate.py
Result: failed because the candidate schema/fixture manifest was stale.

Repinned candidate:
python3 scripts/quality/check_hexshield_contract_candidate.py
Result: pass.

Evidence sync pass:
make docs-check
make contract-check-strict
python3 scripts/quality/update_active_execution_index.py --validate-only
make tracker-check
Result: pass.

Hygiene:
make fmt-check
make secret-scan
git diff --check
Result: pass.

Cleanup audit:
find . -type d \( -name __pycache__ -o -name .pytest_cache -o -name dist -o -name build \) -not -path './.git/*' -print
docker ps -a --filter label=com.docker.compose.project=hexdns --format '{{.ID}} {{.Names}} {{.Status}}'
docker volume ls --filter label=com.docker.compose.project=hexdns --format '{{.Name}}'
docker image ls --format '{{.Repository}} {{.Tag}} {{.ID}}' | rg '(^hexdns|/hexdns|hexdns_|hexshield|<none>)' || true
Result before source commit: no disposable directories and no project-scoped Docker containers, volumes, or images found.
```

## Scope

This is HexShield contract package and static-validator evidence only. It does not add production DNS/VIP evidence, production independent observer evidence, clean-target `HDNS-T0398`, external HexShield/SecureCommKit acceptance, UAT, release, or GA proof.
