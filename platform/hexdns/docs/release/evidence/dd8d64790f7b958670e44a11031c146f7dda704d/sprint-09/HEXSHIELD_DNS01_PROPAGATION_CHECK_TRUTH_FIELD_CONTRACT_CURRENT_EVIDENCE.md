# HexShield DNS-01 Propagation Check Truth Field Contract Evidence

## Scope

- Source commit: `512b70969ac99384176b69d051142c9dcd9a3a36`
- Evidence type: bounded HexShield contract package and validator evidence
- Capability row: `HDNS-B0018`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This slice updates the packaged HexShield v1 DNS-01 propagation-check result fields so clients cannot treat provider readback, Agent delivery, or a failed propagation check as DNS-01 success. `propagated` is documented as true only when the expected TXT value is independently observed on an authoritative server, `authoritativeObserved` is documented as exact request-time authoritative observation, and `retryable` is documented as bounded polling only until authoritative propagation is observed or a terminal validation failure occurs.

## Changed Artifacts

- `contracts/hexdns-hexshield/v1/openapi.yaml`
  - SHA-256: `85ec4518fc7ce53fbd696b570496b92097e7277af7b2fc9050ffcc9a3a1d96ed`
- `contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json`
  - SHA-256: `dcebee2a0c34932e810c3406bb79e739b5cc47d10028be52455c89dc70731d73`
- `scripts/quality/check_hexshield_contract_candidate.py`
  - SHA-256: `b3992132467afd49ee5b4f87b8f0562c8742f1d58d8fd08ec5c49cf2f0fbb514`
- `scripts/quality/tests/test_validators.py`
  - SHA-256: `8b46c5a8f61b2fc2140f0419ca50c22072146332ad1beabf7464a114b0ba0337`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
  - SHA-256 after source repin: `0d84f7a2cf437e6c08ff5b2aa0da4548bab23671efd2a9a592972ff74dd22095`

The integration-candidate manifest is repinned to source commit `512b70969ac99384176b69d051142c9dcd9a3a36`, generated at `2026-07-27T08:30:00Z`, with refreshed OpenAPI and DNS-01 result-schema hashes.

## Verification

Passed:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_result_contracts_pin_status_vocabularies DocumentAndContractNegativeTests.test_dns01_openapi_contracts_pin_status_vocabularies -v`
- `python3 -m json.tool contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json >/dev/null`
- `python3 -m json.tool evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json >/dev/null`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

Expected pre-source-commit failure:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`
  - Result: failed only because `hexdns_commit_sha` was stale for the changed candidate material paths before source commit `512b70969ac99384176b69d051142c9dcd9a3a36` existed.

## Cleanup

Before the source commit, project-scoped cleanup scans found no matching cache/build directories and no HexDNS-scoped Docker containers, volumes, or images.

## Remaining Gates

This is not production DNS proof. Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain open. `HDNS-B0018` remains `In Progress`.
