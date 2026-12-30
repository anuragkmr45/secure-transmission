# HexShield DNS-01 Propagation Check Required Evidence Contract Evidence

## Scope

- Source commit: `a8ab2f6e6557a5db04bc3afb660d80b67bd404b0`
- Evidence type: bounded HexShield contract package and checker evidence
- Capability row: `HDNS-B0018`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This slice makes the packaged HexShield v1 DNS-01 propagation-check result require the `evidence` object in both OpenAPI and the DNS-01 result JSON Schema. The Manager ACME DNS-01 check result already requires evidence; this aligns the HexShield package so propagation-check responses cannot publish `propagated`, `authoritativeObserved`, `retryable`, and an audit reference while omitting the authoritative-observation evidence container.

## Changed Artifacts

- `contracts/hexdns-hexshield/v1/openapi.yaml`
  - SHA-256: `2622c0014638a557af43df4538df7c8f99a1c49a3515a79ea36bb429d9865fe0`
- `contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json`
  - SHA-256: `545fb22bdc9f6a071dd5d6a5239579d457d94c6efaff3dfc64ea552d3f590b11`
- `scripts/quality/check_hexshield_contract_candidate.py`
  - SHA-256: `5607ebc9e5a7193a5e9963df50e9e487c44c301c2de100e6c2cb8f24b3fbbc20`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
  - SHA-256 after source repin: `0a6a16c8c6988a945197e5e7dfbd455bb38f45d748b57179a2d2328f59185992`

The integration-candidate manifest is repinned to source commit `a8ab2f6e6557a5db04bc3afb660d80b67bd404b0`, generated at `2026-07-27T08:35:00Z`, with refreshed OpenAPI and DNS-01 result-schema hashes.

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
  - Result: failed only because `hexdns_commit_sha` was stale for the changed candidate material paths before source commit `a8ab2f6e6557a5db04bc3afb660d80b67bd404b0` existed.

## Cleanup

Before the source commit, project-scoped cleanup scans found no matching cache/build directories and no HexDNS-scoped Docker containers, volumes, or images.

## Remaining Gates

This is not production DNS proof. Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain open. `HDNS-B0018` remains `In Progress`.
