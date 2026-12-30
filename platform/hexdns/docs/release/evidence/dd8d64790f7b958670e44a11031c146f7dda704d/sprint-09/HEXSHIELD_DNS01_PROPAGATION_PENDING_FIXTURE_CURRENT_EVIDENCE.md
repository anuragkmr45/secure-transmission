# HexShield DNS-01 Propagation Pending Fixture Evidence

## Scope

- Source commit: `92de88e6940ab4f27642417c2994f17f05e7f229`
- Evidence type: bounded HexShield contract package, fixture, and checker evidence
- Capability row: `HDNS-B0018`
- Classification: `TEST_FIXTURE_ONLY`

This slice adds a canonical HexShield v1 DNS-01 propagation-check pending fixture. The fixture represents bounded polling when provider readback has a retained TXT value but the independent authoritative query has not observed the expected TXT value yet. It returns `propagated=false`, `authoritativeObserved=false`, `retryable=true`, `failureCode=ACME_DNS01_PROPAGATION_NOT_VERIFIED`, and `evidence.independentAuthoritativeQuery=not_observed`.

The package OpenAPI and DNS-01 result JSON Schema now allow `DNS01CheckEvidence.independentAuthoritativeQuery` / `checkEvidence.independentAuthoritativeQuery` to be either `observed` or `not_observed`. The candidate checker now schema-covers the pending fixture and semantically requires pending propagation checks to remain retryable, non-propagated, non-authoritative, and classified with `ACME_DNS01_PROPAGATION_NOT_VERIFIED`.

## Changed Artifacts

- `contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-pending.json`
  - SHA-256: `7b0b24f67a5b4b8dea776b72694a7fe3db8816677fd1b40508f76f761f9eca5f`
- `contracts/hexdns-hexshield/v1/openapi.yaml`
  - SHA-256: `bd5bc61d7400b6e7c08b1e550a20a7bbbac5a99ceaf0996f84591c5f47af4746`
- `contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json`
  - SHA-256: `a914e0dd0b04dedf21a43335094981d4efc849f345769cd24bd27fc4d24cfa1a`
- `scripts/quality/check_hexshield_contract_candidate.py`
  - SHA-256: `49bc28a1d4cfef6af5bd154fcd249307c28e5ac22e89b022972dfeb5cbc83e89`
- `scripts/quality/tests/test_validators.py`
  - SHA-256: `b768f14d1829c3318ef1a3793ad55de5b1fcc769b91db963f39c8fab5b54bf72`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
  - SHA-256 after source repin: `66d36a66424359e7abe72e2880f0b474913948e0c3ffd61397123aa1e45e1482`

The integration-candidate manifest is repinned to source commit `92de88e6940ab4f27642417c2994f17f05e7f229`, generated at `2026-07-27T08:45:00Z`, with refreshed OpenAPI, DNS-01 result-schema, fixture, and fixture-bundle hashes. The fixture bundle SHA-256 is `ba9ca5ee57ecf6824747a36a48ff696d23d76770d42bde02de05eb2f03f1f336`.

## Verification

Passed:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_check_fixture_requires_independent_authoritative_observation DocumentAndContractNegativeTests.test_dns01_result_contracts_pin_status_vocabularies DocumentAndContractNegativeTests.test_dns01_openapi_contracts_pin_status_vocabularies -v`
- `python3 -m json.tool contracts/hexdns-hexshield/v1/fixtures/dns01-check-response-pending.json >/dev/null`
- `python3 -m json.tool contracts/hexdns-hexshield/v1/schemas/dns01-results.schema.json >/dev/null`
- `python3 -m json.tool evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json >/dev/null`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

Expected pre-source-commit failure:

- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`
  - Result: failed only because `hexdns_commit_sha` was stale for the changed candidate material paths before source commit `92de88e6940ab4f27642417c2994f17f05e7f229` existed.

## Cleanup

Before the source commit, project-scoped cleanup scans found no matching cache/build directories and no HexDNS-scoped Docker containers, volumes, or images.

## Remaining Gates

This is not production DNS proof. Production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain open. `HDNS-B0018` remains `In Progress`.
