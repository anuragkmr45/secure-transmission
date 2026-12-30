# Manager DNS-01 Capabilities Object Contract Evidence

Date: 2026-07-26

Scope: bounded Manager ACME DNS-01 public capabilities object hardening.

Material commits:

- `0fa5e18a95aa785ffc170d3f25c04ecc98aeab1d`

## Change

- `ACMEDNS01Capabilities`, `ACMEDNS01CapabilitiesTTL`, `ACMEDNS01PropagationVerification`, `ACMEDNS01AgentPublicationStatus`, `ACMEDNS01ZoneMutation`, and `ACMEDNS01CapabilitiesEvidence` now set `additionalProperties: false`.
- `ACMEDNS01Capabilities.ttl` now routes through a closed reusable `ACMEDNS01CapabilitiesTTL` component instead of an inline open object.
- `check_hexshield_contract_candidate.py` now fails closed if these Manager ACME DNS-01 capabilities objects reopen or if `ttl` stops referencing the reviewed component.
- `test_validators.py` includes focused negative regressions for loose Manager DNS-01 capabilities objects and TTL ref drift.
- The HexShield integration-candidate manifest now pins the reviewed material commit that includes the Manager OpenAPI capabilities object closure.

## Reviewed Hashes

- `services/manager-api/openapi/openapi.yaml`: `b87f5913fbc66b2e1dba74a197a018354e9aef3af8828c8674b25f923bf2399d`
- `scripts/quality/check_hexshield_contract_candidate.py`: `3d35b2656098699f9246c65c5e0c22cdd0fb921065859075998ec3c2f4830cd4`
- `scripts/quality/tests/test_validators.py`: `0893a4c4ab7e0407c5ebe3eb69efac05b294c6157af8a732a7cf0c193a2eacec`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `142dee22c08c3c9b55ee073ee3ac9d78149d3aa91aa72452b2181960362dc8dd`

## Verification

- `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_manager_dns01_capabilities_contracts_pin_status_vocabularies scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_manager_dns01_capabilities_contracts_reject_unknown_members` passed.
- `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests` passed with 44 tests.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` suite with 179 tests.
- `make secret-scan` passed.
- `git diff --check` passed.
- `python3 scripts/quality/update_active_execution_index.py` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static contract hardening for Manager ACME DNS-01 public capabilities object shape. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
