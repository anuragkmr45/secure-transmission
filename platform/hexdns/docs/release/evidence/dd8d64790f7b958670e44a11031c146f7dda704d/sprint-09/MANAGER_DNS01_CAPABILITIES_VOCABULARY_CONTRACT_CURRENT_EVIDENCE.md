# Manager DNS-01 Capabilities Vocabulary Contract Evidence

Date: 2026-07-26

Scope: bounded Manager ACME DNS-01 public capabilities vocabulary hardening.

Material commits:

- `da23e0fb92e5832567bce7f30b41dcf38770f3ac`

## Change

- Manager OpenAPI now publishes shared ACME DNS-01 capabilities components for integration identity, status, permissions, zone scope pattern, allowed record type, allowed name prefix, provider-export requirement, mutation path, blocking requirements, Agent publication status, Agent publication blocking requirements, and capabilities evidence source.
- `ACMEDNS01Capabilities`, `ACMEDNS01PropagationVerification`, `ACMEDNS01AgentPublicationStatus`, and `ACMEDNS01CapabilitiesEvidence` now route scalar vocabulary fields and array item vocabularies through exact reviewed components.
- `ACMEDNS01CapabilitiesEvidence.blockingRequirements` now includes the runtime `encrypted_challenge_value_custody` blocker instead of publishing a narrower enum than the handler can return.
- `check_hexshield_contract_candidate.py` now fails closed if Manager ACME DNS-01 capabilities components, scalar refs, or array item refs drift from runtime-reviewed vocabularies.
- `test_validators.py` includes focused negative regressions for loose Manager DNS-01 capabilities refs, loose array item refs, and unreviewed capabilities enum expansion.
- The HexShield integration-candidate manifest now pins the reviewed material commit that includes the Manager OpenAPI capabilities vocabulary closure.

## Reviewed Hashes

- `services/manager-api/openapi/openapi.yaml`: `06c63ccc0dff54f6c216202cbb47681a62d36fd29132415dbfce797c969c6467`
- `scripts/quality/check_hexshield_contract_candidate.py`: `de4f04371df5b7eae75142dcf3194a151a18a3a811655728e881aff3cd05cfd7`
- `scripts/quality/tests/test_validators.py`: `9f7d781d596ecef2fd7ce7c36e24ff6669a3a7c38e115fb8c4b32abc26f58cbd`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `0e16070e45a7a0b6ca5f913816b15192e67f15ae966a18bbd3041bcc12c4f593`

## Verification

- `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_manager_dns01_evidence_contracts_pin_status_vocabularies scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_manager_dns01_capabilities_contracts_pin_status_vocabularies` passed.
- `python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests` passed with 43 tests.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` suite with 178 tests.
- `make secret-scan` passed.
- `git diff --check` passed.
- `python3 scripts/quality/update_active_execution_index.py` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static contract hardening for Manager ACME DNS-01 public capabilities vocabularies. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
