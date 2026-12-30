# ACME DNS-01 Capabilities Zone Scope Contract Evidence

Date: 2026-07-26
Source commit: 78fe9251a0c6a9c001d52fb993d1e74fd5cb69d6
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Manager OpenAPI now publishes `allowedZoneScopes[]` through a bounded `ACMEDNS01ZoneScope` component instead of arbitrary strings, matching runtime filtering that returns only canonical stored `dns01:zone:<zone>.` scopes.

## Evidence

- `services/manager-api/openapi/openapi.yaml` adds `ACMEDNS01ZoneScope` with the `dns01:zone:` prefix, canonical lowercase DNS-label shape, and trailing-dot requirement.
- `services/manager-api/openapi/openapi.yaml` routes `ACMEDNS01Capabilities.allowedZoneScopes[]` through `ACMEDNS01ZoneScope`.
- `scripts/quality/check_hexshield_contract_candidate.py` fails closed if the component shape or capabilities array item reference drifts back to loose strings.
- `scripts/quality/tests/test_validators.py` includes focused negative coverage for missing trailing-dot enforcement.
- Runtime already filters exposed scopes through `dns01ZoneScopes`, and the focused Dockerized Manager test confirms non-canonical, wildcard, duplicated, and malformed scopes are omitted.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is repinned to the reviewed material commit.

## Reviewed Hashes

- `services/manager-api/openapi/openapi.yaml`: `3a4076156f5a08d80795e38700e1f87d5e751678f971e984de6f8709bdd8aa4d`
- `scripts/quality/check_hexshield_contract_candidate.py`: `c253fe0f8866dc55a56bcf8186604b4b3c317c3e41d18b6b233e5b184c65a585`
- `scripts/quality/tests/test_validators.py`: `bc2613952a4345a466d1795909db0df401d5fb9303e035bdb2ff3eda0694e156`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `e5509388d5e037ade8e4531af43cca412d96d243c23f47c1b2af22857e4b3fd2`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_manager_dns01_capabilities_contracts_pin_status_vocabularies -v` passed.
- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestDNS01ZoneScopesUseOnlyCanonicalStoredScopes|TestACMEDNS01CapabilitiesReportConfigurationAndAgentMutationBlockers' -count=1 -v` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make fmt-check` passed.
- `git diff --check` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed after manifest synchronization.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 182 tests.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.

## Limits

This is bounded Manager OpenAPI, runtime-focused test, and static-validator evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external SecureCommKit or HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence.
