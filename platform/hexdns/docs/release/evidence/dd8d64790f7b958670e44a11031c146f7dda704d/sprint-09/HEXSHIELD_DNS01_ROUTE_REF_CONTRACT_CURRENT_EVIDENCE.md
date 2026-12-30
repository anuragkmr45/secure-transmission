# HexShield DNS-01 Route Ref Contract Evidence

Date: 2026-07-26
Source commit: 8474a48c8b97ce19ae1bd121bf1c06627478409d
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The HexShield integration-candidate checker now fails closed if the shipped `contracts/hexdns-hexshield/v1/openapi.yaml` DNS-01 routes drift away from their dedicated DNS-01 request schemas or response components.

## Evidence

- `scripts/quality/check_hexshield_contract_candidate.py` now validates package OpenAPI route response refs for DNS-01 present, status, cleanup, cleanup-stale, and propagation check.
- `scripts/quality/check_hexshield_contract_candidate.py` now validates package OpenAPI route request-body refs for DNS-01 present, cleanup, cleanup-stale, and propagation check.
- `require_openapi_path_request_body_refs` accepts both inline and multiline OpenAPI schema refs, matching the shipped package style and existing Manager style.
- `scripts/quality/tests/test_validators.py` includes a package-style DNS-01 route fixture and negative coverage for response drift to a generic envelope and request-body drift to a generic request schema.
- The HexShield integration-candidate manifest is not repinned by this change because the committed source/test update does not alter candidate material paths.

## Reviewed Hashes

- `scripts/quality/check_hexshield_contract_candidate.py`: `f35562442feed80a340e4b21b0f34ec8582abeb982830ad1591a85d505e85392`
- `scripts/quality/tests/test_validators.py`: `f022b79bebf2a8187c8b6f96dfd7fa6390e81cb53bf1aee730f88647333e1e7c`

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_hexshield_package_dns01_routes_require_refs scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_acme_dns01_openapi_routes_require_request_body_refs -v` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `python3 scripts/quality/check_openapi_routes.py` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 184 tests.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `git diff --check` passed.

## Limits

This is bounded static HexShield package OpenAPI route-ref guard evidence only. It does not add new production DNS/VIP proof, production independent observer proof, external SecureCommKit or HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence. `HDNS-B0018` remains In Progress.
