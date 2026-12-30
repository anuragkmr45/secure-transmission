# DNS-01 OpenAPI Duplicate Property Guard Evidence

Date: 2026-07-25

Scope: bounded OpenAPI contract hygiene for DNS-01 request and result component property names.

Material commit: `7454f122cae7793a5f67b795d735203a4d81d9bc`

## Change

- `check_hexshield_contract_candidate.py` now fails closed if selected HexShield DNS-01 request/result OpenAPI components contain duplicate property declarations.
- The same duplicate-property guard covers Manager ACME DNS-01 request/result OpenAPI components.
- This prevents ambiguous DNS-01 OpenAPI schemas such as duplicate result properties from passing the integration-candidate contract checker.

## Verification

- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed.
- `make contract-check-strict` passed.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `git diff --check` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static OpenAPI contract hygiene for selected DNS-01 request/result components. It does not add new DNS publication behavior or prove production PowerDNS/PostgreSQL/dnsdist/VIP behavior, independent production authoritative observation, clean-target HDNS-T0398 frontend qualification, external HexShield acceptance, UAT, release, or GA.
