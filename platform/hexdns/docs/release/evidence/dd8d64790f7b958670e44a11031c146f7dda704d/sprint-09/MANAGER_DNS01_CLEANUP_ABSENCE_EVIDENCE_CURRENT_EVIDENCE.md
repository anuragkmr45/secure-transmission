# Manager DNS-01 Cleanup Absence Evidence

Date: 2026-07-27

Status: bounded Manager API, OpenAPI, static-validator, and Dockerized test evidence. `HDNS-B0018` remains In Progress.

## Source

- Source commit: `31b98c2d434361a955a7b882bcf0bc1a6ddd8ddc`
- Manager API: `services/manager-api/internal/api/acme_dns01.go`
- Manager OpenAPI SHA-256: `e1c51088ad158b11ae0ec442ea96b489ba72146b80002e9a3faa32a4e8c539ff`
- Candidate checker SHA-256: `70f15f4f2e8d44b899c777c1bb7f22d4cf7844f40e55b8f08e6f12eb0146d2af`
- Validator self-test SHA-256: `4150d5baa9b8162bfa2b84d9792fb8d4235c216196b5bc4251d814e3a9d59099`
- Candidate manifest SHA-256 after repin: `675a2799969441b6ebdf8726dbefb04506382398df7567f4b92c2d1377a32240`

## Boundary

`ACMEDNS01MutationEvidence` now includes `cleanupAbsenceObserved`.

The field is true only when the public Manager result carries cleanup absence proof. This distinguishes cleanup absence proof from challenge TXT present observation when `independentAuthoritativeObserved` is true.

Runtime coverage requires:

- cleanup proof responses with `providerStatus=cleanup_observed` set `cleanupAbsenceObserved=true`;
- retained cleaned status responses set `cleanupAbsenceObserved=true`;
- challenge-present observation continues to use `authoritativeObserved` without implying cleanup absence proof.

## Verification

```text
Expected-red:
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies -v
Result before OpenAPI/serializer update: failed because ACMEDNS01MutationEvidence.cleanupAbsenceObserved was missing.

Focused pass:
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies DocumentAndContractNegativeTests.test_manager_dns01_evidence_contracts_pin_status_vocabularies -v
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01ManagedZoneCleanupRecordsObservedProofThroughAgentLane|TestACMEDNS01StatusResponseRequiresRetainedProofChain|TestACMEDNS01ManagedZoneAgentPublicationJourneyThroughPublicAPIs' -count=1
Result: pass.

Expected stale gate before evidence sync:
python3 scripts/quality/check_hexshield_contract_candidate.py
Result: failed because services/manager-api/internal/api/acme_dns01.go and services/manager-api/openapi/openapi.yaml changed after the candidate source pin.

Repinned candidate:
python3 scripts/quality/check_hexshield_contract_candidate.py
Result: pass.

Source slice gates:
make test-manager
make fmt-check
make secret-scan
git diff --check
Result: pass.
```

## Scope

This is Manager API and contract evidence only. It does not add production DNS/VIP evidence, production independent observer evidence, clean-target `HDNS-T0398`, external HexShield/SecureCommKit acceptance, UAT, release, or GA proof.
