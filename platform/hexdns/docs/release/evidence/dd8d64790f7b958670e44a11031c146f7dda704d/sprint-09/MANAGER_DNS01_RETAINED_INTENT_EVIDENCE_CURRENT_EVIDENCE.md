# Manager DNS-01 Retained Intent Evidence

Date: 2026-07-27

Status: bounded Manager API, OpenAPI, static-validator, and Dockerized test evidence. `HDNS-B0018` remains In Progress.

## Source

- Source commit: `23f7595f4dd09713920c9150c3f06991b788ed1e`
- Manager API SHA-256: `c8247ab42d1a058a1c016c2c4eb350521b4cdbae8bfa9e066a0ca7895b676dea`
- Manager API test SHA-256: `202dff070b4c47994432916cb60469f3701a0fcccf3cd6ccea9f60ea1a439726`
- Manager OpenAPI SHA-256: `6631cb2e3ddb825d4de6e61883622699ad195802d5737d0a2d25121b02eac665`
- Candidate checker SHA-256: `46a8cfd04c85807de203086f22dd85a9845ee8265179f772ffd399b1620f37b7`
- Validator self-test SHA-256: `176ae7e2bcc732b862feb2ba3cc9d2a698f9aafa76448e1020eaf5de97217a94`
- Candidate manifest SHA-256 after repin: `16e5961acbb658181fbf3bb7f1561c76e27e4670fc029823bf2bb533568f406c`

## Boundary

`ACMEDNS01CheckEvidence` now includes `retainedAgentIntentObserved`.

The field is true only when a matching retained Agent-published intent observation proof has been recorded. Independent authoritative TXT observation without retained Agent intent proof keeps `authoritativeObserved=true`, `propagated=false`, `failureCode=ACME_DNS01_INTENT_NOT_OBSERVED`, and `retainedAgentIntentObserved=false`.

## Verification

```text
Expected-red:
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies -v
Result before OpenAPI/runtime update: failed because ACMEDNS01CheckEvidence.retainedAgentIntentObserved was missing.

Focused pass:
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies DocumentAndContractNegativeTests.test_manager_dns01_evidence_contracts_pin_status_vocabularies -v
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01ManagedZoneAgentPublicationJourneyThroughPublicAPIs|TestACMEDNS01CheckRequiresRetainedAgentIntentBeforePropagated|TestWaitForACMEDNS01Propagation' -count=1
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
