# Manager DNS-01 Provider Absence Evidence

Date: 2026-07-27

Status: bounded Manager API, OpenAPI, static-validator, and Dockerized test evidence. `HDNS-B0018` remains In Progress.

## Source

- Source commit: `7ca7d3fe0df926f053a9e32024d787e534953362`
- Manager API SHA-256: `abdd4efc2436d191393f10f0fd8aa0b9b422753023a070e20156a29b073a06ad`
- Manager API test SHA-256: `f2228ddf2cdf9562b5fe42e828f808f1055912953c692ebf3314cbd8255fb86f`
- Manager OpenAPI SHA-256: `40116f029f3868a9d852a884417fa687adf160ae0e510e3d7ee210fd89a41b39`
- Candidate checker SHA-256: `6ee3e7bd73bba6f5d1aefb4b9b8240ae75e2ee4c08139a9df8780222a85223c1`
- Validator self-test SHA-256: `53de6c98c807826960343abf5331de63775154c2ea61a86479a6866c1ab3a952`
- Candidate manifest SHA-256 after repin: `468bd4f56e56dcc7672d8ff182e3fe384923255febb4bb4348850c65d1e38879`

## Boundary

`ACMEDNS01MutationEvidence` now includes `providerAbsenceObserved`.

The field is true only when the public Manager result carries provider proof that the exact cleanup value is absent. This distinguishes cleanup absence proof from ordinary provider readback. It is set for exact cleanup proof and retained cleaned status, and remains false for generic compatibility provider readback and cleanup-stale summaries.

## Verification

```text
Focused pass:
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies DocumentAndContractNegativeTests.test_manager_dns01_evidence_contracts_pin_status_vocabularies -v
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01CleanupRecordsCleanedIntentAfterAgentCleanupAbsenceProof|TestACMEDNS01CleanupStale' -count=1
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
