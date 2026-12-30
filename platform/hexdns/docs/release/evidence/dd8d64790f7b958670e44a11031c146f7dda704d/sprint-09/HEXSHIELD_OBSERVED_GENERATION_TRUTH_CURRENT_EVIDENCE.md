# HexShield Observed Generation Truth Current Evidence

Date: 2026-07-26
Source commit: f95da4100127759fe04061d129841dba13b16639

## Classification

IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Evidence

- `services/manager-api/internal/api/hexshield.go` now requires independent observed-state evidence to match the requested HexShield application-record desired generation before returning `authoritativeVerification: "observed"`.
- Stale but otherwise matching observed-state evidence is returned for diagnostics but remains `authoritativeVerification: "mismatch"`, `failureCode: "HEXSHIELD_APP_RECORD_OBSERVED_GENERATION_MISMATCH"`, `retryable: true`, and `appliedStatus: "not_applied"`.
- `services/manager-api/internal/api/hexshield_test.go` covers stale-generation authoritative verification and observed-state readback through public HexShield endpoints.
- `contracts/hexdns-hexshield/v1/openapi.yaml`, `contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-result.schema.json`, and `contracts/hexdns-hexshield/v1/error-codes.json` publish the new failure code.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is repinned to the material source commit.

## Verification

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestHexShield' -count=1`
- `make test-manager`

## Remaining Gates

This is bounded Manager API and contract-package evidence. Production DNS/VIP evidence, production independent observer evidence, clean-target `HDNS-T0398`, external HexShield acceptance, UAT, release, and GA remain open. `HDNS-S005` remains In Progress.
