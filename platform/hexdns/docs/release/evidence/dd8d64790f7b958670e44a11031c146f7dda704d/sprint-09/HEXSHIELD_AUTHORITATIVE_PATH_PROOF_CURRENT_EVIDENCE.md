# HexShield Authoritative Path Proof Current Evidence

Date: 2026-07-26
Source commit: 99b6ad84de9002bea04a91ad657ba401064078d2

## Classification

IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Evidence

- `services/manager-api/internal/api/hexshield.go` no longer treats missing `dnsdistVipResult` or `secondaryTransferState` as acceptable for HexShield authoritative verification.
- Missing authoritative gateway/VIP or secondary-transfer proof now returns `authoritativeVerification: "mismatch"`, `failureCode: "HEXSHIELD_APP_RECORD_OBSERVED_INCOMPLETE"`, and `retryable: true`.
- Present-but-bad authoritative path evidence remains classified as drift/non-convergence rather than incomplete.
- `services/manager-api/internal/api/hexshield_test.go` covers a matching-generation, matching-RRset observed-state artifact with missing dnsdist/VIP and secondary-transfer proof through the public authoritative-verification endpoint.
- `contracts/hexdns-hexshield/v1/openapi.yaml`, `contracts/hexdns-hexshield/v1/schemas/hexshield-application-record-result.schema.json`, and `contracts/hexdns-hexshield/v1/error-codes.json` publish the new failure code.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is repinned to the material source commit.

## Verification

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestHexShield' -count=1`
- `make test-manager`

## Remaining Gates

This is bounded Manager API and contract-package evidence. Production DNS/VIP evidence, production independent observer evidence, clean-target `HDNS-T0398`, external HexShield acceptance, UAT, release, and GA remain open. `HDNS-S005` remains In Progress.
