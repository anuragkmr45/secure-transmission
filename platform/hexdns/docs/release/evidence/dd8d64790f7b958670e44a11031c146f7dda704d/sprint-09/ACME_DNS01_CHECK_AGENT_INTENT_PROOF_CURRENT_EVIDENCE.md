# ACME DNS-01 Check Agent Intent Proof Evidence

Date: 2026-07-27

Status: bounded Manager API implementation evidence. `HDNS-B0018` remains In Progress.

## Source

- Source commit: `35fc4c0e272e098ae1128b3f30026386b926b3a9`
- Change: fenced-Agent ACME DNS-01 propagation checks no longer report `propagated=true` when provider export and independent authoritative TXT query succeed but no matching retained Agent-published intent can be marked observed.
- Runtime response in that case: `propagated=false`, `authoritativeObserved=true`, `retryable=false`, `failureCode=ACME_DNS01_INTENT_NOT_OBSERVED`.
- Audit result: `acme_dns01.check` failure with the same failure code; no `acme_dns01.intent.observed` transition and no raw challenge value emission.

## Reviewed Material

```text
a5744e24865eebeb31f75b0cf93b15e04c505274fa77d5e6efc04bf3576e60fc  services/manager-api/internal/api/acme_dns01.go
872ebcea939c285980d67a05f11a14accfc1a93a48af51d8cb6153f13f9068ee  services/manager-api/internal/api/acme_dns01_test.go
664b642aebfdc9464bb5c17887696111e625913b4d4c1c8a1c759a88321aaea3  evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
```

## Verification

```text
Expected-red:
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestACMEDNS01CheckRequiresRetainedAgentIntentBeforePropagated -count=1 -v
Result: failed before correction because the response returned propagated=true and failureCode="" without retained Agent intent proof.

Focused pass:
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01Check(RequiresRetainedAgentIntentBeforePropagated|RecordsObservedIntentAfterAuthoritativeProof)' -count=1 -v
Result: pass.

Subsystem gates:
make test-manager
make fmt-check
make secret-scan
git diff --check
Result: pass.
```

## Scope

This proves a bounded Manager API truth guard in same-daemon tests. It does not add production DNS/VIP evidence, production independent observer evidence, clean-target `HDNS-T0398`, external HexShield/SecureCommKit acceptance, UAT, release, or GA proof.
