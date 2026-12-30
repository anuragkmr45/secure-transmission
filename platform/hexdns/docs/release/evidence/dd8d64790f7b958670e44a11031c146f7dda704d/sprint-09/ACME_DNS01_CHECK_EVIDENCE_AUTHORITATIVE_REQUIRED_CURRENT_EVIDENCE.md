# ACME DNS-01 Check Evidence Authoritative Requirement

Updated: 2026-07-27

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Source commit `b7d7f5a0e9802a0aca3b6599db60e817a787d860` makes Manager
ACME DNS-01 propagation-check evidence always report
`authoritativeDNSQueryRequired=true`. This aligns check evidence with the
current public propagation contract: provider export read-back can be reported
as evidence, but an independent authoritative DNS query is required before
HexDNS can report `propagated=true`.

The fix covers provider-export-only compatibility checks, configured
authoritative query failures, successful authoritative observations, and invalid
authoritative query configuration. Invalid or missing authoritative query
configuration still does not prove propagation.

The HexShield integration-candidate manifest was repinned to the same source
commit. Candidate manifest SHA-256 after repin:
`5763db02a6c33189f907ad2904b8bff503abc5b2f7115516af59435fff8678db`.

## Expected-Red Evidence

After tightening the tests but before the runtime fix, the focused Dockerized
Manager API command failed because provider-export-only and invalid
authoritative-query evidence returned `authoritativeDNSQueryRequired=false`.

## Verification

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01CheckUsesDefaultTimeoutWhenOmitted|TestWaitForACMEDNS01PropagationRequiresProviderExportAndAuthoritativeProbe|TestWaitForACMEDNS01PropagationRejectsInvalidAuthoritative(Server|Protocol|TransportBounds)' -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make docs-check`
- `make contract-check-strict`
- `make secret-scan`
- `git diff --check`

## Remaining Gates

This is bounded Manager API source/test/contract evidence only. Production
DNS/VIP/independent observation, clean-target T0398, external acceptance, UAT,
release, and GA remain open. HDNS-B0018 remains In Progress.
