# ACME DNS-01 Status Proof Chain Guard Current Evidence

Source commit: `015fcb738894e15009b957b576089447adcdb353`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Summary

ACME DNS-01 status serialization now fails closed for contradictory retained
intent state. A retained `observed` intent no longer reports
`authoritativeObserved=true` unless `observedAt` proof exists, and a retained
`cleaned` intent no longer reports `cleanupObserved=true`,
`providerStatus=cleanup_observed`, or `agentStatus=cleaned` unless the full
prior cleanup proof chain is present: Agent acknowledgement, observation
pending, present observation, cleanup request, cleanup delivery, cleanup proof,
desired and cleanup generations, and delivery identity.

Contradictory terminal rows are exposed as `providerStatus=ambiguous`,
`agentStatus=ambiguous`, and `propagationState=ambiguous` instead of claiming
authoritative observation or cleanup absence proof from a label alone. Normal
Agent-publication present/check/cleanup status remains unchanged.

The HexShield integration-candidate manifest was repinned to source commit
`015fcb738894e15009b957b576089447adcdb353`; contract package files and fixtures
are unchanged.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/acme_dns01.go` | `3389349c11eeed5e5be7446acfdc39e385e85127e21cec45ad1fbbab1a87ebc6` |
| `services/manager-api/internal/api/acme_dns01_test.go` | `ff1e7992666f723189c6c72fb49702ae300a1d3b8bf763d875c0ca8b10672852` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `cb386321c3579256c0eaad6e682b77d446269a2ec31efbee6d36cd93080ec43f` |

## Verification

Passed:

- `docker run --rm -v "$PWD":/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof|TestACMEDNS01ManagedZoneAgentPublicationJourneyThroughPublicAPIs' -count=1`
- `make test-manager`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`
- `python3 -m json.tool evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json >/dev/null`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Remaining Gates

This is bounded Manager API source/test evidence only. It does not prove
production DNS/VIP/independent observation, clean-target `HDNS-T0398`, external
HexShield or SecureCommKit acceptance, UAT, release, production, or GA
readiness.
