---
title: ACME DNS-01 status observation truth evidence
status: current-source evidence
updated: 2026-07-26
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Status Observation Truth

Current source `0dca25d7177f998660d4891335d4e5520efb5757` keeps ACME DNS-01
status truth fields separated:

- `authoritativeObserved=true` is returned only when the challenge TXT value
  has retained present-observation evidence (`observedAt` or terminal
  `observed` status).
- Cleanup lifecycle states such as `cleanup_requested`,
  `cleanup_delivered`, and `cleaned` no longer imply that the original
  challenge TXT value was independently observed.
- `cleanupObserved=true` remains the cleanup absence-proof field.
- `evidence.independentAuthoritativeObserved` remains true when either a
  present observation or cleanup absence proof is retained.
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` is
  repinned to material commit
  `0dca25d7177f998660d4891335d4e5520efb5757` because the HexShield candidate
  checker treats `services/manager-api/internal/api/acme_dns01.go` as a
  candidate material path. Contract package files and fixtures are unchanged.

This preserves the DNS truth boundary that a cleanup intent, Agent cleanup
delivery, or cleanup absence proof is not the same claim as ACME challenge TXT
propagation.

## Verification

Executed against the committed source:

```bash
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01StatusSeparatesPresentObservationFromCleanupAbsenceProof|TestACMEDNS01ManagedZoneAgentPublicationJourneyThroughPublicAPIs' -count=1 -v
make test-manager
make fmt-check
make contract-check-strict
make docs-check
make tracker-check
make secret-scan
git diff --check
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only
```

The focused regression exercises cleanup-requested, cleanup-delivered, cleaned,
and observed cleanup-requested status construction without returning raw DNS-01
TXT proof values.

## Remaining Gates

This is bounded Manager API source/test evidence. It does not prove production
PowerDNS/PostgreSQL/dnsdist/VIP behavior, production independent authoritative
observation, clean-target `HDNS-T0398`, external HexShield/SecureCommKit
acceptance, UAT, release, production, or GA readiness.
