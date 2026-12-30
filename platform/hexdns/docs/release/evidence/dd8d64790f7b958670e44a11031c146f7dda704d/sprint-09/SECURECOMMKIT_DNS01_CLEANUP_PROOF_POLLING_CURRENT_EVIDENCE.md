---
title: SecureCommKit DNS-01 cleanup proof polling evidence
status: current-source evidence
updated: 2026-07-26
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# SecureCommKit DNS-01 Cleanup Proof Polling

Current source `812cbde709a509c626f79568762b8c87f28cee04` tightens the
SecureCommKit/cert-manager DNS-01 client contract so cleanup polling keeps
three lifecycle claims separate:

- `cleanup_delivered` means the Agent-applied cleanup is ready for absence
  verification. It is not authoritative absence proof.
- Cleanup proof is complete only after a cleanup response reports
  `providerStatus: "cleanup_observed"` or a status poll reports
  `cleanupObserved: true` / terminal `cleaned`.
- Clients must use `cleanupObserved`, not `authoritativeObserved`, for cleanup
  absence proof. `authoritativeObserved` remains challenge TXT
  present-observation evidence for DNS-01 propagation.

The shorter SecureCommKit ACME DNS-01 guide and the fuller adapter contract now
carry the same flow, and `scripts/quality/tests/test_validators.py` fails closed
if either document drops the cleanup-observation boundary.

## Verification

Executed against the committed source:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_securecommkit_dns01_cleanup_docs_separate_delivery_and_absence_proof -v
make docs-check
make tracker-check
make contract-check-strict
make fmt-check
make secret-scan
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only
git diff --check
```

## Remaining Gates

This is bounded documentation and static-validator evidence. It does not prove
production PowerDNS/PostgreSQL/dnsdist/VIP behavior, production independent
authoritative observation, clean-target `HDNS-T0398`, external
SecureCommKit/cert-manager acceptance, UAT, release, production, or GA
readiness.
