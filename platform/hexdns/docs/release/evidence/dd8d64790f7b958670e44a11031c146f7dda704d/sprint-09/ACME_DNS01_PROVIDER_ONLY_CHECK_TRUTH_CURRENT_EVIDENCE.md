---
title: ACME DNS-01 provider-only check truth evidence
status: current-worktree evidence
updated: 2026-07-27
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Provider-Only Check Truth

Scope: bounded Manager ACME DNS-01 propagation-check truth correction for
provider-export-only checks.

Runtime source commit: `565b8a3db1acb10010290a54d9567b106fd1cba8`

OpenAPI/candidate material commit:
`aecd00bbd6dcd875ae3ffd0dcce22d13ece10e0d`

## Change

Manager ACME DNS-01 `/check` no longer reports DNS-01 propagation from provider
export read-back alone. When the expected TXT value is present in the configured
provider export but no independent authoritative DNS query is configured, the
check returns:

- `propagated=false`
- `authoritativeObserved=false`
- `retryable=true`
- `failureCode=ACME_DNS01_PROPAGATION_NOT_VERIFIED`
- `evidence.providerExportObserved=true`
- `evidence.authoritativeDNSQueryConfigured=false`
- `evidence.authoritativeDNSQueryObserved=false`

This preserves provider-export evidence without treating provider read-back as
independent authoritative DNS observation.

## Reviewed Material

- `services/manager-api/internal/api/acme_dns01.go`
- `services/manager-api/internal/api/acme_dns01_test.go`
- `services/manager-api/openapi/openapi.yaml`
- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md`
- `docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md`

## Verification

Executed in this worktree:

```bash
docker run --rm -v "$PWD":/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01PresentCheckCleanupPreservesOtherTXTValues|TestACMEDNS01CheckRecordsObservedIntentAfterAuthoritativeProof|TestACMEDNS01CheckRetryableAuthoritativeMissKeepsIntentObservationPending|TestWaitForACMEDNS01PropagationRequiresConfiguredAuthoritativeProbe|TestACMEDNS01CleanupAndCheckBindFQDNWhenProvided|TestACMEDNS01CheckUsesDefaultTimeoutWhenOmitted' -count=1
make test-manager
python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
```

## Remaining Gates

This is bounded Manager API source, test, contract, and documentation evidence
only. It does not add production DNS/VIP proof, production independent observer
proof, external SecureCommKit or HexShield acceptance, clean-target
`HDNS-T0398` proof, UAT, release, or GA evidence. `HDNS-B0018` remains
`In Progress`.
