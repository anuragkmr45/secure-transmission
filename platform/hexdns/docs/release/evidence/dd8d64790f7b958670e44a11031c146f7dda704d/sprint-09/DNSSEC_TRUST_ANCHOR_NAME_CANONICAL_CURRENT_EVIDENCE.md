# DNSSEC Trust Anchor Name Canonical Current Evidence

updated_at: 2026-08-01T03:18:00+05:30

## Scope

- Tracker row: `HDNS-CODEX-M4`
- Source commit: `35f8abebbd24d1fc5991fc4b6090fb3123a94864`
- Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Reviewed Material

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/dnssec.go` | `c0ecb504f4c7f6d97249e52edab8d890e19158f01ffc61354c784d4ed3504e80` |
| `services/manager-api/internal/api/dnssec_test.go` | `1c900d933847fbbf83d93eda555ba8c86ae9e9696340ab898f1de90158ad3ec0` |

## Behavior

Manager DNSSEC trust-anchor conversion now canonicalizes the trust-anchor owner
name before returning or persisting provider material. If the provider omits the
owner name, the fallback uses the zone's canonical fully-qualified name without
adding a second trailing dot. If the provider supplies a name with mixed case,
surrounding whitespace or no trailing dot, the returned owner name is normalized
to the same canonical form.

This keeps DNSSEC trust-anchor metadata stable for support bundles, restore
metadata, API clients and HexShield-facing evidence without changing the
destructive DNSSEC signing boundary.

## Verification

- Expected-red focused Dockerized Manager API regression failed before the full
  implementation because provider-supplied ` Corp.Internal ` was returned
  without canonicalization. The earlier fallback-only check also exposed the
  `corp.internal..` double-dot owner name.
- Focused and adjacent Dockerized Manager API DNSSEC subset passes:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestTrustAnchorNameIsCanonical|TestDNSSECPlanIsNonMutatingAndDisabledByDefault|TestDNSSECEnableUsesZoneFenceAndPersistsOnlyExactReadback|TestDNSSECDisableUsesZoneFenceAndPersistsVerifiedDisabledState|TestDNSSECReadEndpointsRejectUnsupportedQueryBeforeProjection' -count=1`
- Manager subsystem regression passes:
  - `make test-manager`
- Source gates before evidence sync passed:
  - `make fmt-check`
  - `git diff --check`
  - `make secret-scan`
  - `make contract-check-strict`
- Post-evidence-sync gates passed after tracker, evidence, reviewed-hash and
  active-index refresh:
  - `make docs-check`
  - `make fmt-check`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
  - `make tracker-check`

## Limits

This is bounded Manager DNSSEC API source-test evidence only. It does not prove
production DNSSEC signing, KSK/ZSK custody, rollover, parent DS publication,
production PowerDNS/PostgreSQL/VIP behavior, independent authoritative
observation, clean-target `HDNS-T0398`, external acceptance, human UAT, release,
production or GA readiness.
