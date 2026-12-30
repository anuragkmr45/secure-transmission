---
title: ACME DNS-01 capabilities authoritative blocker evidence
status: current-worktree evidence
updated: 2026-07-27
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Capabilities Authoritative Blocker

Scope: bounded Manager ACME DNS-01 capabilities truth correction.

Runtime source commit: `081335af0c56fc74909cce615604daf103c4dc5c`

OpenAPI/candidate material commit:
`b10e4802adc8858e8e03f2ccb61ecba076820045`

## Change

Manager ACME DNS-01 capabilities no longer report integration readiness when
no usable independent authoritative DNS query is configured. Capabilities now
return `status=configuration_required` and include
`authoritative_dns_query_configuration` in `blockingRequirements` whenever the
authoritative query is absent or invalid, even if the fenced Agent publication
lane itself is configured.

The response still reports the active write lane through `mutationPath` and
`mutationModes`, so clients can distinguish write-lane blockers from propagation
readiness blockers without treating provider export read-back as DNS-01 success.

## Verification

Executed in this worktree:

```bash
docker run --rm -v "$PWD":/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01CapabilitiesReport(ConfigurationAndAgentMutationBlockers|ConfiguredAgentPublicationLane|ManagedZoneReadyAgentPublicationLane|BlockReadinessWithoutAuthoritativeProbe|InvalidAuthoritativeProbeConfiguration|ZoneChangeSetMutationBlocker|CombinedMutationModes)' -count=1
make test-manager
python3 scripts/quality/check_openapi_routes.py
python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
```

## Remaining Gates

This is bounded Manager API source, test, and contract evidence only. It does
not add production DNS/VIP proof, production independent observer proof,
external SecureCommKit or HexShield acceptance, clean-target `HDNS-T0398`
proof, UAT, release, or GA evidence. `HDNS-B0018` remains `In Progress`.
