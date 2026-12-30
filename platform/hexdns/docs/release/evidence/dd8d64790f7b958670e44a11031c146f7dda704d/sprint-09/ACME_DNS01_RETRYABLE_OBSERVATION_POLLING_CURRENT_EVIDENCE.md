---
title: ACME DNS-01 retryable observation polling evidence
status: current-source evidence
updated: 2026-07-27
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Retryable Observation Polling

Source commit `32d7b5a3d3cc5f08d6aff65ba909f144c1e0330d` keeps retained
ACME DNS-01 challenge intents in `observation_pending` when the authoritative
TXT propagation check misses the expected value but reports a retryable result.

Before this correction, `POST /api/v1/integrations/acme-dns01/check` expired a
matching retained intent for every non-propagated result. That contradicted the
bounded polling contract because a retryable authoritative miss means DNS
publication is still waiting for independent TXT observation, not that the
intent has reached a terminal failure.

The fixed handler still records the check failure audit result, but it only
marks retained intents expired when the propagation result is non-retryable.
Observed authoritative proof still marks the retained intent observed, and
terminal propagation failures still produce expired-intent evidence.

Because `services/manager-api/internal/api/acme_dns01.go` is HexShield
candidate material, the candidate checker expected identity and
`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
`hexdns_commit_sha` were refreshed to source commit
`32d7b5a3d3cc5f08d6aff65ba909f144c1e0330d`.

## Reviewed Material Hashes

```text
05fa40b63b29030ca935a8781e328261353e6e1d3dc60afa861dff40e5ed7787  services/manager-api/internal/api/acme_dns01.go
95ede24f37aab50efc53b10403f239b48e6ffa9eff7cfba07f54b63ce243758c  services/manager-api/internal/api/acme_dns01_test.go
cb76828bc541c17ad412b459dbbff5bb2a90c19e6f3a6c943841022e20627024  scripts/quality/check_hexshield_contract_candidate.py
cac407d1e139fc67257d24bc742039df806c1f7f0ec7d820c5226b1007f6b0aa  evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
```

## Verification

Passing verification after the fix:

```bash
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01CheckRetryableAuthoritativeMissKeepsIntentObservationPending|TestWaitForACMEDNS01PropagationRequiresConfiguredAuthoritativeProbe|TestACMEDNS01CheckRecordsObservedIntentAfterAuthoritativeProof|TestACMEDNS01CheckRecordsExpiredIntentAfterPropagationFailure' -count=1 -v
make test-manager
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
```

All listed commands passed after the source change and candidate source repin.

## Remaining Gates

This is bounded Dockerized Manager API behavior and static candidate metadata
evidence. It does not prove live production DNS publication, production
PowerDNS/PostgreSQL/dnsdist/VIP behavior, production independent authoritative
observation, external SecureCommKit or HexShield acceptance, UAT, clean-target
`HDNS-T0398`, release, production, or GA readiness. `HDNS-B0018` remains In
Progress.
