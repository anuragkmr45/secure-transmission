# ACME DNS-01 Cleanup-Stale Agent Intent Evidence

Date: 2026-07-25

Source baseline: current worktree after `382752d0`

## Scope

This slice makes `POST /api/v1/integrations/acme-dns01/cleanup-stale` usable in the fenced Agent DNS-01 lane when Agent publication prerequisites are configured.

Previously the route was advertised to HexShield/SecureCommKit but still failed closed with `ACME_DNS01_AGENT_REQUIRED` whenever Manager-side provider mutation was fenced. The route now records durable Agent cleanup intents for stale observed ACME DNS-01 challenge intents and returns `202 providerStatus=cleanup_intent_recorded`.

## Behavior

- Stale cleanup uses the durable ACME DNS-01 intent store when `RequireAgentZoneDeliveryFences` and Agent intent prerequisites are enabled.
- Only intents with retained Agent acknowledgement, observation-pending, and authoritative observation proof are eligible.
- Fresh observed intents are preserved.
- Existing `cleanup_requested` or `cleanup_desired` stale intents replay without duplicating raw TXT data.
- The response returns intent IDs, not TXT values.
- The response evidence uses `manager-durable-cleanup-intent` and `fenced-agent-intent`; it does not claim provider cleanup, DNS absence, certificate issuance, certificate rotation, or production DNS convergence.
- If fenced Agent prerequisites are incomplete, cleanup-stale still fails closed with `409 ACME_DNS01_AGENT_REQUIRED`.

## Verification

```text
make fmt
```

Result: pass through Dockerized Go formatter.

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store ./internal/api -run 'TestACMEDNS01ChallengeIntentMarkStaleCleanupRequestedSelectsObservedProofs|TestACMEDNS01CleanupStaleRecordsDurableIntentsWhenAgentPublicationPrerequisitesAreConfigured|TestACMEDNS01CleanupRecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|TestACMEDNS01ProviderMutationsFailClosedWhenAgentDeliveryFenceIsRequired|TestACMEDNS01FencedMutationsDenyBeforeProofFieldValidation' -count=1 -v
```

Result: pass.

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store ./internal/api -count=1
```

Result: pass.

## Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This is bounded Manager store/API/OpenAPI contract evidence. It is not production Postgres/PowerDNS evidence, production dnsdist/VIP convergence, independent production authoritative observation, HexShield integration-candidate packaging, UAT, or GA proof.
