# ACME DNS-01 Agent Status Contract Evidence

Date: 2026-07-25

Scope: bounded Manager API contract and public-interface test evidence for the ACME DNS-01 durable Agent intent status endpoint.

## Change

- Added `GET /api/v1/integrations/acme-dns01/status/{intentId}`.
- The endpoint reads the retained ACME DNS-01 challenge intent, authorizes with `dns01:read` plus the intent zone scope, and returns lifecycle metadata only.
- Status reads reject request bodies, query strings, and non-canonical path identifiers before retained-intent lookup.
- The response does not expose the raw TXT challenge value or encrypted protected value.
- `agentAcknowledged` is reported as Agent lifecycle evidence only; `authoritativeObserved` is reported only after the authoritative `/check` proof has been recorded.
- Cleanup status distinguishes cleanup intent, Agent-delivered cleanup, and authoritative cleanup absence proof.

## Truth Classification

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence is a Dockerized Manager API unit/component proof through public HTTP routes. It is not live production DNS, production VIP, all-secondary convergence, or independent UAT evidence.

## Code and Contract Paths

- `services/manager-api/internal/api/acme_dns01.go`
- `services/manager-api/internal/api/server.go`
- `services/manager-api/openapi/openapi.yaml`
- `services/manager-api/internal/api/acme_dns01_test.go`
- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md`
- `docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md`

## Verification Run

```text
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_route_baseline_is_exact
```

Result: pass, exact route baseline updated to 197 code routes and 197 OpenAPI routes.

```text
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01ManagedZoneAgentPublicationJourneyThroughPublicAPIs' -count=1 -v
```

Result: pass.

```text
make contract-check-strict
```

Result: pass, OpenAPI route parity reported `code=197 spec=197 known=0 errors=0`.

```text
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(ManagedZoneAgentPublicationJourneyThroughPublicAPIs|CleanupRequestedIntentCompilesRemovalIntoAgentZoneRecordSets|CleanupRecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured|CleanupRecordsCleanedIntentAfterAgentCleanupAbsenceProof|CheckRecordsObservedIntentAfterAuthoritativeProof|PresentRecordsDurableIntentWhenAgentPublicationPrerequisitesAreConfigured)' -count=1 -v
```

Result: pass.

The focused journey proves:

- `202 providerStatus=intent_recorded` is durable intent only.
- Status polling returns `requested`, `desired`, `queued`, `observation_pending`, `observed`, `cleanup_requested`, `cleanup_desired`, `cleanup_delivered`, and `cleaned`.
- `observation_pending` maps to `providerStatus=agent_applied` and `propagationState=awaiting_authoritative_observation`.
- `cleanup_delivered` maps to `providerStatus=cleanup_agent_applied` and `propagationState=awaiting_cleanup_observation`.
- No status response contains the raw ACME DNS-01 TXT value.
- `/check` remains the authoritative observation proof for DNS-01 success.

## Remaining Gates

- Tracker/docs validators.
- Live Docker DNS/VIP evidence and production UAT remain separate open gates.

## Current-head Query Shape Correction - `b8cf0ba2`

`GET /api/v1/integrations/acme-dns01/status/{intentId}` now rejects any query
string before reading the retained intent. The status route already rejected
request bodies; this closes the remaining ambiguity where callers could append
query parameters that were ignored while the route still consulted durable
intent state. The failure is `400 INVALID_QUERY_PARAMETER`, does not reflect the
query value, and does not fall through to an intent lookup.

Verification at this source:

```text
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 sh -c 'gofmt -w internal/api/acme_dns01.go internal/api/acme_dns01_test.go && go test ./internal/api -run "TestACMEDNS01StatusRejectsQueryBeforeIntentLookup|TestACMEDNS01ManagedZoneAgentPublicationJourneyThroughPublicAPIs" -count=1 -v'
```

Result: pass.

```text
make test-manager
make fmt-check
make secret-scan
git diff --check
```

Result: pass.

This is bounded Manager API request-shape evidence only. It does not add new
DNS publication behavior, production DNS/VIP/independent observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, or GA proof.

## Current-head Path Shape Correction - `cb1f0890`

`GET /api/v1/integrations/acme-dns01/status/{intentId}` now also rejects
non-canonical path identifiers before retained-intent lookup. The route no
longer trims encoded whitespace such as `%20missing-intent%20` into a lookup
key. The failure is `400 ACME_DNS01_INTENT_ID_INVALID`, does not reflect the
path value, and does not fall through to the missing-intent store path.

Verification at this source:

```text
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 sh -c 'gofmt -w internal/api/acme_dns01.go internal/api/acme_dns01_test.go && go test ./internal/api -run "TestACMEDNS01StatusRejects(QueryBeforeIntentLookup|NonCanonicalPathBeforeIntentLookup)|TestACMEDNS01ManagedZoneAgentPublicationJourneyThroughPublicAPIs" -count=1 -v'
```

Result: pass.

```text
make test-manager
make fmt-check
make secret-scan
git diff --check
```

Result: pass.

This is bounded Manager API request-shape evidence only. It does not add new
DNS publication behavior, production DNS/VIP/independent observation,
clean-target `HDNS-T0398`, external acceptance, UAT, release, or GA proof.
