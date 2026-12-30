# HexShield API Documentation Map

Status: AS_BUILT_QA_REFERENCE
Owner: HexShield engineering
Last reconciled: 2026-12-23
Verification method: API source, OpenAPI and frontend handoff comparison with contract and QA readiness checks.

Use the public REST API for application automation. The same service renders
the operator dashboard and accepts HTML form submissions. For a first integration,
see the [onboarding sequence](FRONTEND_API_HANDOFF.md#recommended-onboarding-request-sequence)
and [OpenAPI contract](../../schemas/hexshield-control-plane.openapi.json).
The [public Node.js SDK](../../sdk/README.md) remains deferred. The
[Secure Transmission provider](../integrations/secure-transmission/PROVIDER_INTEGRATION.md)
has a separate authenticated endpoint.

## Read In This Order

1. `docs/architecture/HEXSHIELD_PRODUCT_CONTEXT.md`
2. `IMPLEMENTATION_STATUS.md`
3. `WORK_QUEUE.md`
4. `schemas/hexshield-api-surface.manifest.json`
5. `docs/api/CONTROL_PLANE_API_CONTRACTS.md`
6. `schemas/hexshield-control-plane.openapi.json`
7. `docs/api/FRONTEND_API_HANDOFF.md`
8. `docs/api/INTERNAL_RUNTIME_CONTRACTS.md`
9. `docs/ga/HUMAN_QA_EXECUTION_RUNBOOK.md`
10. `docs/ga/CLIENT_UI_QA_REFLECTION.md`
11. `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md`
12. `evidence/features/API-001.json`

## API Contract Authority

Use this authority order when documentation, tests, and implementation appear to disagree:

1. Executable source behavior in `services/api/server.js` and `internal/control-plane/`.
2. Runtime configuration, Docker definitions, and database migrations.
3. `schemas/hexshield-control-plane.openapi.json`.
4. `docs/api/CONTROL_PLANE_API_CONTRACTS.md`.
5. Tests and retained evidence.
6. Tracker/status summaries.

The public REST API is the frontend boundary. Frontend code must not call xDS, SDS, PostgreSQL, HexDNS fixture, Envoy admin, or worker-control endpoints directly.

The [managed application DNS handler](CONTROL_PLANE_API_CONTRACTS.md#managed-application-dns)
exists in source outside the current OpenAPI operation list. The
[dashboard form routes](FRONTEND_API_HANDOFF.md#current-frontend-shape)
return HTML. The contract check covers its declared operation list and cannot
establish completeness for all server routes.

## Public REST QA

Use the [contract guide](CONTROL_PLANE_API_CONTRACTS.md) for manual QA of the documented operations, including caller requirements, request and response examples, error handling, retries, side effects and evidence expectations.

Use [OpenAPI](../../schemas/hexshield-control-plane.openapi.json) for machine-readable validation. It currently inventories 32 public path templates and 35 operations.

Suggested coverage for the [onboarding sequence](FRONTEND_API_HANDOFF.md#recommended-onboarding-request-sequence)
includes health and readiness, authentication and session handling, idempotent
application creation, DNS instructions and trusted observation, certificate
inventory, gateway deployment and independent activation. Compare dashboard
state after each change. Check duplicate domains, stale generations and
conflicting retries as separate negative cases.

## Frontend Boundary

Use `FRONTEND_API_HANDOFF.md` for page-to-endpoint mapping, polling rules, safe display fields, error rendering, idempotency-key handling, session and CSRF behavior, pagination, manual DNS wording, fixture-only wording, and external-blocker display.

The current dashboard is served by the API service under `/dashboard`. It is server-rendered and uses server-posted forms for application onboarding, lifecycle actions, certificate requests, and access/session operations. The HexDNS integration page also has separate credential setup and capability validation forms. Browser code must never call internal runtime services directly.

## Internal Runtime Contracts

Use `INTERNAL_RUNTIME_CONTRACTS.md` for backend/runtime QA involving xDS, SDS, independent probe, HexDNS fixture, alert webhook, test backend, OPA, Keycloak, and step-ca. These are not browser/frontend APIs.

Runtime claims require their own evidence. For example, an OpenAPI pass does not prove Envoy routing, xDS ACK/NACK behavior, SDS served serial, backend mTLS, OPA runtime, Keycloak runtime, Docker hardening, backup/restore, or HA.

## Verification Commands

```bash
npm run api:contract:check
npm run api:qa:sequence
npm run api:negative
npm run api:frontend-handoff
npm run qa:human:readiness
npm run tracker:validate
npm run secret-scan
git diff --check
```

The `api:qa:sequence` workflow supplies local developer evidence. The
[HexDNS lab record](../runbooks/LIVE_HEXDNS_QA.md#current-bounded-local-lab-evidence)
separately covers read-only checks of authoritative DNS and previously published
changes. Neither closes the production or independent QA requirements.

## External Gates

- Production HexDNS DNS-01 evidence remains `BLOCKED_EXTERNAL`.
- The client supports scoped record requests, reconciliation, exact removal and tombstone lookup. A [released cross-team contract](../integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md) covering removal plus site verification is still required.
- Production key-custody/provider approval: `BLOCKED_EXTERNAL` where required by site policy.
- Independent human QA: `QA_PENDING`.
- UAT: `QA_PENDING`.
- Production approval: not claimed.
