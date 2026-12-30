# ADR 0001: Repo Structure and Backend Stack

## Status

Accepted for Slice 1 foundation.

## Context

The product docs choose a Go Manager API, Go Node Agent, PostgreSQL control database, PowerDNS Authoritative with PostgreSQL backend, Unbound resolver, and dnsdist DNS edge. The generated Lovable frontend already exists under `hexdns-console/` and contains mock types and data for the admin console.

The first implementation slice needs a backend foundation without attempting full DNS engine integration or rewriting the frontend.

## Decision

Use this repository layout:

```text
hexdns-console/          Existing generated frontend.
services/manager-api/      Go Manager API service.
services/agent/            Go Node Agent service.
deploy/lab/                Reproducible lab skeleton.
scripts/dev/               Developer helper scripts.
scripts/airgap/            Future offline bundle scripts.
docs/adr/                  Architecture decision records.
```

Use Go for both Manager API and Agent:

- Go produces static or near-static binaries that are practical for air-gapped deployments.
- The standard library is enough for this slice's HTTP API, CLI, validation, and tests.
- Future dependencies must be vendored or packaged into offline bundles.

Use PostgreSQL for the control plane:

- The TRD defines PostgreSQL as the durable store for users, roles, zones, records, workflow, audit, config versions, and node applies.
- Initial migrations live with the Manager API because that service owns the control-plane data model.

Encapsulate PowerDNS, Unbound, and dnsdist:

- They are data-plane processes, not code libraries linked into the Manager API.
- Manager and Agent communicate through documented APIs, generated config files, service reloads, and database adapters.
- This keeps OSS license boundaries and future engine replacement options clearer.

Do not change the frontend in this slice:

- The frontend has already been generated and is explicitly out of scope.
- Backend contracts should align with the frontend mock types where practical.
- UI integration is a later slice after real Manager API behavior stabilizes.

## Consequences

Positive:

- Clear ownership boundaries between frontend, control plane, agent, and DNS engines.
- Small first slice that compiles and has focused tests.
- Air-gap posture is preserved by avoiding runtime cloud dependencies.
- Future production hardening can build on explicit directories and migrations.

Tradeoffs:

- Manager API currently uses in-memory seed data while migrations are introduced separately.
- Lab Compose is a skeleton and not yet an end-to-end proven DNS deployment.
- Authentication, RBAC enforcement middleware, approval workflow, and engine apply are not complete in this slice.

## Follow-Up Work

- Wire Manager API handlers to PostgreSQL.
- Add route-level RBAC middleware and audit writes on all mutations.
- Prove lab DNS resolution end to end.
- Implement Agent enrollment, desired-state polling, safe apply, and rollback.
