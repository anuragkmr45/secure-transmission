# HexShield V1 System Architecture

Status: IN_PROGRESS_WITH_EXTERNAL_GATES
Owner: HexShield engineering
Last verified date: 2026-12-23
Source baseline: `f5ccf3f` on `main`
Verification method: Reviewed service entry points, Compose profiles, gateway and DNS integration tests and recorded verification limits.

HexShield is a self-hosted application security platform. Its Docker-first
application-access security control plane manages how applications are exposed
through an Envoy gateway.

## Product Purpose

The [product overview](HEXSHIELD_PRODUCT_CONTEXT.md) explains who operates
HexShield. The platform coordinates existing DNS, PKI, identity, policy and
proxy systems. It relies on their implementations for DNS authority, certificate
issuance, cryptographic operations and request forwarding.

## System diagram

```mermaid
flowchart TB
  operator[Operator or automation] --> api[Dashboard and REST API]
  api --> db[(HexShield PostgreSQL)]
  api -. identity and policy .-> access[Identity provider and OPA]
  db -->|Queued work| worker[Worker]
  worker -->|Scoped requests| dns[HexDNS Manager]
  worker -->|ACME| ca[Private CA]
  worker --> xds[xDS configuration]
  worker --> sds[SDS certificates and trust]
  xds --> envoy[Envoy gateway]
  sds --> envoy
  probe[Independent probe] -->|Check deployed route| envoy
  probe -->|Report result| api
  client[Application client] -->|HTTPS| envoy
  envoy -->|Backend mTLS| backend[Registered application]
```

Arrows describe responsibilities and data flow. Envoy obtains its configuration
and secrets from the management services and reports acceptance or rejection.
The operator API tracks those results and the independent probe. No user
request needs to pass through the dashboard or control database. The diagram
shows the managed DNS path. Operators can also apply a record manually and
verify it independently.

The [crypto-agility experiments](../overview/HEXSHIELD_MASTER_CONTEXT.md#crypto-agility-and-lab-evidence)
on `feature/quanterra-pqc-integration` use separate lab endpoints. Their
negotiated sessions provide no production Envoy evidence.

## Current As-Built Architecture

The current as-built product is a Node.js ESM control plane plus Docker Compose reference runtime:

- API and server-rendered dashboard: `services/api/server.js`
- PostgreSQL migrations and access: `internal/control-plane/db.js`, `migrations/`
- Worker/outbox/inbox: `services/worker/worker.js`, `internal/control-plane/worker.js`
- Application registry and generations: `internal/control-plane/application-registry.js`
- Certificate inventory and renewal lifecycle: `internal/control-plane/certificates.js`, `internal/control-plane/certificate-lifecycle.js`
- HexDNS DNS-01 and application-record adapters: `internal/dns/hexdns/client.js`, `internal/integrations/hexdns/`
- xDS desired-state service: `services/xds/server.js`, `services/xds/state-store.js`
- SDS secret delivery service: `services/sds/server.js`, `services/sds/state-store.js`
- Independent probe: `services/probe/server.js`, `services/probe/auth.js`
- Identity and BFF/OIDC: `internal/identity/`
- Key custody qualification: `internal/custody/key-custody.js`
- OPA policy bundles and persistence: `internal/policy/`
- Docker runtime: `deploy/compose/docker-compose.yml`
- CLI administration and diagnostics: `cmd/hexshield/hexshield.js`, `internal/app/`

Current implementation is developer-verified for local and fixture/runtime paths. It is not production approved.

## Trust Zones

| Zone | Assets | Boundary |
| --- | --- | --- |
| Operator browser/CLI | Dashboard session, CSRF token, CLI config paths | Public API/BFF boundary; no direct DB/xDS/SDS/Envoy-admin access |
| HexShield control plane | API, worker, PostgreSQL, outbox, inbox, audit, state | Docker control network; database private to control plane |
| Gateway management plane | xDS, SDS, probe state, Envoy admin | Node-scoped authenticated management interfaces |
| Data plane | Envoy listener, backend mTLS, protected app traffic | Exact SNI and Host/:authority; no default application route |
| External dependencies | HexDNS Manager integration API, step-ca, Keycloak, OPA, observability stack | Versioned contracts, TLS/mTLS, scoped authorization, redacted evidence |
| Historical evidence | Requirements, handoff, old planning, old CLI-only checkpoint | Not current implementation proof |

## Service Inventory

| Service | Code path | Docker profile | Role | Current classification |
| --- | --- | --- | --- | --- |
| `hexshield-api` | `services/api/server.js` | core | Public REST API and dashboard | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| `hexshield-db` | `deploy/compose/docker-compose.yml`; `migrations/` | core | PostgreSQL state | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| `hexshield-worker` | `services/worker/worker.js` | core/pki/gateway | Outbox, issuance, renewal, recovery work | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| `hexshield-step-ca` | `deploy/docker/step-ca.Dockerfile`; `scripts/cp2/step-ca-entrypoint.sh` | pki | Local private ACME runtime proof | TEST_FIXTURE_ONLY for production claims |
| `hexshield-hexdns-fixture` | `services/hexdns-fixture/server.js` | pki | DNS-01 fixture | TEST_FIXTURE_ONLY |
| `hexshield-xds` | `services/xds/server.js` | gateway | Envoy LDS/RDS/CDS/EDS delivery and ACK/NACK state | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| `hexshield-sds` | `services/sds/server.js` | gateway | Gateway certificate and trust-bundle secret delivery | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| `envoy-gateway-a` | `deploy/compose/docker-compose.yml` and `deploy/envoy/` | gateway | HTTPS listener, exact hostname routing and backend mTLS | Reference runtime |
| `hexshield-probe` | `services/probe/server.js` | gateway | Independent activation verification | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| Secure Transmission provider | `services/secure-transmission-provider/server.js` | Separate deployment | Signs complete application snapshots for authenticated readers | Local verification, production acceptance pending |
| `hexshield-alert-webhook` | `services/alert-webhook/server.js` | observability | Alertmanager delivery smoke endpoint | IMPLEMENTED_AND_RUNTIME_VERIFIED locally |

## Data Flow

1. An operator submits a dashboard form or a client calls the REST API. The API checks the applicable authentication, authorization, session and request requirements.
2. A database transaction records intent, audit state and queued work. A worker consumes the job and deduplicates retries.
3. DNS observation and certificate issuance follow the selected DNS and CA workflows. The worker coordinates gateway configuration and certificate delivery.
4. HexShield reconciles acknowledgements for the requested state, validates backend evidence and evaluates the independent probe before activation.

The CLI can check a policy file or render configuration locally. A successful
CLI check alone creates no deployed route.

API acceptance, DNS intent, certificate issuance, xDS/SDS delivery, and Envoy ACK are not sufficient by themselves to mark an application active. `ACTIVE` requires independent probe evidence.

## Control-Plane And Data-Plane Separation

The control plane owns desired state, policy, certificate metadata, key references, audit, and activation state. Envoy owns application traffic handling. Backend services remain protected behind mTLS and network isolation. Browser and CLI clients must not access PostgreSQL, xDS, SDS, HexDNS fixture internals, Envoy admin, or worker-control endpoints directly.

## HexDNS Boundary

HexDNS is the DNS authority. HexShield uses only the HexDNS Manager integration API. HexShield must never call PowerDNS directly, write HexDNS PostgreSQL, write zone files, accept broad DNS admin credentials, or use generic record CRUD as a substitute for the dedicated application-record contract.

The DNS-01 fixture is `TEST_FIXTURE_ONLY`. With manual DNS, the operator
applies a record and a separate observer verifies it. The managed path calls
the dedicated application-record API. The [stored Docker lab evidence](../../evidence/live-hexdns/full.json)
records read-only checks of published DNS-01 and application-record changes.

For retirement, [the worker's DNS logic](../../internal/control-plane/application-dns.js)
requests exact owned-record removal and checks a retained tombstone. Missing
operations or pending confirmation block completion. The
[HexDNS contract snapshot](../integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md)
explains why production compatibility remains `BLOCKED_EXTERNAL`.

## Secure Transmission integration

An optional [provider](../integrations/secure-transmission/PROVIDER_INTEGRATION.md)
serves a signed, generation-numbered application snapshot over HTTPS. Readers
need mutual TLS and scoped authorization. Secure Transmission pulls the
snapshot and evaluates the matching DNS state. Suspension and retirement
are explicit. The V1 payload limit applies to the entire snapshot. This
service has [separate deployment manifests](../../deploy/kubernetes/secure-transmission-provider/).

## Certificate Lifecycle

Current implemented path:

```text
certificate request
  -> renewal job
  -> worker issuance handling
  -> issued certificate metadata
  -> SDS delivery
  -> served-serial verification
  -> renewal or revocation gate
```

Code paths:

- `internal/control-plane/certificates.js`
- `internal/control-plane/certificate-lifecycle.js`
- `internal/control-plane/pki-issuer.js`
- `services/worker/worker.js`
- `services/sds/server.js`

Tests:

- `test/cp2-pki.test.js`
- `test/cp5-certificate-lifecycle.test.js`
- `scripts/cp5/renewed-sds-runtime-smoke.mjs`

Production custody approval and live HexDNS issuance remain external gates.

## xDS/SDS Lifecycle

xDS delivers LDS/RDS/CDS/EDS state with ACK/NACK and last-known-good tracking. SDS delivers gateway certificate and backend trust-bundle secrets with rotation, rejected-secret NACK retention, and durable state.

Code paths:

- `services/xds/server.js`
- `services/xds/state-store.js`
- `services/sds/server.js`
- `services/sds/state-store.js`

Tests:

- `scripts/cp3/xds-smoke.mjs`
- `scripts/cp3/sds-smoke.mjs`
- `scripts/cp3/sds-rotation-smoke.mjs`
- `scripts/cp3/outage-smoke.mjs`
- `test/xds-sds-security.test.js`

## Keycloak/BFF Lifecycle

The API supports fixture BFF sessions and local Keycloak Authorization Code/PKCE runtime smokes. Browser sessions use server-side session state and safe cookies; frontend code must not store bearer tokens.

Code paths:

- `internal/identity/bff-session.js`
- `internal/identity/oidc-config.js`
- `internal/identity/oidc-flow.js`
- `internal/identity/secret-reference.js`
- `services/api/server.js`

Tests:

- `test/cp4-auth.test.js`
- `test/oidc-flow.test.js`
- `scripts/cp4/keycloak-runtime-smoke.mjs`

Production Keycloak realm/TLS/HA/governance evidence remains external.

## OPA Lifecycle

HexShield signs policy bundles, verifies bundle metadata, persists policy audit evidence, and exercises local OPA runtime decisions. OPA decisions must fail closed when required evidence or signed bundles are unavailable.

Code paths:

- `internal/policy/opa-bundle.js`
- `internal/policy/persistence.js`
- `policies/opa/hexshield.rego`
- `services/api/server.js`

Tests:

- `test/cp4-policy.test.js`
- `test/cp4-runtime-policy.test.js`
- `scripts/cp4/opa-runtime-smoke.mjs`
- `scripts/cp4/opa-bundle-rollout-smoke.mjs`

Production OPA HA/distribution rollout remains external.

## Backend mTLS

Backend protection requires certificate chain validation, DNS SAN or SPIFFE URI SAN policy checks, identity-header sanitization, and no direct backend exposure in the reference network path.

Code paths:

- `internal/control-plane/backend-identity.js`
- `services/test-backend/server.js`
- `services/probe/server.js`
- `deploy/compose/docker-compose.yml`

Tests:

- `scripts/cp3/backend-identity-runtime-smoke.mjs`
- `scripts/cp3/backend-certificate-runtime-smoke.mjs`
- `scripts/cp3/backend-spiffe-runtime-smoke.mjs`
- `test/api-probe-security.test.js`

## Activation Saga And Forward Recovery

Activation moves through persisted application, DNS, certificate, gateway, policy, backend, and probe evidence. Forward recovery creates later generations and rejects stale state instead of rewriting history.

Code paths:

- `internal/control-plane/activation.js`
- `internal/control-plane/application-dns.js`
- `internal/control-plane/restore-reconciliation.js`
- `services/probe/server.js`

Tests:

- `scripts/cp3/probe-smoke.mjs`
- `scripts/cp3/manual-dns-smoke.mjs`
- `scripts/cp6/backup-restore-smoke.mjs`
- `test/restore-reconciliation.test.js`

## Observability

The local runtime includes Prometheus metrics, Grafana dashboards and alerts, Alertmanager delivery, and OpenTelemetry pipeline smokes.

Code and config paths:

- `services/api/server.js`
- `services/alert-webhook/server.js`
- `deploy/prometheus/`
- `deploy/grafana/`
- `deploy/alertmanager/`
- `scripts/cp6/`

## Backup/Restore And HA Behavior

Logical backup/restore, restore anti-replay, forward recovery, multi-API/multi-worker runtime evidence, release integrity, failure regression, and release regression are developer-verified locally. Production DR/PITR, load-balancer/database HA, and operations signoff remain external.

Code paths:

- `internal/control-plane/restore-reconciliation.js`
- `scripts/cp6/backup-restore-smoke.mjs`
- `scripts/cp6/ha-runtime-smoke.mjs`
- `scripts/cp6/failure-regression-smoke.mjs`
- `scripts/qa/restore-runtime-gate.mjs`

## Air-Gap Behavior

Offline packaging creates and verifies local bundles with checksums, minimal SBOM metadata, package metrics, and release-integrity smoke evidence. Release signing, image mirroring, offline import approval, and production provenance remain later release gates.

Code paths:

- `internal/packaging/offline.js`
- `internal/packaging/release-integrity.js`
- `docs/runbooks/OFFLINE_AIRGAP_PACKAGING.md`
- `scripts/cp6/release-integrity-smoke.mjs`

## Security Invariants

- No custom cryptography, custom CA, custom TLS stack, or custom DNS server.
- No raw secrets, tokens, passwords, private keys, session cookies, or DNS-01 TXT values in logs, metrics, traces, API responses, dashboard, docs examples, or evidence.
- Production policy defaults to TLS 1.3 and requires mTLS for service-to-service, device-to-server, admin and high-trust connections. TLS 1.2 needs an approved, evidenced exception. Review the [listener settings](../runbooks/PRODUCTION_QA_READINESS.md#transport-checks-before-site-acceptance) before site acceptance.
- Server-name and certificate verification cannot be disabled in production.
- No direct PowerDNS, HexDNS PostgreSQL, or zone-file writes.
- xDS/SDS access is node-scoped and authenticated in runtime evidence.
- No default Envoy application route or catch-all backend.
- OPA fails closed.
- Idempotency, optimistic concurrency, transactional outbox, worker dedupe, stale-version rejection, last-known-good state, restore anti-replay, and forward recovery are required control-plane behavior.
- Independent probe success is required before `ACTIVE`.

## Operational Limits

- `QA_FULL` is not claimed.
- Production readiness is not claimed.
- Production HexDNS proof is blocked without approved endpoint, scoped credentials, trust material, safe domains, and stable contract evidence; bounded local HexDNS Docker lab evidence is retained separately.
- Production key custody is pending authorized provider approval.
- Production Keycloak, OPA, telemetry retention, paging, DR/PITR, load balancing, database HA, release signing, and provenance remain external or human gates.
- Whole-platform Kubernetes rollout and the Helm webhook design remain deferred. The separate snapshot provider manifests cover only that service.

## Current External Gates

- Production HexDNS DNS-01 and application-record evidence.
- Production Agent DNS-01 publication proof where the live contract requires it.
- Production hardware/provider key custody validation.
- Production Keycloak and OPA rollout approvals.
- Production operations approvals for telemetry, paging, backup, restore, HA, and DR.
- Independent QA.
- UAT.
- Security, operations, custody, performance/SRE, and release signoff.

## Exact Docker Profiles

The [Compose file](../../deploy/compose/docker-compose.yml) declares four named
profiles. `core` is shorthand for the default services and is not a profile flag.

| Selection | Services |
| --- | --- |
| Default | PostgreSQL, API/dashboard, worker and PKI volume initialization as required by dependencies |
| `pki` | Development step-ca and HexDNS DNS-01 fixture |
| `gateway` | Envoy, test backend, xDS, SDS and independent probe |
| `ha` | Secondary API and worker instances for local recovery tests |
| `observability` | Prometheus, Alertmanager, alert webhook, Grafana and OpenTelemetry collector |

Use the [deployment guide](../../deploy/README.md) for prerequisite material,
overlays and the difference between local verification and site acceptance.

## Exact Verification Commands

Focused current architecture checks:

```bash
npm run docs:architecture
npm run api:contract:check
npm run api:frontend-handoff
npm run qa:human:readiness
npm run qa:production:preflight
npm run tracker:validate
npm run cp7:evidence-readiness-smoke
npm run secret-scan
git diff --check
```

Runtime checks are run by surface:

```bash
npm run cp1:compose-smoke
npm run cp2:compose-smoke
npm run cp3:qa-public-interface-smoke
npm run cp4:keycloak-runtime-smoke
npm run cp4:opa-runtime-smoke
npm run cp5:renewed-sds-runtime-smoke
npm run cp6:backup-restore-smoke
npm run cp6:release-regression-smoke
```

These commands are developer/local evidence unless an independent QA or human approval artifact says otherwise.
