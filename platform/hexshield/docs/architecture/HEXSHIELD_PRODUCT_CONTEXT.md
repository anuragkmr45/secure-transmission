# HexShield Product Context

Status: IN_PROGRESS_WITH_EXTERNAL_GATES
Owner: HexShield engineering
Last verified date: 2026-12-23
Verification method: Compared the API, worker, gateway, deployment files and tests with recorded local evidence and the separate PQC lab documentation.

## Current Product Definition

**HexShield is a self-hosted application security platform for on-premises and
air-gapped environments.** It gives operators one place to configure, verify and
audit access to multiple applications. Its technical architecture is a
Docker-first application-access security control plane. Envoy carries the
application traffic.

## How teams use HexShield

Consider a team publishing a monitoring dashboard and an internal management
portal behind the same gateway. A certificate renewal on one site should leave
the other site's route and certificate intact. The team also needs to know
whether the gateway loaded the change and whether the intended backend answers.
HexShield tracks configuration and evidence per application and generation.

| Term | What it means here |
| --- | --- |
| Product | Operators deploy services, manage persistent application state and use the dashboard, API and CLI. |
| Platform | Multiple applications share policy, certificate management, gateway infrastructure and audit workflows. |
| Framework | Application teams choose their own frameworks. Integration uses network protocols and the public API. HexShield does not define an application programming model. |
| Library or SDK | Internal Node.js modules implement the services. External developers should use the public API. The [Node SDK](../development/NODE_SDK_DEFERRED_SCOPE.md) is deferred. |
| Gateway or middleware | Envoy accepts requests and forwards them to the selected backend. HexShield manages Envoy configuration, certificate delivery and verification. |

## Who uses it

| Team | Typical decision or task | Entry point |
| --- | --- | --- |
| Infrastructure operators | Register a backend, publish a hostname and diagnose why activation stopped | [Dashboard](../ga/CLIENT_UI_QA_REFLECTION.md) |
| Application developers | Automate onboarding, retry a request safely and poll activation status | [REST API](../api/README.md) |
| Security and PKI teams | Review trusted issuers, identity policy, certificate renewal and audit evidence | [Certificate operations](../runbooks/CERTIFICATE_MATERIAL_AND_ROTATION.md) and [identity policy](../runbooks/IDENTITY_AND_POLICY.md) |
| Site reliability and release teams | Review failure recovery, capacity, backup, packaging and rollout approvals | [Readiness criteria](../release/HEXSHIELD_V1_RELEASE_READINESS.md) |

Potential users include private data centres, government and defence networks,
financial services and critical infrastructure operators that manage internal
applications. These are example use cases. The project makes no sector
certification, customer adoption or regulatory compliance claim.

## Components and packaging

| Component | Current delivery |
| --- | --- |
| Core | API, application registry, PostgreSQL, workers, policy and audit logic. |
| Gateway | Envoy with xDS for configuration, SDS for certificates and trust, and a separate probe service. |
| Console and API | One API service hosts the server-rendered dashboard, its HTML form handlers and the REST API. |
| CLI | Administration, policy checks, configuration rendering, diagnostics and offline bundle commands. |
| Secure Transmission | Optional [signed snapshot provider](../integrations/secure-transmission/PROVIDER_INTEGRATION.md) with its own authenticated endpoint. |
| Crypto-agility | Policy and evidence checks on `main`. [QUANTERRA and website labs](../overview/HEXSHIELD_MASTER_CONTEXT.md#crypto-agility-and-lab-evidence) live on a separate branch. |
| SDK | Public application helpers are deferred. The [SDK directory](../../sdk/README.md) explains the current alternatives. |

These names describe responsibilities within one product. A separately packaged
console, commercial Enterprise edition, support tiers and licensing terms would
require product decisions. The repository does not establish those offerings.

## Target Product Definition

The intended deployment is a site-managed control plane using the site's DNS,
private certificate authority, identity provider, policy service and trusted
gateway infrastructure. An air-gapped installation also needs approved offline
artifacts, mirrored images and a way to distribute trust and updates. The
[deployment guide](../../deploy/README.md) identifies the reference lab and
the outstanding work for site approval.

Status remains `IN_PROGRESS_WITH_EXTERNAL_GATES`. Developer verification applies
to individual workflows below. Independent QA and UAT remain pending.

## Current Versus Target Matrix

| Area | Current classification | Target classification |
| --- | --- | --- |
| CLI bootstrap and safe operator commands | IMPLEMENTED_AND_RUNTIME_VERIFIED | Preserved as admin/diagnostic client |
| Config schema and policy profiles | IMPLEMENTED_AND_RUNTIME_VERIFIED | Extended for services and Docker profiles |
| Redaction and secret scan | IMPLEMENTED_AND_RUNTIME_VERIFIED | Required across all services |
| HexDNS DNS-01 | Local fixture tests and separate observations of a real Manager and Agent in an isolated Docker lab | Approved site execution and authoritative publication evidence |
| Application records | Dedicated request, status, removal and tombstone handling in HexShield. Local publication evidence and removal contract tests have different scopes. | Released contract and site verification of the complete lifecycle |
| Manual application DNS mode | IMPLEMENTED_AND_RUNTIME_VERIFIED for Docker public-runtime API/dashboard state; independent QA pending | MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION with independent authoritative observation |
| Certificate issuance | Real step-ca issuance using the local DNS-01 fixture | End-to-end issuance with the approved HexDNS installation and CA remains open |
| API/BFF/dashboard | IMPLEMENTED_AND_RUNTIME_VERIFIED for local API, reconciled OpenAPI/human-QA contracts, BFF sessions, OIDC fixture/Keycloak runtime smoke, and server-rendered dashboard workflows; independent QA pending | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| PostgreSQL and migrations | IMPLEMENTED_AND_RUNTIME_VERIFIED for CP1 core schema | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| Worker/outbox/inbox | IMPLEMENTED_AND_RUNTIME_VERIFIED for CP1 outbox worker and inbox dedupe | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| Application registry and generations | Registration, lifecycle actions and reconciliation with shared-gateway tests | Site-level activation and recovery evidence |
| Envoy xDS/SDS runtime | IMPLEMENTED_AND_RUNTIME_VERIFIED for the CP3 Docker reference path, including HTTPS mTLS xDS node authentication, mTLS SDS node identity authentication, mTLS SDS gateway-certificate delivery, and mTLS SDS backend trust-bundle delivery; QA pending | IMPLEMENTED_AND_RUNTIME_VERIFIED across required production topologies |
| Exact SNI/authority enforcement | IMPLEMENTED_AND_RUNTIME_VERIFIED for the CP3 Docker reference path, including HTTP/1 Host and HTTP/2 `:authority`; QA pending | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| Backend mTLS runtime | IMPLEMENTED_AND_RUNTIME_VERIFIED for the CP3 Docker reference path; QA pending | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| Keycloak/BFF | IMPLEMENTED_AND_RUNTIME_VERIFIED for local Keycloak runtime and BFF session workflow; production realm/TLS/HA/governance pending | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| OPA signed bundles | IMPLEMENTED_AND_RUNTIME_VERIFIED for signed bundles, fail-closed decisions, local OPA runtime, and rollout smoke; production distribution/HA pending | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| Device lifecycle | IMPLEMENTED_AND_DEV_VERIFIED for runtime device-state enforcement and policy decisions; production inventory sync/live certificate workflow pending | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| Backup/restore/HA | IMPLEMENTED_AND_RUNTIME_VERIFIED for local logical backup/restore and multi-instance runtime smoke; production DR/PITR and failover pending | IMPLEMENTED_AND_RUNTIME_VERIFIED |
| Black-box QA/UAT | IMPLEMENTED_AND_DEV_VERIFIED for automated local QA handoff and evidence-readiness gates; human QA/UAT signoff pending | QA_FULL only with executed evidence |

## System Context

HexShield owns application access policy, TLS/mTLS policy, certificate lifecycle orchestration, gateway desired state, audit evidence, dashboard/operator flows, and independent verification. HexDNS owns DNS authority, zones, DNS-01 mutation, DNS validation, DNS RBAC, and DNS audit.

## Service Boundaries

The [service inventory](HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md#service-inventory)
maps the API, database, worker, gateway and probe to their source and deployment
profiles. The [source map](HEXSHIELD_CODE_STRUCTURE.md) identifies supported
entry points. Clients should use the dashboard or REST API for control-plane
operations. The internal database and gateway management interfaces are private.

## HexDNS Handoff Summary

- **Manual application DNS.** The operator receives the intended record and gateway target. The application can remain in `DNS_MANUAL_ACTION_REQUIRED` until independent observation establishes `DNS_OBSERVED`.
- **Managed application DNS.** A dedicated Manager API client requests and checks records. Removal specifies the exact owned record set and waits for a retained confirmation record (a tombstone). An unavailable removal operation or pending confirmation prevents completion. Generic DNS administration is prohibited.
- **ACME DNS-01.** A separately scoped client manages only authorized challenge TXT records. Application hostnames and DNS-01 challenges use different operations and credentials.

See the [contract snapshot](../integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md)
for the difference between implemented operations and the released contract
required for production. The [lab evidence](../runbooks/LIVE_HEXDNS_QA.md#current-bounded-local-lab-evidence)
covers observation of existing published changes.

## Security Invariants

- No raw secrets, tokens, passwords, private keys, or DNS-01 TXT values in logs or evidence.
- Production policy defaults to TLS 1.3. Service-to-service, device-to-server, administrator and high-trust connections require mTLS. TLS 1.2 requires an approved exception with evidence. See [deployment checks](../runbooks/PRODUCTION_QA_READINESS.md#transport-checks-before-site-acceptance).
- TLS verification cannot be disabled in production.
- No direct PowerDNS, HexDNS PostgreSQL, or zone-file writes.
- DNS-01 writes are TXT-only and `_acme-challenge.*` only.
- Mutating HexDNS DNS-01 calls require idempotency keys.
- Exact SNI and exact Host/:authority are mandatory for target gateway runtime.
- No default application route or catch-all backend in target gateway runtime.
- OPA must fail closed.
- Independent probe must pass before an application is marked `ACTIVE`.

## Data Ownership

HexShield owns application records, generations, certificate metadata, secure key references, desired gateway state, policy references, audit events, and operator workflow state.

HexDNS owns authoritative DNS records, DNS zone state, DNS RBAC, DNS audit, and DNS-01 mutation results.

HexShield must not store raw private keys in ordinary database fields. Target key storage is by reference: PKCS#11 URI, HSM identifier, TPM reference, protected secret-store reference, or encrypted filesystem reference.

## Primary Entities

Target entities:

- Application
- Application generation
- Environment
- Site
- Gateway cluster
- Gateway node
- Backend
- Backend security profile
- Certificate authority
- Certificate profile
- Certificate request
- Certificate version
- Certificate deployment
- Trust bundle
- Outbox event
- Worker inbox record
- Audit event
- Access policy
- Device
- Workload identity

## Application Activation Lifecycle

Target states:

`DRAFT`, `VALIDATED`, `DNS_MANUAL_ACTION_REQUIRED`, `DNS_REQUESTED`, `DNS_OBSERVED`, `CERTIFICATE_ISSUED`, `CERTIFICATE_DEPLOYED`, `POLICY_DEPLOYED`, `GATEWAY_CONFIGURED`, `GATEWAY_ACKNOWLEDGED`, `BACKEND_VERIFIED`, `EXTERNAL_PROBE_PASSED`, `ACTIVE`, `DEGRADED`, `FAILED`, `FORWARD_RECOVERY`.

In the implemented workflow, registration validates the intended hostname,
gateway and backend. DNS observation, certificate state, backend health and
gateway acknowledgements provide separate evidence. A gateway can start with
no routes and add multiple sites with exact SNI and HTTP authority matching.
A probe must verify the served application before activation.

| What the operator sees | What to check next |
| --- | --- |
| `DNS_MANUAL_ACTION_REQUIRED` | Apply the intended record for the gateway. Confirm the configured observer sees the exact record set. |
| `DNS_OBSERVED` | Check pending issuance and the certificate inventory for this generation. |
| `ISSUED` in the certificate inventory | Confirm delivery to Envoy, the served certificate and the relevant gateway acknowledgements. |
| Configuration accepted but application still pending | Inspect backend health, identity, policy and the [independent probe](HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md#data-flow). |
| `ACTIVE` | Confirm the hostname and current generation, then monitor renewal, audit events and health. |

See the [API workflow](../api/FRONTEND_API_HANDOFF.md#recommended-onboarding-request-sequence)
and [browser QA matrix](../ga/CLIENT_UI_QA_REFLECTION.md#qa-matrix) for
the available operator actions.

## Certificate Lifecycle

A certificate request identifies the application, hostname and profile.
The issuance flow uses ACME DNS-01, validates issued material, tracks
certificate versions and sends updates to the gateway through SDS.
Operators can check the serial actually served by the gateway during rotation.

| Evidence | What it establishes |
| --- | --- |
| CLI dry run | Validates the plan with a simulated challenge. No certificate is issued. |
| CP2 Docker workflow | A development step-ca issued a certificate using the DNS-01 fixture. |
| CP3 and CP5H gateway workflows | Local certificate and trust delivery, renewal, verification of the served serial and retention of the last accepted state after rejection of an invalid update. |
| Production site | Requires separate end-to-end HexDNS and CA evidence and approval of private-key custody. |

See [certificate operations](../runbooks/CERTIFICATE_MATERIAL_AND_ROTATION.md)
and [key custody qualification](../runbooks/KEY_CUSTODY_QUALIFICATION.md).

## Runtime Service List

The [Compose definition](../../deploy/compose/docker-compose.yml) starts the
core services by default. Its optional profiles are `pki`, `gateway`, `ha` and
`observability`. Identity and external DNS variants use their own configuration
or overlays. The [profile table](HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md#exact-docker-profiles)
lists dependencies and boundaries.

The reference backend identity checks cover DNS SAN and SPIFFE URI SAN policies,
including issuer and trust validation. Production SPIFFE/SPIRE issuance and
site-specific interoperability remain separate verification tasks. The dedicated
Secure Transmission Kubernetes manifests have a narrower scope than deployment
of the whole platform.

## Tracker Authority

Markdown tracker: human-readable authority.
CSV tracker: deterministic machine-readable mirror.
JSON tracker: deterministic structured mirror.
XLSX tracker: HISTORICAL until deterministic generation and validation are implemented.

## API And QA Contract Authority

Use the API docs in this order for human QA:

1. `docs/api/README.md`
2. `schemas/hexshield-api-surface.manifest.json`
3. `docs/api/CONTROL_PLANE_API_CONTRACTS.md`
4. `schemas/hexshield-control-plane.openapi.json`
5. `docs/api/FRONTEND_API_HANDOFF.md`
6. `docs/api/INTERNAL_RUNTIME_CONTRACTS.md`

The public REST API and server-rendered dashboard routes are the canonical frontend boundary. The current browser dashboard is rendered by the API service and includes server-posted operator forms for application onboarding, lifecycle actions, and certificate requests; browser code must not call xDS, SDS, PostgreSQL, HexDNS fixture, Envoy admin, or worker-control endpoints directly.

## Test Commands

Baseline safe tests run on 2026-07-23:

- `npm test`
- `npm run lint`
- `npm run fmt`
- `npm run build`
- `npm run secret-scan`
- `npm run ga-readiness`
- `git diff --check`

Current API contract reconciliation gates:

- `npm run api:contract:check`
- `npm run api:qa:sequence`
- `npm run api:negative`
- `npm run api:frontend-handoff`

## Release Gates

Production readiness remains blocked pending the [release decision](../release/HEXSHIELD_V1_GO_NO_GO.md).
Developer evidence for a local workflow cannot close independent QA, UAT,
security, operational recovery or site acceptance requirements.

## Known Blockers

- Production HexDNS, ACME and gateway activation require approved endpoints, trust, scoped credentials, a safe domain and independent observation.
- A released cross-team contract must cover removal and retained tombstones. Automated fallback to broad DNS permissions is prohibited.
- Key custody, provider qualification, identity and policy rollout, recovery, release provenance and capacity require site-specific evidence and approvals.
- [Secure Transmission V1](../integrations/secure-transmission/PROVIDER_INTEGRATION.md) limits complete snapshots to 1 MiB. The representative test fit 712 applications but exceeded the limit at 1,000. Actual capacity depends on record sizes.
- The license remains undecided. The historical XLSX tracker has no verified deterministic update process.

## Glossary

- HexDNS: active DNS product name and current target naming.
- Old DNS product name: retired naming that may exist only in historical artifacts or validation guard logic; active HexShield API/status docs use HexDNS.
- DNS-01: ACME DNS challenge flow using scoped TXT records.
- L4 evidence: full HexShield plus HexDNS plus step-ca certificate issuance proof.
- Public interface: CLI, API, browser, DNS, TLS, HTTP, Docker Compose, Envoy, Keycloak, OPA, probe output, metrics, or backup/restore command.
