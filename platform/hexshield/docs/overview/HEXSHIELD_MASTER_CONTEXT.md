# HexShield Master Context

Status: AS_BUILT_NAVIGATION
Owner: HexShield engineering
Last verified date: 2026-12-23
Verification method: Source and Compose review at `f5ccf3f`, local evidence review and comparison with the lab records at `bc0bb00`.

## Current Product Definition

HexShield is a self-hosted application security platform for private networks and
air-gapped sites. Its Docker-first application-access security control plane
coordinates how applications become reachable, which identity and TLS policies
apply, and what evidence an operator can review after each change.

| Reader | Start here |
| --- | --- |
| Evaluating the product | [Use cases, deployment options and limits](../architecture/HEXSHIELD_PRODUCT_CONTEXT.md) |
| Operating a site | [Deployment guide](../../deploy/README.md) and [control plane runbook](../runbooks/CONTROL_PLANE_CORE.md) |
| Integrating applications | [API contracts](../api/README.md) and [SDK status](../../sdk/README.md) |
| Maintaining the implementation | [Source map](../architecture/HEXSHIELD_CODE_STRUCTURE.md) and [service responsibilities](../architecture/HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md) |

The API serves the operator dashboard and accepts REST requests. Workers coordinate
DNS and certificate operations. Envoy handles application traffic. The CLI runs
administrative and diagnostic commands. Existing applications can use the gateway
without importing a HexShield library. HexShield delegates cryptographic
operations to established implementations.

## Implementation milestones

The following identifiers map to developer verification in the
[tracker](../../trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md). The linked records
describe specific test environments.

- CP1: API, PostgreSQL, migrations, worker/outbox/inbox, application registry, dashboard shell.
- CP2: Docker `step-ca` certificate issuance through the HexDNS DNS-01 fixture.
- CP3: Envoy, xDS, SDS, backend mTLS, manual DNS workflow, independent probe, and dashboard runtime workflows for the reference Docker path.
- CP4: BFF sessions, CSRF, fixture and local Keycloak OIDC, signed OPA bundles, policy fail-closed behavior, device-state policy enforcement.
- CP5: renewal scheduling, issuance request handling, SDS renewed-certificate bridge, revocation gates, trust-bundle transition, activation recovery, renewed served-serial/NACK evidence.
- CP6: local metrics, Prometheus, Grafana, OpenTelemetry, Alertmanager, backup/restore, HA smoke, release integrity, failure regression, and release regression.
- CP7: automated QA handoff, live HexDNS test preflights, evidence-readiness, tracker/document governance, pinned HexDNS contract fixtures, and API contract reconciliation.
- DOCS-001: maintained documentation map and QA reading sequence reconciliation.
- HXV1-M0: canonical Docker-first V1 architecture, historical CLI archive, current-doc navigation, version-drift checks, stale architecture terminology validation, and evidence/tracker reconciliation.
- HXV1-M1 covers [HexDNS contract checks](../integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md) and [local Docker evidence](../../evidence/live-hexdns/full.json). The lab observed DNS-01 publication and cleanup and an application record published by the Agent. Production compatibility remains open.
- HXV1-M2 covers key custody, gateway acknowledgements, artifact integrity, recovery, authentication and authorization. Consult the [security audit](../security/SECURITY_AUDIT_REPORT.md) and the tracker for individual findings.
- HXV1-M2-048 provides a [signed snapshot for Secure Transmission](../integrations/secure-transmission/PROVIDER_INTEGRATION.md). The reader pulls a complete application view over an authenticated connection. Production interoperability and acceptance remain open.

## Crypto-agility and lab evidence

On `main` at `f5ccf3f`, operators can [inspect OS entropy evidence](../security/QRNG_OS_HWRNG_ENTROPY.md)
and [evaluate post-quantum TLS policy](../security/PQC_TLS_POLICY.md). An
available algorithm, a configured preference and a negotiated session are three
different observations. The policy audit needs explicit negotiation evidence for
a strict result. Hardware entropy checks alone establish no TLS capability.

The following experiments are separate from the production gateway. They were
reviewed at `bc0bb00` on `feature/quanterra-pqc-integration`. To read the lab
guides offline from any checkout with that commit, use the `git show` commands
below. If Git cannot resolve the commit, this checkout lacks the lab history.
The `pqc:*` npm commands require a source tree containing the lab implementation.

### QUANTERRA session lab

S18D (`PQC-005`) exercises OpenSSL key operations and a local mutual TLS 1.3
session. The peers negotiated `X25519MLKEM768` and used Ed25519 certificates.
ML-DSA signed a message within that session. The CLI and dashboard demos used
software input. A simulated device exercised the adapter. Attempts to reach
physical hardware timed out, so hardware acceptance remains open.

```sh
git show bc0bb00:docs/security/QUANTERRA_PQC.md
git show bc0bb00:docs/security/QUANTERRA_PQC_REPORT.md
```

### HexDNS website lab

S18E (`PQC-006`) demonstrated a local DNS name and an HTTPS proxy for a test
website. OpenSSL verified the site's explicitly trusted, self-signed ML-DSA-65
certificate and negotiated the hybrid group. The tested Chromium build used
a separate endpoint with a classical certificate because it rejected the
ML-DSA certificate. The tested certificate used software input.

```sh
git show bc0bb00:docs/security/HEXDNS_PQC_WEBSITE_LAB.md
```

This experiment leaves full ACME issuance, Envoy activation through xDS/SDS,
DNSSEC changes, device acceptance and production interoperability unverified.

## Current Gate Status

Status: `IN_PROGRESS_WITH_EXTERNAL_GATES`

Developer verification exists for local/fixture/runtime paths. Production readiness is not claimed.

Remaining external or human gates:

- Production HexDNS DNS-01 validation at an approved endpoint with scoped credentials and trust material.
- Production application-record publication and exact removal with a released contract, safe domains, approved gateway targets and independent observation.
- Agent DNS-01 publication proof where the live HexDNS contract requires it.
- Production key-custody/provider validation where site policy requires HSM, TPM, PKCS#11, or external secret store.
- Production Keycloak, OPA distribution/HA, telemetry retention, paging, DR/PITR, database HA/failover, and release signing/provenance approvals.
- Security review and independent retesting of outstanding findings. See the [risk register](../security/RESIDUAL_RISK_REGISTER.md) and current tracker for disposition.
- Independent human QA and UAT signoff.

## Current QA Reading Path

For human QA, read in this order:

1. [README.md](../../docs/README.md)
2. [HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md](../../docs/architecture/HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md)
3. [HEXSHIELD_PRODUCT_CONTEXT.md](../../docs/architecture/HEXSHIELD_PRODUCT_CONTEXT.md)
4. [IMPLEMENTATION_STATUS.md](../../IMPLEMENTATION_STATUS.md)
5. [WORK_QUEUE.md](../../WORK_QUEUE.md)
6. [README.md](../../docs/api/README.md)
7. [hexshield-api-surface.manifest.json](../../schemas/hexshield-api-surface.manifest.json)
8. [CONTROL_PLANE_API_CONTRACTS.md](../../docs/api/CONTROL_PLANE_API_CONTRACTS.md)
9. [hexshield-control-plane.openapi.json](../../schemas/hexshield-control-plane.openapi.json)
10. [FRONTEND_API_HANDOFF.md](../../docs/api/FRONTEND_API_HANDOFF.md)
11. [INTERNAL_RUNTIME_CONTRACTS.md](../../docs/api/INTERNAL_RUNTIME_CONTRACTS.md)
12. [HUMAN_QA_EXECUTION_RUNBOOK.md](../../docs/ga/HUMAN_QA_EXECUTION_RUNBOOK.md)
13. [CLIENT_UI_QA_REFLECTION.md](../../docs/ga/CLIENT_UI_QA_REFLECTION.md)
14. [HEXSHIELD_DEV_VERIFICATION_TRACKER.md](../../trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md)
15. [HXV1-M0-001.json](../../evidence/features/HXV1-M0-001.json)
16. [API-001.json](../../evidence/features/API-001.json)
17. [DOCS-001.json](../../evidence/features/DOCS-001.json)

The public REST API and server-rendered `/dashboard` routes are the frontend boundary. The current dashboard uses server-posted forms for operator mutations and does not use browser-side runtime calls. Browser/frontend code must not call xDS, SDS, PostgreSQL, HexDNS fixture, Envoy admin, or worker-control endpoints directly.

## Runtime Boundary

HexShield owns application access policy, certificate orchestration, gateway desired state, backend identity policy, activation state, probe evidence, audit state, and operator workflows.

HexDNS owns authoritative DNS, zones, DNS RBAC, DNS audit, DNS-01 mutation, DNS validation, and DNS workflow state.

HexShield must only use the HexDNS Manager API for HexDNS integration. It must never call PowerDNS directly, write directly to HexDNS PostgreSQL, or write zone files.

## Current Contract Sources

| Surface | Current source |
| --- | --- |
| Public REST API | `schemas/hexshield-control-plane.openapi.json`; `docs/api/CONTROL_PLANE_API_CONTRACTS.md` |
| Frontend/operator handoff | `docs/api/FRONTEND_API_HANDOFF.md` |
| Internal xDS/SDS/probe/fixture/runtime contracts | `docs/api/INTERNAL_RUNTIME_CONTRACTS.md` |
| Full observable surface inventory | `schemas/hexshield-api-surface.manifest.json` |
| Current implementation status | `IMPLEMENTATION_STATUS.md`; `WORK_QUEUE.md` |
| Evidence and tracker authority | `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md`; `evidence/features/` |
| Historical requirements | `docs/requirements/README.md` and `docs/architecture/DOCUMENT_STATUS_INDEX.md` |

## Verification Commands

Use focused commands for the current API/docs handoff:

```bash
npm run api:contract:check
npm run api:qa:sequence
npm run api:negative
npm run api:frontend-handoff
npm run qa:human:readiness
npm run qa:key-custody
npm run tracker:validate
npm run cp7:evidence-readiness-smoke
npm run secret-scan
git diff --check
```

Use broader runtime/regression commands only when the related runtime surface is under QA:

```bash
npm test
npm run cp3:qa-public-interface-smoke
npm run cp4:auth-smoke
npm run cp4:runtime-policy-smoke
npm run cp5:renewal-scheduler-smoke
npm run cp6:release-regression-smoke
npm run cp7:automated-qa-smoke
```

Run the following live suites only against an authorized target using the [HexDNS QA runbook](../runbooks/LIVE_HEXDNS_QA.md). Previous local observations do not authorize another execution.

```bash
npm run qa:hexdns:contract
npm run qa:hexdns:dns01-live
npm run qa:hexdns:application-record-live
npm run qa:hexdns:authoritative-live
npm run qa:hexdns:cleanup-live
npm run qa:hexdns:full
```

## Security Invariants

- Do not print or retain raw secrets, tokens, private keys, session cookies, passwords, or DNS-01 TXT values in docs, logs, responses, or evidence.
- Do not claim `QA_FULL` without independent QA evidence.
- Do not claim live HexDNS evidence from fixture or manual DNS evidence.
- Do not call manual DNS automated deployment.
- Production approval requires site-specific HexDNS and key custody evidence, independent QA, UAT and release signoff.
