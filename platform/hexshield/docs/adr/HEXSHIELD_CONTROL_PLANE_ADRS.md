# HexShield Control Plane ADR Pack

Status: AS_BUILT_AND_ACTIVE
Owner: HexShield engineering
Last verified date: 2026-08-05
Verification method: Repository baseline inspection, source search, Docker/runtime evidence review, API contract reconciliation, and HXV1-M0 current-architecture validation.

## ADR-CP-001: Evolve V1 Instead Of Rewrite

Decision: Evolve the existing HexShield V1 repository. Do not create a V2 repository, disconnected rewrite, or throwaway prototype.

Status: Accepted.

Consequences: Preserve useful CLI behavior and compatibility where practical. New services are added around the existing validated security logic.

## ADR-CP-002: Primary Service Language And Boundaries

Decision: Continue TypeScript/JavaScript-compatible Node.js as the initial service language unless a later runtime requirement requires another language.

Status: Accepted for Phase 1. Any xDS/SDS alternative language requires a dedicated ADR before implementation.

## ADR-CP-003: PostgreSQL And Migrations

Decision: Use PostgreSQL as the product database with ordered migrations and no direct writes to HexDNS databases.

Status: Accepted and implemented for the Docker-first V1 control plane.

## ADR-CP-004: OpenAPI-First API

Decision: Define public API behavior in OpenAPI before generated clients and dashboard coupling.

Status: Accepted and implemented for public REST/API documentation and reconciliation.

## ADR-CP-005: Worker, Outbox, And Inbox

Decision: Use transactional outbox for durable side effects and worker inbox/deduplication for idempotent processing.

Status: Accepted and implemented for transactional outbox and worker inbox/deduplication.

## ADR-CP-006: Application Generations

Decision: Application changes are immutable generations. Failed generations are recovered by creating a later forward-recovery generation, never by decrementing generation numbers.

Status: Accepted and implemented for application registry/generation flows used by the current activation path.

## ADR-CP-007: Private-Key Custody

Decision: Do not store raw private keys in ordinary PostgreSQL fields. Store key references such as PKCS#11 URI, HSM identifier, TPM reference, protected secret-store reference, or encrypted filesystem reference.

Status: Accepted constraint. Final custody approval is BLOCKED_EXTERNAL.

## ADR-CP-008: step-ca And ACME Integration

Decision: Use maintained ACME tooling or official integrations. Do not implement ACME from scratch and do not call a mocked CA production-ready.

Status: Accepted and implemented for local Docker step-ca issuance through the HexDNS DNS-01 fixture. Live HexDNS plus step-ca evidence remains BLOCKED_EXTERNAL.

## ADR-CP-009: Envoy xDS/SDS Transport And Node Authentication

Decision: Target gateway runtime uses Envoy xDS/SDS with node-scoped configuration, authenticated nodes, ACK/NACK tracking, and last-known-good snapshots/secrets.

Status: Accepted and implemented for the Docker reference gateway xDS/SDS path.

## ADR-CP-010: Exact SNI And Authority

Decision: Runtime gateway must enforce exact SNI and exact HTTP Host/:authority. Missing, wrong, unknown, raw-IP, and malicious-suffix authorities are denied. No default application backend is allowed.

Status: Accepted and implemented for the Docker reference gateway.

## ADR-CP-011: Backend mTLS Identity

Decision: Backend access uses verified mTLS with backend SAN/SPIFFE validation. Direct backend access must be blocked by network design.

Status: Accepted and implemented for the Docker reference backend mTLS path; production SPIFFE/SPIRE issuance remains external.

## ADR-CP-012: Keycloak, BFF, And Sessions

Decision: Target user authentication uses Keycloak OIDC Authorization Code flow through a BFF with server-side sessions and secure HttpOnly cookies.

Status: Accepted and implemented for fixture BFF sessions, OIDC validation, and local Keycloak runtime smoke. Production Keycloak approval remains external.

## ADR-CP-013: OPA Policy Distribution

Decision: Gateways use local OPA with signed bundles, bundle digest verification, last-known-good bundles, staleness limits, and fail-closed decision behavior.

Status: Accepted and implemented for signed bundle validation, policy persistence, fail-closed API enforcement, and local OPA runtime smoke. Production OPA rollout remains external.

## ADR-CP-014: HexDNS Current And Future Contract

Decision: Current supported HexDNS automation includes DNS-01 contract/fixture paths and a HexShield-side dedicated application-record adapter candidate. Live application DNS execution is BLOCKED_EXTERNAL until an approved live endpoint, scoped credentials, trust material, safe domain, gateway target, and Agent publication evidence where required are available. Manual DNS with independent verification is the interim mode.

Status: Accepted and partially implemented. See `docs/integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md` and `docs/runbooks/LIVE_HEXDNS_QA.md`.

## ADR-CP-015: Activation Saga And Independent Probe

Decision: Applications become `ACTIVE` only after a versioned activation saga reaches external probe success. Desired state, API acceptance, certificate issuance, and Envoy ACK are not sufficient alone.

Status: Accepted and implemented for the current reference activation path with independent probe gating. Broader multi-application production lifecycle remains in progress.

## ADR-CP-016: Audit Integrity

Decision: Audit evidence must be redacted, correlate requests/jobs/probes, and never include raw secrets, DNS-01 TXT values, tokens, passwords, private keys, or sensitive key references.

Status: Accepted and implemented for CLI, API, dashboard, worker, policy, runtime, and evidence paths covered by current tests. Broader production audit QA remains external.

## ADR-CP-017: Dashboard Design System

Decision: Build an operator-focused dashboard mapped to persisted API fields, with accessible forms, status badges, empty/loading/error states, technical detail drawers, and no status by color alone.

Status: Accepted and implemented as the API-served dashboard shell and persisted-state operator workflow. A separate console service is outside current V1 unless a later ADR adds it.

## ADR-CP-018: Docker-First Topology

Decision: Docker Compose is the primary development, integration, QA, failure-test, and air-gap environment. Kubernetes/Helm is deferred from the critical path.

Status: Accepted and implemented as the primary development, runtime, QA, failure-test, and evidence topology.

## ADR-CP-019: Observability, Backup, HA, And Air-Gap

Decision: Later phases must provide metrics, dashboards, tracing, alerts, PostgreSQL backup/restore, anti-replay reconciliation, declared HA limits, signed air-gap bundles, SBOM, provenance, and anti-rollback metadata.

Status: Accepted and implemented for local metrics, Grafana, alert delivery, OpenTelemetry smokes, backup/restore, HA smoke, release integrity, and air-gap package checks. Production approvals remain external.

## ADR-CP-020: Tracker Authority

Decision: Markdown is the human-readable tracker authority. CSV and JSON are deterministic mirrors generated from Markdown. XLSX is HISTORICAL until deterministic synchronization and validation are implemented.

Status: Accepted and implemented for tracker MD/CSV/JSON validation.

## ADR-CP-021: License Decision

Decision: Project license is not invented in this run.

Status: BLOCKED_EXTERNAL.

## ADR-CP-022: CP3 xDS ADS Posture

Decision: CP3 keeps independent REST LDS/RDS/CDS/EDS delivery plus remote gRPC SDS for the Docker reference gateway. HexShield does not add Envoy ADS/gRPC aggregation to the CP3 reference path.

Status: Accepted for CP3.

Rationale: The CP3 reference path is already developer-verified for node-scoped LDS/RDS/CDS/EDS, remote mTLS SDS, ACK/NACK tracking, last-known-good retention, SDS rotation, protected admin exposure, and xDS/SDS outage continuity. Keeping discovery planes independent preserves simple failure isolation and matches the current Docker evidence. ADS/gRPC aggregation is deferred until a later multi-gateway, HA, or control-plane scaling slice defines concrete ordering, stream-authentication, replay, backpressure, and outage acceptance tests.

Consequences: CP3 can close the ADS decision without claiming production xDS control-plane maturity. Later phases may introduce ADS only through a new slice, updated ADR, runtime tests, and security review. Production non-root private-key custody, live HexDNS proof, and QA remain separate open gates.

## ADR-CP-023: Canonical HexShield V1 Architecture

Decision: HexShield V1 is the Docker-first application-access security control plane with a supported CLI administration and diagnostic interface. The earlier CLI-only architecture is historical. The CLI remains supported for setup, validation, audit, rendering, DNS/certificate diagnostics, package checks, and operator workflows, but it is not a separate product architecture. There is no public V2 rewrite distinction.

Status: Accepted.

Release consequence: final `1.0.0` must not be published until release gates pass. Until then, release-candidate versions such as `1.0.0-rc.N` may be prepared only after automated release-candidate gates pass and evidence remains clear about pending human/external approvals.

Evidence: `docs/architecture/HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md`, `README.md`, `docs/README.md`, `IMPLEMENTATION_STATUS.md`, and `evidence/execution/CURRENT_STATE.json`.
