# HexShield Requirements and Design Documentation Pack

Status: HISTORICAL_REQUIREMENTS_INPUT
Owner: HexShield engineering
Last updated: 2026-06-18
Current classification date: 2026-07-27

This pack is retained for requirements traceability. It is not the current as-built implementation source and must not be used as proof that a feature is implemented, runtime verified, QA signed off, or production ready.

For current QA and implementation status, read:

1. `docs/README.md`
2. `docs/architecture/HEXSHIELD_PRODUCT_CONTEXT.md`
3. `IMPLEMENTATION_STATUS.md`
4. `WORK_QUEUE.md`
5. `docs/api/README.md`
6. `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md`
7. `evidence/features/`

This pack treats **HexShield** as a reusable product for secure communication across an on-prem, air-gapped environment. It is designed to work with your **existing on-prem DNS** through an adapter instead of replacing DNS.

## Recommended reading order

1. `00_RESEARCH_SURVEY.md` - evidence, source survey, current solution landscape, product direction.
2. `01_BRD.md` - business requirements and success criteria.
3. `02_PRD.md` - product vision, personas, scope, roadmap, features.
4. `03_FRD.md` - functional requirements and acceptance criteria.
5. `04_NFR.md` - non-functional requirements.
6. `05_PRODUCTION_GA_REQUIREMENTS.md` - GA launch gates and production readiness.
7. `06_TRD.md` - technical requirements.
8. `07_ARCHITECTURE_DESIGN.md` - design document with C4-style views, flows, threat model, and deployment modes.
9. `08_REQUIREMENTS_TRACEABILITY_MATRIX.md` - mapping from business goals to product/functional/non-functional requirements and tests.
10. `09_ADR_KEY_DECISIONS.md` - key architecture decisions.
11. `10_CODEX_PROMPTS.md` - prompts to run in Codex against existing repos before implementation.
12. `references/REFERENCES.md` - bibliography.

## Core product position

HexShield is not a crypto library. It is a **policy-driven secure communication kit** that composes proven open-source infrastructure:

- Private CA and certificate automation: step-ca, ACME, cert-manager.
- Workload identity: SPIFFE/SPIRE.
- Proxies and sidecars: Envoy, NGINX, HAProxy, stunnel.
- Trust distribution: trust-manager and OS/runtime trust bundles.
- Secrets and key material management: OpenBao where needed.
- Native protocol TLS: PostgreSQL, Valkey, MinIO/S3, NATS/MQTT.
- Audit and CI gates: TLS scanners, config policy, certificate linting, supply-chain checks.

## High-level architecture

```mermaid
flowchart LR
  Dev[Developers / App Teams] --> CLI[hexshield CLI]
  SRE[Platform/SRE] --> CLI
  Sec[Security Team] --> Policy[Policy Profiles + Audit Rules]
  CLI --> Config[hexshield.yaml]
  CLI --> Render[Config Renderers]
  Render --> Envoy[Envoy]
  Render --> Nginx[NGINX]
  Render --> HAProxy[HAProxy]
  Render --> Stunnel[stunnel]
  Render --> K8s[Kubernetes Helm/cert-manager]
  Config --> Policy
  Policy --> Audit[Audit + CI Gate]
  CLI --> DNS[DNS Adapter: existing on-prem DNS]
  CLI --> CA[Private CA: step-ca / internal ACME]
  CA --> Certs[Certificates + Trust Bundles]
  Certs --> Runtime[Runtime TLS/mTLS]
  Runtime --> Apps[APIs, devices, DB, Valkey, MinIO, NATS/MQTT, legacy services]
```

## Non-negotiable product principles

- Never implement custom cryptography.
- Never allow SSLv2, SSLv3, TLS 1.0, or TLS 1.1 in production.
- Default to TLS 1.3; allow TLS 1.2 only by explicit exception.
- Use mTLS for service-to-service, device-to-server, admin, and high-trust internal flows.
- Permit plaintext only on loopback/local pod boundaries for legacy wrapping.
- Keep DNS existing and authoritative; integrate through a narrow DNS adapter.
- Make insecure configurations fail fast in CI and deployment.
- Treat future post-quantum TLS as a controlled experimental profile, not a marketing toggle.
