# 02 - Product Requirements Document (PRD)

Product: HexShield
Last updated: 2026-06-18
Status: Draft for product/engineering alignment

## 1. Product vision

HexShield makes secure communication the default and easiest path for every on-prem air-gapped software project. A developer should not need to understand every detail of PKI, TLS cipher policy, DNS-01, certificate rotation, proxy syntax, database TLS flags, or Kubernetes certificate controllers to build a secure service.

The product gives teams one configuration model:

```yaml
hex_shield:
  app_id: signage-api
  environment: prod
  profile: mtls-service
  dns_name: api.signage.prod.infra.local
```

The platform then renders the correct runtime behavior:

```text
HTTPS/TLS for clients
mTLS for service/device/admin flows
native TLS for databases/caches/object storage/messaging
sidecar mTLS for legacy apps
certificate issue/renew/revoke
audit and CI gates
```

## 2. Product principles

| Principle | Meaning |
|---|---|
| Secure by default | Default production profile must be safe without expert tuning. |
| Profiles over raw knobs | Developers choose intent; platform owns cryptographic detail. |
| DNS-agnostic | Existing on-prem DNS remains source of truth. |
| No custom crypto | Use standard TLS libraries and proven OSS. |
| Native when available | Use PostgreSQL/Valkey/MinIO/NATS native TLS instead of tunneling everything blindly. |
| Sidecar when necessary | Legacy plaintext is allowed only on loopback or local pod boundaries. |
| Auditable | Every certificate, DNS name, profile, and exception must be inspectable. |
| Crypto-agile | Future algorithms can be introduced through versioned policies. |

## 3. Personas

| Persona | Need | Product promise |
|---|---|---|
| Application developer | add HTTPS/mTLS quickly without PKI expertise | one config, one SDK helper, generated examples |
| Platform engineer | standardize secure transport across many projects | reusable templates, adapters, install bundles, policy gates |
| Security engineer | prevent weak TLS and unauthorized service identity | approved profiles, threat model, audit reports, policy-as-code |
| SRE | operate certificate rotation and production readiness | metrics, alerts, renewal buffer, runbooks, rollback |
| Signage device operator | identify and revoke individual devices | per-device certificate identity and renewal workflow |
| Database/storage owner | enforce encrypted client connections | native TLS config helpers and compatibility tests |

## 4. Jobs to be done

| ID | Job | Example |
|---|---|---|
| JTBD-001 | Secure a new backend API | `hexshield init signage-api --profile mtls-service` |
| JTBD-002 | Secure a browser-facing React/API route | generate gateway HTTPS config and cert |
| JTBD-003 | Enroll a signage device | issue device cert and trust bundle, bind identity to device ID |
| JTBD-004 | Secure DB/cache/object-store dependencies | enforce PostgreSQL verify-full, Valkey TLS-only, MinIO HTTPS |
| JTBD-005 | Wrap a legacy HTTP service | local-only HTTP to sidecar, network mTLS upstream |
| JTBD-006 | Prepare a Kubernetes service | Helm annotations, cert-manager issuer, trust-manager bundle |
| JTBD-007 | Prove production readiness | `hexshield audit` and GA checklist evidence |
| JTBD-008 | Introduce future crypto profile | test PQ TLS in lab profile without breaking production |

## 5. Core profiles

| Profile | Intended use | Network plaintext allowed? | mTLS? | Notes |
|---|---|---:|---:|---|
| `dev-local` | developer laptop/local tests | loopback only | optional | never used in prod |
| `tls-server` | browser/API server TLS | no | no | server cert and hostname verification |
| `mtls-service` | backend service-to-service | no | required | default for internal APIs |
| `mtls-device` | signage/player/kiosk device identity | no | required | per-device certificate, revocation workflow |
| `db-native-tls` | PostgreSQL/Valkey/MinIO/NATS native TLS | no | optional/required by adapter | uses protocol-native settings |
| `legacy-sidecar` | software without TLS support | local only | required over network | Envoy/HAProxy/NGINX/stunnel sidecar |
| `mesh-strict-mtls` | Kubernetes service mesh | no | required | Istio/Linkerd integration option |
| `pq-tls-experimental` | lab testing for post-quantum TLS | no | optional/required | not default for prod until approved |

## 6. MVP scope

The MVP must provide:

1. `hexshield.yaml` schema.
2. CLI init, validate, render, audit.
3. `tls-server`, `mtls-service`, `mtls-device`, `db-native-tls`, and `legacy-sidecar` profiles.
4. step-ca integration for internal certificate issue/renew.
5. Existing DNS read-only validator.
6. DNS adapter interface with TXT-only DNS-01 design.
7. Envoy, NGINX, HAProxy, and stunnel templates.
8. Node.js SDK helper for HTTPS/mTLS clients and servers.
9. PostgreSQL, Valkey, MinIO basic helper examples.
10. Policy gate that fails production `http://`, disabled verification, weak TLS versions, and plaintext exposure.

## 7. Product roadmap

```mermaid
gantt
  title HexShield Product Roadmap
  dateFormat  YYYY-MM-DD
  section Discovery
  Research + DNS discovery          :done, 2026-06-18, 14d
  Requirements + threat model       :active, 2026-06-25, 14d
  section MVP
  CLI + config schema               :2026-07-10, 21d
  step-ca + DNS read-only + TXT adapter :2026-07-20, 28d
  Envoy/NGINX/HAProxy/stunnel renderers :2026-08-01, 28d
  Node SDK + PostgreSQL/Valkey/MinIO helpers :2026-08-15, 21d
  section Beta
  Audit + CI policy gates           :2026-09-01, 28d
  Kubernetes cert-manager/trust-manager integration :2026-09-15, 35d
  SPIFFE/SPIRE + Envoy SDS          :2026-10-01, 42d
  section GA
  Production readiness, DR, docs    :2026-11-01, 35d
  GA pilot in signage system        :2026-12-01, 30d
```

## 8. Feature list

| Feature ID | Feature | Priority | User value |
|---|---|---|---|
| PRD-F-001 | HexShield config schema | P0 | one product contract for all projects |
| PRD-F-002 | Security profiles | P0 | safe choices instead of raw TLS knobs |
| PRD-F-003 | CLI init/validate/render/audit | P0 | fast developer adoption and CI gating |
| PRD-F-004 | step-ca ACME integration | P0 | internal certs without public CA |
| PRD-F-005 | existing DNS adapter | P0 | works with current on-prem DNS |
| PRD-F-006 | TXT-only DNS-01 automation | P0 | automated certificate issuance with limited DNS blast radius |
| PRD-F-007 | proxy template renderers | P0 | secure non-code runtime integration |
| PRD-F-008 | SDK helpers | P1 | easy app-level adoption |
| PRD-F-009 | native DB/cache/object-store adapters | P1 | secure non-HTTP dependencies |
| PRD-F-010 | Kubernetes integration | P1 | cert-manager/trust-manager/SPIRE support |
| PRD-F-011 | audit report | P0 | production evidence and security compliance |
| PRD-F-012 | crypto-agility framework | P2 | future TLS/PQ migration without redesign |

## 9. Example user journeys

### 9.1 New backend service

```bash
hexshield init signage-api --profile mtls-service --dns api.signage.prod.infra.local
hexshield validate
hexshield render envoy --out deploy/envoy.yaml
hexshield audit --profile prod
```

Expected result: service exposes HTTPS/mTLS only, obtains a certificate, validates SAN/DNS, and fails CI if any insecure setting is present.

### 9.2 Legacy application

```bash
hexshield init old-media --profile legacy-sidecar
hexshield render stunnel --local 127.0.0.1:8080 --upstream media-api.signage.prod.infra.local:443
```

Expected result: old app continues speaking HTTP to `127.0.0.1`; all network traffic leaves through mTLS sidecar.

### 9.3 Signage player enrollment

```bash
hexshield device enroll player-0001 --profile mtls-device --dns player-0001.devices.signage.prod.infra.local
```

Expected result: player gets unique private key, certificate, trust bundle, renewal schedule, and revocation identity.

## 10. What should not be built

- A homegrown TLS library.
- A generic `ssl: true` toggle.
- A profile that allows SSL or TLS 1.0/1.1.
- A broad DNS admin permission model for ACME automation.
- A forced service mesh dependency for all services.
- PQ TLS as default before interoperability and production readiness are proven.

## 11. Product success criteria

HexShield is successful when it becomes the default path for secure communication in new on-prem software. Success is not only that TLS works once; success means the platform can issue, rotate, audit, revoke, and upgrade secure communication policy across many projects with low developer friction.
