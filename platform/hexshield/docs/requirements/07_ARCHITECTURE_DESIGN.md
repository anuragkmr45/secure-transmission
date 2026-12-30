# 07 - Architecture and Design Document

Product: HexShield
Last updated: 2026-06-18
Status: Draft technical design

## 1. Design summary

HexShield is a secure-communication control plane for configuration, policy, certificate lifecycle, adapter integration, and audit. Runtime data traffic is handled by proven components: native application TLS libraries, Envoy/NGINX/HAProxy/stunnel proxies, PostgreSQL/Valkey/MinIO/NATS native TLS, Kubernetes cert-manager/trust-manager, and SPIFFE/SPIRE where appropriate.

The design intentionally avoids custom cryptography and avoids replacing the existing DNS.

## 2. C4 context view

![HexShield context](diagrams/hexshield_context.png)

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

## 3. Runtime communication view

![Runtime paths](diagrams/runtime_paths.png)

```mermaid
flowchart TB
  Browser[Browser / React Client] -->|HTTPS TLS 1.3| Gateway[Gateway: Envoy/NGINX/HAProxy]
  Device[Signage Player] -->|HTTPS + mTLS| Gateway
  Admin[Admin Workstation] -->|HTTPS + optional mTLS| AdminGW[Admin Gateway]
  Gateway -->|mTLS| API[Backend API]
  API -->|PostgreSQL native TLS verify-full| PG[(PostgreSQL)]
  API -->|Valkey native TLS| VK[(Valkey)]
  API -->|S3 HTTPS/TLS| MinIO[(MinIO/Object Storage)]
  API -->|NATS/MQTT mTLS| Msg[(Realtime Messaging)]
  Legacy[Legacy HTTP App] -->|127.0.0.1 only| Sidecar[Local Sidecar]
  Sidecar -->|mTLS over network| API
```

## 4. Certificate lifecycle view

![Certificate lifecycle](diagrams/certificate_lifecycle.png)

```mermaid
sequenceDiagram
  participant App as App/Service Installer
  participant SCK as HexShield CLI/Agent
  participant DNS as Existing DNS via Adapter
  participant CA as step-ca Private ACME
  participant Proxy as Proxy/SDK/Native Client
  App->>SCK: hexshield enroll --profile mtls-service
  SCK->>DNS: create _acme-challenge TXT (DNS-01 only)
  SCK->>CA: request certificate via ACME
  CA->>DNS: validate DNS-01 TXT
  CA-->>SCK: issue certificate chain
  SCK->>Proxy: install cert/key/trust bundle atomically
  SCK->>DNS: cleanup _acme-challenge TXT
  SCK->>SCK: schedule renewal + audit expiry
```

## 5. Containers/components

| Component | Type | Responsibility |
|---|---|---|
| `hexshield` CLI | binary | init, validate, render, audit, cert helper commands |
| Policy engine | library/module | converts profile to concrete allowed/denied settings |
| Config schema | JSON Schema/OpenAPI-style artifact | validates `hexshield.yaml` |
| CA adapter | plugin | step-ca/internal ACME integration |
| DNS adapter | plugin | existing DNS read/write/propagation checks |
| Renderer engine | module | converts config/profile to proxy/K8s/systemd outputs |
| Runtime agent | optional daemon | renew certs, reload services, emit metrics |
| SDK helpers | language packages | safe app TLS/mTLS setup; no custom crypto |
| Audit engine | CLI/module | static and runtime TLS/cert/plaintext checks |
| Kubernetes chart | Helm/package | cert-manager/trust-manager/SPIRE integration |

## 6. Trust boundaries

| Boundary | Risk | Control |
|---|---|---|
| Developer repo to CI | insecure config committed | schema validation, policy gate, code review |
| HexShield to DNS | broad DNS write permission | TXT-only scoped identity and audit logs |
| HexShield to CA | unauthorized certificate issuance | CA provisioner policy and identity checks |
| Proxy sidecar to local legacy app | local plaintext exposed accidentally | bind only 127.0.0.1 or Unix socket; port scan audit |
| Device to gateway | stolen device cert | per-device cert, revocation/denylist, short lifetimes |
| Service to DB/cache/storage | weak client verification | native TLS helper forces verification |
| K8s pod to certificate material | key leakage | cert-manager CSI/SPIRE SDS where possible, least privilege |

## 7. Threat model summary

| Threat | STRIDE class | Example | Mitigation |
|---|---|---|---|
| Spoofed backend service | Spoofing | service presents wrong cert | SAN/SPIFFE verification, private CA trust bundle |
| Stolen DNS automation token | Tampering/Elevation | attacker writes DNS records | TXT-only `_acme-challenge.*`, short-lived token, audit, rotation |
| Plaintext credential sniffing | Information disclosure | HTTP or DB plaintext | policy blocks network plaintext, native TLS enforcement |
| Cert expiry outage | Denial of service | service cert expires | early renewal, alerts, dashboards, runbooks |
| Compromised signage device | Spoofing/Elevation | stolen player cert reused | per-device cert, revoke identity, device authorization mapping |
| Generated config bug | Tampering/DoS | wrong proxy config disables mTLS | golden tests, syntax validation, canary, rollback |
| PQ TLS interoperability failure | DoS | unsupported hybrid group breaks clients | experimental profile only, compatibility tests |
| Developer disables verification | Elevation/Info disclosure | `rejectUnauthorized=false` | SDK helper and policy gate reject prod configs |

## 8. Deployment modes

### 8.1 VM/bare metal

```text
hexshield CLI
hexshield-agent.service
proxy service: Envoy/NGINX/HAProxy/stunnel
cert storage: /etc/hexshield/certs/<service>/
trust bundle: /etc/hexshield/trust/onprem-root.pem
metrics: file/HTTP endpoint/Prometheus exporter
```

### 8.2 Kubernetes

```text
cert-manager Issuer/ClusterIssuer
trust-manager Bundle
optional cert-manager CSI driver
optional SPIRE server/agent
optional Envoy sidecar or service mesh
hexshield Helm chart
policy checks in admission/CI
```

### 8.3 Signage device

```text
device bootstrap package
unique private key generated on device if possible
device cert signed by Device Intermediate CA
renewal agent
mTLS gateway access
revocation/denylist support
```

### 8.4 Legacy application

```text
legacy app binds 127.0.0.1:PORT
sidecar binds network interface with TLS/mTLS
sidecar forwards local plaintext only
runtime audit ensures plaintext is not exposed externally
```

## 9. Data model

| Entity | Important fields |
|---|---|
| Service | app_id, owner, environment, profile, DNS name, deployment target |
| Certificate | serial, SANs, issuer, profile, owner, expiry, renewal status, fingerprint |
| Identity | DNS name, SPIFFE ID, device ID, service account, authorization policy |
| DNS record | zone, name, type, values, TTL, owner, source, last validated |
| Audit finding | severity, rule ID, target, evidence, remediation, exception ID |
| Exception | owner, expiry, justification, approved by, compensating controls |
| Release artifact | version, SBOM, signature, checksum, dependencies, build provenance |

## 10. Key design choices

- Use profiles, not raw TLS knobs.
- Use private ACME and DNS-01 for air-gapped internal certificate automation where appropriate.
- Keep DNS adapter narrow and least-privilege.
- Use native TLS for databases/caches/object storage/messaging when supported.
- Use proxy/sidecar for legacy and protocol wrapping.
- Add SPIFFE/SPIRE for mixed workload identity and Envoy SDS when the organization is ready.
- Treat PQ TLS as crypto-agility work, not MVP production requirement.

## 11. Failure mode design

| Failure | Expected behavior |
|---|---|
| CA unavailable | existing certs continue; renewal alerts fire; no new cert issuance |
| DNS write fails | cert issuance fails clearly; stale challenge cleanup retried; no broad record changes |
| DNS propagation slow | bounded wait/retry; clear error; no infinite loop |
| Proxy render invalid | validation fails before deploy |
| Cert renewal succeeds but reload fails | old cert remains until safe reload; alert generated |
| Device cert compromised | revoke/denylist device; other devices unaffected |
| Policy update too strict | audit-only rollout option; staged enforce mode |
| PQ experimental profile incompatible | fail lab tests; production unaffected |

## 12. Design review checklist

- [ ] Does every external network path use TLS or mTLS?
- [ ] Are DNS names and certificate SANs aligned?
- [ ] Can mTLS client identity be authorized, not just authenticated?
- [ ] Can a single compromised device be revoked?
- [ ] Can certificate expiry be observed and prevented?
- [ ] Are generated proxy configs tested?
- [ ] Does the design work without internet?
- [ ] Is the existing DNS system preserved?
- [ ] Are root/intermediate CA responsibilities clear?
- [ ] Is there an upgrade/rollback path?
