# 06 - Technical Requirements Document (TRD)

Product: HexShield
Last updated: 2026-06-18
Status: Draft for architecture/engineering review

## 1. Technical product definition

HexShield is a policy-driven secure communication toolkit composed of:

```text
hexshield CLI
hexshield.yaml schema
policy/profile engine
CA integration layer
DNS adapter layer
renderer layer
SDK helper layer
audit layer
offline packaging layer
```

It does not implement cryptography. It configures and validates cryptographic use through standard libraries and proven tools.

## 2. Component requirements

| Component | Technical responsibility | MVP? |
|---|---|---:|
| CLI | init, validate, render, audit, issue/renew helpers | Yes |
| Schema | versioned config contract and policy validation | Yes |
| Policy engine | map profiles to TLS/mTLS/native settings and fail unsafe configs | Yes |
| CA adapter | integrate with step-ca/internal ACME | Yes |
| DNS adapter | validate records; later limited TXT DNS-01 writes | Yes |
| Renderers | generate Envoy/NGINX/HAProxy/stunnel/systemd/K8s configs | Yes |
| SDK Node | safe HTTPS/mTLS helpers | Yes |
| SDK other languages | Go/Python/Java/.NET helpers | Later |
| Audit engine | static config and runtime endpoint checks | Yes |
| Kubernetes package | Helm, cert-manager, trust-manager, custom DNS01 webhook | Beta |
| SPIFFE/SPIRE integration | workload identities and Envoy SDS | Beta/GA |
| PQ TLS lab | experimental profile and compatibility test | Later |

## 3. DNS adapter interface

```ts
interface SecureDnsProvider {
  listZones(): Promise<DnsZone[]>;
  getRecord(zone: string, name: string, type: DnsRecordType): Promise<DnsRecord[]>;
  upsertRecord(input: {
    zone: string;
    name: string;
    type: 'A' | 'AAAA' | 'CNAME' | 'TXT' | 'SRV' | 'CAA';
    values: string[];
    ttl: number;
  }): Promise<void>;
  deleteRecord(input: {
    zone: string;
    name: string;
    type: DnsRecordType;
    values?: string[];
  }): Promise<void>;
  resolve(input: {
    name: string;
    type: DnsRecordType;
    nameserver?: string;
  }): Promise<DnsRecord[]>;
  waitForPropagation(input: {
    name: string;
    type: DnsRecordType;
    expectedValue: string;
    timeoutSeconds: number;
  }): Promise<boolean>;
}
```

MVP adapter modes:

| Mode | Use when | Write capability |
|---|---|---|
| `readonly` | DNS cannot or should not be modified | none |
| `api` | existing DNS exposes admin API | restricted by service account |
| `rfc2136` | DNS supports dynamic updates | TSIG/scoped dynamic update |
| `zonefile` | zone files are source of truth | generated patch, human/apply workflow |
| `database` | records stored in DB | transaction-scoped writes |
| `gitops` | DNS changes flow through Git | pull request/commit workflow |
| `hybrid` | read through resolver, write through separate API | restricted write path |

## 4. Security profile mapping

| Profile | TLS policy | Identity policy | Deployment pattern |
|---|---|---|---|
| `tls-server` | TLS 1.3 default; TLS 1.2 exception | DNS SAN server cert | gateway or native app |
| `mtls-service` | TLS 1.3 + client cert required | service cert or SPIFFE ID | Envoy/native/service mesh |
| `mtls-device` | TLS 1.3 + device cert required | per-device cert/SPIFFE URI | gateway/API |
| `db-native-tls` | protocol-native TLS | server cert; optional client cert | PostgreSQL/Valkey/MinIO/NATS clients |
| `legacy-sidecar` | network mTLS | sidecar identity | local plaintext to sidecar only |
| `mesh-strict-mtls` | mesh-enforced strict mTLS | mesh workload identity | Istio/Linkerd/SPIRE |
| `pq-tls-experimental` | TLS 1.3 with hybrid PQ key exchange where library supports it | lab identity only | non-prod lab/pilot |

## 5. Example config

```yaml
hex_shield:
  schema_version: 1
  app_id: signage-api
  environment: prod
  profile: mtls-service
  dns_name: api.signage.prod.infra.local

  ca:
    provider: step-ca
    acme_directory_url: https://ca.security.prod.infra.local/acme/internal/directory
    trust_bundle_path: /etc/hexshield/trust/onprem-root.pem

  dns:
    provider: yourdns
    mode: readonly
    authoritative_nameservers:
      - 10.10.0.53
      - 10.10.0.54

  tls:
    min_version: TLS1.3
    allow_tls12_fallback: false
    verify_server_name: true

  mtls:
    enabled: true
    client_auth: required

  plaintext:
    network_allowed: false
    loopback_allowed: false
```

## 6. Audit rules

The audit engine shall fail production configs for:

- `http://` URLs except loopback in `legacy-sidecar` mode.
- `sslmode=disable`, `sslmode=allow`, or `sslmode=prefer` for PostgreSQL.
- `rejectUnauthorized=false`, `insecureSkipVerify=true`, `verify=false`, or equivalent.
- SSLv2, SSLv3, TLS 1.0, TLS 1.1.
- Missing server name verification.
- mTLS profile without client cert requirement.
- Valkey non-TLS port exposed in production.
- MinIO HTTP endpoint in production.
- Shared client certificate across multiple device IDs.
- Certificate SAN not matching configured DNS name.

## 7. Open-source dependency requirements

| Dependency | Use | License/maturity requirement |
|---|---|---|
| step-ca | private CA/internal ACME | open-source, pinned version, offline bundle |
| cert-manager | Kubernetes cert automation | CNCF project, pinned version |
| trust-manager | K8s trust bundles | pinned version, namespace policy |
| SPIFFE/SPIRE | workload identity | CNCF graduated preferred path for mixed workloads |
| Envoy | proxy/sidecar | pinned version, generated config tested |
| NGINX/HAProxy | ingress/TCP proxy | syntax validation in CI |
| stunnel | legacy TLS wrapping | loopback-only generated configs |
| OpenBao | secrets/key management optional | use if fully OSS secrets platform needed |
| testssl.sh/SSLyze/ZLint/OPA | audit | offline install and pinned versions |

## 8. Technical risk controls

| Risk | Technical control |
|---|---|
| CA private key compromise | offline root, online intermediate, HSM/secure storage option, short-lived certs |
| DNS credential compromise | TXT-only `_acme-challenge.*` credential, audit logs, rotation |
| insecure generated config | golden tests, syntax validation, runtime audit |
| proxy reload outage | atomic writes, reload test, staged rollout |
| app bypass | CI policy gate and runtime port scan |
| library incompatibility | support matrix and profile-level feature detection |
| PQ TLS breakage | experimental-only profile and lab compatibility tests |

## 9. Technical acceptance criteria

The TRD is accepted when MVP implementation can:

1. Initialize a service config.
2. Validate profile and DNS naming.
3. Issue a cert from internal CA using mocked or real DNS-01.
4. Render Envoy/NGINX/stunnel configs.
5. Start a demo service with HTTPS/mTLS.
6. Connect securely to PostgreSQL, Valkey, and MinIO using native TLS settings.
7. Fail insecure configs in CI.
8. Produce audit evidence.
9. Install from offline bundle.
