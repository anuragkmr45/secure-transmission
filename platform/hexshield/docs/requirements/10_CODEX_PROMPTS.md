# 10 - Codex Prompts for Repository Discovery Before Implementation

Product: HexShield
Last updated: 2026-06-18

These prompts are designed to be run in Codex inside existing repositories before implementation. They are intentionally read-only unless you explicitly ask Codex to create reports.

## 1. Product-wide repository discovery prompt

```text
You are auditing this repository to plan integration with HexShield, a reusable on-prem air-gapped secure communication product.

Goals:
- Identify all inbound and outbound communication paths.
- Identify HTTP/plaintext usage.
- Identify TLS/mTLS/native TLS support already present.
- Identify database, cache, object storage, messaging, websocket, gRPC, REST, TCP, and legacy protocols.
- Identify deployment mode: Kubernetes, Docker Compose, systemd, VM, bare metal, Helm, Ansible, Terraform, scripts.
- Identify config files, environment variables, certificates, trust stores, and insecure verification flags.

Rules:
- Work read-only.
- Do not print secrets, private keys, tokens, passwords, or API keys.
- Redact any secrets found.
- Do not change code.
- Produce a report named HEXSHIELD_DISCOVERY.md if file creation is allowed.

Report sections:
1. Executive summary.
2. Runtime/deployment model.
3. Inbound endpoints.
4. Outbound dependencies.
5. Protocol inventory.
6. TLS/mTLS/native TLS current state.
7. Plaintext/HTTP findings.
8. Certificate/trust bundle handling.
9. Database/cache/object storage/messaging details.
10. Kubernetes/VM/systemd/Docker details.
11. Recommended HexShield profile per endpoint.
12. Required code changes.
13. Required proxy/sidecar changes.
14. Required configuration changes.
15. Security risks and quick wins.
16. Machine-readable JSON summary.
```

## 2. DNS repository discovery prompt

Use the DNS-specific discovery prompt from the previous planning conversation. Minimum outputs needed for HexShield are:

- DNS system type and storage backend.
- Zone list and naming pattern.
- Whether TXT records and multiple TXT values are supported.
- Whether updates can happen through API, RFC2136, database, zonefile, GitOps, or another path.
- Whether automation can be restricted to `_acme-challenge.*` TXT.
- Whether audit logs exist for record changes.
- Whether cert-manager DNS01 webhook can call a safe API.

## 3. Node.js backend discovery prompt

```text
Audit this Node.js backend for HexShield integration.
Find all HTTP/HTTPS servers, outbound fetch/axios/http/https clients, websocket clients/servers, PostgreSQL clients, Redis/Valkey clients, MinIO/S3 clients, NATS/MQTT clients, gRPC clients, TLS options, certificate loading, environment variables, and insecure settings such as rejectUnauthorized=false.
Recommend exact HexShield profiles and SDK helper integration points.
```

## 4. Kubernetes manifests discovery prompt

```text
Audit Kubernetes manifests/Helm charts for HexShield integration.
Find Ingress, Gateway, Service, Deployment, StatefulSet, Secret, ConfigMap, cert-manager, SPIRE/Istio/Linkerd, volume mounts, probes, annotations, plaintext ports, TLS secrets, and network policies.
Recommend changes to use cert-manager, trust-manager, SPIRE/sidecar/mesh, and HexShield policy gates.
```

## 5. Legacy service discovery prompt

```text
Audit this service as a possible legacy-sidecar target.
Find listening addresses, ports, protocols, whether it supports TLS natively, whether it can bind to 127.0.0.1 only, whether it supports reload, and whether a sidecar can be placed on the same host/pod.
Recommend Envoy, HAProxy, NGINX stream, or stunnel wrapping strategy.
```
