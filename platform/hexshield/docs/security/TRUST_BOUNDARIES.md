# HexShield Trust Boundaries

Status: SEC-M1 as-built review at `63cc2bd6de13a992ab2117f65a7d5d8d0a26f5e6`

## Assets

| Asset class | Examples | Required property |
| --- | --- | --- |
| Human and workload identity | administrators, operators, users, devices, workloads, browser sessions | Authenticated, least privilege, revocable, non-replayable. |
| Identity protocol material | OIDC codes/tokens, refresh tokens, state, nonce, PKCE verifier, CSRF token, session ID | Confidential, transaction-bound, time-bound, never logged. |
| PKI material | CA/provisioner/ACME account keys, certificate private keys, leaf/intermediate/root certificates, trust bundles | Keys isolated and confidential; public material authentic and rollback resistant. |
| Policy and control credentials | OPA bundle-signing keys, xDS/SDS server/client credentials, node identity and issued nonce/version/digest state | Least privilege, identity-scoped, confidential where secret, authenticated, replay and rollback resistant. |
| Data and recovery credentials | PostgreSQL credentials, backup-encryption keys, restore/audit-checkpoint signing keys | Separate custody and rotation, never logged, sufficient to authenticate and decrypt only their intended domain. |
| Release credentials | deployment/release signing keys and offline verification trust roots | Offline-capable protected custody, explicit key identity and trust policy, no development-key production claim. |
| Control-plane state | applications, generations, approvals, certificate inventory, policy state, outbox/inbox, xDS/SDS snapshots | Durable, authorized, idempotent, fenced, replay resistant. |
| DNS integration | HexDNS credential, safe zones, challenge FQDNs and TXT values, application records | Narrow scope, Manager API only, exact cleanup, TXT values redacted. |
| Release/recovery | SBOM, provenance, release signatures, air-gap bundles, backups, restore checkpoints | Complete, authenticated, tamper evident, anti-rollback. |
| Defender evidence | audit events, alerts, metrics, traces, evidence manifests, tracker | Useful, ordered, redacted, tamper evident, truthfully classified. |

## Data-flow and control boundaries

```mermaid
flowchart LR
  Browser[Browser/operator] -->|OIDC + HTTPS session| API[BFF / control API]
  API -->|Authorization Code + PKCE| IdP[Keycloak / approved IdP]
  API -->|verified PostgreSQL TLS| DB[(PostgreSQL)]
  API -->|durable outbox| Worker[Workers]
  Worker -->|ACME over verified TLS| CA[step-ca / approved CA]
  Worker -->|Manager API only| DNS[HexDNS Manager API]
  API -->|desired generation| XDS[xDS / SDS]
  XDS -->|node-scoped mTLS + ACK/NACK| Gateway[Envoy gateway]
  Gateway -->|complete policy input| OPA[OPA]
  Gateway -->|exact-identity mTLS| Backend[Application backend]
  Probe[Independent probe] -->|served-path evidence| Gateway
  Build[Build/release] -->|signed complete bundle| Import[Air-gap verifier/import]
  Backup[Backup + signed checkpoint] -->|forward recovery| DB
```

Arrows show intended authenticated flows, not present runtime proof. The table
below states the required control at every crossing and the failure modes tested
by SEC-M2 through SEC-M4.

| Boundary | Data flow | Authentication/authorization requirement | Principal failure modes |
| --- | --- | --- | --- |
| Browser -> BFF/API | OIDC login, session cookie, CSRF, API/dashboard requests | TLS, exact OIDC validation, secure cookie, CSRF, route/resource authorization | login CSRF, token leakage, session replay, BOLA/BFLA, XSS. |
| BFF -> Keycloak | Authorization Code/PKCE, token and JWKS calls | TLS, pinned issuer/endpoints, no redirects, bounded calls, client-secret custody | credential-forwarding redirect, algorithm/key confusion, stale JWKS, outage. |
| API -> PostgreSQL | application, identity, policy, audit, outbox state | Verified database TLS, separate runtime/migration roles, parameterized SQL | injection, over-privilege, plaintext credentials, audit mutation, exhaustion. |
| API -> worker/outbox | durable events and idempotency/fencing metadata | Transactional outbox, schema validation, bounded retry, exact handler | duplicate effects, poison event, stale lease, dead-letter loss. |
| Worker -> step-ca | ACME account/order/challenge/finalize and certificate material | mTLS/verified TLS, least-privilege provisioner, idempotency, custody | duplicate issuance, wrong SAN, partial persistence, key leakage. |
| Worker -> HexDNS Manager API | DNS-01 present/check/cleanup and application-record intent | mTLS/HTTPS, dns01-only scope, zone allow-list, idempotency | broad mutation, direct backend access, TXT disclosure, bad cleanup. |
| xDS/SDS -> Envoy | listeners/routes/clusters/endpoints and certificate/trust references | Node-scoped mTLS, exact resource authorization, nonce/version/digest ACK | spoofing, replay, cross-node secret access, rejected state becoming LKG. |
| Envoy -> OPA | authorization input and decision | mTLS/UDS or protected local boundary; complete input; default deny | bypass route, undefined allow, stale/replayed bundle, input omission. |
| Envoy -> backend | proxied application traffic and gateway identity | Backend mTLS, exact DNS/SPIFFE identity, identity-header sanitization | direct access, plaintext downgrade, wrong SAN, lateral movement. |
| Probe -> gateway/API/xDS/SDS | independent served-path evidence and activation result | Scoped request authentication, bounded targets, freshness/replay checks | forged activation, SSRF, replay, unbounded dependency waits. |
| Management -> gateway/control plane | operator API, xDS/SDS state, Envoy admin, OPA/Keycloak/CA admin | Separate management network and strong identity | public admin endpoint, config/secret dump, unauthorized mutation. |
| Docker host -> containers | images, mounts, networks, capabilities, secret files | Project scope, non-root, least privilege, read-only roots, resource limits | shared-key disclosure, cross-network access, host mount/socket exposure. |
| Build -> air-gap import | source, dependencies, images, SBOM, provenance, signed bundle | Hermetic/pinned build, complete artifact verification, safe extraction | dependency/image drift, added/tampered file, symlink/traversal, rollback. |
| Backup -> restored control plane | dump, checkpoint, key/policy/trust generations | Encrypted/authenticated backup, signed checkpoint, forward recovery | stale replay, revoked-key resurrection, incomplete recovery. |

The local reference Compose currently uses one bridge network and one PKI artifact
volume. Those are as-built facts, not proof that the production boundaries above
are satisfied.
