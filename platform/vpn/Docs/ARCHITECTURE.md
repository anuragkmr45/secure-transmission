# Secure Transmission Architecture

Consolidated on 21 September 2026 from the repository documentation and a static code review. This is the standalone architecture reference. No application, build, test, container, installer, or deployment was run for this review.

## Current architecture and authority

Secure Transmission controls access to internal applications in an air-gapped campus. Its owned components are a registry/policy/broker API, administration portal, Windows client, Linux gateway agent, and signed-policy firewall reconciler. It also contains deployment tooling, isolated demonstrations, integration contracts, and a limited support service. Implemented source is substantial; the complete system is **not production accepted**.

The governing tunnel decision is strongSwan IKEv2/IPsec with Linux XFRM, UDP 500/4500 and VICI lifecycle integration. OpenVPN experiments are historical, and approved open-source components are permitted subject to supply-chain and site acceptance. The machine-readable decision is `governance/no-open-source-production-disposition.json`.

This opening architecture takes precedence over older planning examples retained in the reference chapters. In particular:

- Ordinary clients cannot directly reach an application VIP or backend. An authenticated application-scoped path is required.
- Two API processes on one Compose host provide process redundancy, not host/database/site HA.
- Four gateway VMs do not constitute four physical failure domains. Capacity must be assessed after loss of an actual host.
- A device inventory record, source IP, MAC, hostname, TPM-backed key, or signed test report alone does not prove remote TPM attestation or live encrypted packet forwarding.
- Classical IKEv2 is the current transport lane. SignedEnvelopeV2 combines Ed25519 and ML-DSA-65 signatures when commissioned; that does not make an IKE tunnel post-quantum.
- HexDNS/HexShield application projections are consumed by a pinned polling worker. Generic inbound source writes and key-lifecycle intake remain disabled. Future trust/entropy interfaces described in planning chapters are requirements, not shipped public APIs.

## System diagram

```mermaid
flowchart LR
  U[Named user and managed Windows device] --> W[LocalSystem client service: WFP, TPM, OIDC and DNS]
  W -->|HTTPS identity and mTLS broker| B[Registry, policy and tunnel broker API]
  B --> DB[(PostgreSQL and audit chain)]
  W -->|mTLS one-use admission| G[Gateway agent and strongSwan]
  W -->|IKEv2/IPsec UDP 500/4500| X[Linux XFRM]
  G -->|VICI, redemption and leases| B
  B -->|Signed exact-tuple snapshot| G
  G --> F[nftables reconciler]
  F -->|Signed kernel-apply ACK| G
  X --> F
  F --> P[Protected application VIP and HexShield proxy]
  P --> E[Server-edge and backend host firewall]
  E --> A[Registered backend application]
  I[Local IdP and MFA] -. identity .-> B
  D[HexDNS and protected DNS relay] -. DNS .-> W
  H[HexShield and HexDNS signed snapshots] -. pinned polling .-> B
  T[CA, CRL/OCSP, HSM and trusted time] -. public trust and status .-> G
  M[Management jump host] -->|Restricted HTTPS and MFA| B
  B -. correlated events .-> S[SIEM and immutable evidence store]
```

The diagram is logical. The nftables forward hook protects the dedicated gateway interfaces; it does not replace host INPUT/OUTPUT policy, upstream segmentation, or backend firewall controls. If a site changes NAT, routing, interfaces, or VIP visibility, it must revalidate the compiled tuple model.

## Components and implementation map

| Component | Responsibility and code | Boundary |
| --- | --- | --- |
| API | `server/src/app.ts`, `routes/`, `domain/`, `store/postgres.ts` | Governs authorization and state; does not encrypt user packets |
| PostgreSQL | `server/migrations/001_*.sql` through `032_*.sql` | Transactional identity, grants, epochs, assertions, sessions, integrations and audit state |
| Portal | `web/js/app.js`, `resources.js`, `views.js`, `demo-onboarding.js` | Browser interaction; the API remains authoritative |
| Gateway | `gateway-agent/src/gateway-agent.mjs`, `strongswan-vici-adapter.mjs`, `admission-cache.mjs` | Correlates mTLS admission, IKE identity, broker redemption and firewall ACK |
| Firewall | `firewall-reconciler/src/` | Verifies full snapshots, persists generation state, commits exact nftables rules and ACKs |
| Windows core | `client/windows/src/SecureTransmission.Client.Core/` | OIDC, enrollment, IPC, tunnel coordination and WFP policy contracts |
| Windows service/platform | `Client.Service/`, `Client.Platform.Windows/`, `SecureTransmission.IpsecClient/` | Privileged CNG/TPM, certificates, WFP, DNS and native IKEv2 composition |
| Desktop client | `client/windows-java/` | Unprivileged JavaFX UI over authenticated Windows named pipes; .NET service remains required |
| Integration worker | `server/src/integration-worker.ts`, `integration-worker-config.ts`, `domain/integration-*.ts` | Pinned HTTPS polling, signature validation, durable reconciliation and delivery |
| Shared crypto | `shared/signed-envelope-v2.mjs`, `shared/ml-dsa65-command-provider.mjs` | Canonical envelopes and a commissioned provider command contract |
| Support | `support-assistant/src/` | Signed local knowledge and optional inference adapter; no administrative tools |
| Deployment | `compose*.yaml`, `Dockerfile`, `deploy/`, `scripts/operations/` | Packaging and commissioning mechanisms, with explicit demo/production gates |

## User, device and application access

1. A named user authenticates through the approved local IdP and MFA flow. The Windows service owns OIDC state, PKCE, nonce, issuer/audience/JWKS validation and the broker-session bridge.
2. The service presents the enrolled device certificate to the dedicated broker path. The API derives device identity from the verified certificate, not a client-provided device UUID.
3. Authorization requires an active identity, active approved device, valid matching certificate, complete published application manifest, matching source zone, current accepted posture, matching explicit grant, time conditions and required MFA.
4. The broker issues a short-lived, one-use assertion for exactly one application. Before IKE, the client presents it to the selected gateway's TLS 1.3 mTLS admission listener.
5. Admission binds the certificate fingerprint, device, canonical generation-specific IKE identity, tunnel instance and nonce. VICI evidence must match that admission before broker redemption.
6. The broker records an authoritative tunnel session and generates a signed policy containing the exact tunnel-source/application-VIP/protocol/port tuples. Protected DNS tuples are separately scoped.
7. The firewall validates and atomically applies the full snapshot, durably saves state, and publishes a signed ACK binding gateway, generation, policy epoch, payload digest and expiry.
8. Readiness requires matching policy and firewall generations, a fresh lease, accepted transport evidence and available gateway capacity. Only then may the client expose the protected application path.
9. Logout, revocation, posture expiry, disabled identity/device, application withdrawal, stale evidence or loss of readiness withdraws access and terminates/contains affected sessions.

The canonical IKE identity is `st-<32-lowercase-device-uuid-hex>-<26-lowercase-base32-serial>`. It is the certificate CN and first DNS SAN; a hostname is not an admission correlation key. The Windows client requires matching one-use admission evidence after VICI consumes admission because native RAS certificate selection alone is insufficient proof.

## Authorization and change control

`server/src/domain/policy.ts` implements deny-overrides evaluation. Matching denies win; allows require explicit device/device-group selection, source zones and posture. User selection modes are `ANY_AUTHENTICATED_ON_DEVICE`, `SELECTED_IDENTITIES`, `SELECTED_GROUPS`, and `SELECTED_IDENTITIES_OR_GROUPS`; empty selectors are not an implicit allow-all rule.

Publication and live access changes use named sessions, RBAC, fresh MFA, external approval evidence, version checks and atomic approval consumption. Security epochs invalidate stale sessions and decisions when credentials, roles, MFA or lifecycle state change. Service tokens carry narrow permissions, expiry and gateway/certificate binding where required.

Administrator access combines network source restrictions with identity controls. Management hosts/VLANs must be commissioned explicitly. OIDC administrator-device binding is rechecked on requests when configured. A valid administrator password does not justify opening the portal to ordinary client VLANs.

Posture freshness uses the broker's committed receipt time and certificate binding, not the endpoint's clock. The default maximum age is 15 minutes; the configured range is 360–3,600 seconds. Missing, expired, changed-certificate or rejected reports deny access. Windows telemetry and automatic findings improve inventory; they do not establish resistance to a hostile local administrator or kernel.

## Trust, cryptography and secret custody

| Material | Owner and treatment |
| --- | --- |
| Device private key | Generated locally in machine-scoped TPM/CNG protected storage; CSR/public certificate crosses enrollment boundary |
| Production CA and signing keys | Commissioned CA/RA/HSM or approved protected key store, separate key purposes and custody |
| API secrets | Protected file/secret mounts; preserve field-encryption and session-secret continuity through recovery |
| Policy signing and firewall ACK keys | Distinct signing roles and key IDs, overlapping current/next trust and explicit retirement |
| Tunnel traffic keys | Native protocol implementation only; never registry, DNS, webhook, audit or support payload |
| QRNG | Future recipient-bound one-use entropy input under an approved provider; metadata is not entropy delivery or PQ negotiation |
| Release and backup signatures | Separate trust ceremonies, immutable hashes, signer policy and generation rollback protection |

The code supports canonical signed-envelope validation and an external ML-DSA-65 provider command. Commissioning still has to supply and validate the real provider, key ceremony, compatibility, rotation and recovery. Strict hybrid IKE requires independently evidenced RFC 9370/ML-KEM negotiation and downgrade rejection; a TLS experiment or capability badge does not satisfy that requirement.

The production enrollment gap is explicit: `UnavailableTpmAttestationProvider` returns no attestation evidence and is wired into the Windows service. A reviewed NCrypt/AIK implementation and matching RA verifier are required for attestation-required enrollment. Demo unattested issuance must remain isolated.

## Networks, naming and external services

Separate client, quarantine, management/OOB, trust, tunnel-pool, gateway transit, protected VIP, backend, logging and HA networks. Allocate non-overlapping pod/service and tunnel ranges. Record MTU, routes, source preservation, NAT and IPv6 policy before installation. Runtime IPv6 tuple enforcement is disabled by default pending site proof.

Use managed internal DNS names and HTTPS. `.local` names in retained lab procedures are lab compatibility examples; they are not a new production naming decision. HexDNS is the DNS authority when commissioned. The protected DNS relay must be reachable through exact authorized tuples; resolver outage must not introduce public DNS or encrypted-DNS escape routes.

HexShield owns proxy runtime state; HexDNS owns its published DNS projection. Secure Transmission owns access authorization. A shared canonical application UUID, FQDN, VIP, listener and site/environment/tenant scope must agree across products. Readiness checks include fresh signed projection, healthy certificate/backend, route/SDS ACK, activation evidence and no retirement conflict. A control-plane `published` row alone is insufficient.

HexShield schema-v2 snapshots have closed application/tombstone shapes and signed source/scope/generation metadata. HexDNS uses its separately commissioned source schema. The worker rejects wrong signer, replay/rollback, invalid digest, unknown fields and expired state. Equal-generation refresh is permitted only under its immutable-payload rules; expiry changes invalidate gateway policy caches. Generic producer POST/PUT routes cannot bypass the polling authority.

## Failure, HA and recovery semantics

- An invalid incoming snapshot does not replace a valid, unexpired accepted snapshot. Expiry, missing/corrupt state or interrupted application leads to deny-all.
- A generation is reserved durably before kernel change. Corrupt or unknown high-water state is not reset to zero.
- Exact return rules avoid a broad established-connection exception. Removed tuples are blocked immediately and matching conntrack state is deleted/retried.
- The service ordering is firewall baseline → strongSwan → gateway agent, with stop/failure coupling. A running process is not evidence of forwarding readiness.
- Gateway drain stops new admissions; disable/revocation withdraws sessions. Gateway failure normally requires reauthentication/reconnection; established IKE sessions are not promised seamless migration.
- Kubernetes scheduling, PDBs and redundant pods do not supply external database, IdP, DNS, PKI, logging, storage or physical HA.
- A two-host Proxmox lab needs independent quorum/fencing arrangements. A QDevice does not create a third compute/storage failure domain or make a two-host etcd placement tolerate every host failure.
- The project targets 200 concurrent users with a 300-session acceptance load and N+1 headroom. These are requirements, not measured performance from this review.

## Reading the detailed reference

The chapters below preserve the detailed design, procurement requirements, contract formats and component boundaries from the former documentation pack. Earlier conceptual chapters are planning background. The current architecture above governs conflicts; dated validation records are historical evidence only. Source paths in code blocks are relative to the repository root unless a chapter explicitly states another working directory. Operational preconditions remain mandatory even when a command is included as an example.

## Reference chapter navigation

- [Executive System Brief](#ref-architecture-01-executive-system-brief)
- [End-To-End Architecture](#ref-architecture-02-end-to-end-architecture)
- [Physical Infrastructure Design](#ref-architecture-03-physical-infrastructure-design)
- [Network Architecture: LAN, VLAN, VRF, And Routing](#ref-architecture-04-network-architecture-lan-vlan-vrf)
- [Security Zones And Firewall Policy](#ref-architecture-05-security-zones-firewall-policy)
- [DNS, Naming, And Application Registry](#ref-architecture-06-dns-naming-application-registry)
- [PKI, CA, QRNG, And Key Management](#ref-architecture-07-pki-ca-qrng-key-management)
- [VPN Gateway And Quantum-Safe Cryptographic Design](#ref-architecture-08-vpn-gateway-quantum-safe-crypto)
- [Identity, Device Enrollment, And Access Control](#ref-architecture-09-identity-device-access-control)
- [Application Onboarding And HTTPS Migration](#ref-architecture-10-application-onboarding-https-migration)
- [Platform Development Specification](#ref-architecture-11-platform-development-specification)
- [Glossary](#ref-architecture-18-glossary)
- [Security Control Mapping](#ref-architecture-22-control-mapping)
- [Secure Transmission Architecture Brief — strongSwan/IPsec Direction](#ref-architecture-40-strongswan-ipsec-architecture-brief)
- [Secure Transmission in Plain Language](#ref-architecture-41-layman-pqc-architecture-and-onboarding)
- [Air-Gapped Campus Secure Transmission Implementation Plan](#ref-architecture-air-gapped-campus-secure-transmission-implementation-plan)
- [Device posture telemetry and automatic findings](#ref-architecture-device-posture-telemetry)
- [HexDNS Integration Implementation](#ref-architecture-hexdns-integration-implementation)
- [Secure Transmission Master Architecture Companion](#ref-architecture-secure-transmission-master-architecture)
- [VPN Gateway, Firewall, And Windows Client Product Charter](#ref-demo-28-vpn-firewall-client-product-charter)
- [Open-Source Governance And Tunnel Replacement](#ref-operations-39-no-open-source-production-replatform)
- [Secure Transmission strongSwan/IPsec gateway agent](#ref-gateway-agent-readme)
- [Secure Transmission nftables firewall reconciler](#ref-firewall-reconciler-readme)
- [Signed gateway-policy snapshot format](#ref-firewall-reconciler-docs-snapshot-format)
- [Firewall kernel-apply acknowledgement v1](#ref-firewall-reconciler-docs-apply-acknowledgement-format)
- [Secure Transmission Integration Contract Test Kit](#ref-server-contracts-integrations-readme)
- [secureTransmission Support Assistant](#ref-support-assistant-readme)

<!-- reference-chapter:ref-architecture-01-executive-system-brief -->
<a id="ref-architecture-01-executive-system-brief"></a>

## Executive System Brief

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-01-executive-system-brief-problem"></a>
### Problem

The campus is air-gapped and has no internet. Multiple internal applications, including ERP and industrial applications, are accessed over HTTP using IP addresses or informal hostnames. This creates several problems:

- Users can bypass central control by connecting directly to server IPs.
- HTTP exposes sessions, credentials, and application data to anyone who can observe the LAN.
- Access is often based on network location rather than verified user and device identity.
- DNS, certificates, revocation, logging, and application publishing are not centrally governed.
- It is difficult to prove who accessed what, from which device, and under which policy.

<a id="ref-architecture-01-executive-system-brief-proposed-solution"></a>
### Proposed Solution

Deploy a Secure Transmission Cluster between client networks and the server farm. The cluster becomes the only approved path to internal applications.

Core capabilities:

- Local DNS and local application domain registry.
- Internal private certificate authority.
- HTTPS application publishing.
- VPN gateway with user and device verification.
- Authorization engine that maps users and devices to approved applications.
- Firewall enforcement so direct IP access is blocked.
- Central logging and audit.
- Optional post-quantum-ready tunnel design using ML-KEM in controlled client-to-gateway flows.

<a id="ref-architecture-01-executive-system-brief-business-outcome"></a>
### Business Outcome

The campus receives its own private application access ecosystem:

- ERP and industrial applications become reachable by names like `erp.campus.internal`.
- Users no longer need to know server IPs.
- Existing HTTP backends can be wrapped with HTTPS without immediate application rewrites.
- Access can be granted or revoked per user, per device, and per application.
- All logs remain on premises.
- The design remains compatible with no-internet operations.

<a id="ref-architecture-01-executive-system-brief-security-outcome"></a>
### Security Outcome

The system changes the security model from "inside LAN means trusted" to "every application session must be explicitly authorized."

The system enforces:

- No implicit trust based on LAN/VLAN location.
- Device certificate required.
- User authentication required.
- Application-level authorization required.
- Default-deny network paths.
- Central observability.
- Strong local key and certificate management.

<a id="ref-architecture-01-executive-system-brief-what-changes-for-users"></a>
### What Changes For Users

Current:

```text
http://10.20.40.21:8080
```

Target:

```text
https://erp.campus.internal
```

The user sees a normal HTTPS application URL. Behind the scenes, the client device, user identity, tunnel, DNS name, certificate, firewall path, and application policy are all verified.

<a id="ref-architecture-01-executive-system-brief-what-changes-for-administrators"></a>
### What Changes For Administrators

Applications are onboarded through a registry:

1. Register application name and owner.
2. Assign FQDN.
3. Issue certificate.
4. Publish load balancer service.
5. Create firewall object.
6. Assign user and device access policy.
7. Test and approve.
8. Monitor logs.

<a id="ref-architecture-01-executive-system-brief-what-changes-for-network-teams"></a>
### What Changes For Network Teams

The network moves from broad reachability to controlled reachability:

- Client VLANs cannot reach server VLANs directly.
- Server application ports accept traffic only from the Secure Transmission Cluster.
- Switches enforce device admission.
- Core switch and firewall enforce segmentation.
- Management networks are separated.

<a id="ref-architecture-01-executive-system-brief-what-changes-for-application-teams"></a>
### What Changes For Application Teams

Application teams do not need to rewrite everything immediately. Migration can be staged:

- Phase 1: HTTPS at cluster, HTTP to backend.
- Phase 2: HTTPS from cluster to backend.
- Phase 3: mTLS from cluster to backend for high-value applications.
- Phase 4: Remove all direct IP access.

<a id="ref-architecture-01-executive-system-brief-minimum-first-release"></a>
### Minimum First Release

The smallest credible production release contains:

- Two-node Secure Transmission Cluster.
- Internal DNS.
- Internal CA.
- Local identity integration.
- Device enrollment.
- VPN gateway.
- HTTPS reverse proxy.
- Firewall default-deny between clients and servers.
- Application registry.
- Central logging.
- One pilot ERP application migrated to FQDN/HTTPS.
- Direct IP access blocked for that pilot.



<!-- reference-chapter:ref-architecture-02-end-to-end-architecture -->
<a id="ref-architecture-02-end-to-end-architecture"></a>

## End-To-End Architecture

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-02-end-to-end-architecture-architecture-goal"></a>
### Architecture Goal

The architecture creates a private access fabric inside an air-gapped campus. The fabric is not an internet VPN and not a simple reverse proxy. It is a controlled path where DNS, identity, certificates, device trust, application authorization, firewall policy, and logs all agree before access is allowed.

<a id="ref-architecture-02-end-to-end-architecture-high-level-components"></a>
### High-Level Components

```mermaid
flowchart LR
  C[Client Devices] --> AS[Access / Client Switches]
  AS --> CS[Core / Distribution Routing]
  CS --> VPN[VPN / ZTNA Gateway]
  VPN --> LB[Application VIP / Reverse Proxy]
  LB --> SFW[Server-Facing Firewall]
  SFW --> SF[Server Farm]

  subgraph TRUST[Control Plane And Trust Services]
    DNS[Authoritative / Recursive DNS]
    REG[Registry / Policy Control Plane]
    LOG[Logging / SIEM]
    CA[Local CA / OCSP / CRL]
    IDP[Local Identity / RADIUS]
  end

  C -. DNS / certificate validation .-> DNS
  VPN -. identity and policy .-> IDP
  VPN -. decision .-> REG
  VPN -. events .-> LOG
  LB -. events .-> LOG
  SFW -. events .-> LOG
```

The diagram is logical. The core, gateway, proxy, and firewall can be cabled differently at a particular campus, but no routed client-to-server path may bypass the gateway, application VIP, and server-facing firewall. Ordinary client addresses cannot reach application VIPs directly.

<a id="ref-architecture-02-end-to-end-architecture-main-trust-boundaries"></a>
### Main Trust Boundaries

| Boundary | What It Separates | Enforcement |
| --- | --- | --- |
| Client edge | Known devices from unknown devices | 802.1X, MAB, quarantine VLAN |
| Client to cluster | Normal LAN from secure app access | ACLs, VPN client, DNS, TLS |
| Cluster control plane | Admin/config services from data plane | RBAC, management VLAN, audit |
| Cluster to server farm | Proxies/firewalls from backend applications | Firewall rules, host firewall, mTLS target |
| Management plane | Admin workstations from all devices | Jump host, MFA, separate VLAN |
| PKI boundary | Certificate signing keys from operational services | Offline root, HSM, ceremonies |

<a id="ref-architecture-02-end-to-end-architecture-access-flow"></a>
### Access Flow

```mermaid
sequenceDiagram
  participant User
  participant Agent as Device / Client Agent
  participant DNS
  participant VPN as VPN Gateway
  participant IDP as Identity Provider
  participant Policy as Policy Engine
  participant LB as Load Balancer
  participant FW as Firewall
  participant App as Backend App
  participant Logs as Logging

  Agent->>VPN: Establish tunnel and present device certificate
  VPN->>VPN: Validate certificate and revocation state
  VPN->>IDP: Authenticate user
  IDP-->>VPN: User identity and groups
  VPN-->>Agent: Authenticated app-scoped tunnel ready
  User->>Agent: Open https://erp.campus.internal
  Agent->>DNS: Resolve erp.campus.internal
  DNS-->>Agent: Return application VIP
  Agent->>Agent: Route the FQDN/VIP into the tunnel
  VPN->>Policy: Request app decision
  Policy-->>VPN: Allow or deny
  VPN->>LB: Forward approved app session
  LB->>FW: Backend connection request
  FW->>App: Permit required backend port only
  App-->>User: Application response through proxy and tunnel
  VPN->>Logs: Session, decision, and auth logs
  FW->>Logs: Allow/deny logs
```

The exact client interception mechanism and gateway protocol are selected during site design. The invariant is that the gateway binds the requested FQDN to the authenticated user, enrolled device, source zone, posture, and current policy before it forwards traffic.

<a id="ref-architecture-02-end-to-end-architecture-control-plane"></a>
### Control Plane

The control plane configures and governs the system.

Control plane services:

- Application registry.
- Device registry.
- User/group policy mapping.
- Certificate issuance and revocation.
- DNS zone management.
- Load balancer virtual service management.
- Firewall object and rule management.
- Admin portal.
- Audit trail.

Control plane access must be restricted to the management VLAN and privileged admin roles.

<a id="ref-architecture-02-end-to-end-architecture-data-plane"></a>
### Data Plane

The data plane carries user application traffic.

Data plane path:

```text
Client -> app-scoped VPN/ZTNA tunnel -> application VIP/reverse proxy -> server-facing firewall -> registered backend
```

No ordinary client address should directly access an application VIP or backend application IP in production.

<a id="ref-architecture-02-end-to-end-architecture-management-plane"></a>
### Management Plane

The management plane is used to administer switches, firewalls, gateways, DNS, CA, registry, logging, and servers.

Rules:

- Use dedicated management VLAN or OOB network.
- Require named admin accounts.
- Require MFA or smart card.
- Use jump hosts.
- Disable direct management from user VLANs.
- Log every admin action.

<a id="ref-architecture-02-end-to-end-architecture-critical-design-choice"></a>
### Critical Design Choice

The server farm default gateway should be controlled by the security layer wherever possible. The strongest model is:

```text
Server VLAN default gateway = Secure Transmission firewall/server-facing interface
```

If the customer cannot change this immediately, use an interim model:

- Core switch ACLs block client-to-server direct traffic.
- Server host firewalls allow only cluster source IPs.
- Application teams stop publishing raw IP links.
- Final migration moves server gateway behind the security layer.

<a id="ref-architecture-02-end-to-end-architecture-system-states"></a>
### System States

| State | Description |
| --- | --- |
| Discovery | Observe current flows, no blocking yet |
| Pilot allow | One app published via cluster, direct access still present |
| Pilot enforce | One app direct access blocked |
| Batch migration | Apps moved group by group |
| Full enforce | Client-to-server direct routing blocked by default |
| Optimized | Backend mTLS, posture checks, automation, strong HA |


<!-- reference-chapter:ref-architecture-03-physical-infrastructure-design -->
<a id="ref-architecture-03-physical-infrastructure-design"></a>

## Physical Infrastructure Design

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-03-physical-infrastructure-design-scope"></a>
### Scope

This document describes how to physically place and cable the Secure Transmission system inside an air-gapped campus.

It covers:

- Rack placement.
- Appliance/server roles.
- Cabling.
- Power.
- HA links.
- Management ports.
- Console access.
- Environmental controls.

<a id="ref-architecture-03-physical-infrastructure-design-physical-zones"></a>
### Physical Zones

Separate physical and logical zones should be reflected in rack layout where possible:

| Physical Area | Equipment |
| --- | --- |
| Network rack | Core/distribution switches, aggregation switches, firewall appliances |
| Security services rack | VPN gateways, load balancers, DNS/CA/registry/logging servers |
| Server farm rack | ERP, industrial application servers, virtualization hosts |
| Management/OOB area | Console server, KVM, management switch, jump host |
| Offline secure storage | Root CA media, recovery keys, sealed backups |

<a id="ref-architecture-03-physical-infrastructure-design-recommended-minimum-hardware"></a>
### Recommended Minimum Hardware

For production, avoid single-node deployment.

Minimum:

- 2 firewall nodes in HA.
- 2 VPN gateway nodes.
- 2 load balancer/reverse proxy nodes.
- 2 DNS resolver/authoritative nodes.
- 2 registry/policy nodes or one HA database pair plus app nodes.
- 2 logging collector nodes, or one collector plus one archive node.
- 1 offline root CA system, powered only during ceremonies.
- 1 or 2 online issuing CA nodes with HSM.
- 1 management jump host.
- 1 management switch.
- 1 console server.
- UPS for each rack path.

<a id="ref-architecture-03-physical-infrastructure-design-rack-layout"></a>
### Rack Layout

Example single-site layout:

```text
Rack A - Network Edge and Security
  U01-U02  Patch panel
  U03-U04  Management switch
  U05-U06  Core switch A
  U07-U08  Core switch B
  U09-U10  Firewall A
  U11-U12  Firewall B
  U13-U14  Load balancer A
  U15-U16  Load balancer B
  U17-U18  VPN gateway A
  U19-U20  VPN gateway B

Rack B - Trust and Logging Services
  U01-U02  Patch panel
  U03-U04  Trust services switch A/B
  U05-U06  DNS A/B
  U07-U08  Registry/policy A/B
  U09-U10  Issuing CA A/B
  U11-U12  Identity service A/B
  U13-U16  Logging/SIEM/storage
  U17-U18  Backup target
  U19      Console server
  U20      Jump host
```

<a id="ref-architecture-03-physical-infrastructure-design-cabling-model"></a>
### Cabling Model

Use physically distinct links for:

- Client/data uplinks.
- Server farm uplinks.
- Cluster internal transit.
- Management network.
- HA/heartbeat.
- Backup/log replication if high volume.

Minimum interfaces per cluster node:

| Interface | Purpose |
| --- | --- |
| `mgmt0` | Management/OOB |
| `data0` | Client-facing or load-balancer-facing traffic |
| `data1` | Server-facing traffic |
| `ha0` | Heartbeat and failover |
| `sync0` | State/config replication, if separate |

<a id="ref-architecture-03-physical-infrastructure-design-link-redundancy"></a>
### Link Redundancy

For every critical appliance:

- Use dual power supplies connected to separate UPS feeds.
- Use dual network uplinks to separate switches.
- Use LACP where the platform supports it.
- Avoid putting both redundant links through the same patch path.
- Label both cable ends.

<a id="ref-architecture-03-physical-infrastructure-design-port-labeling-standard"></a>
### Port Labeling Standard

Use a consistent label:

```text
SITE-RACK-U-DEVICE-PORT -> DEST-RACK-U-DEVICE-PORT / VLAN / PURPOSE
```

Example:

```text
CAMPUS-RACKA-U09-FW-A-data0 -> CAMPUS-RACKA-U05-CORE-A-Gi1/0/12 / VLAN61 / cluster-transit
```

<a id="ref-architecture-03-physical-infrastructure-design-power"></a>
### Power

Requirements:

- Dual UPS feeds for HA pairs.
- Separate PDUs for A and B feeds.
- Runtime sized for graceful shutdown or generator transfer.
- Environmental monitoring in each rack.
- No root CA or HSM connected to unmanaged power.

<a id="ref-architecture-03-physical-infrastructure-design-physical-security"></a>
### Physical Security

Controls:

- Locked racks.
- Badge-controlled room.
- Camera coverage.
- Visitor log.
- Tamper seals for HSM and offline CA storage.
- Dual custody for root CA media.
- No unmanaged USB storage in security racks.

<a id="ref-architecture-03-physical-infrastructure-design-offline-root-ca-storage"></a>
### Offline Root CA Storage

The offline root CA must not be left connected.

Store:

- Root CA private key material inside HSM or encrypted offline media.
- Root CA ceremony documents.
- Root certificate.
- Recovery shares.
- Printed key ceremony logs.
- Sealed backup media.

Use dual control for access.



<!-- reference-chapter:ref-architecture-04-network-architecture-lan-vlan-vrf -->
<a id="ref-architecture-04-network-architecture-lan-vlan-vrf"></a>

## Network Architecture: LAN, VLAN, VRF, And Routing

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-goal"></a>
### Goal

The network must support the business without allowing unmanaged lateral movement. Clients may reach the Secure Transmission Cluster and trust services, but not backend application servers directly.

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-zone-and-vlan-model"></a>
### Zone And VLAN Model

| Zone | VLAN | Example CIDR | Default Gateway Location |
| --- | ---: | --- | --- |
| Office clients | 10 | `10.10.10.0/24` | Core/distribution with ACL |
| Industrial operator clients | 20 | `10.10.20.0/24` | Core/distribution with ACL |
| Maintenance clients | 30 | `10.10.30.0/24` | Core/distribution with ACL |
| ERP server farm | 40 | `10.20.40.0/24` | Firewall preferred |
| Industrial app server farm | 41 | `10.20.41.0/24` | Firewall preferred |
| Trust services | 50 | `10.30.50.0/24` | Firewall or secured core SVI |
| VPN tunnel pool | 60 | `10.40.60.0/24` | VPN gateway |
| Cluster transit | 61 | `10.40.61.0/24` | Firewall/load balancer transit |
| Logging/SIEM | 70 | `10.50.70.0/24` | Firewall |
| Management/OOB | 80 | `10.60.80.0/24` | Management firewall |
| HA/heartbeat | 90 | `10.70.90.0/24` | Non-routed or restricted |
| Quarantine | 100 | `10.99.100.0/24` | Core/distribution with restricted ACL |

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-vrf-model"></a>
### VRF Model

Recommended VRFs:

| VRF | Contains | Routing Policy |
| --- | --- | --- |
| `VRF-CLIENTS` | User and operator VLANs | Can reach cluster and trust endpoints only |
| `VRF-SERVERS` | ERP and industrial backend VLANs | No direct client routes |
| `VRF-TRUST` | DNS, CA, identity, registry | Restricted service exposure |
| `VRF-MGMT` | Admin, OOB, appliance management | Admin-only |
| `VRF-LOGGING` | SIEM and archive | Receives logs, limited admin access |

Inter-VRF routing must pass through firewall policy.

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-client-network-rules"></a>
### Client Network Rules

Client VLANs should be allowed to reach:

- DNS resolvers: UDP/TCP 53.
- NTP: UDP 123.
- VPN gateway listener: required tunnel/authentication ports.
- Application VIPs only through the authenticated VPN/ZTNA tunnel address space; ordinary client addresses have no direct route or allow rule to them.
- CA endpoints: EST/SCEP/ACME if used, OCSP, CRL.
- Identity provider.
- Enrollment portal.

Client VLANs should be denied from:

- ERP server IPs.
- Industrial server IPs.
- Database subnets.
- Management subnets.
- Hypervisor management.
- HSM management.

The admin portal source allow-list must resolve to the management VLAN or
approved admin jump hosts only. Disable direct management from user VLANs and
ordinary VPN client zones; retain negative tests for those paths.
- Backup networks.

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-access-switch-design"></a>
### Access Switch Design

Access switches enforce first contact.

Recommended controls:

- 802.1X for managed devices.
- Dynamic VLAN assignment.
- MAC Authentication Bypass for legacy endpoints only.
- Quarantine VLAN for unknown endpoints.
- DHCP snooping.
- Dynamic ARP Inspection.
- IP Source Guard.
- BPDU Guard on access ports.
- Port security for fixed industrial stations.
- Disable unused ports.

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-core-switch-design"></a>
### Core Switch Design

The core switch provides aggregation and routing, but should not become a flat trust plane.

Core duties:

- Maintain VLAN/VRF separation.
- Route only approved coarse flows.
- Send inter-zone flows to firewall.
- Support redundant uplinks.
- Export NetFlow/sFlow if available.
- Send syslog and config-change logs.

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-server-farm-network-design"></a>
### Server Farm Network Design

For strongest enforcement, server VLAN gateways live on the firewall. If the existing topology uses the core as the gateway, use a transition plan.

Target:

```text
Client VLAN -> Cluster VIP -> Firewall -> Backend VLAN -> Application Server
```

Forbidden:

```text
Client VLAN -> Core route -> Backend VLAN -> Application Server
```

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-routing-options"></a>
### Routing Options

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-option-a-firewall-as-server-gateway"></a>
#### Option A: Firewall As Server Gateway

Best for security.

Pros:

- Direct enforcement.
- Clear logs.
- Simple default-deny.

Cons:

- Requires server gateway migration.
- Needs careful cutover.

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-option-b-core-gateway-with-acls"></a>
#### Option B: Core Gateway With ACLs

Useful for transition.

Pros:

- Less disruptive.
- Faster pilot.

Cons:

- More places to misconfigure.
- Less clean audit trail.

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-option-c-policy-based-routing"></a>
#### Option C: Policy-Based Routing

Use only where necessary.

Pros:

- Can force selected flows through the cluster.

Cons:

- Harder to troubleshoot.
- Risky at scale if documentation is weak.

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-dhcp"></a>
### DHCP

DHCP can be provided per VLAN by existing infrastructure or trust services.

Requirements:

- Assign internal DNS resolvers.
- Assign correct DNS search suffix.
- No public DNS servers.
- Shorter leases for quarantine VLAN.
- DHCP logs forwarded to SIEM.

<a id="ref-architecture-04-network-architecture-lan-vlan-vrf-ntp"></a>
### NTP

Use local time sources only.

Recommended:

- GPS or approved local stratum source.
- Two internal NTP servers.
- All network, security, server, and application devices sync to internal NTP.

Time is required for certificates, logs, revocation, and investigations.


<!-- reference-chapter:ref-architecture-05-security-zones-firewall-policy -->
<a id="ref-architecture-05-security-zones-firewall-policy"></a>

## Security Zones And Firewall Policy

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-05-security-zones-firewall-policy-goal"></a>
### Goal

The firewall policy must make the Secure Transmission Cluster the only approved application path. The model is default deny, explicit allow.

<a id="ref-architecture-05-security-zones-firewall-policy-security-zones"></a>
### Security Zones

| Zone | Trust Level | Description |
| --- | --- | --- |
| Client | Low | User devices, operator stations, maintenance laptops |
| Quarantine | Very low | Unknown or noncompliant devices |
| Gateway Frontend | Medium | Client-reachable VPN/ZTNA listener only |
| Application Frontend | High | Load balancer/application VIPs reachable from authenticated gateway data-plane addresses only |
| Cluster Backend | High | Gateway-to-firewall-to-server transit |
| Trust Services | High | DNS, CA, identity, registry |
| Server Farm | High | ERP and industrial applications |
| Logging | High | SIEM, collectors, archive |
| Management | Very high | Admin interfaces and jump hosts |
| HA | Internal only | Heartbeat and replication |

<a id="ref-architecture-05-security-zones-firewall-policy-default-policy"></a>
### Default Policy

All inter-zone traffic is denied unless explicitly allowed.

<a id="ref-architecture-05-security-zones-firewall-policy-baseline-client-allows"></a>
### Baseline Client Allows

| Source | Destination | Ports | Purpose |
| --- | --- | --- | --- |
| Client VLANs | DNS resolvers | UDP/TCP 53 | Name resolution |
| Client VLANs | NTP servers | UDP 123 | Time sync |
| Client VLANs | VPN gateway VIP | VPN protocol ports | Secure tunnel |
| Client VLANs | CA/OCSP/CRL | TCP 80/443 or chosen ports | Certificate validation |
| Client VLANs | Identity provider | TCP 443/Kerberos/LDAP as required | Login |
| Quarantine VLAN | Enrollment portal | TCP 443 | Device remediation |

The user's browser may address an application FQDN, but the client agent must capture and carry that traffic through the authenticated tunnel. The resulting gateway data-plane source, not the ordinary client VLAN address, may reach the application VIP.

<a id="ref-architecture-05-security-zones-firewall-policy-baseline-client-denies"></a>
### Baseline Client Denies

| Source | Destination | Rule |
| --- | --- | --- |
| Client VLANs | Server farm VLANs | Deny all |
| Client VLANs | Application VIPs | Deny direct; permit only tunnel/gateway data-plane sources |
| Client VLANs | Management VLAN | Deny all |
| Client VLANs | Database VLANs | Deny all |
| Client VLANs | HSM/CA management | Deny all |
| Quarantine VLAN | Production networks | Deny all except remediation |

<a id="ref-architecture-05-security-zones-firewall-policy-backend-allows"></a>
### Backend Allows

Each application receives a narrow backend rule.

Example:

| Source | Destination | Service | Notes |
| --- | --- | --- | --- |
| Cluster backend IPs | ERP app servers | TCP 8080 | Initial HTTP backend |
| Cluster backend IPs | ERP app servers | TCP 8443 | Target HTTPS backend |
| Cluster backend IPs | MES servers | TCP 443 | Application HTTPS |

Avoid broad rules such as:

```text
Cluster -> Server farm -> any
```

<a id="ref-architecture-05-security-zones-firewall-policy-management-allows"></a>
### Management Allows

Only admin jump hosts can manage infrastructure.

| Source | Destination | Ports |
| --- | --- | --- |
| Jump host | Switches | SSH/HTTPS/SNMP as approved |
| Jump host | Firewalls | HTTPS/SSH |
| Jump host | VPN/LB nodes | SSH/HTTPS |
| Jump host | DNS/CA/Registry | SSH/HTTPS/RDP if required |
| Backup server | Managed nodes | Backup ports |

<a id="ref-architecture-05-security-zones-firewall-policy-logging-allows"></a>
### Logging Allows

| Source | Destination | Ports |
| --- | --- | --- |
| All infrastructure | Syslog collector | UDP/TCP 514 or TLS syslog |
| Windows servers | Log collector | WinRM/Event Forwarding |
| Linux servers | Log collector | Syslog/agent port |
| Firewalls | SIEM | Syslog/API |

<a id="ref-architecture-05-security-zones-firewall-policy-direct-ip-bypass-prevention"></a>
### Direct IP Bypass Prevention

To prevent bypass:

1. Block client VLANs to server VLANs at core/firewall.
2. Configure server host firewalls to allow app ports only from cluster backend IPs.
3. Ensure DNS names point only to cluster VIPs.
4. Remove old bookmarks and documentation using server IPs.
5. Monitor firewall denies for direct IP attempts.

<a id="ref-architecture-05-security-zones-firewall-policy-emergency-access"></a>
### Emergency Access

Emergency access must be separate from normal access.

Rules:

- Use named break-glass accounts.
- Require dual approval.
- Restrict to jump host.
- Time-bound access.
- Full session logging.
- Post-incident review required.

<a id="ref-architecture-05-security-zones-firewall-policy-firewall-object-naming"></a>
### Firewall Object Naming

Use consistent names:

```text
NET-CLIENT-OFFICE-10.10.10.0_24
NET-SRV-ERP-10.20.40.0_24
HOST-ERP01-10.20.40.21
SVC-ERP-HTTP-8080
APP-ERP-CAMPUS-INTERNAL
GRP-STC-BACKEND-NODES
```


<!-- reference-chapter:ref-architecture-06-dns-naming-application-registry -->
<a id="ref-architecture-06-dns-naming-application-registry"></a>

## DNS, Naming, And Application Registry

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-06-dns-naming-application-registry-goal"></a>
### Goal

Replace IP-based access with governed local names and automate the relationship between DNS, certificates, load balancer services, firewall rules, and access policy.

<a id="ref-architecture-06-dns-naming-application-registry-namespace-choice"></a>
### Namespace Choice

Preferred options:

1. Subdomain of a domain the organization owns, such as `campus.company.example`.
2. Private-use `.internal`, such as `campus.internal`.

Avoid `.local` for ordinary DNS because `.local` is used by multicast DNS behavior and can conflict with clients and devices.

<a id="ref-architecture-06-dns-naming-application-registry-dns-architecture"></a>
### DNS Architecture

Deploy:

- Two authoritative DNS servers.
- Two recursive/caching resolvers.
- Reverse DNS zones for campus address ranges.
- DNS query logging.
- No internet forwarders.
- No public root recursion.

Example:

```text
campus.internal
  erp.campus.internal
  mes.campus.internal
  historian.campus.internal
  vpn.campus.internal
  ca.campus.internal
  ocsp.campus.internal
  registry.campus.internal
  logs.campus.internal
```

<a id="ref-architecture-06-dns-naming-application-registry-dns-record-types"></a>
### DNS Record Types

| Record | Use |
| --- | --- |
| A/AAAA | VIPs and infrastructure endpoints |
| CNAME | Application aliases to load balancer VIPs |
| PTR | Reverse lookup for audit and operations |
| SRV | Identity/Kerberos/LDAP where required |
| CAA | Restrict which internal CA can issue |
| TXT | Verification or metadata if needed |

<a id="ref-architecture-06-dns-naming-application-registry-application-registry-purpose"></a>
### Application Registry Purpose

The registry is the source of truth for application publishing.

It answers:

- What applications exist?
- What name should users use?
- Which backend servers support the app?
- Which certificate protects it?
- Which users and devices can access it?
- Which firewall rule allows it?
- Who approved the change?
- What is the rollback?

<a id="ref-architecture-06-dns-naming-application-registry-application-record-schema"></a>
### Application Record Schema

Minimum fields:

```yaml
application_id: app-erp
display_name: ERP
fqdn: erp.campus.internal
business_owner: Finance Department
technical_owner: ERP Team
criticality: high
data_classification: restricted
backend_pool:
  - ip: 10.20.40.21
    port: 8080
    protocol: http
tls_mode: edge_tls
logging_profile: full
approval_state: approved
```

Access selectors are not application metadata. Create a separate firewall
policy bound to the application ID so the policy evaluator and gateway consume
them:

```yaml
application_id: app-erp
effect: allow
principal_mode: SELECTED_GROUPS
allowed_user_groups:
  - Finance
  - ERP-Admins
allowed_device_groups:
  - Managed-Laptops
  - Finance-Workstations
allowed_source_zones:
  - vpn_clients
required_posture: compliant
require_mfa: true
enabled: true
```

Putting `allowed_user_groups` or `allowed_device_groups` under an application's
free-form `metadata` does not create or enforce a firewall policy.

<a id="ref-architecture-06-dns-naming-application-registry-registry-automation-outputs"></a>
### Registry Automation Outputs

For each approved application, generate:

- DNS record.
- Certificate request.
- Load balancer virtual service.
- Backend pool.
- Firewall rule request.
- Access policy.
- Logging profile.
- Monitoring health check.

<a id="ref-architecture-06-dns-naming-application-registry-application-lifecycle"></a>
### Application Lifecycle

States:

| State | Meaning |
| --- | --- |
| Draft | Submitted but not reviewed |
| Security review | Awaiting access and risk review |
| Network review | Backend paths and firewall reviewed |
| Approved | Ready to deploy |
| Published | Live through Secure Transmission Cluster |
| Suspended | Temporarily disabled |
| Retired | Removed from DNS/LB/policy |

<a id="ref-architecture-06-dns-naming-application-registry-dns-security"></a>
### DNS Security

Controls:

- Only registry automation or DNS admins can change application records.
- Log every zone change.
- Require approval for new app FQDNs.
- Use split-horizon only if a real need exists.
- Protect DNS servers from unauthorized zone transfers.
- Use DNSSEC for critical zones if the team can operationally maintain signing keys.


<!-- reference-chapter:ref-architecture-07-pki-ca-qrng-key-management -->
<a id="ref-architecture-07-pki-ca-qrng-key-management"></a>

## PKI, CA, QRNG, And Key Management

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-07-pki-ca-qrng-key-management-goal"></a>
### Goal

Create a fully local certificate ecosystem for an air-gapped campus. The PKI must support HTTPS, device identity, VPN authentication, mTLS, code signing, revocation, and audit.

<a id="ref-architecture-07-pki-ca-qrng-key-management-ca-hierarchy"></a>
### CA Hierarchy

Recommended hierarchy:

```text
Offline Root CA
  -> Server TLS Issuing CA
  -> Device Identity Issuing CA
  -> User/Smartcard Issuing CA
  -> VPN Gateway Issuing CA
  -> Service mTLS Issuing CA
  -> Code Signing CA
  -> Timestamp / Logging Integrity CA
```

<a id="ref-architecture-07-pki-ca-qrng-key-management-root-ca-rules"></a>
### Root CA Rules

The root CA is offline.

Rules:

- Powered on only for ceremonies.
- No network connection.
- Stored in physically secure location.
- Dual control required.
- All ceremonies documented.
- Root key stored in HSM or encrypted offline media.
- Root signs only issuing CA certificates and root CRLs.

<a id="ref-architecture-07-pki-ca-qrng-key-management-issuing-ca-rules"></a>
### Issuing CA Rules

Issuing CAs can be online, but hardened.

Requirements:

- HSM-backed keys where possible.
- Management access only from management VLAN.
- No internet access.
- Admin MFA.
- Full audit logging.
- Regular CRL publishing.
- OCSP responder for local validation.

<a id="ref-architecture-07-pki-ca-qrng-key-management-certificate-profiles"></a>
### Certificate Profiles

| Profile | Subject | Validity | Notes |
| --- | --- | ---: | --- |
| Server TLS | Application FQDN | 90 to 398 days | Shorter is better if automation exists |
| Device identity | Device ID | 180 to 365 days | Private key in TPM or secure storage |
| User/smartcard | User identity | 180 to 365 days | Optional strong auth |
| VPN gateway | Gateway FQDN | 180 to 365 days | High-value service cert |
| Service mTLS | Service name | 90 to 180 days | Backend service auth |
| Code signing | Build/release identity | 1 to 3 years | Strong approval required |

<a id="ref-architecture-07-pki-ca-qrng-key-management-revocation"></a>
### Revocation

Local revocation endpoints:

```text
ocsp.campus.internal
crl.campus.internal
```

Revocation events:

- Lost device.
- Employee exit.
- Compromised key.
- Decommissioned server.
- Privileged role removal.
- Suspected malware.

Access policy should deny revoked entities immediately, even before CRL/OCSP cache expiry.

<a id="ref-architecture-07-pki-ca-qrng-key-management-qrng-role"></a>
### QRNG Role

QRNG is used as an entropy source. It should not replace sound key management.

Recommended flow:

```text
QRNG device
  -> Entropy collector
  -> Health tests and min-entropy monitoring
  -> Conditioning function
  -> Mix with platform entropy
  -> DRBG
  -> Key generation and cryptographic operations
```

<a id="ref-architecture-07-pki-ca-qrng-key-management-qrng-health-policy"></a>
### QRNG Health Policy

If QRNG health fails:

- Stop accepting QRNG output.
- Alert security operations.
- Continue with approved platform entropy if policy allows.
- Mark event in audit logs.
- Do not generate CA keys during unresolved entropy incidents.

<a id="ref-architecture-07-pki-ca-qrng-key-management-key-ceremonies"></a>
### Key Ceremonies

Ceremonies required for:

- Root CA creation.
- Issuing CA creation.
- Root key backup.
- Issuing CA renewal.
- Root CRL publication.
- CA compromise response.
- CA retirement.

Ceremony record must include:

- Date and location.
- Participants.
- Roles.
- Hardware serial numbers.
- Key identifiers.
- Commands or software used.
- Hashes of generated certificates.
- Approval signatures.

<a id="ref-architecture-07-pki-ca-qrng-key-management-key-backup"></a>
### Key Backup

Back up only what must be recoverable.

| Key Type | Backup? | Notes |
| --- | --- | --- |
| Root CA private key | Yes | Offline, encrypted, split knowledge |
| Issuing CA private key | Yes | HSM backup or secure encrypted backup |
| Device private key | No | Re-enroll device if lost |
| User private key | Usually no | Reissue user credential |
| Server private key | Optional | Prefer automated reissue |
| Code signing key | Yes | Strong dual control |

<a id="ref-architecture-07-pki-ca-qrng-key-management-post-quantum-certificates"></a>
### Post-Quantum Certificates

Near-term:

- Use classical X.509 for browser compatibility.
- Use ML-DSA signatures for internal signed artifacts where both sides support it.
- Track PQC X.509 and TLS support maturity before making it mandatory for browsers.

The VPN tunnel can use ML-KEM earlier because both client and gateway are controlled by the project.



<!-- reference-chapter:ref-architecture-08-vpn-gateway-quantum-safe-crypto -->
<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto"></a>

## VPN Gateway And Quantum-Safe Cryptographic Design

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


> **Status note:** This is the original vendor-neutral concept. The canonical
> current product decisions, terminology, implementation candidate, Windows
> client design, and release gates are in
> `ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter`. Where the two documents differ,
> document 28 takes precedence.

> Implementation status: this is a product-selection and commissioning profile, not a specification for bespoke cryptographic code. Production must use an independently reviewed gateway/protocol implementation. ML-KEM remains feature-gated until interoperability, transcript binding, downgrade resistance, key confirmation, rekey, failure handling, and operational tests are approved. See `STATUS.md#ref-operations-23-implemented-platform-and-production-boundary`.

<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto-goal"></a>
### Goal

The VPN gateway is the mandatory secure path between clients and applications. It should not provide broad network access. It should provide application-scoped access.

<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto-vpn-model"></a>
### VPN Model

Use a client agent and gateway model:

```text
Client Agent -> VPN Gateway -> Policy Engine -> Load Balancer -> Backend App
```

The tunnel exists to protect and authorize application traffic, not to place the client directly into the server network.

<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto-authentication-inputs"></a>
### Authentication Inputs

The gateway evaluates:

- Device certificate.
- Device revocation status.
- User authentication result.
- User group membership.
- Device group membership.
- Device posture.
- Source VLAN/location.
- Application policy.
- Time and operational conditions.

<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto-session-flow"></a>
### Session Flow

```text
1. Client agent starts.
2. Agent validates gateway certificate.
3. Gateway validates device certificate.
4. Hybrid key exchange completes.
5. User authenticates to local identity provider.
6. Gateway requests policy decision.
7. Gateway creates an app-scoped session.
8. Traffic is proxied only to approved app destinations.
9. Logs are emitted for every decision.
```

<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto-ml-kem-use"></a>
### ML-KEM Use

ML-KEM is used for key establishment. It is not used to encrypt bulk traffic directly.

Recommended controlled tunnel profile:

```text
Protocol: TLS 1.3 only
Classical component: X25519 or approved ECDH group
Post-quantum component: ML-KEM-768
Combiner: KDF over both shared secrets and transcript
Traffic keys: AES-256-GCM or ChaCha20-Poly1305
Session rekey: Timer based with randomized jitter; any volume/byte rekey policy
must be documented separately for the selected strongSwan/IKEv2/IPsec build and must not be
claimed as proven unless that exact target packet path supports and demonstrates
it.
```

Use hybrid classical plus ML-KEM so security does not depend on only one algorithm family.

<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto-tunnel-scope"></a>
### Tunnel Scope

Prefer application-scoped routing:

Allowed:

```text
client -> tunnel -> erp.campus.internal
```

Avoid:

```text
client -> tunnel -> entire 10.20.40.0/24 server subnet
```

Ordinary client VLAN addresses must not reach application VIPs directly. The client agent captures approved FQDN traffic into the tunnel; the application VIP permits only authenticated gateway data-plane source addresses.

<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto-gateway-policy-decision"></a>
### Gateway Policy Decision

Example decision request:

```json
{
  "user_id": "u12345",
  "device_id": "d67890",
  "application": "erp.campus.internal",
  "source_zone": "office_clients",
  "device_posture": "compliant",
  "auth_strength": "mfa"
}
```

Example decision response:

```json
{
  "decision": "allow",
  "session_ttl_seconds": 3600,
  "backend_pool": "erp_pool",
  "required_logging": "full"
}
```

<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto-deny-reasons"></a>
### Deny Reasons

The user-facing message should be simple, but logs should keep exact reasons.

Common deny reasons:

- Device not enrolled.
- Device certificate revoked.
- User disabled.
- User not assigned to application.
- Device group not assigned to application.
- Device posture failed.
- Source zone not allowed.
- Application suspended.
- Outside allowed maintenance window.

<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto-high-availability"></a>
### High Availability

Gateway HA requirements:

- At least two gateway nodes.
- Shared or replicated policy cache.
- Stateless or replicated sessions depending on protocol.
- Load balancer health checks.
- Node draining for maintenance.
- Clear failover behavior.

<a id="ref-architecture-08-vpn-gateway-quantum-safe-crypto-crypto-logging"></a>
### Crypto Logging

Do not log secrets.

Log:

- Algorithm profile.
- Gateway certificate ID.
- Device certificate serial.
- Session ID.
- Rekey event.
- Failure reason.

Never log:

- Private keys.
- Shared secrets.
- Session keys.
- Raw QRNG output.
- Passwords or OTPs.


<!-- reference-chapter:ref-architecture-09-identity-device-access-control -->
<a id="ref-architecture-09-identity-device-access-control"></a>

## Identity, Device Enrollment, And Access Control

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-09-identity-device-access-control-goal"></a>
### Goal

Access must depend on both user identity and device identity. Neither a valid user alone nor a known device alone should be sufficient for sensitive applications.

<a id="ref-architecture-09-identity-device-access-control-identity-sources"></a>
### Identity Sources

Supported local identity options:

- Existing on-prem Active Directory.
- FreeIPA/LDAP/Kerberos.
- Local OIDC/SAML identity provider.
- Smart card or certificate-based user authentication.

No cloud identity dependency should be required for normal operations.

<a id="ref-architecture-09-identity-device-access-control-device-enrollment-flow"></a>
### Device Enrollment Flow

```text
1. Device is inventoried.
2. Device owner and department are assigned.
3. Device generates private key in TPM or secure storage.
4. Device submits CSR.
5. Admin or automated workflow approves.
6. Device certificate is issued.
7. Device is placed into a device group.
8. Switch/RADIUS and VPN policy recognize the device.
```

<a id="ref-architecture-09-identity-device-access-control-device-record"></a>
### Device Record

```yaml
device_id: dev-000123
hostname: FIN-LAP-014
serial_number: ABC123456
owner_user_id: u456
department: Finance
device_group: Managed-Laptops
certificate_serial: 42A991
posture_state: compliant
last_seen: 2026-07-13T10:30:00+05:30
status: active
```

<a id="ref-architecture-09-identity-device-access-control-user-record"></a>
### User Record

```yaml
user_id: u456
username: finance.user
display_name: Finance User
department: Finance
groups:
  - Finance
  - ERP-Users
mfa_enabled: true
status: active
```

<a id="ref-architecture-09-identity-device-access-control-access-policy-logic"></a>
### Access Policy Logic

Access requires:

```text
valid_user
AND valid_device
AND user_group_allowed
AND device_group_allowed
AND application_enabled
AND posture_compliant
AND source_zone_allowed
```

<a id="ref-architecture-09-identity-device-access-control-role-based-and-attribute-based-access"></a>
### Role-Based And Attribute-Based Access

Use RBAC for simple assignment:

- `ERP-Users`
- `ERP-Admins`
- `MES-Operators`
- `Maintenance-Engineers`
- `Security-Admins`

Use ABAC for conditions:

- Device type.
- Site or building.
- VLAN.
- Time window.
- Compliance state.
- Privileged session requirement.

<a id="ref-architecture-09-identity-device-access-control-8021x-and-network-admission"></a>
### 802.1X And Network Admission

Switch admission should happen before application access.

Recommended:

- 802.1X for managed endpoints.
- MAB only for approved legacy or industrial endpoints.
- RADIUS-backed dynamic VLAN assignment.
- Unknown devices go to quarantine VLAN.
- Noncompliant devices stay in remediation network.

<a id="ref-architecture-09-identity-device-access-control-quarantine-vlan"></a>
### Quarantine VLAN

Allowed destinations:

- DNS.
- NTP.
- Enrollment portal.
- Remediation/update server.
- Helpdesk portal if local.

Denied:

- ERP.
- Industrial applications.
- Server farm.
- Management networks.

<a id="ref-architecture-09-identity-device-access-control-device-posture"></a>
### Device Posture

Initial posture checks:

- Certificate valid.
- OS type allowed.
- Agent version allowed.
- Device not revoked.
- Disk encryption status if available.
- Local firewall enabled if available.
- Malware protection status if available.

For industrial fixed stations, posture can be simpler but must be documented.

<a id="ref-architecture-09-identity-device-access-control-privileged-access"></a>
### Privileged Access

Privileged users require stronger controls:

- Dedicated privileged admin accounts.
- No daily-use admin accounts.
- MFA or smart card.
- Jump host.
- Session recording where possible.
- Time-bound elevation.
- Approval workflow.



<!-- reference-chapter:ref-architecture-10-application-onboarding-https-migration -->
<a id="ref-architecture-10-application-onboarding-https-migration"></a>

## Application Onboarding And HTTPS Migration

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-10-application-onboarding-https-migration-goal"></a>
### Goal

Move applications from direct HTTP/IP access to controlled HTTPS/FQDN access without breaking operations.

<a id="ref-architecture-10-application-onboarding-https-migration-current-pattern"></a>
### Current Pattern

```text
User -> http://10.20.40.21:8080 -> ERP server
```

Problems:

- No user-friendly name.
- No encryption.
- No central policy.
- Direct server exposure.
- Weak audit trail.

<a id="ref-architecture-10-application-onboarding-https-migration-target-pattern"></a>
### Target Pattern

```text
User -> https://erp.campus.internal -> Secure Transmission Cluster -> ERP backend
```

<a id="ref-architecture-10-application-onboarding-https-migration-migration-modes"></a>
### Migration Modes

| Mode | Client Side | Backend Side | Use |
| --- | --- | --- | --- |
| Edge TLS | HTTPS | HTTP | First step for legacy apps |
| Re-encrypt | HTTPS | HTTPS | Backend supports TLS |
| Backend mTLS | HTTPS | mTLS | High-value or modern apps |

<a id="ref-architecture-10-application-onboarding-https-migration-onboarding-checklist"></a>
### Onboarding Checklist

For each application:

- Application name.
- Business owner.
- Technical owner.
- Criticality.
- Current URL/IP/port.
- Backend servers.
- Authentication method.
- Session/cookie behavior.
- File upload/download behavior.
- WebSocket or long-polling use.
- Allowed user groups.
- Allowed device groups.
- Maintenance windows.
- Logging requirements.
- Rollback plan.

<a id="ref-architecture-10-application-onboarding-https-migration-technical-steps"></a>
### Technical Steps

1. Create registry record.
2. Reserve FQDN.
3. Issue server TLS certificate.
4. Create load balancer virtual service.
5. Create backend pool.
6. Create health check.
7. Create firewall rule from cluster to backend.
8. Create user/device policy.
9. Test with pilot users.
10. Block direct IP access.
11. Monitor errors and denies.
12. Announce new URL.

<a id="ref-architecture-10-application-onboarding-https-migration-erp-specific-checks"></a>
### ERP-Specific Checks

ERP systems often need extra care:

- Absolute URLs in redirects.
- Cookie domain/path settings.
- Large file uploads.
- Report exports.
- WebSocket or streaming features.
- Thick client integrations.
- Hardcoded IPs in scripts.
- Embedded links in emails or documents.
- SSO integration.
- Long-running transactions.

<a id="ref-architecture-10-application-onboarding-https-migration-industrial-application-checks"></a>
### Industrial Application Checks

Industrial applications may include:

- Operator dashboards.
- Historians.
- MES.
- SCADA web viewers.
- Maintenance portals.
- Vendor appliances.

Check:

- Vendor support for reverse proxy.
- Latency sensitivity.
- Browser compatibility.
- Authentication integration.
- Safety impact of access loss.
- Read-only versus control functions.

<a id="ref-architecture-10-application-onboarding-https-migration-direct-ip-cutover"></a>
### Direct IP Cutover

Direct IP blocking should be staged:

1. Observe current direct flows.
2. Publish FQDN.
3. Move pilot users.
4. Warn on direct IP use.
5. Block direct IP for pilot group.
6. Block direct IP for application.
7. Monitor denied attempts.

<a id="ref-architecture-10-application-onboarding-https-migration-rollback"></a>
### Rollback

Rollback should be pre-approved.

Rollback options:

- Re-enable direct access temporarily.
- Disable load balancer policy change.
- Restore previous DNS record.
- Revert firewall rule.
- Keep emergency admin path through jump host.

Rollback must be logged and time-limited.



<!-- reference-chapter:ref-architecture-11-platform-development-specification -->
<a id="ref-architecture-11-platform-development-specification"></a>

## Platform Development Specification

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


> Implementation supplement: the executable control-plane stack, security boundary, and release gates are defined in `STATUS.md#ref-operations-23-implemented-platform-and-production-boundary`. Deployment and troubleshooting commands are in `OPERATIONS.md#ref-operations-24-forward-deployment-engineer-manual`. This document continues to define the broader campus integration requirements.

<a id="ref-architecture-11-platform-development-specification-goal"></a>
### Goal

Define the software platform required to operate the Secure Transmission system.

<a id="ref-architecture-11-platform-development-specification-main-modules"></a>
### Main Modules

| Module | Responsibility |
| --- | --- |
| Admin portal | UI for applications, devices, policies, certificates, logs |
| Application registry | Source of truth for application publishing |
| Device registry | Enrolled device inventory and certificate mapping |
| Policy engine | User/device/application authorization decisions |
| VPN gateway service | Tunnel establishment and session enforcement |
| DNS automation | Zone record creation and change logging |
| PKI automation | CSR approval, issuance, renewal, revocation |
| Load balancer automation | VIP, listener, backend pool, health checks |
| Firewall automation | Rule requests, object creation, validation |
| Logging pipeline | Normalize, store, search, alert |
| Offline update manager | Signed packages and controlled imports |

<a id="ref-architecture-11-platform-development-specification-data-model"></a>
### Data Model

Core entities:

- User.
- Group.
- Device.
- Device certificate.
- Application.
- Backend pool.
- Policy.
- Session.
- DNS record.
- Certificate.
- Firewall rule.
- Change request.
- Audit event.

<a id="ref-architecture-11-platform-development-specification-application-api"></a>
### Application API

Create application:

```http
POST /api/applications
Content-Type: application/json
```

```json
{
  "name": "ERP",
  "fqdn": "erp.campus.internal",
  "business_owner": "Finance",
  "technical_owner": "ERP Team",
  "backends": [
    {"ip": "10.20.40.21", "port": 8080, "protocol": "http"}
  ],
  "tls_mode": "edge_tls",
  "allowed_user_groups": ["Finance", "ERP-Admins"],
  "allowed_device_groups": ["Managed-Laptops"]
}
```

<a id="ref-architecture-11-platform-development-specification-policy-api"></a>
### Policy API

Decision request:

```http
POST /api/policy/decide
```

```json
{
  "user_id": "u456",
  "device_id": "dev-000123",
  "application_fqdn": "erp.campus.internal",
  "source_zone": "office_clients",
  "posture_state": "compliant"
}
```

Decision response:

```json
{
  "decision": "allow",
  "reason": "policy matched",
  "session_ttl_seconds": 3600,
  "policy_id": "pol-erp-finance"
}
```

<a id="ref-architecture-11-platform-development-specification-audit-event-format"></a>
### Audit Event Format

```json
{
  "event_id": "evt-20260713-00001",
  "timestamp": "2026-07-13T10:00:00+05:30",
  "actor": "admin.user",
  "action": "application.publish",
  "target": "erp.campus.internal",
  "result": "success",
  "change_request": "chg-00123",
  "source_ip": "10.60.80.25"
}
```

<a id="ref-architecture-11-platform-development-specification-offline-development-requirements"></a>
### Offline Development Requirements

Because the target campus has no internet:

- Maintain internal Git repository.
- Maintain internal package mirror.
- Import dependencies through controlled media.
- Generate SBOM for each release.
- Sign build artifacts.
- Verify signatures before deployment.
- Store release notes locally.
- Keep rollback artifacts.

<a id="ref-architecture-11-platform-development-specification-security-requirements"></a>
### Security Requirements

- No default passwords.
- No secrets in code.
- All admin actions audited.
- API authentication required.
- Role-based admin authorization.
- Database encryption at rest where feasible.
- Backup encryption.
- Strict input validation.
- Rate limiting on auth endpoints.
- Signed policy bundles.

<a id="ref-architecture-11-platform-development-specification-deployment-targets"></a>
### Deployment Targets

The platform can run on:

- Hardened Linux VMs.
- Physical appliances.
- Container platform if the campus team can operate it securely offline.

For first production, prefer simple hardened VMs over a complex orchestration system unless the customer already operates one.


<!-- reference-chapter:ref-architecture-18-glossary -->
<a id="ref-architecture-18-glossary"></a>

## Glossary

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-18-glossary-terms"></a>
### Terms

| Term | Meaning |
| --- | --- |
| Air-gapped campus | A site with no internet connectivity and controlled import/export paths |
| Application registry | Internal source of truth for app names, owners, backends, certificates, and policy |
| CA | Certificate Authority |
| CRL | Certificate Revocation List |
| Device certificate | Certificate proving a device identity |
| DNS | Domain Name System |
| FQDN | Fully Qualified Domain Name |
| HA | High Availability |
| HSM | Hardware Security Module |
| mTLS | Mutual TLS, where both sides authenticate with certificates |
| ML-KEM | NIST-standardized post-quantum key encapsulation mechanism |
| ML-DSA | NIST-standardized post-quantum digital signature algorithm |
| OCSP | Online Certificate Status Protocol |
| PKI | Public Key Infrastructure |
| QRNG | Quantum Random Number Generator |
| SIEM | Security Information and Event Management |
| SVI | Switch Virtual Interface |
| TLS | Transport Layer Security |
| VLAN | Virtual LAN |
| VPN | Virtual Private Network |
| VRF | Virtual Routing and Forwarding |
| ZTNA | Zero Trust Network Access |

<a id="ref-architecture-18-glossary-naming-examples"></a>
### Naming Examples

| Name | Purpose |
| --- | --- |
| `erp.campus.internal` | ERP application |
| `vpn.campus.internal` | VPN gateway |
| `ca.campus.internal` | CA portal or issuing endpoint |
| `ocsp.campus.internal` | Certificate status endpoint |
| `registry.campus.internal` | Application/admin registry |
| `logs.campus.internal` | Logging/SIEM endpoint |

<a id="ref-architecture-18-glossary-common-acronyms"></a>
### Common Acronyms

| Acronym | Expansion |
| --- | --- |
| ABAC | Attribute-Based Access Control |
| ACL | Access Control List |
| API | Application Programming Interface |
| BYOD | Bring Your Own Device |
| CSR | Certificate Signing Request |
| DHCP | Dynamic Host Configuration Protocol |
| ERP | Enterprise Resource Planning |
| IAM | Identity and Access Management |
| ICS | Industrial Control System |
| KDF | Key Derivation Function |
| LAN | Local Area Network |
| MAB | MAC Authentication Bypass |
| MES | Manufacturing Execution System |
| MFA | Multi-Factor Authentication |
| NTP | Network Time Protocol |
| OT | Operational Technology |
| RBAC | Role-Based Access Control |
| SCADA | Supervisory Control And Data Acquisition |
| VIP | Virtual IP |
| WAF | Web Application Firewall |



<!-- reference-chapter:ref-architecture-22-control-mapping -->
<a id="ref-architecture-22-control-mapping"></a>

## Security Control Mapping

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-architecture-22-control-mapping-purpose"></a>
### Purpose

This document maps the Secure Transmission design to common control areas. It is not a certification claim. It helps security reviewers understand how the architecture supports assurance.

<a id="ref-architecture-22-control-mapping-control-areas"></a>
### Control Areas

| Control Area | Design Feature |
| --- | --- |
| Access control | User and device authorization before app session |
| Identification and authentication | Local identity provider, device certificates, MFA/smart card option |
| System and communications protection | TLS, VPN tunnel, firewall segmentation, mTLS target |
| Audit and accountability | DNS, VPN, auth, firewall, registry, admin logs |
| Configuration management | Registry-driven change control and documented firewall/DNS objects |
| Incident response | Revocation, deny policies, logs, response runbooks |
| Contingency planning | HA nodes, backups, restore tests |
| Risk assessment | Application criticality, migration risk, risk register |
| Media protection | Offline root CA media and signed offline imports |
| Supply chain risk management | Offline dependency mirror, SBOM, signed release packages |

<a id="ref-architecture-22-control-mapping-zero-trust-alignment"></a>
### Zero Trust Alignment

| Zero Trust Idea | Implementation |
| --- | --- |
| No implicit trust by network location | LAN/VLAN presence alone grants no app access |
| Resource-focused protection | Policies are per application/FQDN |
| Continuous evaluation | Device posture, revocation, user status, policy decision |
| Least privilege | Application-scoped sessions, not broad subnet VPN |
| Strong identity | User authentication plus device certificate |
| Visibility | Central session and decision logs |

<a id="ref-architecture-22-control-mapping-ot-security-alignment"></a>
### OT Security Alignment

| OT Concern | Implementation |
| --- | --- |
| Safety and availability | Phased migration, rollback, maintenance windows |
| Legacy protocols | HTTPS wrapper first, backend hardening later |
| Segmentation | VLAN/VRF/firewall zones |
| Controlled remote/admin access | Jump host, management VLAN, privileged policy |
| Asset inventory | Application and device registries |
| Monitoring | Local SIEM/logging and direct-bypass detection |

<a id="ref-architecture-22-control-mapping-cryptographic-control-alignment"></a>
### Cryptographic Control Alignment

| Area | Implementation |
| --- | --- |
| Key establishment | Hybrid classical plus ML-KEM in controlled tunnel |
| Data encryption | TLS 1.3 and tunnel encryption with modern AEAD |
| Certificate trust | Local CA hierarchy |
| Revocation | Local OCSP and CRL |
| Entropy | QRNG as entropy source with health checks and DRBG |
| Key lifecycle | Ceremonies, HSM, backups, rotation, compromise response |

<a id="ref-architecture-22-control-mapping-evidence-artifacts"></a>
### Evidence Artifacts

For audit or security review, collect:

- Application registry exports.
- Device registry exports.
- User/group policy mappings.
- Firewall policy export.
- DNS zone export.
- CA certificate hierarchy.
- CRL/OCSP status.
- Access logs.
- Admin change logs.
- Backup and restore evidence.
- HA test report.
- Direct IP block test results.



<!-- reference-chapter:ref-architecture-40-strongswan-ipsec-architecture-brief -->
<a id="ref-architecture-40-strongswan-ipsec-architecture-brief"></a>

## Secure Transmission Architecture Brief — strongSwan/IPsec Direction

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-1-what-we-are-building"></a>
### 1. What We Are Building

Secure Transmission is an on-premises, offline-capable secure-access platform
for internal ERP, industrial, and business applications. It changes the trust
model from “a device on the LAN may reach servers” to:

```text
an approved user
+ an enrolled and healthy device
+ current MFA
+ an explicit application grant
+ a valid encrypted tunnel
= narrowly permitted application access
```

It is not intended to give a client unrestricted access to the server network.
The approved packet path is:

```text
Windows client
  -> IKEv2/IPsec tunnel
  -> strongSwan gateway
  -> per-session nftables policy
  -> server-edge firewall
  -> application VIP/reverse proxy
  -> registered backend
```

Ordinary client VLANs cannot route directly to application VIPs, backend
servers, management services, or databases. The control plane decides access;
the gateways and firewalls enforce a small, signed, cached policy without
placing the control plane in the per-packet path.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-2-important-current-status"></a>
### 2. Important Current Status

The repository already implements substantial protocol-independent foundations:

- device, identity, application, grant, approval, session, and revocation data;
- a web administration portal, RBAC, MFA checks, and chained audit records;
- TPM/CNG device-key and certificate-enrollment foundations;
- a privileged Windows service, unprivileged UI, protected IPC, and WFP kill
  switch;
- signed exact-tuple policies and an atomic nftables reconciler;
- gateway lifecycle, capacity, drain, disable, heartbeat, and revocation logic;
- offline Kubernetes and deployment/acceptance packaging.

The production path packages the strongSwan VICI adapter, IKEv2 profile, UDP
500/4500 NAT-T endpoints, and XFRM packet path. The repository contains
a strongSwan IKEv2 gateway, a Windows native IKEv2 client adapter, CSR-only
TPM-backed local enrollment, and a time-bounded local classical validation
package. Only evidence from this current strongSwan/IPsec path counts toward
production acceptance.

The repository direction is implemented for local classical validation but is
not production-complete. The local profile is explicitly not PQC and does not
prove the production VICI admission correlation, HA lifecycle, Hex trust
rotation, target Windows bypass matrix, or RFC 9370/ML-KEM client negotiation.
Production remains blocked until the implementation and evidence gates in this
brief are complete.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-3-main-components"></a>
### 3. Main Components

| Component | Responsibility |
| --- | --- |
| Windows UI | Shows status and granted apps; starts system-browser OIDC login; never handles private keys or changes firewall rules |
| Windows service | Runs with machine privilege; owns enrollment, native/custom IKEv2 control, routes, protected DNS, WFP, updates, and protected IPC |
| TPM and machine certificate store | Holds a non-exportable device private key and its public device certificate; no reusable PFX |
| Local IdP | Authenticates the named user with password/smart card and MFA using OIDC Authorization Code + PKCE |
| Session broker/control plane | Binds the user result, device certificate, posture, requested gateway, and policy into a short-lived admission |
| strongSwan gateway pool | Performs IKEv2 authentication and key establishment, creates IPsec Security Associations, assigns a unique virtual tunnel IP, and emits lifecycle events |
| Gateway authorization adapter | Uses strongSwan’s VICI/event interfaces to correlate an IKE session with the broker admission, session record, policy generation, and revocations |
| nftables reconciler | Accepts only signed full snapshots and atomically enforces exact `(tunnel IP, app VIP, protocol, port)` permits |
| Server-edge firewall | Provides a separate routed default-deny boundary between VPN networks and application/server networks |
| DNS and reverse proxy | Returns protected application names through tunnel DNS and exposes only registered application VIPs/backends |
| CA/RA/HSM | Issues and revokes device, gateway, service, and administrative certificates; protects CA keys |
| PostgreSQL and audit/SIEM | Stores authoritative state and correlated, append-only security evidence |

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-4-installing-the-client"></a>
### 4. Installing the Client

The client is delivered as a signed per-machine x64 MSI/bootstrapper through
GPO, endpoint management, or an administrator-controlled offline package.
Installation requires administrator authority because it creates a Windows
service, installs trust anchors, creates the IKEv2 profile, configures protected
DNS/routes, and installs persistent WFP policy.

The installer:

1. verifies the offline release signature, pinned hashes, SBOM, version, and
   approved signer;
2. installs binaries under `%ProgramFiles%\Secure Transmission`;
3. installs protected configuration under
   `%ProgramData%\Secure Transmission`;
4. creates an automatic privileged service with recovery actions;
5. installs only public campus CA/trust material;
6. creates a strongSwan-compatible IKEv2 profile or installs the separately
   approved PQ-capable client adapter;
7. installs persistent WFP default-deny/kill-switch rules before enabling a
   connection;
8. records an installer evidence manifest; and
9. refuses unsigned repair, downgrade, partial update, or unsafe rollback.

The UI remains an ordinary unelevated user application. Only the service may
access the machine key, mutate WFP, change the VPN profile, or start a tunnel.
Updates use the same signed, staged, health-checked process. Uninstall is
elevated, audited, and removes policy only after the tunnel is down.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-5-onboarding-a-new-device"></a>
### 5. Onboarding a New Device

An enrolling administrator first creates a pending device record containing
the expected asset ID, serial number, hostname, owner/department, device group,
and enrollment expiry. The system returns a short-lived, one-use bootstrap
authorization, ideally delivered through the managed installer/MDM rather than
typed by the user.

On first start:

1. the service verifies the signed commissioned configuration and pinned
   enrollment endpoint;
2. it generates a non-exportable key in the TPM through Microsoft Platform
   Crypto Provider;
3. it creates a CSR and TPM/AIK attestation evidence;
4. it submits only public CSR, attestation, and device identifiers over pinned
   HTTPS using the one-use bootstrap authorization;
5. the RA checks that the bootstrap is unused, the inventory matches, the key
   is TPM-backed, Secure Boot/posture requirements pass, and the CSR is bound to
   that key and device;
6. an authorized admin or approved automated workflow approves the request;
7. the CA returns only the public client-auth certificate chain;
8. the service associates that certificate with the existing TPM key in
   `LocalMachine\My`; and
9. the control plane activates the device and places it in its approved device
   group.

No private key leaves the TPM, no certificate password is needed, and no PFX is
distributed. Renewal starts before two-thirds of certificate lifetime and
normally rotates the key. Replacement or compromise revokes the old
certificate, increments the device security epoch, terminates its IKE/IPsec
sessions, removes firewall tuples, and quarantines the old identity.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-6-user-login-and-the-first-tunnel-handshake"></a>
### 6. User Login and the First Tunnel Handshake

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-admission-before-ike"></a>
#### Admission before IKE

The user selects **Connect**. The UI opens the system browser for OIDC
Authorization Code + PKCE. The IdP authenticates the named user and MFA. The
client validates issuer, audience, signature, nonce, expiry, `auth_time`, and
required MFA claims.

The privileged service then opens pinned mutual TLS to the session broker using
the TPM-backed device certificate. The broker verifies:

- the user token and MFA freshness;
- the active user and security epoch;
- possession and revocation state of the device certificate;
- device approval, posture, and security epoch;
- the intended gateway/profile and a fresh tunnel instance identifier; and
- exactly one registered `application_id` with a usable grant and a complete
  VIP/protocol/port publication tuple.

It creates a short-lived, one-use pending admission. The strongSwan
authorization adapter must consume that admission when the matching IKE session
arrives and bind the final IKE SA/Child SA identifiers and assigned virtual IP
to the authoritative session record. If correlation, policy, revocation, or
freshness cannot be proved, the gateway terminates the SA and no firewall permit
is installed.

Each certificate generation receives a canonical IKE identity of the form
`st-<32-lowercase-device-uuid-hex>-<26-lowercase-base32-serial>`. It is the
certificate's exact subject CN and first DNS SAN; the hostname remains a later
inventory SAN and is not a correlation key. TLS 1.3 mutual-TLS admission binds
the assertion to that identity, the authenticated certificate SHA-256, the
device, tunnel instance, and nonce, and permits only one pending assertion per
certificate thumbprint. The adapter consumes it only when VICI reports a
generation-specific authenticated `remote-id`; if VICI supplies the peer
certificate SHA-256, it must match too. Identity collisions, wrong or racing
certificate generations, concurrent admissions for one certificate, and
replays fail closed.

After VICI consumption, the native Windows helper uses the still-open mTLS
channel to claim one-use gateway evidence and refuses the connection unless
the gateway reports the exact bare commissioned IKE identity and certificate
SHA-256. Windows RAS commissioning also refuses to create the profile unless
exactly one current LocalMachine client certificate matches its issuer and
client-auth filters and that certificate is the commissioned thumbprint. A
live Windows/strongSwan target run remains required as packet-path acceptance
evidence; it is no longer trusted as the source of identity-selection truth.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-ikev2ipsec-handshake"></a>
#### IKEv2/IPsec handshake

The client contacts the selected gateway on UDP 500, or UDP 4500 when
NAT traversal is required.

1. **IKE_SA_INIT:** the peers negotiate the exact allowed cryptographic
   proposal, exchange key-establishment material and nonces, and create keys
   protecting subsequent IKE messages.
2. **IKE_INTERMEDIATE, PQ profile only:** RFC 9370/RFC 9242 additional key
   exchanges carry ML-KEM material and combine it with the classical exchange.
3. **IKE_AUTH:** the client validates the gateway certificate name, chain,
   usage, lifetime, and revocation state. The gateway authenticates the enrolled
   client/device certificate, directly or through the commissioned EAP/certificate
   profile.
4. **CHILD_SA creation:** the peers negotiate ESP traffic selectors and keys.
   The gateway assigns a unique IPv4/IPv6 virtual tunnel address and internal
   protected DNS configuration.
5. **Authorization commit:** the VICI/event adapter consumes the pending broker
   admission, records the user/device/IKE/session tuple, requests the signed
   policy generation, and waits for the firewall’s authenticated apply
   acknowledgement before reporting the session ready.

Using only a machine certificate authenticates the device, not the interactive
user. Therefore the broker-to-IKE correlation is a mandatory part of this
design; a hard-coded user or unconditional “MFA passed” flag is forbidden.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-7-how-the-tunnel-is-created-and-encrypted"></a>
### 7. How the Tunnel Is Created and Encrypted

strongSwan’s `charon` daemon performs IKEv2 negotiation. On Linux, IPsec
Security Associations and policies are installed in the kernel XFRM/IPsec data
plane. The CHILD_SA defines exactly which client traffic is protected.

The initial classical compatibility profile should use an explicitly
commissioned strong proposal, for example:

- IKEv2 only; no IKEv1;
- ECDH P-384 or X25519 where both endpoints demonstrably support it;
- SHA-384-class PRF/integrity as required by the proposal;
- ESP AES-256-GCM;
- compression disabled;
- PFS for rekeyed Child SAs;
- bounded IKE and Child SA lifetimes; and
- MOBIKE/NAT-T only after roaming, failover, and policy behavior is tested.

Bulk application packets are encrypted and integrity-protected by ESP using
AES-256-GCM. ML-KEM, when enabled, establishes key material; it does not encrypt
each data packet. Child SAs are periodically rekeyed and immediately removed on
logout, revocation, gateway drain, stale policy, or failed health checks.

The tunnel uses narrow traffic selectors/routes for protected DNS and
application VIPs where Windows/strongSwan interoperability permits. Even if a
broader selector is operationally required, the gateway and routed firewall
still allow only exact application tuples; the tunnel never equals permission
to the server subnet.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-8-âœquantum-gradeâ-â-exact-and-honest-meaning"></a>
### 8. “Quantum-Grade” — Exact and Honest Meaning

The correct term is **hybrid post-quantum key establishment**, not “quantum
encryption.” A proposed strict PQ profile is:

```text
IKEv2 initial KE: classical X25519 or ECDH P-384
Additional KE: ML-KEM-768 or the site-approved ML-KEM parameter set
Combination: RFC 9370 multiple key exchanges
Bulk ESP: AES-256-GCM
Hash/PRF: SHA-384-class profile
Downgrade: forbidden; absence of the additional KE fails closed
```

strongSwan 6 supports RFC 9370 multiple key exchanges and ML-KEM. This can
mitigate “harvest now, decrypt later” risk when both peers actually negotiate
the hybrid proposal.

There is a critical client limitation: the standard Windows built-in IKEv2
client does not currently provide strongSwan’s RFC 9370/ML-KEM hybrid exchange.
Therefore:

- Windows built-in IKEv2 + strongSwan is the **strong classical** profile;
- the PQ profile requires a separately reviewed client implementation that
  supports RFC 9370 and ML-KEM, or a supported strongSwan-based client platform;
- the client and gateway must record and verify the negotiated additional KE;
- a classical fallback must never be silently labelled PQ; and
- no PQ claim is made until interoperability, downgrade, fragmentation, rekey,
  fault, performance, and independent cryptographic review pass.

PQ key establishment alone does not make “everything” post-quantum. Gateway and
device certificate signatures, OIDC/JWKS, code signing, policy signatures,
admin TLS, CA hierarchy, and backups also require crypto-agile migration.
Hybrid classical/PQ signatures such as ML-DSA must be introduced only when the
complete client, PKI, HSM, OS, and recovery ecosystem supports them. Until then,
the honest claim is hybrid-PQ confidentiality/key establishment with classical
authentication. AES-256 and strong hashes remain the symmetric foundation.

QRNG is not required. If later added, it is health-tested and mixed into the
approved OS DRBG; raw QRNG output is never used directly as a key and failure
must not cause repeated or weakened keys.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-9-firewall-and-no-bypass-enforcement"></a>
### 9. Firewall and No-Bypass Enforcement

The design uses four independent enforcement layers:

1. **Network/core ACLs:** client VLANs may reach only gateway endpoints and
   minimal bootstrap services such as IdP, enrollment/revocation, DNS, and NTP.
   Direct client-to-VIP, server, database, and management routes are denied.
2. **Windows WFP:** persistent dual-stack rules allow the exact IKEv2 gateways
   and bootstrap services, force protected destinations/DNS through the managed
   tunnel, and drop protected traffic when the service, policy, or tunnel is
   absent. WFP is defense in depth because a local administrator controls the
   endpoint.
3. **Gateway nftables:** a signed full snapshot is compiled atomically into
   exact `(tunnel source IP, application VIP, TCP/UDP, destination port)` rules.
   Invalid, expired, replayed, lower-generation, or incorrectly signed policy
   is rejected. Removal deletes permits and matching conntrack state.
4. **Server-edge and host firewalls:** default drop; only gateway/tunnel source
   ranges may reach registered VIP/backend ports. Broad source NAT is avoided
   so the unique session IP remains usable for policy and audit.

The firewall never accepts shell commands or arbitrary nftables fragments from
the control plane. It accepts a bounded semantic snapshot, validates it, checks
it with `nft --check`, commits one atomic kernel transaction, saves a monotonic
high-water generation, and publishes a separately signed apply
acknowledgement. If state is corrupt or no valid policy exists, it installs
deny-all.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-10-application-access-at-runtime"></a>
### 10. Application Access at Runtime

When the user opens `https://erp.campus.internal`:

1. protected DNS resolves the name to the registered application VIP;
2. WFP routes/permits the VIP only through the managed tunnel;
3. ESP encrypts the packet to the strongSwan gateway;
4. the gateway decrypts it and retains the unique virtual tunnel source IP;
5. nftables checks the exact session/application tuple;
6. the server-edge firewall checks the approved routed path;
7. the reverse proxy terminates HTTPS and forwards only to the registered
   backend; and
8. DNS, IdP, broker, gateway, policy, firewall, proxy, and backend events are
   correlated by session, user, device, certificate, tunnel IP, and policy
   generation.

A valid tunnel with no matching grant still receives a deny. A valid user on
an unknown device receives a deny. A valid device with no current user/MFA
receives a deny.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-11-making-a-device-an-enrollment-administrator"></a>
### 11. Making a Device an Enrollment Administrator

Administrator status is not granted merely by installing the client or adding
a Windows user to Local Administrators.

1. Enroll the workstation through the normal TPM/device process.
2. Mark it as an approved administrative device or jump host.
3. Place it in the management VLAN/VRF and restrict the admin portal to that
   CIDR.
4. Create a separate named privileged identity in the IdP.
5. assign the least-privilege RBAC roles, such as device registrar, device
   approver, policy administrator, auditor, or gateway operator;
6. require fresh MFA/smart card and bind the admin session to the approved
   device claim/certificate;
7. require a second authorized approver for trust anchors, global grants,
   break-glass use, or other high-impact changes; and
8. audit every view, approval, grant, revocation, export, and session
   termination.

The registrar may create the pending inventory and bootstrap. The approver may
approve attestation and certificate issuance. Separating those roles prevents
one compromised admin account from silently enrolling arbitrary hardware.
Multiple approved admin devices and jump hosts are supported so one PC is not a
single point of failure.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-12-revocation-failure-and-high-availability"></a>
### 12. Revocation, Failure, and High Availability

- User disable/MFA reset, device quarantine, certificate revocation, grant
  removal, or app suspension increments an authoritative security/policy epoch.
- Gateways receive durable events and reconcile complete signed snapshots so a
  missed event cannot create permanent access.
- The affected IKE/Child SAs are deleted, nftables tuples removed, and matching
  conntrack entries destroyed.
- A gateway or firewall starts in deny-all and accepts clients only after fresh
  policy and firewall-apply acknowledgement.
- Control-plane outage never produces allow-all. New admissions stop; existing
  sessions survive only for a short bounded cached-policy lease.
- Clients carry multiple exact gateway endpoints. Gateway loss causes a fresh
  authenticated connection to another node; existing TCP sessions may need to
  reconnect.
- Nodes support activate, drain, disable, capacity limits, health leases, N+1
  sizing, and audited maintenance.

The target deployment uses redundant strongSwan gateways, a separate HA
firewall pair, redundant DNS/IdP/CA, HA PostgreSQL, three Kubernetes control
planes, separate workers, offline registry, monitoring/SIEM, and off-cluster
backups. Kubernetes NetworkPolicy protects services but is not the VPN or
campus firewall.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-13-build-plan-from-the-current-repository"></a>
### 13. Build Plan from the Current Repository

1. Maintain the ADR selecting strongSwan/IKEv2.
2. Complete the VICI-based strongSwan gateway adapter and map IKE/Child SA
   lifecycle to existing broker sessions.
3. Complete the approved Windows IKEv2 client/profile adapter while retaining
   TPM, OIDC, IPC, WFP,
   protected DNS, and signing boundaries.
4. Define exact classical and PQ proposals, certificate identities, traffic
   selectors, virtual-IP pools, rekey lifetimes, revocation behavior, and
   downgrade rules.
5. Adapt policy/revocation delivery so a revoked session deletes both the
   strongSwan SAs and its exact nftables/conntrack state.
6. Keep production manifests, systemd units, acceptance guards, and claims
   aligned with verified strongSwan evidence.
7. Test enrollment, login, user/device binding, replay, revocation, IPv4/IPv6,
   DNS bypass, MTU/fragmentation, NAT-T, MOBIKE, rekey, sleep/resume, gateway
   loss, drain, 300-session N+1 load, and 24–72-hour soak.
8. Run independent threat-model, code, PKI, firewall, and cryptographic reviews
   and retain signed commissioning evidence.

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-14-final-security-invariant"></a>
### 14. Final Security Invariant

The system is successful only when this remains true during normal operation,
failure, upgrade, and attack:

```text
No protected application packet reaches a backend unless it belongs to a
currently authenticated user, an enrolled and non-revoked device, a live
strongSwan/IPsec session, and an explicit current application grant—and no
ordinary client has a direct route around that path.
```

<a id="ref-architecture-40-strongswan-ipsec-architecture-brief-primary-references"></a>
### Primary References

- Repository product charter:
  [`ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter`](#ref-demo-28-vpn-firewall-client-product-charter)
- Repository implementation boundary:
  [`STATUS.md#ref-demo-29-vpn-firewall-implementation-status`](STATUS.md#ref-demo-29-vpn-firewall-implementation-status)
- [strongSwan introduction and IKEv2/IPsec model](https://docs.strongswan.org/docs/latest/howtos/introduction.html)
- [strongSwan Windows interoperability](https://docs.strongswan.org/docs/latest/interop/windowsClients.html)
- [strongSwan 6.0 multiple key exchange and ML-KEM support](https://docs.strongswan.org/docs/latest/news/whatsNew.html)
- [strongSwan algorithm proposals](https://docs.strongswan.org/docs/latest/config/proposals.html)
- [RFC 9370 — Multiple Key Exchanges in IKEv2](https://www.rfc-editor.org/rfc/rfc9370.html)
- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)


<!-- reference-chapter:ref-architecture-41-layman-pqc-architecture-and-onboarding -->
<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding"></a>

## Secure Transmission in Plain Language

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-what-are-we-trying-to-build"></a>
### What Are We Trying to Build?

We are building a private, on-premises security system that sits between
employees' computers and the organisation's important applications.

Today, a computer connected to the office network may be able to contact an
application server directly. In the new system, being inside the office is not
enough. Before a computer can reach an application, the system asks:

1. Who is the person?
2. Is this computer registered?
3. Is this the same computer we registered?
4. Is the computer healthy and not blocked?
5. Did the person complete a second login check?
6. Is this person allowed to use this application from this computer?
7. Is every security approval still current?

Only when every answer is yes does the firewall open a very small path to the
requested application. It does not open the whole server network.

The normal path is:

```text
User
  -> registered client software
  -> encrypted Internet Protocol Security tunnel
  -> strongSwan gateway
  -> session firewall
  -> server firewall
  -> approved application
```

The product works without the public internet. Identity, certificates,
administration, logs, updates, and recovery stay inside the organisation.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-what-does-âœpost-quantum-cryptography-gradeâ-mean"></a>
### What Does “Post-Quantum Cryptography Grade” Mean?

Post-Quantum Cryptography, shortened to **PQC**, means cryptography designed to
remain safe against attacks from future large quantum computers.

For this project, saying that **all communication is PQC grade** must mean all
three of the following:

1. **Privacy:** a future quantum computer should not be able to decrypt a
   recorded conversation.
2. **Identity:** a future quantum computer should not be able to pretend to be
   a user, device, administrator, server, or software publisher.
3. **Tamper protection:** a future quantum computer should not be able to alter
   a request, policy, log, certificate decision, or update without detection.

We therefore use two protection layers for every important request:

```text
Layer 1: hybrid post-quantum encrypted connection
Layer 2: post-quantum signed request inside that connection
```

“Hybrid” means using a proven traditional algorithm and a post-quantum
algorithm together. If one family later develops a weakness, the other still
protects the exchange.

The basic building blocks are:

- **ML-KEM — Module-Lattice-Based Key-Encapsulation Mechanism:** creates a
  post-quantum shared secret for encryption.
- **ML-DSA — Module-Lattice-Based Digital Signature Algorithm:** signs and
  verifies identities, requests, policies, and releases.
- **AES-256-GCM — Advanced Encryption Standard with a 256-bit key in
  Galois/Counter Mode:** encrypts the actual data after keys are agreed.
- **SHA-384 — Secure Hash Algorithm with a 384-bit result:** creates strong
  fingerprints and supports key derivation and integrity checks.

ML-KEM and ML-DSA are standards published by the National Institute of
Standards and Technology. They are different tools: ML-KEM establishes secret
keys; ML-DSA proves who signed something.


<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-how-this-fits-the-initial-architecture"></a>
### How This Fits the Initial Architecture

The initial Secure Transmission architecture remains the structural baseline:

```text
Managed client
  -> access and core network controls
  -> VPN gateway pool
  -> exact session firewall
  -> protected application VIP/reverse proxy
  -> server-edge firewall
  -> registered backend
```

The management plane, control plane, data plane, trust services, protected
Domain Name System, logging, and default-deny network zones remain separate.
The following changes apply to that baseline:

- strongSwan with Internet Key Exchange version 2 and Internet Protocol
  Security provides the production tunnel;
- every control request gains hybrid PQC Transport Layer Security and an
  ML-DSA-signed request envelope;
- HexDNS/HexShield remains an external product authority for Domain Name
  System, Public Key Infrastructure, QRNG, trust metadata, application
  publication, and certificate lifecycle information;
- Secure Transmission remains the authority for users, devices, application
  grants, tunnel admissions, per-session policy, gateway lifecycle, firewall
  enforcement, and access audit; and
- private endpoint, service, device, and tunnel keys remain with the component
  that uses them unless a separately approved wrapped-key workflow is required.

The existing master architecture follows the strongSwan direction in
[`ARCHITECTURE.md#ref-architecture-40-strongswan-ipsec-architecture-brief`](#ref-architecture-40-strongswan-ipsec-architecture-brief).
Its physical zoning, control-plane separation, exact firewall tuples, protected
proxy path, high availability model, and fail-closed behavior still apply.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-which-system-does-what"></a>
### Which System Does What

| System | Owns and performs | Does not do |
| --- | --- | --- |
| HexDNS/HexShield trust platform | Offline Root Certificate Authority, online Issuing Certificate Authorities, Registration Authority policy, QRNG collection/health/conditioning, public trust bundles, certificate status/revocation, public key rotation metadata, protected DNS and application publication authority | Does not administer Secure Transmission access grants; must not broadcast raw private keys or one shared campus key |
| Secure Transmission control plane | User/device/application registry, approvals, session broker, tunnel admission, policy decisions, gateway state, revocation response, signed firewall policy, audit correlation | Does not own the external Root Certificate Authority or treat DNS events as a secret-delivery channel |
| Secure Transmission Windows client | Generates and uses its device private keys, performs user login, proves device posture, creates the VPN session, enforces WFP and protected DNS | Does not receive a reusable PFX or Root Certificate Authority private key |
| strongSwan gateway | Performs hybrid IKEv2 key establishment, authenticates the client, creates IPsec Security Associations, assigns a unique tunnel address and reports lifecycle events | Does not decide application access by itself and does not receive a centrally reused tunnel key |
| Gateway firewall reconciler | Verifies a signed full policy and atomically enforces exact tunnel-address/application/protocol/port permissions | Does not accept shell commands, arbitrary firewall expressions, identity passwords or QRNG material |
| Application proxy and server-edge firewall | Publishes registered application VIPs and permits only approved gateway-to-backend paths | Does not accept direct client VLAN access |
| Identity Provider and Human Resources directory | Establishes the real human identity, employment state, groups and MFA result | Does not make an unmanaged device trusted |
| Security operations and audit services | Monitor health, revocation, denied traffic, signatures, key generations and incident evidence | Do not store passwords, OTP values, private keys, QRNG output or session keys in ordinary logs |

The other team's Root Certificate Authority and QRNG services are dependencies,
not part of the per-packet application path. Their outage must never change a
deny into an allow.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-where-the-main-components-and-secrets-live"></a>
### Where the Main Components and Secrets Live

```text
OFFLINE TRUST AREA - owned by HexDNS/HexShield trust team
  Offline Root Certificate Authority private keys
  Root ML-DSA signing private keys
  Root recovery material under split custody

ONLINE TRUST-SERVICES NETWORK - owned by HexDNS/HexShield trust team
  Issuing Certificate Authorities and Registration Authority
  QRNG device, collector, health tester and conditioning service
  Trust Metadata API, Entropy API and Certificate API
  Certificate revocation and status services

SECURE TRANSMISSION MANAGEMENT/CONTROL NETWORK
  Administration portal and API
  User/device/application registries
  Session broker and policy compiler
  PostgreSQL and audit service
  Dedicated hardened signing servers with TPM-sealed ML-DSA keys

CLIENT DEVICE
  Traditional non-exportable device key in TPM
  ML-DSA key encrypted at rest by a TPM-sealed wrapping key
  Public certificates and public trust bundle
  Temporary login/tunnel keys only in protected process memory

GATEWAY/FIREWALL NETWORK
  strongSwan gateway identity keys
  Temporary IKEv2/IPsec keys in gateway/kernel memory
  Local verified policy cache and public verification keyring

APPLICATION/SERVER NETWORK
  Application TLS keys and backend service identities
  No user, device, Root CA or tunnel private keys
```

The Secure Transmission design does not require the project to build a Hardware
Security Module. A commercial Hardware Security Module may be introduced later.
Until then, server ML-DSA private keys use dedicated hardened signing hosts,
encrypted key files, a TPM-sealed key-encryption key, restricted service
accounts, disabled core dumps, measured/verified boot, dual approval for
high-risk operations, separate recovery custody, and rapid rotation. This is
weaker than a certified Hardware Security Module and must not be described as
equivalent to one.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-how-every-type-of-communication-is-protected"></a>
### How Every Type of Communication Is Protected

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-common-rule-for-every-request"></a>
#### Common rule for every request

Every important request carries a signed envelope containing:

```text
request identifier
sender identity
sender device identity
intended receiving service
action being requested
hash of the exact request body
current policy/security version
creation time
short expiry time
one-use random number
monotonically increasing sequence number
ML-DSA signature
optional traditional signature during the hybrid migration period
```

The receiver checks the encrypted channel, both identities, timestamp, expiry,
one-use number, sequence, request hash, security version, and signature before
doing anything. Replayed, modified, expired, misdirected, or downgraded
requests are rejected and logged.

| Communication | Plain-language purpose | Required PQC protection |
| --- | --- | --- |
| Installer to update service | Download approved software | Hybrid Transport Layer Security plus ML-DSA-signed release manifest, hashes, and installer evidence |
| Secure Transmission to Trust Metadata API | Obtain current public roots, issuers, revocation state and key generations | Mutually authenticated hybrid Transport Layer Security plus old-and-new ML-DSA rotation signatures and monotonic generation |
| Secure Transmission/client to Entropy API | Obtain one unique conditioned QRNG entropy package for local key generation | Mutually authenticated hybrid Transport Layer Security plus recipient-bound ML-DSA-signed one-use response; never use the existing DNS event API |
| Secure Transmission/client to Certificate API | Submit a public key and Certificate Signing Request; retrieve a public certificate chain | Mutually authenticated hybrid Transport Layer Security plus ML-DSA-signed request and response |
| Client to enrollment service | Register a new device | Hybrid Transport Layer Security plus ML-DSA-signed enrollment request |
| Enrollment service to Registration Authority | Ask whether the device may receive a certificate | Mutually authenticated hybrid Transport Layer Security plus ML-DSA-signed approval request |
| Registration Authority to Certificate Authority | Approve public certificate issuance | Offline or mutually authenticated hybrid channel plus dual ML-DSA approval |
| Client to identity service | User login | Hybrid Transport Layer Security; controlled identity client or commissioned PQC-capable browser |
| Identity service to session broker | Prove user and second-factor result | Hybrid Transport Layer Security plus ML-DSA-signed, one-use assertion |
| Client to session broker | Bind user, device, and intended tunnel | Mutually authenticated hybrid Transport Layer Security plus device ML-DSA signature |
| Client to strongSwan gateway | Build the Virtual Private Network tunnel | Internet Key Exchange version 2 with classical plus ML-KEM key establishment, PQC-capable authentication, and no downgrade |
| Gateway to control plane | Admit, renew, or terminate a session | Mutually authenticated hybrid Transport Layer Security plus ML-DSA-signed request |
| Control plane to gateway | Send access policy | Signed full snapshot using ML-DSA and a traditional signature during migration |
| Gateway to firewall | Apply exact network permissions | Local protected channel plus ML-DSA-signed policy and signed apply receipt |
| Administrator to portal/Application Programming Interface | Enrol users/devices, approve, grant, revoke | Hybrid Transport Layer Security plus an ML-DSA signature made by the admin client for each change |
| Service to database | Read or change system state | Mutually authenticated hybrid Transport Layer Security; sensitive commands also use signed envelopes |
| Services to logging system | Send security evidence | Hybrid Transport Layer Security plus ML-DSA-signed batches and a tamper-evident hash chain |
| Backup service to backup store | Protect recovery data | AES-256-GCM encryption, ML-KEM-based key protection, and ML-DSA signature |
| Domain Name System traffic | Resolve protected application names | Inside the PQC tunnel; bootstrap uses fixed commissioned addresses or a PQC-protected resolver |

Transport Layer Security, shortened to **TLS**, protects a connection. Mutual
Transport Layer Security, shortened to **mTLS**, means both sides prove their
identity. An Application Programming Interface, shortened to **API**, is the
machine-facing set of requests used by the client and services.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-how-initial-trust-works"></a>
### How Initial Trust Works

The first connection cannot safely trust a root key delivered by that same
connection. Initial trust is therefore installed offline:

1. The HexDNS/HexShield trust team creates the offline Root Certificate
   Authority and root ML-DSA keys in a witnessed, dual-control ceremony using
   health-tested QRNG plus approved independent platform entropy.
2. It exports only public roots, public key identifiers, certificate status
   locations, rotation rules, and a signed public trust-bundle manifest.
3. The Secure Transmission release team verifies that material through a
   separate offline custody process.
4. The public trust bundle is embedded in the dual-signed Secure Transmission
   server and client releases.
5. A new server or client can therefore authenticate the HexDNS/HexShield trust
   service before sending its first enrollment request.
6. Before it has a certified long-term identity, the new component generates a
   temporary ML-DSA bootstrap key using its approved local operating-system
   DRBG. It signs the entropy/enrollment request with that temporary key.
7. A one-use bootstrap authorization binds that temporary public key to the
   pending server/device. It is not itself a long-term key and expires after use
   or a short time.
8. The temporary bootstrap key is deleted after the long-term certified
   identity is installed.

Root private keys never enter Secure Transmission. A root-key change requires
offline or separately established trust; an online service cannot make itself
trusted merely by sending a new root.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-how-qrng-is-actually-used"></a>
### How QRNG Is Actually Used

Quantum Random Number Generator, shortened to **QRNG**, output is entropy:
unpredictable input used to create keys. It is not automatically a key, a
certificate, or a tunnel secret.

The safe path is:

```text
QRNG device
  -> source-specific startup and continuous health tests
  -> min-entropy assessment
  -> approved conditioning
  -> recipient-bound one-use entropy package
  -> hybrid PQC Transport Layer Security
  -> approved local DRBG reseed/additional-input interface
       + operating-system cryptographic randomness
       + local hardware/TPM randomness where available
       + purpose and request context
  -> local ML-DSA/ML-KEM/traditional software key generation
```

Deterministic Random Bit Generator, shortened to **DRBG**, means a reviewed
cryptographic generator that turns entropy into the random values algorithms
need. Secure Transmission must use the selected cryptographic provider's
approved DRBG interface; it must not invent a mixing algorithm.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-required-entropy-package-fields"></a>
#### Required entropy-package fields

The separate Entropy API response contains:

```text
entropy_package_id
recipient_system_or_device_id
requested_purpose
qrng_source_id
qrng_generation
conditioned_random_value
claimed_entropy_strength
health_status
created_at
expires_at
request_nonce
correlation_id
ML-DSA signature
```

The package is encrypted to the requesting connection, signed, very
short-lived, unique, one-use, and bound to the recipient and purpose. The raw
value must never enter ordinary logs, PostgreSQL, DNS records, event snapshots,
support bundles or audit payloads. Audit stores only package ID, source
generation, purpose, timestamps, health decision and a non-secret receipt or
fingerprint where safe.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-why-qrng-is-mixed-with-local-entropy"></a>
#### Why QRNG is mixed with local entropy

Using two independent sources prevents either side from controlling the final
private key:

- if the QRNG source fails or is malicious, approved local randomness still
  contributes unpredictability;
- if the local random source fails, the QRNG contributes independent
  unpredictability; and
- the private key is generated locally, so the QRNG team cannot reconstruct it
  from the entropy package it supplied.

The QRNG contribution may help generate ML-DSA, ML-KEM, traditional identity,
recovery, release-signing and key-wrapping keys. It must never be reused as a
campus-wide key, sent as a “daily tunnel key,” written to DNS, or used directly
as an Advanced Encryption Standard key without the approved generation
construction.

A TPM-generated non-exportable key is normally generated using the TPM's own
approved random generator. External QRNG input cannot be claimed to contribute
to that key unless the exact TPM/provider mechanism supports and proves it.
QRNG directly contributes to the software-generated ML-DSA/ML-KEM keys and to
approved DRBG operations. PQC security does not depend on claiming that every
TPM key consumed QRNG output.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-current-hexdnshexshield-contract-boundary"></a>
#### Current HexDNS/HexShield contract boundary

The existing
[`OPERATIONS.md#ref-operations-33-hexdns-hexshield-integration-contract-pack`](OPERATIONS.md#ref-operations-33-hexdns-hexshield-integration-contract-pack)
correctly rejects raw entropy, seeds, private keys, PFX/PKCS #12 bundles,
passwords, OTP values and API tokens. That interface carries public
application, DNS and key-lifecycle metadata only.

QRNG entropy must therefore use a new isolated Entropy API. Certificate
requests use a separate Certificate API, and public rotation/status data uses a
Trust Metadata API. The current integration worker must remain unable to mount,
read or store entropy and private-key material.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-where-each-key-is-generated-stored-and-used"></a>
### Where Each Key Is Generated, Stored and Used

| Key or material | Generated by | Stored by | Used for | Sent elsewhere? |
| --- | --- | --- | --- | --- |
| Root CA private key | HexDNS/HexShield offline trust ceremony using QRNG plus independent entropy | Offline trust system under split custody | Sign issuing CAs and root revocation | Never |
| Root ML-DSA private key | HexDNS/HexShield offline trust ceremony | Offline trust system under split custody | Sign root trust bundles and ceremony evidence | Never |
| Issuing CA private keys | HexDNS/HexShield trust service | Hardened trust signing system | Sign device, gateway, server and service public certificates | Never |
| QRNG entropy package | HexDNS/HexShield QRNG service | In memory only at producer and recipient; destroyed after use | Additional entropy for one local key-generation purpose | Only to its bound recipient over the Entropy API |
| Client traditional device private key | Client TPM using its internal approved random generator; QRNG contribution only if the exact commissioned TPM/provider proves it | Non-exportable TPM key | Traditional device authentication and compatibility | Never |
| Client ML-DSA private key | Secure Transmission privileged client using an approved DRBG seeded from QRNG plus local entropy | AES-256-GCM-encrypted file; wrapping key sealed to TPM and service/boot state | Sign enrollment, login binding and protected requests | Never |
| Secure Transmission service ML-DSA key | Dedicated signing server using QRNG plus local entropy | Hardened keystore encrypted by a TPM-sealed wrapping key | Sign policies, admissions, events and receipts | Never; public key is published |
| Gateway identity private keys | Each strongSwan gateway locally | Gateway TPM-sealed/hardened keystore | Authenticate that gateway | Never |
| IKEv2/IPsec session keys | Client and strongSwan derive jointly during each hybrid handshake | Protected client/gateway/kernel memory for session lifetime | Encrypt one VPN session | Never transmitted or persisted |
| TLS session keys | The two TLS endpoints derive jointly during each hybrid handshake | Process memory for session lifetime | Encrypt one software connection | Never transmitted or persisted |
| Public certificates/trust keys | Corresponding owner plus HexDNS/HexShield CA signature | Public trust stores and registries | Verify identities and signatures | Yes; public by design |
| One-use bootstrap authorization | Enrollment authority | Pending enrollment record and protected client input until consumed | Authorize first enrollment only | Delivered once through approved custody |
| Password/TOTP secret | User and Identity Provider enrollment | Identity Provider's protected credential store | Human authentication | Never sent to Secure Transmission logs or gateways |

If a TPM cannot perform ML-DSA, the wording is **TPM-sealed software ML-DSA
key**, not “TPM-native ML-DSA.” The decrypted key may exist briefly in the
privileged service's protected memory while signing and must be cleared
immediately afterwards.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-how-keys-and-trust-are-rotated"></a>
### How Keys and Trust Are Rotated

The QRNG service may trigger fresh key generation, but it must not blindly push
replacement private keys into Secure Transmission.

Normal rotation is:

```text
1. Publish next public key and generation
2. Verify announcement with the currently trusted ML-DSA key
3. Keep current and next keys during a short controlled overlap
4. Generate the recipient's new private key locally using fresh QRNG plus local entropy
5. Submit only the new public key/CSR
6. Activate the new certificate/public key after acknowledgement
7. Retire and revoke the old key
8. Reject the old key after the overlap deadline
```

A rotation announcement includes owner, purpose, old and new key identifiers,
monotonic generation, public fingerprints, activation/retirement times and
signatures from the current and new trust path. Lower generations and
unexpected keys are rejected.

Emergency compromise removes the affected public key from trust, terminates
sessions, removes firewall tuples, increments the relevant security epoch and
requires a separately authenticated recovery path. Root rotation requires an
offline ceremony and release/trust-store update.

If central generation of a recoverable symmetric or service key is unavoidable,
the Key-Wrapping API must create a unique key per recipient and purpose, encrypt
it to that recipient's ML-KEM public key, sign the complete package with
ML-DSA, make delivery one-use, and delete transfer state after acknowledged
import. Root keys, client device private keys and ordinary tunnel session keys
must never use this delivery model.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-how-the-secure-transmission-server-is-initially-onboarded"></a>
### How the Secure Transmission Server Is Initially Onboarded

The server follows the same principle as a client: establish trust from
preinstalled public roots, obtain entropy, generate private keys locally, and
send only public keys for certification.

1. The dual-signed Secure Transmission release is installed on the commissioned
   control-plane and signing hosts.
2. The installer verifies the traditional signature, ML-DSA release signature,
   hashes, Software Bill of Materials and pinned HexDNS/HexShield public trust
   bundle.
3. An administrator creates a pending server record containing site, server,
   hostname, role, expected addresses, software measurement and expiry.
4. A short-lived one-use server bootstrap is delivered through the approved
   offline deployment custody process.
5. The server generates a temporary ML-DSA bootstrap key using its approved
   local DRBG and binds its public half to the one-use bootstrap.
6. The server authenticates the HexDNS/HexShield Trust Metadata and Entropy
   APIs using the pinned public roots and hybrid PQC TLS, and signs its request
   with the temporary bootstrap key.
7. It requests a one-use entropy package bound to the exact server, role and
   key-generation purpose.
8. Its approved DRBG combines the conditioned QRNG contribution with
   independent operating-system and TPM randomness.
9. It locally generates its traditional service key, ML-DSA signing key,
   ML-KEM key where the approved protocol requires a long-lived recipient key,
   and mTLS identity key.
10. Private keys are encrypted under TPM-sealed wrapping keys on the dedicated
   hosts; temporary plaintext exists only in protected process memory during an
   operation.
11. The server sends public keys, CSRs, attestation and non-secret entropy
    receipt metadata to the Registration Authority.
12. The HexDNS/HexShield trust platform verifies and approves the role, then
    returns public certificates and current revocation/trust information.
13. The server deletes the temporary bootstrap key after installing the
    certified long-term identity.
14. A second Secure Transmission administrator approves activation. The server
    receives its least-privilege service permissions and begins signed
    heartbeats.

PostgreSQL stores key IDs, public fingerprints, certificate serial numbers,
generations, states and audit receipts. It does not store raw QRNG output,
private keys, wrapping keys, session keys, passwords or OTP values.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-how-a-new-administrator-is-onboarded"></a>
### How a New Administrator Is Onboarded

An administrator is both a person and an approved administrative computer.
Making someone a Windows local administrator does not make them a Secure
Transmission administrator.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-first-administrators-the-foundation-ceremony"></a>
#### First administrators: the foundation ceremony

The first administrators are created during a controlled setup ceremony:

1. At least two authorised security officers meet in person in the secure
   administration area.
2. They verify the release signatures and hashes from independent copies.
3. They verify the public Root Certificate Authority and root ML-DSA trust
   bundle supplied through the HexDNS/HexShield team's offline ceremony.
   Certificate Authority is shortened to **CA**. Secure Transmission does not
   initialise or receive the root private keys.
4. They initialise Secure Transmission's own service-signing identities using
   fresh recipient-bound QRNG entropy mixed with independent local entropy.
5. No single person receives every recovery secret. Required recovery material
   is split between custodians.
6. They create two or more named emergency administrator identities, never one
   shared “admin” account.
7. Each administrator's dedicated workstation is inventoried and enrolled using
   the device process below.
8. Each administrator proves identity in person using employee records and an
   approved identity document or internal security procedure.
9. Each receives only the required Role-Based Access Control roles.
10. A second officer approves activation.
11. The ceremony record, public keys, QRNG package identifiers, versions,
    participants, and evidence are ML-DSA signed and stored offline and in the
    audit system. Raw QRNG output and private keys are not recorded.

Role-Based Access Control, shortened to **RBAC**, means permissions are grouped
by job. Suggested separate roles are:

- device registrar — creates pending device records;
- device approver — approves verified device enrollment;
- user registrar — creates or imports user records;
- access approver — approves application access;
- security administrator — handles revocation and trust policy;
- gateway operator — activates, drains, or disables gateway nodes;
- auditor — may inspect but not change security state.

One person should not be both registrar and final approver for their own
request.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-later-administrators"></a>
#### Later administrators

For every later administrator:

1. A manager or security owner raises a signed administrator request.
2. Human Resources or the authoritative identity team confirms employment and
   role.
3. The person receives a dedicated admin identity separate from their everyday
   user identity.
4. A dedicated admin workstation is enrolled and marked as an admin device.
5. The workstation is placed on the management network or must connect through
   an approved administrative tunnel.
6. The workstation obtains one recipient-bound entropy package and mixes it
   with Windows and TPM randomness to generate its local ML-DSA identity.
7. The workstation submits only its public key, Certificate Signing Request and
   attestation; the HexDNS/HexShield trust service returns the public
   certificate/trust result.
8. The administrator enrols Multi-Factor Authentication.
9. Two existing authorised administrators approve the requested roles.
10. The system activates the account only after verifying the person, device,
    PQC keys, second factor, approvals, and management location.

Multi-Factor Authentication, shortened to **MFA**, means using at least two
different proofs, such as a password plus a one-time code. A Time-Based
One-Time Password, shortened to **TOTP**, uses a shared secret and current
time. If TOTP is used, the secret must be generated with at least 256 bits of
entropy, shown only once over the PQC channel, and stored encrypted. A
PQC-capable hardware authenticator should replace it when the selected standard
and products are approved.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-every-administrator-action"></a>
#### Every administrator action

For a security-changing action, the admin client displays exactly what will
happen. The administrator confirms it, and the local privileged service signs
the exact request using the administrator/device ML-DSA key. The server checks:

- named administrator identity;
- approved administrator device;
- current MFA time;
- current role and permission;
- management network/location;
- request signature and one-use number;
- security and policy versions; and
- second approval where required.

The server signs the result and audit receipt. High-risk actions—new
administrators, root keys, global access, disabling security controls,
break-glass access, or large-scale revocation—require two different authorised
people and two independent signed approvals.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-how-a-normal-user-is-onboarded"></a>
### How a Normal User Is Onboarded

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-creating-the-person"></a>
#### Creating the person

1. Human Resources or the existing directory supplies an authoritative
   employment record over the PQC-protected integration channel.
2. The identity service creates a unique user identity. Shared accounts are
   prohibited.
3. A manager requests application roles for the employee.
4. An access approver approves only the required roles and expiry date.
5. The user receives a one-use activation package through an in-person,
   managed-device, or otherwise PQC-protected channel.
6. The user sets a password or activates the approved authentication method.
7. The user enrols MFA.
8. The user's account remains unable to reach applications until an approved
   enrolled device is also associated with the required access policy.

Passwords are stored using a memory-hard password derivation function such as
Argon2id with a unique salt. Passwords are not treated as the PQC identity
proof. The device ML-DSA signature, encrypted login channel, MFA, and short-lived
signed session provide the stronger binding.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-enrolling-the-users-computer"></a>
#### Enrolling the user's computer

1. A device registrar creates a pending record with asset number, serial
   number, hostname, owner, department, allowed operating system, and expiry.
2. A short-lived, one-use bootstrap package is produced.
3. The signed Secure Transmission installer is installed by device management
   or an authorised technician.
4. The client verifies both traditional and ML-DSA release signatures.
5. It generates a temporary ML-DSA bootstrap key using the approved Windows
   DRBG and binds its public half to the one-use bootstrap request.
6. Using the embedded public trust roots, one-use bootstrap, and temporary
   signed request, it authenticates the separate HexDNS/HexShield Entropy API
   over hybrid PQC TLS.
7. It obtains one signed, recipient-bound entropy package and feeds it, Windows
   cryptographic randomness and request context into the approved DRBG.
8. The TPM generates the non-exportable traditional device key using its own
   approved internal random generator. The client generates the software
   ML-DSA device key using the QRNG-assisted DRBG and seals its wrapping key to
   the TPM, service and approved boot state.
9. It destroys the entropy value from memory and deletes the temporary
   bootstrap key after the certified long-term identity is installed.
10. It sends only public keys, a Certificate Signing Request, device facts,
    entropy receipt metadata and attestation evidence over hybrid PQC TLS.
11. The Registration Authority verifies the bootstrap, hardware, keys, Secure
   Boot state, software version, inventory and entropy-package status without
   receiving the private keys or raw entropy.
12. A separate device approver accepts the device.
13. The external Certificate Authority issues public certificates. No private
    key or Personal Information Exchange file is distributed.
14. The device receives its group, public trust bundle and initial signed
    policy.

A Certificate Signing Request, shortened to **CSR**, contains the public key
and requested identity. A Registration Authority, shortened to **RA**, checks
the request before the CA issues a certificate. Personal Information Exchange,
usually called **PFX**, is a password-protected certificate/private-key bundle;
this project prohibits distributing PFX files to production clients.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-first-user-login"></a>
#### First user login

1. The user opens the Secure Transmission client.
2. The controlled PQC-capable login window contacts the local identity service
   using hybrid TLS.
3. The user enters their password and MFA proof.
4. The identity service returns a short-lived, one-use ML-DSA-signed result.
5. The client proves the device identity with both its traditional and ML-DSA
   keys.
6. The session broker binds the real user, real device, MFA time, posture,
   requested gateway, and policy version.
7. The broker returns a one-use tunnel admission signed with ML-DSA.
8. The PQC-capable Internet Key Exchange version 2 client creates the hybrid
   IPsec tunnel to strongSwan.
9. The gateway consumes the admission and assigns a unique tunnel address.
10. The firewall receives exact application permissions and confirms that they
    were applied before the client reports “Connected.”

OpenID Connect, shortened to **OIDC**, may still be used as the identity
workflow, but its browser, token-signing, and server components must support the
strict PQC profile. Otherwise the system uses opaque one-use tokens plus
ML-DSA-signed broker assertions rather than claiming that an ordinary
traditional JSON Web Token is PQC safe. A JSON Web Token, shortened to **JWT**,
is a signed set of identity claims.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-one-complete-request-from-start-to-finish"></a>
### One Complete Request from Start to Finish

This sequence shows how the trust and QRNG pieces fit into ordinary operation:

1. Long before login, the client installer receives the HexDNS/HexShield public
   roots through the offline signed release.
2. During device enrollment or a scheduled identity-key rotation, the client
   requests one unique entropy package. It generates its private keys locally
   and receives public certificates from the external Certificate Authority.
3. QRNG is not contacted for every application packet. It strengthens key
   generation/reseeding; it is not the live encryption service.
4. At login, the client verifies the Identity Provider through the pinned
   trust chain and hybrid PQC TLS.
5. The user completes MFA. The Identity Provider returns a short-lived
   ML-DSA-signed result.
6. The client signs the broker request with its device ML-DSA key. The broker
   verifies the user, device, certificate/revocation, posture, MFA and policy.
7. The broker returns a one-use ML-DSA-signed tunnel admission.
8. The client and strongSwan gateway perform a fresh hybrid IKEv2 exchange.
   They derive new temporary IPsec keys; neither DNS nor the QRNG service sends
   these tunnel keys.
9. The gateway binds the tunnel to the broker admission and unique tunnel
   address.
10. Secure Transmission signs the exact application policy. The gateway
    firewall verifies and applies it, then returns a signed apply receipt.
11. The user's protected application request crosses the IPsec tunnel,
    gateway exact-tuple firewall, protected VIP/proxy and server-edge firewall.
12. The response returns through the same path. Logs contain identities, key
    IDs, generations and decisions, but no private key, QRNG value, password,
    OTP or session key.
13. If trust, user, device, grant or certificate is revoked, Secure
    Transmission deletes the IKE/IPsec session and firewall state.

Thus the system is PQC-protected through hybrid channels and ML-DSA request
signatures, while QRNG has the narrower and safer role of contributing entropy
when keys are created or deliberately reseeded.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-how-the-vpn-tunnel-is-created"></a>
### How the VPN Tunnel Is Created

Virtual Private Network is shortened to **VPN**. Internet Protocol Security is
shortened to **IPsec**. Internet Key Exchange version 2 is shortened to
**IKEv2**.

The client and strongSwan gateway perform these steps:

1. They agree on the exact permitted algorithms.
2. They perform one classical key exchange and one ML-KEM key exchange.
3. They combine both secrets. Refusing ML-KEM ends the connection; there is no
   silent fallback.
4. Each side proves its identity using the commissioned PQC-capable
   authentication profile.
5. They create an IKE Security Association, which protects tunnel-management
   messages.
6. They create a Child Security Association, which protects application data.
7. The Linux kernel encrypts packets using AES-256-GCM.
8. Keys are replaced regularly and immediately after relevant security events.

Security Association is shortened to **SA**. It is the agreed set of keys,
algorithms, identities, addresses, and lifetime used to protect traffic.

strongSwan supports ML-KEM multiple key exchange, but the strict client must
also support it. The built-in Windows client is not sufficient for this
profile. The project must either commission a reviewed PQC-capable IKEv2 client
for Windows or limit the strict PQC release to supported strongSwan-capable
platforms. This is a release-blocking decision.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-what-the-firewall-does"></a>
### What the Firewall Does

The firewall does not merely ask, “Is this person connected to the VPN?” It
asks, “May this exact tunnel address reach this exact application address on
this exact protocol and port right now?”

Example:

```text
Allow:
tunnel address 10.90.1.25
to payroll application address 10.80.0.10
using Transmission Control Protocol port 443

Deny:
everything else
```

Transmission Control Protocol, shortened to **TCP**, is a common network
transport. A port identifies a particular network service.

There are four firewalls:

1. office network rules prevent direct routes to servers;
2. Windows Filtering Platform rules on the client stop leaks outside the
   tunnel;
3. nftables rules at the gateway enforce the user's exact application list;
4. server-edge and server-host rules allow only the approved gateway path.

Windows Filtering Platform is shortened to **WFP**. It is the Windows system
used to inspect and allow or block network traffic.

If a user is disabled, device is revoked, grant is removed, policy expires, or
gateway loses trustworthy state, the tunnel is closed, permission is removed,
and existing connection-tracking state is deleted. The safe failure mode is
deny, not allow.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-administration-and-user-lifecycle"></a>
### Administration and User Lifecycle

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-when-a-user-changes-department"></a>
#### When a user changes department

The authoritative directory sends a signed change. Existing grants are
recalculated. Permissions not valid for the new department are removed, active
sessions are rechecked, and affected firewall paths are closed.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-when-a-user-leaves"></a>
#### When a user leaves

The user identity is disabled, its security version increases, sessions and
tokens become invalid, tunnels are closed, and access is removed. The device is
returned, reassigned through a new enrollment, or revoked.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-when-an-administrator-changes-role-or-leaves"></a>
#### When an administrator changes role or leaves

Admin roles are removed first, all admin sessions are terminated, admin device
approval is removed if appropriate, certificates and PQC keys are revoked, and
break-glass credentials are reviewed. A second administrator verifies the
completion.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-when-a-device-is-lost"></a>
#### When a device is lost

The device is quarantined, both traditional and PQC public identities are
revoked, active sessions are killed, exact firewall paths are removed, and the
event is sent to the Security Information and Event Management system.

Security Information and Event Management is shortened to **SIEM**. It
collects and analyses security records.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-what-happens-if-qrng-or-the-trust-platform-is-unavailable"></a>
### What Happens if QRNG or the Trust Platform Is Unavailable

QRNG is used for fresh long-term key generation and rotation; it is not in the
ordinary application packet path.

The site must select and document one of these policies:

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-availability-preserving-policy"></a>
#### Availability-preserving policy

- reject unhealthy QRNG output and raise a security alarm;
- do not generate Root CA, Issuing CA, administrator, device or other
  high-value long-term keys until the QRNG incident is resolved;
- continue already established services using current valid certificates and
  the approved local operating-system DRBG where the security policy permits;
- allow new ephemeral TLS/IKE session keys only if the approved independent
  local entropy source remains healthy; and
- record the outage and every permitted exception in signed audit evidence.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-strict-qrng-required-policy"></a>
#### Strict QRNG-required policy

- pause new server, administrator, user-device and gateway enrollment;
- pause all long-term key generation and rotation;
- deny new sessions if policy explicitly requires a fresh QRNG contribution
  for each session;
- allow existing sessions only until their current authorization and policy
  leases expire; and
- never silently switch to a weaker profile.

A Trust Metadata, Certificate or revocation-service outage blocks new
enrollment and new trust decisions. Existing sessions may continue only within
short, pre-approved cached certificate, revocation and policy lifetimes. No
outage creates an allow-all state.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-what-must-be-built-or-changed"></a>
### What Must Be Built or Changed

The repository's control plane, device registry, policy engine, audit chain,
Windows service boundary, WFP compiler, and nftables reconciler remain useful.
The following work is mandatory:

1. Build or commission a Windows IKEv2 client supporting RFC 9370 multiple key
   exchanges, ML-KEM, and the accepted PQC authentication profile.
2. Add hybrid PQC TLS to every client/API and service-to-service connection.
3. Add ML-DSA signed envelopes and replay protection to every important
   request, response, policy, event, receipt, log batch, update, and backup.
4. Add traditional-plus-ML-DSA release verification before Windows
   Authenticode installation.
5. Add the sealed client ML-DSA keystore and approved server/HSM key design.
6. Commission a PQC-capable identity client and server/token profile.
7. Replace current traditional-only policy and firewall acknowledgement
   signatures with dual signatures during migration.
8. Create the dual-control first-admin ceremony and separate registrar/approver
   workflows.
9. Test downgrade, replay, key theft, expired requests, large PQC messages,
    fragmentation, failure, revocation, recovery, and load on target hardware.
10. Add separate Trust Metadata, Entropy, Certificate and optional Key-Wrapping
    contracts with the HexDNS/HexShield team; do not place secrets in the
    current event/snapshot integration.
11. Add the approved DRBG integration that mixes conditioned QRNG contribution
    with independent local entropy without exposing either source to logs or
    application persistence.
12. Add monotonic trust/key-generation state, current/next overlap, retirement,
    emergency revocation, entropy-package replay detection and signed receipts.
13. Add target-host tests proving TPM sealing, process-memory clearing,
    crash/core-dump behavior, recovery custody and rotation on every supported
    client and server platform.

The current same-LAN Windows/strongSwan package is therefore labeled
`LOCAL CLASSICAL IKEV2 VALIDATION - NOT PQC`. It uses the classical profile to
validate enrollment, machine-certificate authentication, IKEv2/IPsec, WFP and
protected DNS; it must not be used as evidence for ML-KEM or downgrade-safe
RFC 9370 negotiation.

Until the remaining items are implemented and independently tested, the
product may be called **PQC-target architecture**, not a completed
all-communications PQC product.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-short-name-glossary"></a>
### Short-Name Glossary

| Short name | Full form | Simple meaning |
| --- | --- | --- |
| AES-256-GCM | Advanced Encryption Standard, 256-bit, Galois/Counter Mode | Encrypts the actual data |
| API | Application Programming Interface | Requests exchanged by software |
| CA | Certificate Authority | Issues trusted certificates |
| CSR | Certificate Signing Request | Request containing a new public key |
| DNS | Domain Name System | Converts application names to addresses |
| DRBG | Deterministic Random Bit Generator | Reviewed generator that turns entropy into cryptographic random values |
| HSM | Hardware Security Module | Optional specialised device that protects important server keys; Secure Transmission will not build its own |
| IKEv2 | Internet Key Exchange version 2 | Creates and manages IPsec keys and sessions |
| IPsec | Internet Protocol Security | Encrypts network packets |
| JWT | JSON Web Token | Signed identity information |
| MFA | Multi-Factor Authentication | Two or more kinds of login proof |
| ML-DSA | Module-Lattice-Based Digital Signature Algorithm | Post-quantum signatures |
| ML-KEM | Module-Lattice-Based Key-Encapsulation Mechanism | Post-quantum key establishment |
| mTLS | Mutual Transport Layer Security | Both ends authenticate |
| OIDC | OpenID Connect | Standard user-login and identity protocol |
| PFX | Personal Information Exchange | Certificate/private-key bundle, prohibited here |
| PKI | Public Key Infrastructure | Certificates, authorities, revocation, and trust rules |
| PQC | Post-Quantum Cryptography | Cryptography intended to resist quantum attacks |
| QRNG | Quantum Random Number Generator | Physical source of entropy; not a shared key or tunnel protocol |
| RA | Registration Authority | Checks certificate requests |
| RBAC | Role-Based Access Control | Permissions based on assigned job roles |
| SA | Security Association | Agreed tunnel keys and rules |
| SHA-384 | Secure Hash Algorithm, 384-bit | Creates strong fingerprints |
| SIEM | Security Information and Event Management | Central security logging and analysis |
| TCP | Transmission Control Protocol | Common reliable network transport |
| TLS | Transport Layer Security | Encrypts a software connection |
| TOTP | Time-Based One-Time Password | Changing login code based on time |
| TPM | Trusted Platform Module | Hardware that protects a device key |
| VPN | Virtual Private Network | Encrypted path over a network |
| WFP | Windows Filtering Platform | Windows traffic-control system |

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-final-rule"></a>
### Final Rule

The product is complete only when every important communication—not just
application traffic—uses an accepted hybrid PQC encrypted channel, every
security-changing message has an ML-DSA signature and replay protection, and
there is no classical-only path that can quietly bypass those checks.

<a id="ref-architecture-41-layman-pqc-architecture-and-onboarding-primary-technical-references"></a>
### Primary Technical References

- [Initial end-to-end architecture](#ref-architecture-02-end-to-end-architecture)
- [StrongSwan/IPsec architecture direction](#ref-architecture-40-strongswan-ipsec-architecture-brief)
- [HexDNS/HexShield integration contract and secret-material boundary](OPERATIONS.md#ref-operations-33-hexdns-hexshield-integration-contract-pack)
- [PKI, Certificate Authority and QRNG design](#ref-architecture-07-pki-ca-qrng-key-management)
- [National Institute of Standards and Technology FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [National Institute of Standards and Technology FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [National Institute of Standards and Technology SP 800-90B — entropy sources](https://csrc.nist.gov/pubs/sp/800/90/b/final)
- [National Institute of Standards and Technology SP 800-90C — random-bit-generator constructions](https://csrc.nist.gov/pubs/sp/800/90/c/final)
- [OpenSSL 3.5 post-quantum support](https://openssl-library.org/post/2025-04-08-openssl-35-final-release/)
- [OpenSSL hybrid Transport Layer Security groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [strongSwan 6 multiple key exchanges and ML-KEM](https://docs.strongswan.org/docs/latest/news/whatsNew.html)
- [strongSwan Windows interoperability limits](https://docs.strongswan.org/docs/latest/interop/windowsClients.html)
- [RFC 9370 — Multiple Key Exchanges in IKEv2](https://www.rfc-editor.org/rfc/rfc9370.html)


<!-- reference-chapter:ref-architecture-air-gapped-campus-secure-transmission-implementation-plan -->
<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan"></a>

## Air-Gapped Campus Secure Transmission Implementation Plan

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


> Status: architecture background and master narrative. For implemented software scope and any resolved traffic-path ambiguity, `STATUS.md#ref-operations-23-implemented-platform-and-production-boundary` is canonical. For executable deployment and troubleshooting, use `OPERATIONS.md#ref-operations-24-forward-deployment-engineer-manual`.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-1-purpose"></a>
### 1. Purpose

The goal is to move an air-gapped campus from direct HTTP access by IP address to a controlled, named, encrypted, identity-aware access model.

Target outcome:

- Users access ERP and industrial applications by local domain names, not raw IP addresses.
- Applications are exposed through HTTPS, even if some legacy backends initially remain HTTP.
- Every client-to-application session passes through the Secure Transmission Cluster.
- Direct client access to server IPs is blocked by default at the switch, router, firewall, and server layers.
- Access decisions use both device identity and user identity.
- The campus runs its own local DNS, local PKI, local certificate lifecycle, local identity services, local logs, and local administration without any internet dependency.
- Cryptography is designed for post-quantum migration, using ML-KEM where it is practical and hybrid classical plus post-quantum key establishment where compatibility matters.

This is best understood as a private zero-trust access fabric for an air-gapped industrial campus. The diagram in this folder shows the right high-level shape:

```text
Clients -> Client Switch -> Secure Transmission Cluster -> Core Switch -> Server Farm

Secure Transmission Cluster:
  Load Balancer
  VPN Gateway
  Firewall
  DNS
  Authorization and Application Registry
  Logging Service
```

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-2-important-design-principles"></a>
### 2. Important Design Principles

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-21-no-trust-because-of-lan-location"></a>
#### 2.1 No Trust Because Of LAN Location

Being plugged into the campus LAN must not automatically grant application access. NIST SP 800-207 describes zero trust as moving defense away from static network perimeters and requiring authentication and authorization of both subject and device before a session is established. This fits the campus requirement exactly: local network access is only transport, not trust.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-22-application-access-not-flat-network-access"></a>
#### 2.2 Application Access, Not Flat Network Access

The VPN gateway should not give users broad subnet access. It should grant access to specific applications. For example:

- A finance user on an approved laptop can access `erp.campus.internal`.
- A maintenance engineer on an approved workstation can access `scada-view.campus.internal`.
- The same device or user cannot access other applications unless policy explicitly allows it.

This is closer to ZTNA/application VPN than a traditional full-tunnel VPN.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-23-default-deny-everywhere"></a>
#### 2.3 Default Deny Everywhere

Default deny must exist at multiple layers:

- Access switch: only enrolled devices are admitted to production VLANs.
- Client VLAN ACL: clients can reach only DNS, NTP, identity, certificate endpoints, and the VPN/load-balancer VIPs.
- Core switch or firewall: clients cannot route directly to server farm VLANs.
- Server farm firewall: backend applications accept traffic only from the Secure Transmission Cluster.
- Host firewall on servers: application ports allow only gateway/firewall source IPs.

If one control is misconfigured, the next layer should still prevent bypass.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-24-wrap-legacy-http-without-breaking-operations"></a>
#### 2.4 Wrap Legacy HTTP Without Breaking Operations

Many ERP and industrial applications cannot be changed quickly. The practical migration path is:

1. Publish a new HTTPS FQDN through the load balancer or reverse proxy.
2. Terminate TLS at the Secure Transmission Cluster.
3. Proxy to the legacy HTTP backend over a protected server VLAN.
4. Later, enable TLS or mTLS from the gateway to the backend server.

This gives users HTTPS quickly without forcing immediate ERP code changes.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-25-quantum-resistant-but-compatibility-aware"></a>
#### 2.5 Quantum-Resistant, But Compatibility-Aware

ML-KEM is a key-encapsulation mechanism, not a bulk data encryption algorithm. It is used to establish a shared secret; the actual traffic encryption should still use strong symmetric algorithms such as AES-256-GCM or ChaCha20-Poly1305.

Recommended approach:

- Use TLS 1.3 for browser-facing HTTPS. Use mTLS where client-certificate UX is acceptable, and for service-facing links.
- Use hybrid classical plus ML-KEM key establishment inside the custom VPN tunnel where you control both client and gateway.
- Use ML-KEM-768 as the default post-quantum KEM profile unless performance or policy requires another level.
- Keep classical ECDSA/RSA certificate compatibility for normal browsers and operating systems, while building a post-quantum-capable identity path in the VPN client and gateway.
- Pilot ML-DSA signatures for device attestations, signed policy bundles, and future certificate profiles, but do not depend on browser support for PQC X.509 until the campus client stack is proven to support it.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-3-target-network-zones"></a>
### 3. Target Network Zones

Create explicit zones and map them to VLANs or VRFs. Exact IDs can be adjusted to the customer's existing network.

| Zone | Example VLAN | Example CIDR | Purpose |
| --- | ---: | --- | --- |
| Office clients | 10 | `10.10.10.0/24` | Normal user workstations |
| Industrial operator clients | 20 | `10.10.20.0/24` | Operator consoles and plant-floor clients |
| Maintenance clients | 30 | `10.10.30.0/24` | Engineering and maintenance workstations |
| Server farm ERP | 40 | `10.20.40.0/24` | ERP backend servers |
| Server farm industrial apps | 41 | `10.20.41.0/24` | SCADA viewers, MES, historians, dashboards |
| Trust services | 50 | `10.30.50.0/24` | DNS, CA, identity, registry |
| VPN tunnel pool | 60 | `10.40.60.0/24` | Addresses assigned to secure client sessions |
| Cluster internal | 61 | `10.40.61.0/24` | Gateway to firewall to backend transit |
| Logging/SIEM | 70 | `10.50.70.0/24` | Log collectors, SIEM, archive |
| Management/OOB | 80 | `10.60.80.0/24` | Admin access to appliances and servers |
| HA/heartbeat | 90 | `10.70.90.0/24` | Cluster replication and failover |
| Quarantine | 100 | `10.99.100.0/24` | Unknown, noncompliant, or revoked devices |

For stronger separation, put client zones, server zones, trust services, and management into separate VRFs. Route between VRFs only through the Secure Transmission firewall.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-4-physical-and-logical-network-placement"></a>
### 4. Physical And Logical Network Placement

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-41-recommended-placement"></a>
#### 4.1 Recommended Placement

Place the Secure Transmission Cluster between client networks and server farm access. The cleanest model is:

```text
Access Switches
  -> Distribution/Core Switch
  -> Secure Transmission Firewall/VPN/LB VIP
  -> Server Farm Firewall Interface
  -> Server Farm Switches
  -> ERP and Industrial Application Servers
```

The server farm default gateway should preferably live on the Secure Transmission firewall or on a firewall-controlled SVI, not on the general core switch. This makes bypass much harder.

If the existing campus cannot move server gateways immediately, enforce bypass prevention with:

- Core switch ACLs blocking client VLANs from server VLANs.
- Policy-based routing sending application flows to the Secure Transmission Cluster.
- Server host firewalls allowing application ports only from cluster source IPs.
- A migration plan to eventually move server VLAN gateways behind the firewall.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-42-access-switch-configuration"></a>
#### 4.2 Access Switch Configuration

On client-facing access switches:

- Enable 802.1X for managed devices.
- Use MAC Authentication Bypass only for legacy devices that cannot run 802.1X, and place them into restricted VLANs.
- Use dynamic VLAN assignment from the local RADIUS/identity service.
- Enable DHCP snooping, Dynamic ARP Inspection, IP Source Guard, BPDU Guard, and storm control where supported.
- Disable unused ports.
- Restrict trunk ports to only required VLANs.
- Send switch authentication and port-security logs to the local logging service.

Unknown devices should land in the quarantine VLAN. They should be able to reach only the enrollment portal, DNS, NTP, and remediation services.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-43-core-switch-configuration"></a>
#### 4.3 Core Switch Configuration

The core switch should not be the trust decision point; it should enforce coarse segmentation.

Core switch rules:

- No route from client VLANs to server farm VLANs except through the Secure Transmission Cluster.
- Permit client VLANs to reach:
  - Internal DNS resolvers.
  - Internal NTP.
  - VPN gateway VIPs.
  - Certificate revocation and enrollment endpoints.
  - Identity provider endpoints.
- Deny direct traffic from client VLANs to ERP and industrial server IP ranges.
- Deny direct traffic from maintenance VLANs to production server VLANs unless a controlled jump workflow is used.
- Allow management/OOB VLAN access only from privileged admin workstations or jump hosts.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-44-server-farm-configuration"></a>
#### 4.4 Server Farm Configuration

For every application server:

- Default gateway should point to the security firewall where possible.
- Host firewall should allow inbound app ports only from Secure Transmission Cluster addresses.
- Management ports should be reachable only from the management VLAN or jump host.
- Backend HTTP should be allowed only from the reverse proxy/gateway.
- Backend TLS/mTLS should be the long-term target.

For legacy systems that cannot run a host firewall, place them behind a server-farm firewall segment.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-5-dns-and-local-domain-registry"></a>
### 5. DNS And Local Domain Registry

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-51-naming-strategy"></a>
#### 5.1 Naming Strategy

Use one local namespace for the air-gapped campus.

Best options:

1. Use a subdomain of a domain the organization owns, such as `campus.company.example`.
2. Use `.internal`, such as `campus.internal`, if the customer wants a private-use namespace that will not be delegated in the public DNS root.

Avoid `.local` for normal unicast DNS. RFC 6762 assigns `.local` special multicast DNS behavior, so it can cause resolution conflicts on Windows, Linux, macOS, printers, and industrial devices.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-52-dns-architecture"></a>
#### 5.2 DNS Architecture

Deploy at least two authoritative DNS servers and two recursive/caching DNS resolvers inside the trust services zone.

In a true no-internet campus:

- Disable external forwarders.
- Disable root hints or make sure they cannot leak traffic.
- Host only approved internal zones.
- Provide reverse DNS for private address ranges.
- Log queries locally.
- Use DNS views only if needed; otherwise keep a single clear internal namespace.
- Sign critical zones with DNSSEC if the operational team can maintain keys safely.

Example records:

```text
erp.campus.internal              A/CNAME -> lb-vip.campus.internal
mes.campus.internal              A/CNAME -> lb-vip.campus.internal
historian.campus.internal        A/CNAME -> lb-vip.campus.internal
vpn.campus.internal              A      -> 10.30.50.20
ca.campus.internal               A      -> 10.30.50.30
ocsp.campus.internal             A      -> 10.30.50.31
registry.campus.internal         A      -> 10.30.50.40
logs.campus.internal             A      -> 10.50.70.10
```

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-53-local-registry-service"></a>
#### 5.3 Local Registry Service

The "domain name registry" should be an internal registry and approval workflow, not a public internet registry.

It should store:

- Application name.
- FQDN.
- Owner and approving authority.
- Backend IPs and ports.
- Certificate profile.
- TLS mode: edge TLS, re-encrypt, or mTLS to backend.
- Allowed users/groups.
- Allowed device groups.
- Allowed source VLANs or locations.
- Criticality and logging requirements.
- Change history and approval trail.

When an application is approved, the registry should automatically or semi-automatically create:

- DNS record.
- Load balancer virtual service.
- Certificate request.
- Firewall policy object.
- Logging policy.
- Access policy entry.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-6-local-certificate-authority-and-pki"></a>
### 6. Local Certificate Authority And PKI

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-61-ca-hierarchy"></a>
#### 6.1 CA Hierarchy

Use a standard private PKI hierarchy:

```text
Offline Root CA
  -> Server TLS Issuing CA
  -> Device Identity Issuing CA
  -> User/Smartcard Issuing CA
  -> VPN Gateway Issuing CA
  -> Code Signing / Update Signing CA
  -> Logging / Timestamping CA
```

The root CA should be offline, physically protected, and used only during ceremonies. Issuing CAs can be online but should run in hardened systems with HSM-backed keys.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-62-certificate-types"></a>
#### 6.2 Certificate Types

Issue separate certificate profiles:

- Server TLS certificates for `*.campus.internal` or individual application FQDNs.
- Device certificates bound to TPM/private key storage where possible.
- User certificates for smart card or certificate-based login if the customer wants strong local MFA.
- VPN gateway certificates.
- Service-to-service mTLS certificates.
- Code-signing certificates for offline update packages and policy bundles.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-63-revocation"></a>
#### 6.3 Revocation

Because there is no internet, revocation must be fully local:

- Internal OCSP responders: `ocsp.campus.internal`.
- Internal CRL distribution points: `crl.campus.internal`.
- Short-lived certificates for high-risk identities.
- Immediate policy deny-listing in the VPN/policy engine so access can be revoked even before CRL/OCSP clients refresh.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-64-qrng-use"></a>
#### 6.4 QRNG Use

QRNG should be used as a high-quality entropy source, not as a magic replacement for key management.

Recommended pattern:

1. QRNG feeds an entropy collection service.
2. Entropy source is validated and monitored using health tests and entropy estimation.
3. QRNG output is mixed with platform entropy.
4. A vetted DRBG generates operational randomness for key generation and protocols.
5. QRNG health failures trigger alarms and automatic fallback to approved platform entropy sources.

NIST SP 800-90B is the relevant reference for entropy-source design, requirements, and validation testing.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-65-key-management"></a>
#### 6.5 Key Management

Follow a formal key lifecycle:

- Key generation ceremony.
- Key ownership assignment.
- Key usage policy.
- Backup and escrow policy for CA keys only where appropriate.
- Split knowledge and dual control for root CA operations.
- HSM or TPM protection.
- Rotation schedule.
- Compromise response plan.
- Destruction and archival procedure.

NIST SP 800-57 Part 1 is the reference for general key-management guidance.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-7-post-quantum-cryptography-plan"></a>
### 7. Post-Quantum Cryptography Plan

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-71-practical-meaning-of-ml-kem"></a>
#### 7.1 Practical Meaning Of ML-KEM

NIST FIPS 203 standardizes ML-KEM for establishing shared secret keys. The shared secret is then used with symmetric cryptography for encryption and authentication.

For this campus:

- Use ML-KEM in the VPN handshake, where you control both client and gateway software.
- Prefer a hybrid handshake such as `X25519 + ML-KEM-768`, so the session remains protected if either the classical or the post-quantum component later has an issue.
- Derive session keys through a conservative KDF using both shared secrets.
- Use AES-256-GCM or ChaCha20-Poly1305 for traffic encryption.
- Rotate session keys regularly and on re-authentication.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-72-signatures"></a>
#### 7.2 Signatures

NIST FIPS 204 standardizes ML-DSA for digital signatures, and FIPS 205 standardizes SLH-DSA as a stateless hash-based signature option.

Recommended campus use:

- Continue classical X.509 server certificates for browser compatibility.
- Use ML-DSA for signed policy bundles, software updates, device attestations, and internal APIs where both sides support it.
- Plan a future PQC certificate profile, but do not make ERP browser access depend on immature client support.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-73-crypto-boundary"></a>
#### 7.3 Crypto Boundary

There should be two layers:

1. Browser/application layer:
   - HTTPS using local CA certificates.
   - Compatible with standard browsers.
   - TLS 1.3 preferred.

2. Secure tunnel layer:
   - Client agent to VPN gateway.
   - Mutual device authentication.
   - User-bound session.
   - Hybrid classical plus ML-KEM key establishment.
   - Per-application authorization.

This allows post-quantum protection without waiting for every browser, ERP server, and industrial application to support PQC certificates directly.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-8-vpn-gateway-and-access-flow"></a>
### 8. VPN Gateway And Access Flow

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-81-client-enrollment"></a>
#### 8.1 Client Enrollment

Before a device can access applications:

1. Device is inventoried: serial number, MAC addresses, hostname, OS, owner, department, location.
2. Device generates a private key in TPM or secure storage.
3. Device submits CSR to local CA through an enrollment workflow.
4. Admin or automated policy approves enrollment.
5. Device receives a device certificate and VPN client configuration.
6. Device is mapped into a device group, such as `Finance-Laptops`, `Operator-Consoles`, or `Maintenance-Workstations`.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-82-user-identity"></a>
#### 8.2 User Identity

Use a local identity provider because the campus has no internet.

Possible choices:

- Existing on-prem Active Directory.
- FreeIPA/LDAP/Kerberos.
- Local Keycloak or similar OIDC/SAML provider.
- Smart card/PIV-style certificate login if the customer wants strong local MFA.

Recommended MFA options for no-internet environments:

- Smart card plus PIN.
- FIDO2 security key if supported fully locally.
- Offline TOTP backed by local identity service.
- Privileged access workstation plus certificate.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-83-session-establishment"></a>
#### 8.3 Session Establishment

Typical flow:

```text
1. User opens https://erp.campus.internal.
2. DNS resolves erp.campus.internal to the Secure Transmission load balancer VIP.
3. Client VPN agent establishes or reuses a secure tunnel to vpn.campus.internal.
4. Gateway validates device certificate and revocation status.
5. User authenticates to local identity provider.
6. Policy engine checks user, device, posture, VLAN/location, time, and app policy.
7. If allowed, gateway creates an application-scoped session.
8. Firewall opens or matches only the required path from gateway to backend.
9. Gateway proxies traffic to the ERP backend.
10. Logs are written for DNS, auth, VPN, firewall, and application access.
```

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-84-policy-decision"></a>
#### 8.4 Policy Decision

Access should require all of these to be true:

- Device is enrolled.
- Device certificate is valid and not revoked.
- Device posture is acceptable.
- User identity is valid.
- User is assigned to the application.
- Device group is assigned to the application.
- Source VLAN/location is acceptable.
- Request is within allowed time window if applicable.
- Backend application is registered and enabled.

Example policy:

```yaml
application: erp.campus.internal
allowed_user_groups:
  - Finance
  - ERP-Admins
allowed_device_groups:
  - Managed-Laptops
  - Finance-Workstations
allowed_source_zones:
  - Office clients
authentication:
  user_mfa: required
  device_certificate: required
transport:
  require_vpn: true
  backend_mode: http_initial_tls_edge
logging:
  log_session_start: true
  log_denied_requests: true
  log_admin_actions: true
```

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-9-load-balancer-and-reverse-proxy"></a>
### 9. Load Balancer And Reverse Proxy

The load balancer provides stable virtual IPs and application publishing.

Functions:

- HTTPS listener per application FQDN.
- TLS certificate selection via SNI.
- HTTP to HTTPS redirect for user convenience, but only on the cluster VIP.
- Authentication handoff to VPN/policy service.
- Reverse proxy to backend servers.
- Health checks.
- Rate limiting.
- Header normalization.
- Optional WAF rules for ERP and web applications.

Migration modes:

| Mode | Client to Cluster | Cluster to Backend | When to use |
| --- | --- | --- | --- |
| Edge TLS | HTTPS | HTTP | First migration for legacy HTTP apps |
| Re-encrypt | HTTPS | HTTPS | When backend supports TLS |
| mTLS backend | HTTPS/mTLS | mTLS | Target state for high-value applications |

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-10-firewall-policy-model"></a>
### 10. Firewall Policy Model

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-101-baseline-rules"></a>
#### 10.1 Baseline Rules

Client VLANs:

- Allow to DNS resolvers: UDP/TCP 53.
- Allow to NTP: UDP 123.
- Allow to VPN/load-balancer VIPs: required tunnel and HTTPS ports.
- Allow to CA/OCSP/CRL endpoints.
- Allow to identity provider.
- Deny to server farm subnets.
- Deny to management subnets.
- Deny unknown east-west traffic.

Server VLANs:

- Allow application ports only from Secure Transmission Cluster addresses.
- Allow logs to logging service.
- Allow DNS/NTP to trust services.
- Allow management only from management jump hosts.
- Deny direct client access.

Management VLAN:

- Allow only privileged admin workstations or jump hosts.
- Require MFA.
- Log all admin access.
- No general browsing or email.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-102-per-application-rules"></a>
#### 10.2 Per-Application Rules

For each registered application:

```text
Source: Secure Transmission Gateway internal IPs
Destination: Application backend IPs
Service: Required backend port only
Schedule: As required
Logging: Enabled
Default: Deny all else
```

Do not create broad rules such as "gateway to entire server farm any port" except during temporary discovery windows.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-11-administrative-and-application-registry"></a>
### 11. Administrative And Application Registry

The registry is the control plane for the whole system.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-111-core-objects"></a>
#### 11.1 Core Objects

Applications:

- Name.
- FQDN.
- Business owner.
- Technical owner.
- Criticality.
- Backend IPs.
- Backend protocol and ports.
- TLS mode.
- Required user groups.
- Required device groups.
- Logging level.
- Approval status.

Devices:

- Device ID.
- Serial number.
- Hostname.
- MAC addresses.
- Certificate serial number.
- Owner.
- Device group.
- Compliance state.
- Last seen.
- Revocation state.

Users and groups:

- User ID.
- Department.
- Role.
- Group memberships.
- MFA state.
- Privileged status.

Policies:

- Application.
- Allowed users/groups.
- Allowed devices/groups.
- Allowed source zones.
- Conditions.
- Action: allow, deny, step-up auth, quarantine.

Sessions:

- User.
- Device.
- Application.
- Source IP/VLAN.
- Tunnel ID.
- Start/end time.
- Decision.
- Bytes transferred.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-112-admin-workflow"></a>
#### 11.2 Admin Workflow

Registering a new application:

1. Application owner submits request.
2. Network/security team reviews backend IP, port, and criticality.
3. DNS name is reserved.
4. Certificate is issued.
5. Load balancer virtual service is created.
6. Firewall rule is created.
7. Access policy is attached to users and device groups.
8. Test users validate access.
9. Application is published.
10. Logs are reviewed for bypass attempts and failed policy decisions.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-113-change-control"></a>
#### 11.3 Change Control

Every change should have:

- Requestor.
- Approver.
- Timestamp.
- Diff of policy or DNS/firewall/certificate change.
- Rollback plan.
- Audit log entry.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-12-logging-monitoring-and-forensics"></a>
### 12. Logging, Monitoring, And Forensics

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-121-what-to-log"></a>
#### 12.1 What To Log

Collect:

- DNS queries and zone changes.
- CA issuance, renewal, and revocation.
- VPN handshakes and failures.
- User authentication events.
- Device posture results.
- Policy decisions.
- Firewall allows and denies.
- Load balancer access logs.
- Admin actions.
- Server authentication logs.
- Switch 802.1X/MAB and port-security events.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-122-log-architecture"></a>
#### 12.2 Log Architecture

Use local-only logging:

```text
Devices/Switches/Firewalls/Gateways
  -> Local syslog collectors
  -> SIEM/correlation engine
  -> Immutable archive/WORM storage
  -> Offline backup
```

Time synchronization is critical. Use a local NTP source, ideally GPS or another approved internal time source. Without accurate time, certificate validation, revocation, and incident forensics become unreliable.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-123-alerts"></a>
#### 12.3 Alerts

Alert on:

- Direct attempts from client VLANs to server VLANs.
- Repeated denied application access.
- Revoked certificates attempting connection.
- New unmanaged devices on production switch ports.
- DNS queries for unregistered application names.
- Backend server receiving traffic from non-cluster sources.
- CA key or HSM errors.
- QRNG entropy health failures.
- Admin policy changes outside change windows.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-13-development-plan"></a>
### 13. Development Plan

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-131-main-software-components"></a>
#### 13.1 Main Software Components

Build or integrate the following:

- Client agent:
  - Device certificate handling.
  - Secure tunnel handshake.
  - User login integration.
  - Device posture reporting.
  - Per-application routing/proxying.

- VPN gateway:
  - Mutual device authentication.
  - Hybrid classical plus ML-KEM handshake.
  - Session key derivation.
  - Per-application tunnel enforcement.
  - High availability.

- Policy engine:
  - User/device/app authorization.
  - ABAC/RBAC rules.
  - Policy versioning.
  - Decision logs.

- Application registry:
  - Application inventory.
  - DNS/certificate/load-balancer/firewall object orchestration.
  - Approval workflow.
  - API for automation.

- DNS service:
  - Authoritative internal zones.
  - Registry-backed zone updates.
  - Query logging.
  - Optional DNSSEC.

- CA service:
  - Issuance workflow.
  - Device enrollment.
  - Server certificate lifecycle.
  - CRL/OCSP.
  - HSM integration.

- Admin portal:
  - Application onboarding.
  - Device inventory.
  - Access policy management.
  - Session visibility.
  - Audit reports.

- Logging pipeline:
  - Normalized event model.
  - Immutable storage.
  - Search and reporting.
  - Alert rules.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-132-suggested-internal-apis"></a>
#### 13.2 Suggested Internal APIs

Application registration:

```http
POST /api/applications
{
  "name": "ERP",
  "fqdn": "erp.campus.internal",
  "backends": [
    {"ip": "10.20.40.21", "port": 8080, "protocol": "http"}
  ],
  "tls_mode": "edge_tls",
  "owners": ["erp-owner"],
  "allowed_user_groups": ["Finance", "ERP-Admins"],
  "allowed_device_groups": ["Managed-Laptops"]
}
```

Policy decision:

```http
POST /api/policy/decide
{
  "user": "user123",
  "device": "device456",
  "application": "erp.campus.internal",
  "source_zone": "office_clients",
  "device_posture": "compliant"
}
```

Decision response:

```json
{
  "decision": "allow",
  "session_ttl_seconds": 3600,
  "backend_pool": "erp_pool",
  "logging_level": "full"
}
```

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-133-secure-development-in-an-air-gap"></a>
#### 13.3 Secure Development In An Air Gap

Because the customer has no internet:

- Maintain an internal source repository.
- Maintain an internal package/dependency mirror.
- Import dependencies only through a controlled offline media process.
- Sign all build artifacts.
- Keep an internal SBOM for every release.
- Scan dependencies and binaries using an offline vulnerability database.
- Use reproducible build procedures where possible.
- Sign client updates with the code-signing CA.
- Require admin approval before updates are published to production.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-14-high-availability-and-resilience"></a>
### 14. High Availability And Resilience

The Secure Transmission Cluster should not be a single point of failure.

Minimum production design:

- Two load balancers or one HA pair.
- Two VPN gateway nodes.
- Two firewall nodes.
- Two DNS resolvers and two authoritative DNS servers.
- Two OCSP/CRL endpoints.
- Replicated registry/policy database.
- Separate management and HA networks.
- UPS-backed power.
- Offline backups.
- Tested restore procedure.

Failover options:

- VRRP/HSRP for VIPs.
- Dynamic routing with the core if the customer supports it.
- Active/passive firewall pair for simpler operations.
- Active/active VPN gateways behind the load balancer.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-15-migration-from-current-httpip-access"></a>
### 15. Migration From Current HTTP/IP Access

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-phase-1-discovery"></a>
#### Phase 1: Discovery

Inventory:

- Applications and owners.
- Current URLs and raw IP access patterns.
- Server IPs, ports, and protocols.
- VLANs and routing paths.
- User groups.
- Device types.
- Shared accounts.
- Hardcoded IPs in clients, scripts, and integrations.
- Operational constraints for industrial systems.

Deliverables:

- Application inventory.
- Network flow matrix.
- VLAN/VRF map.
- Risk-ranked migration order.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-phase-2-trust-foundation"></a>
#### Phase 2: Trust Foundation

Deploy:

- Internal DNS.
- Internal PKI.
- Local identity provider integration.
- Local NTP.
- Logging service.
- Management jump host.

Do not enforce blocking yet. First prove the trust services work.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-phase-3-pilot-one-application"></a>
#### Phase 3: Pilot One Application

Pick a low-risk but real application.

Steps:

1. Register FQDN.
2. Issue certificate.
3. Publish HTTPS VIP.
4. Proxy to HTTP backend.
5. Enroll pilot devices.
6. Create user and device policy.
7. Test access through VPN gateway.
8. Confirm direct IP access still works only during pilot.
9. Review logs.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-phase-4-enforce-bypass-blocking-for-pilot"></a>
#### Phase 4: Enforce Bypass Blocking For Pilot

For the pilot app:

- Block direct client-to-server IP path.
- Allow only gateway-to-backend.
- Confirm app still works through FQDN.
- Test unauthorized user denial.
- Test revoked device denial.
- Test server receiving non-cluster traffic is blocked.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-phase-5-scale-application-onboarding"></a>
#### Phase 5: Scale Application Onboarding

Migrate applications in batches:

1. ERP read-only modules.
2. ERP transactional modules.
3. Reporting and dashboards.
4. Industrial web applications.
5. Maintenance tools.
6. High-risk privileged interfaces.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-phase-6-campus-wide-enforcement"></a>
#### Phase 6: Campus-Wide Enforcement

Once all critical applications are registered:

- Remove broad legacy ACLs.
- Enforce default-deny client-to-server routing.
- Move server VLAN gateways behind firewall where possible.
- Require managed device certificates.
- Disable IP-based shortcuts.
- Monitor for bypass attempts.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-16-acceptance-tests"></a>
### 16. Acceptance Tests

Security tests:

- Unregistered device cannot access production apps.
- Registered device without approved user cannot access app.
- Approved user on unapproved device cannot access app.
- Approved user and device can access only assigned apps.
- Direct `http://server-ip` from client VLAN fails.
- Direct `https://server-ip` from client VLAN fails.
- Server accepts app traffic only from cluster source IPs.
- Revoked certificate is denied.
- Disabled user is denied.
- DNS name for unregistered app does not resolve.
- External DNS forwarding is impossible.
- Logs show the full path of each access decision.

Resilience tests:

- One VPN gateway node fails.
- One DNS server fails.
- One firewall node fails.
- OCSP endpoint fails and clients use CRL fallback.
- Registry database replica fails.
- Restore from backup succeeds.

Operational tests:

- New application can be onboarded through workflow.
- Certificate renewal works without internet.
- Client update package installs only when signed.
- Admin change is auditable.
- Quarantine VLAN workflow works.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-17-key-risks-and-mitigations"></a>
### 17. Key Risks And Mitigations

| Risk | Mitigation |
| --- | --- |
| Legacy ERP breaks behind reverse proxy | Test headers, redirects, cookies, absolute URLs, WebSockets, file uploads, and session timeout behavior in pilot |
| Hardcoded IP access remains | Use DNS migration plus switch/core/firewall ACLs and server host firewall |
| Browser does not support PQC certificates | Put PQC in the VPN tunnel first; keep browser HTTPS compatible |
| QRNG failure blocks operations | Treat QRNG as one entropy source with health checks and fallback |
| CA compromise | Offline root, HSM-backed issuing CAs, split knowledge, short-lived certs, revocation drills |
| Admin lockout | Break-glass account stored offline with dual control and audit |
| Single cluster outage blocks all apps | HA cluster, redundant links, tested failover |
| No internet means stale patches | Controlled offline update process, internal mirrors, signed packages, maintenance windows |
| Industrial device cannot run agent | Put device in restricted VLAN and require jump host or gateway-mediated access |

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-18-minimum-viable-production-build"></a>
### 18. Minimum Viable Production Build

For a first production release, build this:

- Two-node Secure Transmission Cluster.
- Internal DNS with `campus.internal` or customer-owned internal subdomain.
- Offline root CA and online issuing CA.
- Device certificates for managed clients.
- Local identity integration.
- VPN gateway with device and user auth.
- HTTPS reverse proxy for applications.
- Application registry with approval workflow.
- Firewall default deny between client and server VLANs.
- Logs for DNS, auth, VPN, firewall, and admin actions.
- Pilot ERP application published as `erp.campus.internal`.
- Direct IP access blocked for pilot ERP.

Then expand to stronger mTLS backend, broader app onboarding, PQC signatures, DNSSEC, WAF rules, and deeper device posture checks.

<a id="ref-architecture-air-gapped-campus-secure-transmission-implementation-plan-19-standards-and-references"></a>
### 19. Standards And References

- NIST SP 800-207, Zero Trust Architecture: https://csrc.nist.gov/pubs/sp/800/207/final
- NIST SP 800-82 Rev. 3, Guide to Operational Technology Security: https://csrc.nist.gov/pubs/sp/800/82/r3/final
- NIST FIPS 203, ML-KEM Standard: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204, ML-DSA Standard: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205, SLH-DSA Standard: https://csrc.nist.gov/pubs/fips/205/final
- NIST SP 800-90B, Entropy Sources Used for Random Bit Generation: https://csrc.nist.gov/pubs/sp/800/90/b/final
- NIST SP 800-57 Part 1 Rev. 5, Key Management: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- NIST SP 800-53 Rev. 5, Security and Privacy Controls: https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
- ICANN Board resolution reserving `.internal` for private-use applications: https://www.icann.org/en/board-activities-and-meetings/materials/approved-resolutions-special-meeting-of-the-icann-board-29-07-2024-en
- RFC 6762, Multicast DNS and `.local`: https://www.rfc-editor.org/rfc/rfc6762
- RFC 6761, Special-Use Domain Names: https://www.rfc-editor.org/rfc/rfc6761


<!-- reference-chapter:ref-architecture-device-posture-telemetry -->
<a id="ref-architecture-device-posture-telemetry"></a>

## Device posture telemetry and automatic findings

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


<a id="ref-architecture-device-posture-telemetry-what-is-implemented"></a>
### What is implemented

Secure Transmission now has a certificate-bound Windows collection,
continuous-posture intake, and review workflow. The commissioned Windows
service submits a bounded report to:

```text
POST /api/v1/devices/{device-id}/posture/check-ins
```

The endpoint is published only on the dedicated VPN broker mTLS hostname. The
administrator hostname explicitly returns `404` for the check-in path. NGINX
validates the client certificate and overwrites certificate identity headers;
the API then requires all of these values to identify the same active device:

1. the device UUID in the URL;
2. the device UUID in the JSON body;
3. the SHA-256 thumbprint in the JSON body;
4. the verified mTLS peer certificate thumbprint; and
5. the active device tunnel credential in the registry.

Each device has a strict generation high-water mark. Generation `1` is the
first report and every later report must be exactly the previous value plus
one. A fresh 32-byte base64url nonce is required; only its SHA-256 digest is
stored and `(device, nonce digest)` is unique. Reports older than ten minutes
or more than two minutes in the future are rejected. These checks prevent an
accepted report from being replayed or silently reordered.

Before submitting, the service reads the same mTLS-only path with `GET`. The
response contains the last/next generation and only the digest of the last
nonce. This lets a client reconcile a POST that the server committed when its
HTTP response was lost. A different nonce at an already-consumed generation is
a fail-closed conflict, not an instruction to skip forward.

<a id="ref-architecture-device-posture-telemetry-collected-contract"></a>
### Collected contract

The closed JSON schema accepts only:

- the digest copied from the server-issued installation binding;
- an optional keyed hardware-identity digest;
- TPM presence and an optional TPM EK public-key fingerprint;
- Secure Boot state;
- Windows version, build, and architecture;
- client version and executable SHA-256;
- WFP enforcement state and policy SHA-256;
- protected-DNS enforcement state and policy SHA-256; and
- an optional keyed network-identity digest.

Do not send raw firmware identifiers, IP addresses, MAC addresses, TPM public
or private keys, recovery data, certificate private keys, or secrets. The
Windows client now generates a distinct 256-bit fingerprint key for each
enrolled device, protects it with DPAPI LocalMachine, and stores only the
ciphertext beneath a SYSTEM/Administrators-only ACL. It domain-separates and
HMACs a bounded hardware signal set (Windows machine identifier plus available
SMBIOS/processor registry values) and a bounded physical-adapter signal set
(interface identity/type, MAC, and IPv4 addresses). Only the two 64-character
HMAC-SHA-256 values are submitted. An optional value is `null` when Windows
cannot supply any safe input for that category; the client never substitutes
an unsalted hash. The governed device-bound uninstall removes both the protected
fingerprint key and the local posture cursor only after network and WFP cleanup
succeed; the server-side audit and posture history remain subject to site
retention policy.

The report is mTLS-authenticated and protected in transit. It is not a remotely
verified TPM quote, a proof that a compromised endpoint told the truth, or a
universal hardware identity. Those claims require a commissioned remote
attestation verifier and a jointly reviewed Windows collector protocol.

<a id="ref-architecture-device-posture-telemetry-automatic-decisions"></a>
### Automatic decisions

| Signal | Finding | Automatic device action |
|---|---|---|
| Reported installation digest differs from the exact server-issued device release | Critical | Set `status=quarantined`, set `posture_state=noncompliant`; the existing database security-state trigger terminates active tunnels and publishes durable gateway revocations |
| Previously reported installation digest changes | Critical | Same fail-closed quarantine and session termination |
| TPM or keyed hardware fingerprint changes | High | Administrator review and re-enrollment guidance; no automatic quarantine because the live report is not remotely attested |
| Keyed hardware or network fingerprint is unavailable | Warning or information | Administrator review of the protected local key and Windows signal collection; mandatory certificate, installation, WFP, DNS, and tunnel checks remain fail closed |
| Secure Boot, WFP, or protected DNS is disabled | High | Administrator review; no automatic quarantine because the signal is self-measured in the current demo |
| Client executable, WFP policy, or DNS policy digest changes | High or warning | Administrator review against the approved release |
| Windows release changes | Information | Administrator review as an expected update or investigated change |
| Keyed IP/MAC/adapter digest changes | Information | Review only. Address assignment, docking, Wi-Fi changes, and MAC randomization must never cause quarantine by themselves |

A healthy report never automatically promotes an Unknown or quarantined device
to Compliant or Active. Restoration remains an explicit administrator decision
after remediation. Acknowledging a finding also never changes device, posture,
certificate, or tunnel state.

<a id="ref-architecture-device-posture-telemetry-freshness-as-an-application-access-prerequisite"></a>
### Freshness as an application-access prerequisite

`DEVICE_POSTURE_MAX_AGE_SECONDS` configures the broker's maximum age from the
server-controlled `received_at` timestamp. The default is `900` seconds; the
accepted configuration range is 360-3600 seconds, keeping the lower bound above
the fixed five-minute sender interval. The exact expiry instant is
stale. The self-reported `observed_at` value is validated at intake but is never
used as the authorization clock.

A report authorizes posture freshness only when it is the latest report for the
device, is younger than the configured age, was accepted under the currently
active tunnel-certificate thumbprint, and was not a quarantine assessment. A
`review` assessment can remain access-eligible while its findings are reviewed,
but all ordinary device status, certificate, MFA, identity, and application
policy checks still apply.

The broker enforces this prerequisite at client catalog and application-binding
reads, gateway endpoint discovery, assertion issuance, assertion redemption,
the policy-decision API, active-session heartbeat, and signed gateway firewall
policy materialization. Gateway snapshots carry the earliest report-expiry
deadline, so the cache cannot continue a tuple beyond posture freshness. A new
report advances the gateway-policy coherency epoch through migration `029`.

If posture becomes stale, the signed gateway policy omits the application's
tuple and a heartbeat performs a transactionally rechecked, audited termination
with action `tunnel.session.posture_revalidate`. This is an access quarantine,
not a claim that silence proves hardware compromise. There is no independent
wall-clock sweeper that permanently changes the registry device to
`quarantined`; enforcement occurs on the gateway's frequent policy poll,
session heartbeat, or the next access request. High-confidence installation
binding violations still use the durable automatic device quarantine described
above.

The Windows service separately refuses sign-in, catalog use, and connect until
it has a locally reconciled accepted report, and rechecks posture after tunnel
activation before exposing the connection. `healthy`, `review`, `reconciled`,
and short-lived `pending`/`degraded` states may use the last accepted report only
until its exact 15-minute local boundary. `starting`, `synchronizing`,
`contained`, `blocked`, a missing report, a future local acceptance timestamp,
or an expired report fail closed. This local 15-minute ceiling remains in force
if the server maximum is configured higher; if the server maximum is lower,
the server denies earlier.

Initial enrollment does not deadlock: the posture GET/POST uses the commissioned
machine certificate and broker management path without an interactive user or
application tunnel. The hosted reporter runs first, then sign-in becomes
available after acceptance or exact response-loss reconciliation.

<a id="ref-architecture-device-posture-telemetry-administrator-workflow"></a>
### Administrator workflow

1. Open **Computers** in the administrator portal.
2. Open the exact computer record.
3. Review **Automatic safety check** and **Live fingerprint and posture
   reports**.
4. Compare high-severity software or policy digests with the approved signed
   release. For hardware or TPM identity changes, verify physical custody and
   the approved maintenance record.
5. Enter a ticket or concise review result beside a finding and select
   **Acknowledge review**.
6. If the finding says **Re-enrollment required**, leave the computer
   quarantined, revoke/retire the old credential as appropriate, and complete
   the governed device enrollment and device-bound installation workflow.
7. Use **Activity history** and the report correlation ID to locate
   `device_posture.check_in` and
   `device_posture.finding_acknowledge` evidence.

The equivalent read APIs are:

```text
GET  /api/v1/devices/{device-id}/posture/reports
GET  /api/v1/devices/{device-id}/posture/findings?status=open
POST /api/v1/devices/{device-id}/posture/findings/{finding-id}/acknowledge
```

The acknowledgement request requires a named administrator session with fresh
MFA, browser Origin and CSRF protection, `devices:write`, the finding's current
version, and a 3-500 character note.

<a id="ref-architecture-device-posture-telemetry-windows-collector-and-remaining-assurance-gates"></a>
### Windows collector and remaining assurance gates

The commissioned Windows service now runs the collector every five minutes
after the primary hosted service has applied and verified persistent WFP. It:

1. copies the digest from the server-issued installation manifest and does not
   recompute it from the current IP or MAC address;
2. selects and locally validates the exact enrolled TPM/CNG machine certificate
   for both measurement and pinned broker mTLS;
3. measures Secure Boot, Windows release/architecture, the live client
   executable SHA-256, current WFP health, WFP policy SHA-256, and the
   protected-DNS controller state/policy SHA-256. Protected DNS is considered
   enforced while disconnected only when verified WFP keeps protected traffic
   closed; while connected the exact DNS controller must also be active;
4. creates a 32-byte CSPRNG nonce and persists the complete safe report under
   DPAPI LocalMachine plus SYSTEM/Administrators ACLs before sending it;
5. retries the identical pending generation, nonce, timestamp, and hashes after
   a transport failure, and advances only after `201` or exact cursor
   reconciliation;
6. exposes bounded state in the existing local IPC status as `devicePosture`;
   and
7. invalidates local sessions, disconnects the application tunnel, retains WFP,
   and blocks sign-in on certificate/contract/replay conflict, an authoritative
   server quarantine, or more than fifteen minutes without telemetry.

This does **not** add a live TPM quote verifier. `tpm_present=true` means the
selected certificate's private key passed the existing non-exportable Microsoft
Platform Crypto Provider checks during collection. The collector still sends
`tpm_ek_public_sha256=null` until a reviewed EK/quote provider and remote
attestation verifier are commissioned. Hardware and network identity now use
the device-local keyed-HMAC provider described above; they are drift signals,
not a universal identity or proof that a compromised endpoint reported truth.
External SIEM/WORM export also remains a deployment dependency rather than an
implemented guarantee.

<a id="ref-architecture-device-posture-telemetry-troubleshooting"></a>
### Troubleshooting

- `DEVICE_CERTIFICATE_REQUIRED`: the request did not reach the broker with a
  verified client certificate. Check broker SNI, client certificate selection,
  NGINX mTLS trust, and CRL state.
- `POSTURE_CERTIFICATE_BINDING_MISMATCH`: the JSON thumbprint does not match the
  verified TLS peer. Do not retry with a different body; investigate profile or
  certificate selection.
- `POSTURE_DEVICE_CERTIFICATE_NOT_BOUND`: the certificate belongs to another
  registry device or has no active credential.
- `POSTURE_REPORT_REPLAYED`: generation or nonce was already accepted. The
  service reads the mTLS cursor and accepts the result only when both generation
  and nonce digest match its protected pending report. A mismatch blocks sign-in
  and requires administrator review/re-enrollment.
- `POSTURE_GENERATION_GAP`: retry using exactly the next generation named by
  the error. Do not skip a value.
- `POSTURE_REPORT_NOT_FRESH`: correct trusted time synchronization and collect a
  new report rather than changing the timestamp on old measurements.
- `POSTURE_BASELINE_INVALID`: keep device state unchanged, inspect database and
  audit integrity, and repair through governed operations; do not overwrite the
  record manually.
- `DEVICE_POSTURE_REPORT_REQUIRED`: no accepted certificate-bound report exists.
  Leave the fail-closed protection active and run the service reporter before
  attempting sign-in or application access.
- `DEVICE_POSTURE_REPORT_STALE`: the server receipt is at or beyond the configured
  maximum age. Check the five-minute reporter schedule, broker reachability,
  machine certificate validity, service logs, and clock health; do not relax
  policy simply to reconnect.
- `DEVICE_POSTURE_CERTIFICATE_BINDING_CHANGED`: the latest report was accepted
  under a different tunnel credential. Submit generation-next using the current
  commissioned certificate; if the change was not governed, keep access blocked
  and re-enroll.
- `DEVICE_POSTURE_REPORT_INVALID`: server receipt metadata or freshness
  configuration is malformed. Treat this as a control-plane integrity failure,
  not a client retry condition.


<!-- reference-chapter:ref-architecture-hexdns-integration-implementation -->
<a id="ref-architecture-hexdns-integration-implementation"></a>

## HexDNS Integration Implementation

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


The canonical external HexDNS/HexShield delivery format, required responses,
commissioning sequence, acceptance tests, and sign-off package are defined in
[OPERATIONS.md#ref-operations-34-external-team-requirements-and-acceptance](OPERATIONS.md#ref-operations-34-external-team-requirements-and-acceptance).

<a id="ref-architecture-hexdns-integration-implementation-status"></a>
### Status

Secure Transmission contains the consumer-side reconciliation worker and deployment controls for HexDNS. The deployed HexDNS repository now exposes both snapshot route aliases and its current Ed25519 wire shape is accepted. Production activation remains blocked on joint trust commissioning, signed-envelope control-field binding, removal/tombstone behavior, coherent live snapshots, and multi-node acceptance evidence.

<a id="ref-architecture-hexdns-integration-implementation-authority-boundary"></a>
### Authority boundary

- Secure Transmission owns application identity, protected VIPs, tunnel authorization, gateway routing, firewall policy, and access evidence.
- HexDNS owns DNS desired state, governed publication, authoritative and recursive serving, observation, drift, and removal evidence.
- Secure Transmission talks only to the HexDNS Manager HTTPS API and normal UDP/TCP 53 DNS endpoints. It receives no PowerDNS, database, zone-file, TSIG, writer-socket, or private-key access.
- `intent_recorded` and `desired_state_recorded` are pending states. They never make an application active.

<a id="ref-architecture-hexdns-integration-implementation-consumer-contract"></a>
### Consumer contract

The integration worker polls the site-configured URL, normally:

```http
GET /api/v1/integrations/secure-transmission/snapshot?after_generation=N&schema_version=1
Authorization: Bearer <scoped reader token>
X-Secure-Transmission-Source: hexdns
X-Secure-Transmission-After-Generation: N
```

The TLS connection uses a pinned site CA and a dedicated client certificate. Redirects, URLs containing credentials/query material, non-JSON bodies, oversized bodies, source mismatch, stale generations, untrusted key IDs, unsupported algorithms, invalid payload digests, forbidden secret material, and invalid signatures are rejected before persistence.

Production accepts Ed25519 signatures over the UTF-8 bytes of the snapshot `data` object. Secure Transmission accepts either `signature.value` as canonical unpadded base64url or HexDNS's current `signature.signature` field as canonical padded standard Base64. For HexDNS, the consumer matches the deployed Go JSON escaping profile for `<`, `>`, `&`, U+2028, and U+2029 without changing Secure Transmission's own audit canonicalization. The configured key ID selects a PEM SPKI public key mounted from the integration Secret; any embedded raw HexDNS `publicKey` metadata is retained only for audit compatibility and never replaces the pinned trust root. Ambiguous dual signature fields, noncanonical encodings, wrong Ed25519 lengths, and invalid signature timestamps are rejected. The existing `external` fixture algorithm is metadata-only and is forbidden by production configuration.

<a id="ref-architecture-hexdns-integration-implementation-state-and-recovery"></a>
### State and recovery

The worker persists one high-water generation per source in PostgreSQL. Each worker keeps one stable lease token per source so it can renew its own database fence across polling cycles, requests data after the current high-water mark, and rechecks the fence inside the durable apply transaction. A snapshot below high-water is rejected. An exact same-generation/digest replay is an idempotent `unchanged` result and creates no outbox row; reuse of a generation with different content is rejected. A complete snapshot ahead by more than one generation is applied as reconciliation truth, while the gap degrades source health and creates a dead-letter record for investigation. One-shot execution prints its result and exits nonzero on polling failure.

HexDNS must use a durable source generation independent of SOA serials and timestamps. Removal must be represented by an explicit retained tombstone; absence from one response is not removal evidence.

<a id="ref-architecture-hexdns-integration-implementation-application-command-lane"></a>
### Application command lane

The HexDNS application-record command/status API remains separate from snapshot reconciliation. Application onboarding must submit only complete A/AAAA RRsets or explicitly approved CNAMEs, protected VIP values, immutable application ID, monotonic application generation, TTL, site/environment/gateway scope, idempotency identity, correlation ID, and approval evidence.

Secure Transmission must not mark an application DNS-verified until HexDNS reports Agent delivery, PowerDNS readback, required secondary convergence, authoritative dnsdist/VIP observation, resolver-path observation, independent observer evidence, and no prohibited drift. Command-lane activation is deliberately deferred until the HexDNS team releases its final OpenAPI and fixtures; do not bind production lifecycle code to the current candidate route names without that compatibility manifest.

<a id="ref-architecture-hexdns-integration-implementation-kubernetes-configuration"></a>
### Kubernetes configuration

The integration worker runs only in the control namespace. It has no ingress policy and egress is limited to PostgreSQL, DNS, and one exact CIDR/HTTPS-port pair per commissioned source in `integrationWorker.egressRules`. Keeping each CIDR and port together prevents unintended cross-source combinations. Three replicas provide scheduling availability, while the database source fence ensures one active poller per source. The released fail-closed Helm profile requires both HexDNS and commissioned HexShield v2; a HexDNS-only source is a legacy development/contract-test mode outside that deployment profile. Environment variables and Secret items are rendered only for enabled sources.

For the explicitly non-production HexDNS-only development/contract-test mode (which the released fail-closed Helm profile rejects), its isolated test Secret has these keys:

```text
hexdns-api-token
hexdns-ca.pem
hexdns-client.crt
hexdns-client.key
hexdns-signing-public.pem
```

Map every allowed signing key ID to its Secret data-key name with `signingPublicKeySecretKeys`. The chart projects every mapped key as `<source>-signing/<key-id>.pem`. During rotation, add the next public key and ID on every worker before HexDNS switches signers; remove the old key only after a bounded overlap and verified new-key snapshots. Never trust a public key embedded in the response as the trust anchor.

<a id="ref-architecture-hexdns-integration-implementation-commissioning-gates"></a>
### Commissioning gates

1. Pin the HexDNS OpenAPI, JSON Schema, fixtures, signing profile, release hash, and compatibility manifest.
2. Verify the Manager server certificate and client-certificate requirement from every worker node.
3. Prove reader and writer identities have distinct scopes and cross-site/zone reads fail.
4. Verify a correctly signed snapshot and reject altered data, altered signature, unknown key, stale generation, redirect, oversized body, and expired identity.
5. Exercise intent, Agent delivery, authoritative verification, drift, repair, removal, tombstone, missed generations, worker restart, Manager outage, and database failover.
6. Prove existing DNS continues serving during control-plane outages.
7. Prove DNS and management networks cannot directly reach protected application VIPs or backends; the positive path must traverse the authenticated gateway/firewall data plane.
8. Retain correlated HexDNS, DNS-query, Secure Transmission, gateway, firewall, packet-capture, HA, backup/restore, load, and soak evidence.

<a id="ref-architecture-hexdns-integration-implementation-remaining-joint-blockers"></a>
### Remaining joint blockers

- The deployed endpoint and candidate schema are available, but their exact release hash, compatibility manifest, CA/client identity, active signing public key, and live acceptance evidence are not yet commissioned.
- HexDNS currently signs only `data`; source, schema version, generation, observation/validity timestamps, and digest metadata are not bound by that signature. TLS is mandatory, but a versioned domain-separated signature covering the envelope control fields is still a joint production requirement.
- The application-record command contract is still a bounded HexShield-named candidate and must be pinned or aliased for Secure Transmission.
- The current HexDNS snapshot reads generation and record projection separately and hardcodes non-removal state. Transactionally coherent reads plus retained retirement tombstones remain required.
- Production HexDNS VIP, observer, database/PowerDNS HA, DNSSEC custody, performance, chaos, restore, and Kubernetes/Proxmox evidence remain external gates.


<!-- reference-chapter:ref-architecture-secure-transmission-master-architecture -->
<a id="ref-architecture-secure-transmission-master-architecture"></a>

## Secure Transmission Master Architecture Companion

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


<a id="ref-architecture-secure-transmission-master-architecture-status-and-purpose"></a>
### Status And Purpose

This document is the evidence-backed companion to the Secure Transmission
master diagram. It explains the diagram's node placement, flows, cryptographic
boundaries, HA behavior, status labels, and unresolved design questions.

The diagram is a **target production architecture**, not an as-built record or
a production-readiness claim. Repository-owned software includes implemented
and development-tested slices, but the complete Windows IKEv2/IPsec and Linux
strongSwan/XFRM packet path, physical no-bypass controls, external services, target hardware, and HA
failure cases remain commissioning and acceptance gates. Site values, products,
addresses, backend ports, and the final VM placement matrix have not been
commissioned.

<a id="ref-architecture-secure-transmission-master-architecture-artifact-index"></a>
### Artifact Index

| Artifact | Purpose |
| --- | --- |
| [Secure-Transmission-Master-Architecture.drawio](ARCHITECTURE.md#system-diagram) | Editable diagrams.net source |
| [Secure-Transmission-Master-Architecture.svg](ARCHITECTURE.md#system-diagram) | Interoperable vector export and source for rendered outputs |
| [Secure-Transmission-Master-Architecture.png](ARCHITECTURE.md#system-diagram) | 3840 x 2160 review/display export |
| [Secure-Transmission-Master-Architecture.pdf](ARCHITECTURE.md#system-diagram) | Single-page A3 landscape vector output |
| [generate-master-architecture.mjs](../scripts/documents/generate-master-architecture.mjs) | Deterministically regenerates the Draw.io and SVG artifacts |
| [render-master-architecture.mjs](../scripts/documents/render-master-architecture.mjs) | Renders and validates the PNG and single-page A3 PDF |

The SVG/Draw.io generator is authoritative for diagram geometry. Edit the
generator and regenerate rather than making an untracked correction in only one
export.

<a id="ref-architecture-secure-transmission-master-architecture-how-to-read-the-diagram"></a>
### How To Read The Diagram

Status is attached to a component or claim, not to the whole system:

- **Implemented** means repository code or packaging exists and has local
  development evidence.
- **Spike-proven** means the exact bounded experiment passed; it is not target
  production acceptance.
- **Target / gated** means required by the target design but still subject to
  integration, hardware, operational, or independent acceptance.
- **External commissioning** means the chart does not deploy or operate the
  dependency.
- **Acceptance-only** means the mode must not be used as the production design.
- **RFI** means the diagram cannot support the related availability or security
  claim until the question is resolved and evidenced.

The namespace shown around workload pods is a logical Kubernetes scope across
workers. It is not a VM or physical failure boundary. Multiple pods do not make
PostgreSQL, PKI, identity, DNS, load balancing, storage, or another external
dependency HA.

<a id="ref-architecture-secure-transmission-master-architecture-component-and-node-inventory"></a>
### Component And Node Inventory

<a id="ref-architecture-secure-transmission-master-architecture-physical-and-virtual-placement"></a>
#### Physical And Virtual Placement

| ID | Quantity | Role | Placement and status |
| --- | ---: | --- | --- |
| `PH-A` to `PH-C` | 3 | Segment-II Proxmox physical hosts | Target, one per distinct rack/power/network failure domain; site commissioning required |
| `CP-A` to `CP-C` | 3 VMs | Kubernetes control plane with stacked etcd | One per physical failure domain; control-plane taint; no ordinary application pods |
| `CW-A` to `CW-C` | 3 VMs | Tainted control-workload Kubernetes workers | One per physical failure domain |
| `G1` to `G4` | 4 VMs | Dedicated gateway/firewall workers | Node-resident systemd services, not production pods; exact host placement is illustrative and unresolved |

The 3/3/4 topology is a minimum of ten independently rebootable Linux
machines or VMs. It does not include every external HA service or prove that
the three physical hosts have enough CPU, memory, NIC, storage, and failure
headroom for all ten VMs.

The target Proxmox design calls for three-node quorum, watchdog/fencing, HA
groups, Ceph/RBD with three replicas and minimum two copies unless the approved
LLD says otherwise, redundant networks/power, and an encrypted off-cluster
backup. None of those controls is deployed or proved by the Helm chart.

<a id="ref-architecture-secure-transmission-master-architecture-kubernetes-workloads"></a>
#### Kubernetes Workloads

All normal application pods use the
`secure-transmission-control` namespace and tainted control-workload workers.
The placement shown for individual web pods is illustrative; the enforced
property is replica separation, not a fixed zone name.

| Component | Replicas | Listener or egress | HA controls |
| --- | ---: | --- | --- |
| API | 3 | TCP 3000 | Required host anti-affinity, three-zone spread, PDB `minAvailable: 2`, readiness |
| Web/NGINX | 2 | Pod TCP 8443; health TCP 8080 | Required host anti-affinity, at least two-zone spread, PDB `minAvailable: 1`, readiness |
| `api-a` and `api-b` Services | 2 names | ClusterIP TCP 3000 | Both aliases select the same three API pods; they are not six API instances |
| Web Service | 1 | Service TCP 443; NodePort TCP 32443 | `externalTrafficPolicy: Local`; external L4 LB targets Ready local web endpoints |
| Integration worker | 3 | PostgreSQL TCP 5432; commissioned integration HTTPS ports (HexDNS on-prem Manager 8443 or reviewed proxy 443); DNS TCP/UDP 53 | Three-zone spread, PDB `minAvailable: 2`, fenced source ownership; enable only sources with a live signed snapshot endpoint |
| Support assistant | 3 when commissioned | ClusterIP TCP 8095 | Three-zone spread, PDB `minAvailable: 2`; default disabled, but production validation requires an accepted model/knowledge deployment |
| Migration Job | Transient | PostgreSQL TCP 5432 and DNS only | Pre-install/pre-upgrade hook; a failed migration blocks rollout |

The control namespace is default-deny. Web pods may reach API pods on TCP
3000. API pods accept ingress only from web pods and may reach the commissioned
PostgreSQL VIP on TCP 5432 plus cluster DNS. Gateway agents therefore use the
external broker FQDN, where NGINX validates mTLS and CRL state, rather than
dialling API pods directly.

<a id="ref-architecture-secure-transmission-master-architecture-gatewayfirewall-cell"></a>
#### Gateway/Firewall Cell

Each of `G1` through `G4` owns one immutable gateway ID, one unique IKEv2/IPsec
endpoint on UDP 500 plus NAT-T UDP 4500, and one exclusive non-overlapping tunnel pool. The starting
acceptance limit is 100 sessions per gateway.

Each production-target VM contains:

1. The root-run firewall reconciler, which synchronously establishes durable
   nftables default-drop before network-producing services.
2. strongSwan/charon with VICI enabled, approved IKE/ESP proposals, and Linux XFRM.
3. The unprivileged gateway agent.
4. A root-owned local VICI socket used only by the gateway agent for IKE/Child
   SA lifecycle observation and termination.
5. A local atomic signed-policy inbox and a root-published signed firewall
   apply acknowledgement.

The `secure-transmission-dataplane` namespace and paired host-network
gateway/firewall DaemonSets are experimental acceptance-only packaging.
Their host ports UDP 500/4500 and NodePorts UDP 30500/31450 must not be represented as the
production packet path. Production validation rejects that mode and requires
the node-resident systemd ordering.

<a id="ref-architecture-secure-transmission-master-architecture-external-dependencies"></a>
#### External Dependencies

The repository does not deploy or make the following systems HA:

- redundant Kubernetes API, portal/broker, and per-gateway endpoint load
  balancing/advertisement;
- HA PostgreSQL, backups, PITR, and isolated restore;
- CNI/NetworkPolicy enforcement and storage;
- HA IdP/MFA, CA/RA/HSM, CRL/OCSP, device attestation, DNS, and NTP;
- HexDNS and HexShield product authorities;
- protected application VIP/proxy, server-edge firewall, and backends;
- offline registry/mirrors, SIEM/WORM, monitoring, and backup custody.

Their products, topology, certificates, health checks, RPO/RTO, and failure
semantics belong in the approved site HLD/LLD and commissioning record.

<a id="ref-architecture-secure-transmission-master-architecture-numbered-flows"></a>
### Numbered Flows

<a id="ref-architecture-secure-transmission-master-architecture-data-plane"></a>
#### Data Plane

1. **N1 - Managed client to enforced route.** The managed Windows service
   applies persistent WFP no-bypass controls and protected DNS/routes before
   IKEv2/IPsec may carry protected traffic. Access/distribution VLAN, VRF, and ACL
   policy permits gateway and trust endpoints but denies a direct protected
   VIP/backend route.
2. **N2 - Encrypted tunnel.** The client connects to one immutable gateway
   endpoint on UDP 500, with NAT-T on UDP 4500 when required, using the selected cryptographic profile. The
   short-lived assertion is bound to that gateway, device certificate, tunnel
   instance, and nonce.
3. **N3 - Exact gateway PEP tuple.** After broker redemption, the gateway
   permits only the signed tuple
   `(tunnel_ip, destination_vip, protocol, destination_port)`.
   nftables default-drops other traffic; removal also deletes affected
   conntrack state.
4. **N4 - Protected proxy path.** Allowed traffic reaches the commissioned
   protected VIP/HexShield proxy pool. Host/SNI routing, proxy identity,
   certificate state, and backend TLS remain HexShield/site authority.
5. **N5 - Registered backend only.** Traffic crosses the separate server-edge
   firewall to a registered backend and site-approved port. The backend host
   firewall accepts only the protected path.

LAN, admin, Kubernetes pod/node, identity/DNS, backup/monitoring, and other
non-tunnel sources must have no direct route or allow rule to a protected VIP
or backend.

<a id="ref-architecture-secure-transmission-master-architecture-control-and-identity"></a>
#### Control And Identity

1. **C1 - Administrator control path.** Named admin/jump host with MFA and
   management-network admission -> redundant L4 TCP 443 TLS pass-through ->
   web NodePort 32443 -> NGINX pod 8443 -> API pod 3000 -> HA PostgreSQL 5432
   with `verify-full` CA and exact DNS/IP certificate identity validation.
2. **C2 - Portal versus broker TLS.** Portal and broker use distinct SNI names
   on the same Ready web endpoints. Portal TLS does not request a client
   certificate. Broker SNI requires current client mTLS against the mounted CA
   and CRL. NGINX, not the external L4 load balancer, terminates these TLS
   connections.
3. **C3 - User authentication.** The Windows client uses the system browser and
   OIDC Authorization Code + PKCE S256. Password and TOTP are entered only at
   the commissioned IdP, not into IKE/IPsec or the client UI.
4. **C4 - Device certificate lifecycle.** The privileged Windows service uses
   a machine-scoped, non-exportable TPM/CNG ECDSA P-256 key and sends public
   CSR/attestation material to the CA/RA. The production path does not import a
   PFX or ask for a certificate password.
5. **C5 - Endpoint discovery and assertion issue.** The mTLS client asks the
   broker for fresh healthy/capacity-available endpoint state, selects an exact
   locally commissioned gateway tuple, and obtains a short-lived one-use
   assertion for that gateway.
6. **C6 - Assertion redemption.** The gateway admission endpoint receives the
   one-use assertion over mTLS before IKE starts. The gateway agent correlates
   the cached admission with the VICI IKE/Child SA event, certificate
   thumbprint, and IKE identity, then redeems the assertion through the broker
   over TLS 1.3 mTLS plus a gateway-bound bearer token.
7. **C7 - Policy, revocation, and ACK loop.** The agent polls the broker for
   signed policy and durable revocation events, atomically writes the local
   inbox, and waits for the root reconciler to verify and apply it. The
   reconciler publishes a signed ACK only after durable state and kernel apply;
   the agent verifies that ACK before claiming readiness.
8. **C8 - Runtime heartbeat.** The agent reports exact policy epoch/generation,
   firewall generation, active sessions, capacity, and readiness lease through
   the broker FQDN. Missing or stale evidence stops new admission and causes
   endpoint withdrawal.
9. **C9 - External product reconciliation.** Three fenced integration workers
   poll bounded HTTPS snapshots from HexDNS and HexShield, validate the
   released contract/signature metadata, and transactionally update PostgreSQL.
   Live released-key verification and product contract evidence remain
   external gates.

<a id="ref-architecture-secure-transmission-master-architecture-management-and-observability"></a>
#### Management And Observability

1. **M1 - Kubernetes administration.** A redundant TCP 6443 API LB distributes
   authenticated Kubernetes API traffic to the three control-plane VMs and
   removes an unhealthy API server using `/readyz` or the reviewed site health
   policy.
2. **M2 - etcd quorum.** Stacked etcd members replicate across `CP-A` through
   `CP-C`; two of three members are required for quorum.
3. **M3 - Per-gateway advertisement.** The site LB/BGP health adapter publishes
   four distinct gateway endpoint-to-ID mappings. It withdraws one mapping when
   that node's IKE listener, XFRM state, local firewall lease, agent, or protected
   interface is unhealthy. One arbitrarily balancing shared UDP VIP is
   prohibited.
4. **M4 - Telemetry.** API, broker, gateway, firewall, VPN, IdP/PKI, DNS,
   proxy, server-edge firewall, and backend decisions feed the commissioned
   monitoring and SIEM/WORM path without logging secrets or traffic keys.
5. **M5 - Offline supply chain.** Digest-pinned images and tools are imported
   through the approved offline custody process. Production workloads use the
   commissioned offline registry or preloaded containerd image stores.

<a id="ref-architecture-secure-transmission-master-architecture-recovery-and-failure"></a>
#### Recovery And Failure

1. **R1 - Pod failure.** Readiness/EndpointSlice state removes an unhealthy
   API or web pod; its Deployment reschedules it when node capacity is
   available. A remaining Ready replica may continue service.
2. **R2 - Voluntary disruption.** PDB minima are API `2`, web `1`,
   integration worker `2`, and support assistant `2`. PDBs constrain
   Kubernetes voluntary eviction only; they do not prevent process, node,
   storage, network, power, or complete-host failure.
3. **R3 - Control-plane VM loss.** Two remaining control-plane/etcd members can
   retain quorum, subject to API LB, network, time, storage, and dependency
   health.
4. **R4 - Gateway loss.** The failed endpoint is withdrawn. Sessions on that
   gateway are lost; they are not migrated. The client selects another healthy
   endpoint and obtains a fresh assertion bound to it. The reconnect objective
   is an acceptance target, not a zero-downtime guarantee.
5. **R5 - Proxmox host loss.** The host must be fenced before VM restart or
   controlled migration. Recovery depends on quorum, Ceph/storage health,
   network reachability, anti-affinity, and spare compute capacity. VM recovery
   does not restore IPsec/IKE SAs.
6. **R6 - PostgreSQL restore.** Use encrypted backup/PITR and isolated
   validation. Traffic remains gated until schema, authorization, audit chain,
   and monotonic generation/high-water state are proved safe. Never restore an
   older firewall high-water state into service.

<a id="ref-architecture-secure-transmission-master-architecture-cryptographic-boundaries"></a>
### Cryptographic Boundaries

<a id="ref-architecture-secure-transmission-master-architecture-tunnel-profiles"></a>
#### Tunnel Profiles

| Profile or primitive | Exact role | Status and boundary |
| --- | --- | --- |
| `ST-PQC-1` | IKEv2 RFC 9370 additional key exchange with classical ECDH plus ML-KEM-768 | Candidate; no production PQC tunnel claim is allowed until a PQ-capable client/gateway proves negotiation, transcript/evidence binding, downgrade rejection, rekey, interoperability, and failure handling |
| `ST-CLASSICAL-1` | IKEv2 certificate authentication with P-384 or X25519 where supported | First production profile; SHA-384, ESP AES-256-GCM, PFS, bounded IKE/Child SA lifetimes, and no PQC claim |
| PQC-only tunnel | None | Not configured or supported. Do not draw or claim an ML-KEM-only operating mode |
| X25519 or P-384 | Classical ephemeral key-establishment contribution | Produces classical shared material inside IKEv2 |
| ML-KEM-768 | Post-quantum KEM contribution through RFC 9370 additional key exchange | Establishes shared key material; it does not sign identities or encrypt application packets directly |
| ML-DSA-65 | Post-quantum digital signature for selected `SignedEnvelopeV2` artifacts | Not a KEM, key exchange, TLS traffic cipher, or packet encryption algorithm |

ML-KEM-768 is used only through a reviewed IKEv2 RFC 9370 additional key
exchange implementation. The project does not define a bespoke combiner,
concatenate secrets in application code, or transmit either locally derived
shared secret.

<a id="ref-architecture-secure-transmission-master-architecture-ike-control-plane-versus-esp-child-sa"></a>
#### IKE Control Plane Versus ESP Child SA

The two layers must not be conflated:

1. **IKE SA:** IKEv2 authenticates the device and gateway certificates,
   negotiates the approved proposal, and, for `ST-PQC-1`, proves RFC 9370
   additional key exchange with ML-KEM-768 and no classical-only downgrade.
2. **ESP Child SA:** IPsec carries application packets through ESP
   AES-256-GCM with PFS and bounded Child SA lifetimes. ML-KEM does not
   encrypt those packets directly.
3. **Rekey/reauth:** commissioning must prove bounded IKE and Child SA
   lifetimes, rekey under load, reauth behavior, NAT-T, and failure handling.
4. **Authentication:** the device certificate, gateway/server certificate,
   OIDC user/MFA result, and one-use gateway-bound assertion authenticate and
   authorize the session separately from ephemeral key establishment.

Accurate description:

> Hybrid post-quantum-resistant key establishment with authenticated symmetric
> tunnel encryption.

Do not describe the system as quantum encryption.

<a id="ref-architecture-secure-transmission-master-architecture-signed-artifacts-and-key-custody"></a>
#### Signed Artifacts And Key Custody

`SignedEnvelopeV2` uses context-separated, generation-bound dual signatures:
Ed25519 plus ML-DSA-65 through a commissioned external provider. Development
slices and guards exist for firewall ACK, tunnel assertion, release, and backup
attestation contexts. The provider/key ceremony and site evidence remain
gated. Live gateway policy delivery remains the V1 Ed25519 path; gateway-policy
V2 is a helper/foundation and must not be shown as already commissioned.

Key boundaries:

- Offline root keys remain in an HSM or approved encrypted offline media under
  dual control.
- Issuing CA keys are HSM-backed where commissioned.
- Windows device private keys are machine-scoped, TPM/CNG ECDSA P-256, and
  non-exportable.
- API signing material comes from pre-created, read-only mounted Secrets.
  Application-policy, tunnel-assertion, and firewall-policy key IDs are
  distinct.
- Every gateway has a unique ACK key: the root firewall service holds the
  private key; the unprivileged agent receives only the trusted public keyring.
- No Vault, cloud KMS, product-specific HSM, or private-key transfer is implied
  unless the site LLD commissions it.

<a id="ref-architecture-secure-transmission-master-architecture-ha-semantics-and-capacity"></a>
### HA Semantics And Capacity

| Failure | Intended behavior | What is not guaranteed |
| --- | --- | --- |
| One API pod | Readiness removal; two replicas may remain; Deployment reschedules | PDB does not prevent an involuntary failure |
| One web pod | L4 traffic reaches a remaining Ready local endpoint; Deployment reschedules | No claim if LB, node capacity, certificate, or shared dependencies fail |
| One control-plane VM | Two-of-three control-plane/etcd quorum may remain | No claim through API LB, storage, network, time, or dependency failure without evidence |
| One gateway VM | Endpoint withdrawal; three 100-session gateways provide the 300-session arithmetic target | Existing sessions on the failed gateway do not migrate; target-hardware traffic proof remains blocked |
| One Proxmox host | Fence, then restart/migrate affected VMs if quorum, storage, and capacity permit | Automatic restart is not instantaneous capacity, session preservation, or proof of failure-domain N+1 |
| External service | Use the commissioned service's own HA/fail-closed runbook | Kubernetes replica count does not make the external service HA |

<a id="ref-architecture-secure-transmission-master-architecture-mandatory-rfi-four-gateway-vms-on-three-physical-hosts"></a>
#### Mandatory RFI: Four Gateway VMs On Three Physical Hosts

Four 100-session gateway VMs placed on three physical hosts necessarily put at
least two gateways on one host. With an illustrative `2/1/1` placement, loss
of the two-gateway host leaves only two immediately running gateway VMs:

```text
2 surviving gateways x 100 accepted sessions = 200 sessions
```

Proxmox may restart a lost VM later, but that does not preserve its sessions or
prove immediate 300-session capacity. Before claiming 300 sessions after a
physical-host or complete-failure-domain loss, the approved LLD and target
test must choose and prove one or more of:

- a fourth independent physical failure domain with one gateway per host;
- greater commissioned capacity on every worst-case surviving gateway;
- additional gateway/spare VM capacity with anti-affinity and resource
  reservations;
- another placement/capacity design whose worst physical-host loss still
  leaves 300 accepted sessions.

This RFI does not invalidate the repository's narrower four-gateway arithmetic
for loss of exactly one gateway node. It prevents that result from being
misstated as physical-host N+1.

<a id="ref-architecture-secure-transmission-master-architecture-implementation-and-acceptance-boundary"></a>
### Implementation And Acceptance Boundary

Implemented or development-tested repository slices include:

- API, PostgreSQL schema/migrations, web portal, integration worker, signed
  policy/artifact foundations, health, metrics, audit, and offline packaging;
- three-API/two-web/three-integration Kubernetes packaging with anti-affinity,
  topology spread, PDBs, default-deny policies, and migration hooks;
- strongSwan/VICI gateway agent, broker redemption/heartbeat/revocation paths,
  exact policy delivery, SA termination, and gateway runtime controls;
- fail-closed nftables/conntrack reconciler and signed local apply ACK;
- Windows service/UI foundation with OIDC/PKCE, TPM/CNG enrollment seams,
  native WFP, protected IPC, and mTLS broker client;
- strict PQC gating contracts and strongSwan/IPsec packet-path acceptance
  guards;
- `SignedEnvelopeV2` development slices for selected artifact contexts.

The following remain production blockers or external acceptance:

- signed and commissioned Windows MSI/update/uninstall lifecycle;
- real TPM attestation accepted by the production CA/RA;
- accepted production IdP/MFA/JWKS and OIDC-to-broker-session behavior;
- target Windows IKEv2/IPsec and Linux strongSwan/XFRM packet paths;
- independent WFP early-boot/BFE-down, DNS, IPv4/IPv6, and bypass proof;
- target-kernel nftables/conntrack/XFRM interoperability and physical
  no-bypass routing;
- four-gateway live 300-session load, rekey, failure, reconnect storm, and
  24-72-hour soak;
- Proxmox, Ceph, LB/BGP, PostgreSQL, PKI/HSM, DNS/NTP, HexDNS, HexShield,
  SIEM/WORM, backup, and application/backend commissioning;
- commissioned ML-DSA provider/key ceremonies and live SignedEnvelopeV2
  external-consumer evidence;
- threat model, current vulnerability/SBOM gate, penetration review, signed
  evidence dossier, and customer acceptance.

A green local build or diagram validation proves neither target-site readiness
nor production approval.

<a id="ref-architecture-secure-transmission-master-architecture-assumptions-and-rfis"></a>
### Assumptions And RFIs

1. **Physical-host N+1:** resolve the mandatory gateway placement/capacity RFI
   above.
2. **As-built placement:** provide the signed VM-to-host anti-affinity matrix,
   reservations, migration policy, restart priority, and capacity after every
   single host/rack/power/network failure.
3. **Site addressing:** replace all `CHANGE_ME` node names, IPs, CIDRs, VIPs,
   FQDNs, pools, SNI names, and backend ports in the controlled site values.
4. **External HA:** identify products, quorum/replication, fencing, health,
   certificates, RPO/RTO, backup, and restoration for every external
   dependency.
5. **Load balancing:** approve TCP 6443 API LB, TCP 443 portal/broker L4 TLS
   pass-through, source preservation, SNI behavior, and four independent
   health-aware UDP endpoint advertisements.
6. **Application TLS:** HexShield/site LLD must state where application TLS
   terminates, whether a second TLS/mTLS leg exists, which proxy identity
   reaches the backend, and the exact health/port contract.
7. **Crypto activation:** approve the production tunnel profile, exact pinned
   strongSwan/charon/swanctl/OpenSSL builds, certificates, IKE/ESP proposals,
   rekey/reauth intervals, downgrade behavior, and independent evidence.
8. **SignedEnvelopeV2:** commission ML-DSA-65 provider commands, present/next
   keys, ceremonies, rotation overlap, consumer high-water state, and rollback
   behavior.
9. **Support assistant:** commission the model, digest-pinned inference image,
   hardware, licenses, languages, HA load, knowledge bundle, and safe fallback.
10. **External contracts:** obtain released HexDNS/HexShield endpoints,
    envelope formats, trust roots, key IDs, ACK/NACK behavior, and joint
    contract-test evidence.

<a id="ref-architecture-secure-transmission-master-architecture-source-evidence-mapping"></a>
### Source-Evidence Mapping

| Claim | Primary repository evidence |
| --- | --- |
| Implemented versus production boundary | [STATUS.md#ref-operations-23-implemented-platform-and-production-boundary](STATUS.md#ref-operations-23-implemented-platform-and-production-boundary), [STATUS.md#ref-demo-29-vpn-firewall-implementation-status](STATUS.md#ref-demo-29-vpn-firewall-implementation-status), [STATUS.md#ref-operations-31-production-software-plan-implementation](STATUS.md#ref-operations-31-production-software-plan-implementation), [STATUS.md#ref-operations-37-production-external-blocker-register](STATUS.md#ref-operations-37-production-external-blocker-register) |
| Canonical client -> gateway -> VIP -> firewall -> backend path | [STATUS.md#ref-operations-23-implemented-platform-and-production-boundary](STATUS.md#ref-operations-23-implemented-platform-and-production-boundary), [ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter](#ref-demo-28-vpn-firewall-client-product-charter), [OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide](OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide) |
| On-premises topology, site readiness, and installation sequence | [OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide](OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide), [OPERATIONS.md#ref-operations-32-t30-site-survey-readiness-workbook](OPERATIONS.md#ref-operations-32-t30-site-survey-readiness-workbook), [deploy/kubernetes/README.md](OPERATIONS.md#ref-deploy-kubernetes-readme) |
| Ten-node 3/3/4 Kubernetes minimum and zone labels | [deploy/kubernetes/README.md](OPERATIONS.md#ref-deploy-kubernetes-readme), [node-layout.example.sh](../deploy/kubernetes/bootstrap/node-layout.example.sh), [kubeadm-init.yaml.tmpl](../deploy/kubernetes/kubeadm/kubeadm-init.yaml.tmpl) |
| Replica counts, ports, capacity, production validation | [values.yaml](../deploy/kubernetes/charts/secure-transmission/values.yaml), [_helpers.tpl](../deploy/kubernetes/charts/secure-transmission/templates/_helpers.tpl), [site-values.example.yaml](../deploy/kubernetes/site-values.example.yaml) |
| Pod placement and PDBs | [api-deployment.yaml](../deploy/kubernetes/charts/secure-transmission/templates/api-deployment.yaml), [web-deployment.yaml](../deploy/kubernetes/charts/secure-transmission/templates/web-deployment.yaml), [integration-worker-deployment.yaml](../deploy/kubernetes/charts/secure-transmission/templates/integration-worker-deployment.yaml), [support-assistant-deployment.yaml](../deploy/kubernetes/charts/secure-transmission/templates/support-assistant-deployment.yaml), [pdbs.yaml](../deploy/kubernetes/charts/secure-transmission/templates/pdbs.yaml) |
| Services and NetworkPolicy flow restrictions | [api-services.yaml](../deploy/kubernetes/charts/secure-transmission/templates/api-services.yaml), [web-service.yaml](../deploy/kubernetes/charts/secure-transmission/templates/web-service.yaml), [networkpolicies.yaml](../deploy/kubernetes/charts/secure-transmission/templates/networkpolicies.yaml) |
| Production node-resident firewall ordering | [secure-transmission-firewall.service](../deploy/kubernetes/systemd/secure-transmission-firewall.service), [gateway agent ordering](../deploy/kubernetes/systemd/secure-transmission-gateway-agent.service.d/10-firewall-ordering.conf), [strongSwan ordering](../deploy/kubernetes/systemd/strongswan.service.d/10-firewall-ordering.conf) |
| Gateway management, broker, pools, revocation, ACK, heartbeat | [gateway-agent/README.md](#ref-gateway-agent-readme), [config.example.json](../gateway-agent/config.example.json), [strongSwan adapter](../gateway-agent/src/strongswan-vici-adapter.mjs) |
| Firewall exact tuples, default-drop, replay/expiry, conntrack | [firewall-reconciler/README.md](#ref-firewall-reconciler-readme), [firewall.example.json](../firewall-reconciler/examples/firewall.example.json), [OPERATIONS.md](OPERATIONS.md#ref-firewall-reconciler-docs-operations) |
| Portal/broker SNI, mTLS, and NGINX TLS termination | [site.conf.template](../deploy/nginx/site.conf.template), [proxy-api.conf](../deploy/nginx/proxy-api.conf), [deploy/kubernetes/README.md](OPERATIONS.md#ref-deploy-kubernetes-readme) |
| Windows UI/service/TPM/WFP/OIDC/broker boundaries | [client/windows/README.md](OPERATIONS.md#ref-client-windows-readme), [ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter](#ref-demo-28-vpn-firewall-client-product-charter) |
| `ST-PQC-1`, `ST-CLASSICAL-1`, key rotation, HA semantics | [ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter](#ref-demo-28-vpn-firewall-client-product-charter) |
| strongSwan/IPsec and PQC packet-path evidence boundary | [ARCHITECTURE.md#ref-architecture-40-strongswan-ipsec-architecture-brief](#ref-architecture-40-strongswan-ipsec-architecture-brief), [ARCHITECTURE.md#ref-architecture-41-layman-pqc-architecture-and-onboarding](#ref-architecture-41-layman-pqc-architecture-and-onboarding), [target packet-path guard](../scripts/assurance/run-target-packet-path-acceptance-guard.mjs) |
| Dual Ed25519 + ML-DSA-65 SignedEnvelopeV2 status | [STATUS.md#ref-operations-31-production-software-plan-implementation](STATUS.md#ref-operations-31-production-software-plan-implementation), [signed-envelope-v2.mjs](../shared/signed-envelope-v2.mjs), [gateway config](../gateway-agent/config.example.json), [firewall config](../firewall-reconciler/examples/firewall.example.json) |
| HexDNS/HexShield authority, external-team requirements, and polling contract | [OPERATIONS.md#ref-operations-33-hexdns-hexshield-integration-contract-pack](OPERATIONS.md#ref-operations-33-hexdns-hexshield-integration-contract-pack), [OPERATIONS.md#ref-operations-34-external-team-requirements-and-acceptance](OPERATIONS.md#ref-operations-34-external-team-requirements-and-acceptance), [server/contracts/integrations/README.md](#ref-server-contracts-integrations-readme) |
| External HA and VPN failure acceptance contracts | [external-ha-services-acceptance.example.json](../deploy/kubernetes/commissioning/external-ha-services-acceptance.example.json), [vpn-ha-traffic-acceptance.example.json](../deploy/kubernetes/commissioning/vpn-ha-traffic-acceptance.example.json) |
| Site placeholders and four endpoint/pool mapping | [deploy/site-config.example.yaml](../deploy/site-config.example.yaml), [deploy/kubernetes/site-values.example.yaml](../deploy/kubernetes/site-values.example.yaml) |
| Diagram geometry and renderer assertions | [generate-master-architecture.mjs](../scripts/documents/generate-master-architecture.mjs), [render-master-architecture.mjs](../scripts/documents/render-master-architecture.mjs) |

Earlier vendor-neutral documents 03, 08, and 15 describe generic two-node
pairs. For the current VPN product diagram, the four-gateway 3/3/4 topology in
documents 28, 30, 31, 35, and `deploy/kubernetes/README.md` takes precedence.
Document 08 itself defers to document 28 for current product decisions.

<a id="ref-architecture-secure-transmission-master-architecture-regeneration-and-validation"></a>
### Regeneration And Validation

Run from the repository root with Node.js 22 or newer:

```powershell
node --check .\scripts\documents\generate-master-architecture.mjs
node --check .\scripts\documents\render-master-architecture.mjs

node .\scripts\documents\generate-master-architecture.mjs
node .\scripts\documents\render-master-architecture.mjs
```

The renderer requires locally installed Chrome or Edge. It validates that the
PNG is exactly 3840 x 2160 and that the PDF is exactly one A3 landscape page.
It does not use the network.

Validate the HA packaging claims separately from the picture:

```powershell
node --test .\deploy\kubernetes\validation\validate-ha-render.test.mjs
node .\scripts\assurance\run-kubeadm-ha-bootstrap-guard.mjs

powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\deploy\kubernetes\validation\validate-ha-render.ps1 `
  -UseDockerHelm
```

`-UseDockerHelm` requires the already cached pinned Helm image and runs it with
`--network=none`; alternatively pass the checksum-verified local Helm binary.
Static rendering and guards do not replace live kubeadm, CNI, Proxmox/Ceph,
packet-path, IPsec/XFRM, no-bypass, dependency failover, load, restore, or soak
acceptance.

After regeneration:

1. Open the PNG at 100 percent and inspect all panel boundaries, text,
   connectors, status badges, and the mandatory RFI.
2. Open the Draw.io file and confirm it remains editable.
3. Open the PDF and confirm it is a single A3 landscape page.
4. Review source-control differences so the generator, SVG, Draw.io, PNG, PDF,
   and this companion remain consistent.

<a id="ref-architecture-secure-transmission-master-architecture-validation-record-â-2026-07-27"></a>
#### Validation Record — 2026-07-27

The delivered revision passed the following local, network-free checks:

- both generator scripts passed `node --check`, then regenerated the vector
  sources and rendered outputs successfully;
- the SVG and Draw.io files parsed as XML; the SVG contains 187 selectable
  `<text>` elements, and the Draw.io source contains 351 editable cells and 29
  directional edges;
- the PNG header reports exactly `3840 x 2160`;
- the PDF reports one page with an A3-landscape MediaBox of approximately
  `1191.12 x 841.92` points;
- 19 required architecture/crypto/status markers were asserted in the SVG,
  49 unique local documentation link targets resolved, and no private-key
  markers, site placeholders, or prohibited crypto wording appeared in the
  diagram artifacts;
- the final color render and an explicit grayscale render were inspected at
  full resolution. Panel bounds, labels, status text, solid/dashed connector
  distinctions, arrowheads, and the physical-host RFI remained readable, with
  no observed clipping, label collisions, or connectors crossing labels;
- the HA-render unit suite passed `5/5`, and the kubeadm HA bootstrap guard
  passed its exact `3 control-plane / 3 control-worker / 4 gateway-worker`
  topology and role-separation checks.

These are static artifact and packaging checks. They do not expand the
commissioning boundary or resolve any RFI listed above.


<!-- reference-chapter:ref-demo-28-vpn-firewall-client-product-charter -->
<a id="ref-demo-28-vpn-firewall-client-product-charter"></a>

## VPN Gateway, Firewall, And Windows Client Product Charter

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


> Production tunnel decision (2026-07-27): strongSwan/IKEv2/IPsec is the
> production tunnel. This is not a blanket ban on governed open-source
> components: strongSwan, Linux XFRM, nftables, Kubernetes, .NET/WiX, and other
> approved OSS remain eligible when backed by SBOM, provenance, support, and
> security-review evidence. `ARCHITECTURE.md#ref-architecture-40-strongswan-ipsec-architecture-brief` and
> `ARCHITECTURE.md#ref-architecture-41-layman-pqc-architecture-and-onboarding` control the tunnel and trust
> architecture.

<a id="ref-demo-28-vpn-firewall-client-product-charter-status"></a>
### Status

This document is the target product charter and canonical architecture for the
VPN gateway, firewall, and Windows VPN client workstream. It supersedes earlier
statements that these three components are permanently outside this project's
scope.

It does **not** claim that the target product is already implemented. The
current repository contains a control plane and a browser/mTLS demonstration.
The exact implemented/unimplemented boundary remains in
`STATUS.md#ref-operations-23-implemented-platform-and-production-boundary`.

The following words have precise meanings in this document:

- **Required**: must be present before production acceptance.
- **Candidate**: selected for an engineering spike and acceptance testing, but
  not yet approved for production.
- **Test fixture**: present only to exercise an integration owned by another
  team; it is not the production authority.

<a id="ref-demo-28-vpn-firewall-client-product-charter-product-outcome"></a>
### Product Outcome

The product provides an on-premises, highly available access fabric in which:

1. An approved Windows PC runs a managed VPN client.
2. A real user signs in with username, password, and TOTP MFA.
3. The tunnel session is bound to both that user and that device.
4. The administrator grants applications to a device and either:
   - any authenticated, active user on that device; or
   - only selected users and groups on that device.
5. Protected applications are reachable only through the encrypted tunnel and
   the project firewall. There is no routed or firewall-allowed direct path.
6. Disabling a user, device, certificate, application, or grant terminates the
   affected access promptly.
7. The service continues to accept new connections after the loss of one
   gateway, firewall, Kubernetes worker, or control-plane member in the stated
   failure model.

The product team's production deliverables are:

- The signed Windows VPN client.
- The VPN session broker and gateway data plane.
- The gateway policy-enforcement point.
- The stateful firewall compiler, reconciler, and node data plane.
- Route, protected-DNS, kill-switch, revocation, failover, and telemetry
  integration.
- Kubernetes packaging, HA behavior, upgrade behavior, and capacity evidence
  for those components.

<a id="ref-demo-28-vpn-firewall-client-product-charter-honest-security-terminology"></a>
### Honest Security Terminology

The product must not be marketed as "quantum encrypted." The accurate target
description is:

> Hybrid post-quantum-resistant key establishment with authenticated symmetric
> tunnel encryption.

ML-KEM establishes shared key material; it does not encrypt application
packets. The packet channel still uses a reviewed AEAD cipher. Classical
certificate signatures also remain a separate authentication consideration.

No system can be promised to be "completely secure." Production-grade in this
project means that the design uses reviewed protocols and implementations,
removes known bypasses, is independently assessed, is kept on supported
security patches, and passes the commissioning gates in this document.

<a id="ref-demo-28-vpn-firewall-client-product-charter-scope-and-team-boundaries"></a>
### Scope And Team Boundaries

<a id="ref-demo-28-vpn-firewall-client-product-charter-owned-by-the-vpnfirewallclient-team"></a>
#### Owned By The VPN/Firewall/Client Team

- Windows service, user interface, installer, updater, diagnostics, and
  protected-network kill switch.
- Tunnel lifecycle, endpoint selection, reconnect, route and DNS application,
  and tunnel telemetry.
- Session-broker adapter that binds authenticated user claims, device
  certificate, device posture, tunnel instance, and policy generation.
- Linux VPN gateway packaging and operation.
- Gateway and server-edge firewall enforcement.
- Signed-policy cache and revocation/session-kill consumers.
- High-availability and N+1 capacity behavior for these components.
- Integration contract simulators for development and acceptance testing.

<a id="ref-demo-28-vpn-firewall-client-product-charter-owned-by-other-teams-in-production"></a>
#### Owned By Other Teams In Production

- Authoritative user directory, identity-provider UI, password policy, TOTP
  lifecycle, and administrator identity/RBAC.
- Authoritative device and application registries and business approval
  workflows.
- Offline root CA, online issuing CA/RA, revocation publication, HSM policy,
  and certificate ceremonies.
- Authoritative protected DNS zones.
- SIEM/WORM retention and enterprise monitoring.
- Application reverse proxy/load balancer when the site requires one.
- Physical switches, routers, VRFs/VLANs, upstream ACLs, racks, power, and
  independent network appliances.

This repository may provide Keycloak-like identity, CA, DNS, and application
fixtures to run a complete lab. Those fixtures must remain replaceable through
versioned contracts and must not become hidden production dependencies.

<a id="ref-demo-28-vpn-firewall-client-product-charter-canonical-architecture"></a>
### Canonical Architecture

```text
                                      Management VLAN
                                +-------------------------+
                                | Admin portal + IdP MFA  |
                                | Registry / policy / CA  |
                                +------------+------------+
                                             |
                                             | signed policy, OIDC,
                                             | enrollment, revocation
                                             v
+-------------------+   IKEv2/IPsec      +---+-------------------------+
| Windows client PC |===================>| VPN gateway pool            |
|                   |                    | - strongSwan + Linux XFRM    |
| UI -> system IdP  |                    | - session assertion check   |
| SYSTEM service    |                    | - per-session tunnel IP     |
| TPM device key    |                    | - local signed-policy cache |
| WFP kill switch   |                    +-------------+---------------+
+-------------------+                                  |
                                                       | no NAT preferred;
                                                       | retain tunnel source
                                                       v
                                         +-------------+---------------+
                                         | Stateful firewall HA        |
                                         | (tunnel IP, app VIP,        |
                                         |  protocol, port)            |
                                         +-------------+---------------+
                                                       |
                                                       v
                                         +-------------+---------------+
                                         | App VIP / reverse proxy     |
                                         | -> registered backend only  |
                                         +-----------------------------+
```

The Kubernetes API, policy API, and identity provider are not in the
per-packet path. A gateway uses a verified local policy snapshot and kernel
data-plane rules. Loss of a control service must not turn into allow-all.

<a id="ref-demo-28-vpn-firewall-client-product-charter-windows-client-security-architecture"></a>
### Windows Client Security Architecture

The client is split into two trust levels:

<a id="ref-demo-28-vpn-firewall-client-product-charter-privileged-per-machine-service"></a>
#### Privileged Per-Machine Service

- Installed once through a signed MSI by an administrator, GPO, or other
  managed-software mechanism.
- Runs under a dedicated service identity or LocalSystem only where Windows
  networking/TPM operations require it.
- Owns the IKEv2/IPsec tunnel adapter, routes, protected DNS, WFP rules,
  device key access, certificate renewal, and secure update verification.
- Exposes a versioned local named-pipe API whose ACL permits only the expected
  interactive user and administrators.
- Does not expose arbitrary command execution, arbitrary routes, IPsec policy
  overrides, private keys, or firewall rules to the unprivileged UI.

<a id="ref-demo-28-vpn-firewall-client-product-charter-unprivileged-user-interface"></a>
#### Unprivileged User Interface

- Shows connection state, the applications granted to the current user/device
  pair, useful diagnostics, and explicit denial reasons that do not leak
  sensitive policy.
- Starts authentication in the system browser using OIDC Authorization Code
  with PKCE.
- Never collects or stores the directory password or TOTP secret itself.
- Never receives an exportable device private key.

<a id="ref-demo-28-vpn-firewall-client-product-charter-installation-and-update-requirements"></a>
#### Installation And Update Requirements

- MSI, binaries, drivers, and update manifests are signed.
- The offline release contains pinned hashes, an SBOM, and a revocation and
  rollback procedure.
- Upgrades support staged rollout, health verification, and rollback to the
  last non-vulnerable build.
- Logs redact passwords, OTPs, authorization codes, tokens, certificate
  private material, and application content.
- Unsupported Windows versions or missing security patches fail the posture
  check.

Silent trust-store or driver modification is possible only because the
per-machine installer/service was installed with administrative authority. A
normal user process must never try to bypass Windows consent.

<a id="ref-demo-28-vpn-firewall-client-product-charter-device-certificate-enrollment-without-a-pfx-password"></a>
### Device Certificate Enrollment Without A PFX Password

PFX distribution is prohibited in the production design.

The first approved enrollment is:

1. The managed installer pins the campus bootstrap/issuing trust anchors.
2. The service generates a private key in the TPM through Microsoft Platform
   Crypto Provider. The key is non-exportable.
3. The service produces a CSR and, where supported, TPM key-attestation
   evidence.
4. The service authenticates to the enrollment service using a short-lived,
   one-use bootstrap authorization bound to the pending device record.
5. The CA/RA approves the requested device template and returns the public
   certificate chain only.
6. The service associates the certificate with the existing TPM key in the
   machine certificate store.
7. Renewal occurs automatically before two-thirds of the certificate lifetime.
8. Replacement and compromise rotate the key, revoke the old certificate,
   terminate sessions, and remove the old tunnel identity.

The user is never asked for a bundle password and no reusable PFX exists. A
software-key fallback is lab-only unless a formally approved exception names
the device, owner, expiry, and compensating controls.

Windows IKEv2/IPsec authentication must use the commissioned machine
certificate whose private key remains TPM-backed or otherwise non-exportable.
The technical spike must prove signing with TPM/CNG keys on every supported
Windows and TPM model. It must not export the key to work around platform
limitations.

<a id="ref-demo-28-vpn-firewall-client-product-charter-user-password-and-mfa-lifecycle"></a>
### User, Password, And MFA Lifecycle

The production identity provider is authoritative.

1. An administrator creates a named user with a temporary password.
2. The identity provider requires password change and TOTP configuration on
   first sign-in.
3. The user sees the `otpauth://` QR in their own authenticated browser,
   scans it with Google Authenticator or another RFC-compatible authenticator,
   and confirms one valid code.
4. Later logins require password plus TOTP according to the access policy.
5. The administrator may disable or unlock the account, issue a temporary
   password, or reset MFA. Existing passwords and TOTP seeds are never
   retrievable.
6. Password, MFA, role, or status changes advance the user's security epoch and
   produce a durable revocation event.

Showing the live TOTP seed to the administrator at user creation lets that
administrator clone the second factor. The requested immediate admin QR is
therefore allowed only in the test fixture. If a production site mandates that
ceremony, it requires explicit risk acceptance, a one-time non-retrievable
display, named audit evidence, and immediate user confirmation.

The VPN UI receives an OIDC result containing required authentication evidence
such as `amr`, `acr`, `auth_time`, subject, issuer, audience, and expiry. It
does not use the Resource Owner Password flow and does not pass a reusable
password, OTP, or private-key material to the IKEv2/IPsec transport.

<a id="ref-demo-28-vpn-firewall-client-product-charter-binding-a-real-user-to-a-real-device-and-tunnel"></a>
### Binding A Real User To A Real Device And Tunnel

After OIDC authentication, the service opens mutually authenticated TLS to the
session broker and proves:

- possession of the TPM-backed device key;
- a valid, unrevoked device certificate;
- the current OIDC user token and MFA evidence;
- the intended tunnel instance and client nonce; and
- current device posture.

The broker returns a short-lived, one-use tunnel assertion bound to the device
certificate and tunnel request. The gateway validates that assertion and
creates this authoritative session tuple:

```text
(session_id,
 user_id,
 user_security_epoch,
 device_id,
 device_certificate_thumbprint,
 tunnel_instance_id,
 tunnel_ip,
 gateway_id,
 mfa_time,
 policy_generation,
 issued_at,
 expires_at)
```

The assertion is not a reusable user password. It expires within minutes,
cannot be replayed on another device, and is never written to ordinary logs.
The gateway must derive the user and MFA state from the verified assertion; it
must never insert a configured identity or hard-code `mfa: true`.

<a id="ref-demo-28-vpn-firewall-client-product-charter-access-policy-semantics"></a>
### Access Policy Semantics

An application grant has an explicit principal mode:

- `ANY_AUTHENTICATED_ON_DEVICE`
- `SELECTED_IDENTITIES`
- `SELECTED_GROUPS`
- `SELECTED_IDENTITIES_OR_GROUPS`

Empty user selectors mean any authenticated user only when the administrator
explicitly chooses `ANY_AUTHENTICATED_ON_DEVICE`; the other modes reject
incoherent or missing selectors.

The effective decision is:

```text
ALLOW =
  application is active
  AND device is active, approved, and compliant
  AND device certificate is valid and not revoked
  AND user is active
  AND required MFA is current
  AND a device-to-application grant exists
  AND principal_mode matches the user or user's groups
  AND requested destination, protocol, and port are in the signed app manifest
  AND the grant is inside its approved time window
  AND no higher-priority deny or quarantine condition applies
```

Deny overrides allow. Missing or stale facts deny. The policy model must
support exact device IDs and device groups. Every decision records the
identity, device, application, grant, and policy generations used.

<a id="ref-demo-28-vpn-firewall-client-product-charter-administrator-control"></a>
### Administrator Control

Authorized administration devices can:

- register, approve, quarantine, revoke, and retire devices;
- create and disable test users or integrate with the production identity
  workflow;
- reset passwords and MFA through the identity-provider contract;
- register and suspend applications;
- grant an application to devices and choose the principal mode;
- inspect active sessions and terminate one user, device, app, or gateway;
- rotate certificates and tunnel credentials;
- drain a gateway/firewall node; and
- see health, capacity, security, and audit evidence.

Production administration requires an approved admin device, named admin
identity, MFA, RBAC, management-network access, and audit. High-impact changes
such as global grants, trust-anchor changes, and break-glass actions require a
second approval. The design supports multiple approved admin devices; it does
not make one physical PC a new single point of failure.

<a id="ref-demo-28-vpn-firewall-client-product-charter-tunnel-candidate-and-cryptographic-profiles"></a>
### Tunnel Candidate And Cryptographic Profiles

<a id="ref-demo-28-vpn-firewall-client-product-charter-candidate-transport"></a>
#### Candidate Transport

The production engineering candidate is strongSwan IKEv2/IPsec on Linux
gateways with Windows IKEv2/IPsec clients:

- IKEv2 only, with UDP 500 and NAT-T UDP 4500.
- Linux XFRM/IPsec with an `stxfrm0`-style tunnel-side interface for exact
  nftables tuple enforcement.
- Mutual certificate authentication plus the one-use, device-bound tunnel
  assertion delivered to the gateway admission endpoint over mTLS before IKE.
- AEAD ESP with AES-256-GCM, PFS, bounded IKE/Child SA lifetimes, reauth and
  rekey evidence.
- Multiple configured endpoints and automatic reconnect.

The release must pin the complete strongSwan/IPsec build and current security
patch, verify signatures and SBOMs, and block deployment when the approved
vulnerability gate fails. A version number alone is not a security guarantee.

<a id="ref-demo-28-vpn-firewall-client-product-charter-st-pqc-1-candidate"></a>
#### `ST-PQC-1` Candidate

- IKEv2 only.
- Strict hybrid classical plus ML-KEM-768 additional key exchange through
  RFC 9370.
- The production PQC claim must be proven as
  IKEv2 RFC 9370 additional key exchange with ML-KEM-768 and no downgrade.
- No silent downgrade to a classical-only exchange.
- ESP AES-256-GCM data encryption.
- Classical device/server certificate authentication in the initial profile,
  with post-quantum authentication tracked separately.
- Fresh Child SA keys on initial connection and bounded rekey, adjusted only
  from tested performance and policy.

ML-KEM-768 is the NIST-standardized KEM. Its IKEv2 use remains gated until a
PQ-capable client proves RFC 9370 negotiation, transcript/evidence binding,
downgrade rejection, interoperability, rekey, and failure handling.

<a id="ref-demo-28-vpn-firewall-client-product-charter-st-classical-1-production-profile"></a>
#### `ST-CLASSICAL-1` Production Profile

- IKEv2 certificate authentication.
- P-384 or X25519 where supported.
- SHA-384, ESP AES-256-GCM, PFS, and bounded lifetimes.
- Otherwise the same device, user, MFA, policy, and no-bypass controls.

This is a strong classical encrypted tunnel. It must never be described as
post-quantum resistant. A customer contract that requires post-quantum key
establishment must either accept `ST-HYBRID-1` after its release gates pass or
block production.

<a id="ref-demo-28-vpn-firewall-client-product-charter-key-and-credential-rotation"></a>
#### Key And Credential Rotation

Initial maximums, subject to the approved security profile:

| Item | Initial maximum | Action |
| --- | ---: | --- |
| One-use tunnel assertion | 2 minutes | Never refresh or replay |
| OIDC access token | 5 minutes | Refresh through the IdP flow |
| Data-channel key | 15 minutes | Automatic renegotiation |
| Tunnel authorization | 8 hours | Reauthenticate and re-evaluate |
| Device/gateway certificate | 90 days | Renew/rekey before two-thirds |
| Policy snapshot | 5 minutes | Refresh; no new session on expiry |
| Emergency revocation | 5 seconds target | Kill session and conntrack |

Rotation must be tested under simultaneous rekey load. Certificate or static
identity rotation uses overlap only long enough for an acknowledged switch;
the old credential is then revoked and removed.

<a id="ref-demo-28-vpn-firewall-client-product-charter-qrng-rules"></a>
### QRNG Rules

- Production cryptographic keys come from the approved OS/OpenSSL DRBG backed
  by approved entropy sources.
- A hard-coded, reused, or remotely shared "dummy seed" is prohibited for any
  tunnel carrying real data.
- A dummy input may exist only in a clearly labelled non-security simulation
  whose output cannot be selected by a production build.
- A future QRNG is an additional entropy source. Its output is health-tested,
  conditioned, and mixed into the DRBG; it never replaces the OS entropy
  source and is never used directly as a shared tunnel key.
- QRNG availability failure must not silently weaken or repeat keys. The
  approved fail behavior and alarms are part of commissioning.

<a id="ref-demo-28-vpn-firewall-client-product-charter-firewall-and-no-bypass-design"></a>
### Firewall And No-Bypass Design

The protection is enforced at several independent layers:

<a id="ref-demo-28-vpn-firewall-client-product-charter-upstream-network"></a>
#### Upstream Network

- Ordinary client VLANs/VRFs can reach only gateway endpoints and explicitly
  approved bootstrap services such as IdP, enrollment/revocation, DNS, and
  NTP.
- They have no route or allow rule to protected application VIPs, server
  subnets, management services, or gateway egress networks.
- Protected application DNS is returned through tunnel DNS only.

<a id="ref-demo-28-vpn-firewall-client-product-charter-windows-client"></a>
#### Windows Client

- WFP permits protected CIDRs/FQDN-derived destinations only on the tunnel
  interface.
- If the tunnel or policy is absent, protected traffic is dropped.
- Local kill-switch rules are defense in depth, not the sole boundary; a
  local administrator can control their own PC.

<a id="ref-demo-28-vpn-firewall-client-product-charter-gateway-policy-enforcement-point"></a>
#### Gateway Policy-Enforcement Point

- Each active session receives a unique tunnel IP.
- The policy compiler creates atomic kernel sets/maps for:
  `(tunnel_ip, destination_vip, protocol, destination_port)`.
- New connections outside the map are dropped and logged with rate limiting.
- Revocation removes the map entries and deletes affected conntrack state.
- The gateway accepts only signed full policy snapshots with monotonic
  generations, bounded validity, and explicit disable tombstones.
- It never accepts arbitrary nftables commands from another service.

<a id="ref-demo-28-vpn-firewall-client-product-charter-server-edge-firewall"></a>
#### Server-Edge Firewall

- The routed path from tunnel pools to application/server networks crosses a
  separate HA firewall boundary.
- The firewall default is drop and it allows only the registered application
  VIP/backend ports from approved tunnel/gateway source ranges.
- Backend host firewalls accept the same constrained source path.
- Preserve the unique tunnel source address where possible; do not use broad
  source NAT that destroys enforcement and audit identity.

DNS, a client-side route, or a reverse proxy alone is not an access-control
boundary.

The firewall candidate uses the Linux nftables/conntrack data plane and a
project-owned compiler/reconciler on dedicated nodes. Kubernetes manages the
software lifecycle; ordinary overlay networking is not placed in the protected
packet path. Any use of eBPF is optional and must preserve the same observable,
testable rule contract.

<a id="ref-demo-28-vpn-firewall-client-product-charter-on-premises-kubernetes-and-high-availability"></a>
### On-Premises Kubernetes And High Availability

<a id="ref-demo-28-vpn-firewall-client-product-charter-minimum-production-topology"></a>
#### Minimum Production Topology

- Three Kubernetes control-plane nodes with an odd etcd quorum, spread across
  failure domains.
- Three or more general worker nodes for identity adapters, policy/session
  controllers, DNS adapters, administration, and observability.
- Four dedicated, tainted gateway workers arranged 2+2 across two independent
  rack/power/network failure domains for the initial HA design.
- At least two dedicated server-edge firewall nodes, each sized for the full
  accepted load, or an independently commissioned HA appliance pair driven by
  the same signed policy contract.
- HA PostgreSQL, at least two protected DNS instances, redundant IdP/CA
  endpoints, redundant load-balancer/BGP speakers, and off-cluster backups.

Gateway and firewall packet workers do not run on Kubernetes control-plane or
ordinary application nodes.

<a id="ref-demo-28-vpn-firewall-client-product-charter-gateway-scheduling-and-networking"></a>
#### Gateway Scheduling And Networking

- Dedicated labels, taints/tolerations, topology spread, anti-affinity,
  priority classes, PodDisruptionBudgets, resource reservations, and
  controlled drain hooks.
- Host networking on dedicated nodes for the tunnel data plane.
- Only the minimum Linux capabilities needed for tunnel and firewall setup;
  no general privileged application container.
- Read-only images/filesystems where possible, seccomp, AppArmor/SELinux,
  signed images, and offline vulnerability scanning.
- Stable endpoints advertised through the commissioned on-prem load-balancing
  design, with UDP flow affinity. The client carries multiple endpoints.

Gateways are stateful data-plane cells. Kubernetes replicas do not make an
encrypted session portable. Loss of a gateway normally causes the client to
reconnect to another endpoint. The acceptance target is service continuity
and bounded reconnect, not invisible migration of every existing TCP session.

<a id="ref-demo-28-vpn-firewall-client-product-charter-control-plane-failure-behavior"></a>
#### Control-Plane Failure Behavior

- Gateways persist the last verified signed snapshot and high-water mark.
- New sessions deny when identity, assertion, revocation, or policy freshness
  cannot be established.
- Existing sessions may use a valid cached snapshot only until its short
  validity limit; they do not become permanently fail-open.
- A stale or lower-generation snapshot is rejected.
- Restarts restore deny-by-default before accepting traffic.
- Revocation events are durable, idempotent, and followed by periodic complete
  snapshot reconciliation.

Kubernetes NetworkPolicy protects cluster services but is not a replacement
for WFP, host nftables, the routed server-edge firewall, or physical VRF/ACL
enforcement.

<a id="ref-demo-28-vpn-firewall-client-product-charter-versioned-integration-contracts"></a>
### Versioned Integration Contracts

The VPN team consumes these production contracts:

<a id="ref-demo-28-vpn-firewall-client-product-charter-identity-contract"></a>
#### Identity Contract

- OIDC discovery and pinned issuer/JWKS trust.
- Authorization Code + PKCE for the native client.
- Required subject, groups/roles, `amr`, `acr`, `auth_time`, audience,
  expiration, and security-epoch claims.
- Administrative disable/password/MFA-reset events.

<a id="ref-demo-28-vpn-firewall-client-product-charter-device-enrollment-contract"></a>
#### Device Enrollment Contract

- One-use device bootstrap.
- CSR and TPM-attestation submission.
- Certificate issue, renewal, replacement, revocation, CRL/OCSP, and status.

<a id="ref-demo-28-vpn-firewall-client-product-charter-application-manifest"></a>
#### Application Manifest

```text
application_id, version, state, fqdn,
vip/cidr list, protocol/port list, protected DNS data,
backend/firewall attributes, issued_at, not_before, expires_at
```

<a id="ref-demo-28-vpn-firewall-client-product-charter-access-grant"></a>
#### Access Grant

```text
grant_id, version, application_id,
device IDs/groups, principal_mode, user IDs/groups,
MFA/posture/source/time conditions, state,
issued_at, not_before, expires_at
```

<a id="ref-demo-28-vpn-firewall-client-product-charter-revocation-events"></a>
#### Revocation Events

At minimum:

```text
user.disabled, user.security_epoch_changed,
device.quarantined, device.revoked, certificate.revoked,
grant.changed, application.suspended, policy.generation_changed
```

Every message has an immutable event ID, aggregate ID/version, event time,
schema version, signature, and idempotency semantics. Consumers also reconcile
complete signed snapshots so a missed event cannot leave permanent access.

<a id="ref-demo-28-vpn-firewall-client-product-charter-capacity-and-availability-acceptance"></a>
### Capacity And Availability Acceptance

"200 concurrent users" is a starting workload, not enough information for a
capacity guarantee. Site discovery must also record:

- peak and sustained aggregate Mbps;
- packets per second and packet-size distribution;
- concurrent flows per user;
- TCP/UDP and application mix;
- login/reconnect burst rate;
- DNS rate;
- expected file-transfer sizes; and
- acceptable latency, reconnect, revoke, RPO, and RTO.

The initial release gate tests at least:

- All application traffic must go through the tunnel; a protected application
  must not be reachable outside the tunnel from any client, admin, pod, node,
  or adjacent on-prem network unless an explicitly approved administration
  path is documented and separately firewalled.
- 300 simultaneous authenticated tunnels (1.5 times the stated target).
- The agreed peak throughput and packet rate, not synthetic idle clients.
- 50 new authenticated tunnel requests per second until the agreed burst
  volume is reached.
- Synchronized data-key rotation and certificate/policy refresh storms.
- Loss of one gateway node and loss of one complete failure domain.
- Loss and recovery of a firewall node.
- Kubernetes API, policy API, IdP, CA/OCSP, DNS, and database fault cases.
- Rolling upgrades and drain.
- 24-hour minimum soak; 72 hours for final site acceptance.
- Every positive and negative user/device/application combination.
- Direct FQDN, direct VIP, direct backend IP, alternate DNS, IPv6, and local
  route bypass attempts.

Initial service targets:

| Measure | Target |
| --- | ---: |
| Accepted connected users after one gateway loss | At least 200 |
| Added p95 LAN latency at accepted load | Less than 10 ms |
| Revocation to blocked new/established flow | 5 seconds or less |
| Gateway loss to new tunnel | 30 seconds or less |
| Remaining gateway CPU in required failure case | At most 70% |
| Successful direct-bypass tests | Zero |

Hardware is selected only after this benchmark on the actual NICs, CPUs,
crypto build, MTU, switches, and application traffic. An initial lab starting
point is four gateway workers with approximately 8 physical cores, 16-32 GiB
RAM, and redundant 10 GbE, but this is not a purchase specification.

<a id="ref-demo-28-vpn-firewall-client-product-charter-mandatory-engineering-spikes-before-feature-development"></a>
### Mandatory Engineering Spikes Before Feature Development

1. Prove current patched strongSwan/IKEv2/IPsec on the supported Windows and
   Linux builds, records the negotiated IKE and ESP proposals, exposes XFRM
   readiness, fails closed when the approved profile is unavailable, and never
   falls back to a non-IPsec production tunnel.
2. Prove a non-exportable TPM/CNG device key can sign through
   the Windows machine certificate store on each supported Windows/TPM model.
3. Prove a one-use OIDC-derived tunnel assertion is bound to the device
   certificate and cannot be replayed on another device or gateway session.
4. Prove nftables policy updates and disable tombstones are atomic,
   monotonic, recover safely after restart, and remove conntrack state.
5. Prove multiple gateway endpoints, flow affinity, drain, and reconnect under
   node/rack failure.
6. Establish the real workload model and reproduce the 300-session acceptance
   test.

Failure of a spike changes the component selection or blocks the affected
security claim. It must not be hidden by a demo fallback.

<a id="ref-demo-28-vpn-firewall-client-product-charter-delivery-sequence"></a>
### Delivery Sequence

<a id="ref-demo-28-vpn-firewall-client-product-charter-phase-0---charter-and-evidence"></a>
#### Phase 0 - Charter And Evidence

- Approve this boundary, threat model, supported Windows versions, site
  compliance profile, and integration contracts.
- Complete the six engineering spikes.
- Produce an ADR for the accepted tunnel/OpenSSL build and independent review
  plan.

<a id="ref-demo-28-vpn-firewall-client-product-charter-phase-1---vertical-secure-slice"></a>
#### Phase 1 - Vertical Secure Slice

- Signed Windows service/UI installer.
- TPM device enrollment.
- OIDC password/TOTP login through the test IdP.
- Device-bound one-use tunnel assertion.
- One gateway, nftables enforcement, protected DNS, WFP kill switch, and one
  demo application.
- Real user/device/application policy and immediate revoke.

<a id="ref-demo-28-vpn-firewall-client-product-charter-phase-2---ha-and-team-integrations"></a>
#### Phase 2 - HA And Team Integrations

- Multiple gateway and firewall nodes.
- Kubernetes packaging and offline release.
- Production IdP, CA/RA, registry, DNS, SIEM, and admin API adapters.
- Signed snapshot/event reconciliation.
- Drain, failover, backup/restore, upgrade, and disaster procedures.

<a id="ref-demo-28-vpn-firewall-client-product-charter-phase-3---assurance-and-production-acceptance"></a>
#### Phase 3 - Assurance And Production Acceptance

- Capacity, fault, bypass, soak, recovery, and rotation tests.
- Threat model and independent penetration/cryptographic implementation
  review.
- Administrator/client operational documentation.
- Signed commissioning evidence and risk acceptance for any exception.

<a id="ref-demo-28-vpn-firewall-client-product-charter-current-demo-boundary"></a>
### Current Demo Boundary

The existing HTTPS/mTLS demonstration is retained only as a disposable
application-access test harness. It is not the production VPN because it:

- imports centrally generated PFX bundles;
- does not use a TPM-generated non-exportable device key;
- does not bind an actual OIDC user/MFA result to its gateway request;
- does not carry IP packets through a VPN interface;
- has no WFP protected-network kill switch;
- has no production firewall data plane;
- has no Kubernetes gateway/firewall HA; and
- has not proved the 200-user N+1 requirement.

No certificate, private key, password, fixed identity, or `mfa: true` value
from that demo may be reused in a production design.

<a id="ref-demo-28-vpn-firewall-client-product-charter-primary-technical-references"></a>
### Primary Technical References

- NIST FIPS 203, ML-KEM:
  https://csrc.nist.gov/pubs/fips/203/final
- NIST SP 800-227, KEM usage:
  https://csrc.nist.gov/pubs/sp/800/227/final
- NIST SP 800-90B and 90C, entropy and RBG construction:
  https://csrc.nist.gov/pubs/sp/800/90/b/final and
  https://csrc.nist.gov/pubs/sp/800/90/c/final
- IKEv2:
  https://www.rfc-editor.org/rfc/rfc7296
- RFC 9370, IKEv2 multiple key exchanges:
  https://www.rfc-editor.org/rfc/rfc9370
- IPsec architecture:
  https://www.rfc-editor.org/rfc/rfc4301
- OpenSSL 3.5 TLS group documentation:
  https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/
- IETF hybrid ECDHE-ML-KEM TLS draft:
  https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem
- OAuth native application and security guidance:
  https://www.rfc-editor.org/rfc/rfc8252 and
  https://www.rfc-editor.org/rfc/rfc9700
- OAuth mutual-TLS certificate-bound tokens:
  https://www.rfc-editor.org/rfc/rfc8705
- Microsoft TPM key-attestation overview:
  https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation
- Kubernetes HA topology:
  https://kubernetes.io/docs/setup/production-environment/tools/kubeadm/high-availability/


<!-- reference-chapter:ref-operations-39-no-open-source-production-replatform -->
<a id="ref-operations-39-no-open-source-production-replatform"></a>

## Open-Source Governance And Tunnel Replacement

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


Status: **APPROVED DIRECTION** from 2026-07-29.

The rule is no longer “remove all open-source software.” The rule is:

```text
strongSwan/IKEv2/IPsec is the production tunnel.
Approved OSS remains allowed when governed by SBOM, provenance, license,
support, hardening, and acceptance evidence.
```

This document supersedes the earlier no-OSS re-platform interpretation. It must
be read with:

- [ARCHITECTURE.md#ref-architecture-40-strongswan-ipsec-architecture-brief](#ref-architecture-40-strongswan-ipsec-architecture-brief)
- [ARCHITECTURE.md#ref-architecture-41-layman-pqc-architecture-and-onboarding](#ref-architecture-41-layman-pqc-architecture-and-onboarding)

Any blanket no-OSS or proprietary-only statement elsewhere in the repository
is superseded by this decision.

<a id="ref-operations-39-no-open-source-production-replatform-production-tunnel-decision"></a>
### Production Tunnel Decision

The production tunnel is strongSwan IKEv2/IPsec:

- IKEv2 only;
- UDP `500` and NAT-T UDP `4500`;
- Linux XFRM/IPsec data plane;
- VICI lifecycle observation/control;
- `stxfrm0`-style interface/XFRM metadata for exact tuple enforcement;
- broker admission before IKE;
- broker redemption only after VICI event, certificate thumbprint, and cached
  admission match; and
- signed firewall policy ACK before a session is ready.

<a id="ref-operations-39-no-open-source-production-replatform-approved-oss-boundary"></a>
### Approved OSS Boundary

The project may retain approved open-source components, including strongSwan,
Linux XFRM, nftables, Kubernetes, PostgreSQL, Node.js, .NET, and supporting
libraries, when each release retains:

- SBOM and transitive license notices;
- source/provenance evidence;
- vulnerability and patch process;
- offline update and rollback evidence;
- hardening and support evidence; and
- target acceptance evidence.

Protocol-independent Secure Transmission components remain in scope:
broker admissions, tunnel assertions, policy snapshots, firewall
reconciliation, gateway lifecycle, Windows WFP/DNS controls, audit, and the
HexDNS/HexShield integration boundary.

<a id="ref-operations-39-no-open-source-production-replatform-hexdnshexshield-trust-boundary"></a>
### HexDNS/HexShield Trust Boundary

HexDNS/HexShield are trust lifecycle authorities. They provide public trust
bundles, certificate fingerprints/status, issuer generations, revocation state,
QRNG entropy package metadata, and signed rotation events/snapshots.

They must not deliver raw private keys, PFX/PKCS#12 files, raw QRNG entropy,
raw seeds, shared campus keys, passwords, OTP values, API tokens, or tunnel
session keys through webhooks, DNS, snapshots, support bundles, or logs.

Required contracts:

- Trust Metadata API for current/next/retired trust bundles and key
  generations;
- Certificate API for CSR submission, certificate retrieval, status, renewal,
  and revocation;
- Entropy API for recipient-bound one-use QRNG packages used only as local
  DRBG/key-generation input; and
- signed lifecycle events/webhooks reconciled by signed snapshots.

<a id="ref-operations-39-no-open-source-production-replatform-pqc-release-gate"></a>
### PQC Release Gate

Classical strongSwan/IKEv2 may ship first only with an explicit “not PQC
tunnel” label.

Strict PQC tunnel release is blocked until the client proves:

- RFC 9370 multiple key exchange;
- ML-KEM-768 additional key exchange;
- downgrade rejection;
- negotiated evidence recorded in the tunnel session; and
- fragmentation, NAT-T, rekey, failover, revocation, load, and independent
  cryptographic review evidence.

No classical fallback may be labelled PQC.

<a id="ref-operations-39-no-open-source-production-replatform-acceptance-guard"></a>
### Acceptance Guard

Production manifests must expose strongSwan/IPsec readiness and ports:

- allowed: IKE UDP `500`;
- allowed: NAT-T UDP `4500`;
- required: XFRM/IPsec readiness and policy ACK;
- required: VICI lifecycle integration;
- required: XFRM as the target packet path.


<!-- reference-chapter:ref-gateway-agent-readme -->
<a id="ref-gateway-agent-readme"></a>

## Secure Transmission strongSwan/IPsec gateway agent

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


This directory contains the Linux gateway-side authorization agent for the
production tunnel path: strongSwan IKEv2/IPsec, Linux XFRM, and the existing
Secure Transmission broker/firewall control flow.

OpenVPN is not the production tunnel. The old management parser remains only as
legacy compatibility and historical hardening evidence. Production
configuration must use the `strongSwan` block, VICI events, IKEv2 UDP `500` and
NAT-T UDP `4500`, and an XFRM-facing interface such as `stxfrm0`.

<a id="ref-gateway-agent-readme-trust-and-protocol-contract"></a>
### Trust and protocol contract

- A client first obtains a one-use broker tunnel assertion after OIDC, device,
  posture, MFA, and grant checks. The assertion names exactly one registered
  `application_id`; redemption and the resulting firewall generation contain
  only that application's exact VIP, protocol, and port.
- The client submits that assertion to the gateway admission boundary over
  TLS 1.3 mTLS before IKE starts. A certificate generation has one canonical
  IKE identity: `st-<32-lowercase-device-uuid-hex>-<26-lowercase-base32-serial>`.
  That value is the certificate's exact subject CN and first DNS SAN. The
  hostname is a later DNS SAN and is never an admission correlation key.
- The pending admission is bound to the authenticated TLS certificate
  SHA-256 fingerprint, device ID, canonical IKE identity, tunnel instance ID,
  and nonce digest. The VICI event must present an allowed generation-specific
  identity; when strongSwan supplies the peer-certificate SHA-256 fingerprint,
  it must also match before the assertion can be consumed and redeemed.
- After VICI consumes the admission, the same mTLS client may claim one-use
  `POST /admission-evidence` proof. The Windows service rejects the connection
  unless this gateway evidence reports the exact commissioned bare IKE
  identity and certificate fingerprint. This closes the ambiguity left by
  native Windows RAS certificate-selection filters.
- The broker records `transport = strongswan-ikev2` plus IKE SA ID, Child SA
  ID, SPI values, XFRM interface metadata, negotiated proposal, security
  profile, and PQC evidence where applicable.
- A signed full firewall policy snapshot and authenticated firewall ACK are
  required before a session is ready. Any mismatch, stale admission, broker
  failure, revocation, or ACK failure terminates the IKE/Child SA and leaves
  traffic denied.
- Unmatched, expired, or replayed `child-updown` events are denied and the
  exact IKE SA is terminated without closing the VICI event stream. Denials
  are emitted as `strongswan_vici_child_up_denied` audit records. Only an
  established, bounded IKE correlation may carry later CHILD_SA rekeys; a
  rekey never performs a second broker redemption or creates a new firewall
  grant.
- The agent never receives raw private keys, PFX files, raw QRNG output,
  shared campus keys, passwords, OTP values, or long-lived user tokens.

<a id="ref-gateway-agent-readme-security-profiles"></a>
### Security profiles

The default production-compatible profile is classical IKEv2 certificate
authentication with a commissioned P-384 or X25519-class exchange where
supported, SHA-384-class PRF/integrity, ESP AES-256-GCM, PFS, and bounded IKE
and Child SA lifetimes.

The PQC profile is strict hybrid IKEv2 with RFC 9370 additional key exchange
using ML-KEM-768. It may be enabled only when the client proves negotiation and
downgrade rejection. A classical exchange must never be reported as PQC.

<a id="ref-gateway-agent-readme-hexdnshexshield-boundary"></a>
### HexDNS/HexShield boundary

HexDNS/HexShield are trust lifecycle authorities. They provide signed public
trust bundles, public key/cert fingerprints, certificate status, issuer
generations, revocation state, QRNG entropy package metadata, and rotation
events/snapshots. Private keys remain local to the component that uses them;
clients renew with CSRs, and QRNG packages are recipient-bound one-use inputs
to local DRBG/key generation.

Rotation is monotonic: current/next/retired generations overlap, stale or
lower-generation events are rejected, trust material reload triggers reauth or
rekey where needed, and certificate revocation terminates affected SAs through
the existing revocation and policy path.

<a id="ref-gateway-agent-readme-install"></a>
### Install

Prerequisites are Node.js 22 or newer, strongSwan with VICI enabled, Linux XFRM
and nftables support, the firewall reconciler installed with a deny-all
baseline, and broker/firewall trust material provisioned as protected systemd
credentials.

1. Create the static account/group `st-gateway-agent` and the groups
   `strongswan` and `st-firewall-ack`.
2. Install this directory read-only at
   `/opt/secure-transmission/gateway-agent`.
3. Copy `config.example.json` to
   `/etc/secure-transmission/gateway-agent.json`.
4. Set `strongSwan.viciSocketPath`, `strongSwan.viciSocketOwnerUid`,
   `strongSwan.xfrmInterfaceName`, `strongSwan.xfrmInterfaceId`, and the
   commissioned classical/PQC profile IDs. Set
   `strongSwan.networkAdmission.serverIdentity` to the exact gateway DNS name
   or IPv4 address used by clients; it must appear as an exact SAN in the
   admission listener certificate. Wildcards and CN fallback are rejected.
5. Install the shipped systemd units/drop-ins. The acyclic start order is
   `secure-transmission-firewall` -> `strongswan` ->
   `secure-transmission-gateway-agent`; `Requires`/`BindsTo` retain fail-closed
   stop and failure coupling.
6. Verify endpoint discovery exposes IKEv2 UDP `500` and NAT-T UDP `4500`, not
   OpenVPN UDP `1194`.

The shipped `secure-transmission-gateway-agent.service` loads these three
admission credentials in addition to its broker credentials:

| systemd credential | root-owned source | runtime path used by configuration |
| --- | --- | --- |
| `admission-server-cert.pem` | `/etc/secure-transmission/pki/admission/vpn-gw-01.pem` | `/run/credentials/secure-transmission-gateway-agent.service/admission-server-cert.pem` |
| `admission-server-key.pem` | `/etc/secure-transmission/pki/admission/private/vpn-gw-01.key` | `/run/credentials/secure-transmission-gateway-agent.service/admission-server-key.pem` |
| `admission-client-ca.pem` | `/etc/secure-transmission/pki/device-client-ca.pem` | `/run/credentials/secure-transmission-gateway-agent.service/admission-client-ca.pem` |

Use a unique admission server leaf per gateway. It must be current, `CA:false`,
have subject exactly `CN=<gatewayId>`, EKU exactly `serverAuth`, an exact DNS/IP
SAN matching `serverIdentity`, and URI SAN
`urn:secure-transmission:gateway:<gatewayId>`. Its private key must match. The
client-CA file must contain exactly one current CA certificate. Keep source
directories root-owned (`0755`, private-key directory `0700`), certificates and
the CA `0644` or stricter, and the private key `0600`.

<a id="ref-gateway-agent-readme-validation"></a>
### Validation

Run:

```powershell
npm --prefix gateway-agent test
```

The focused strongSwan tests cover one-use admission and evidence consumption,
duplicate-hostname and racing-certificate rejection, exact certificate
generation correlation, admission credential profiles, VICI event mapping,
strongSwan transport evidence, strict hybrid-PQC evidence rejection, targeted
SA termination through `swanctl --terminate`, unadmitted-event DoS resilience,
and established CHILD_SA rekey correlation.


<!-- reference-chapter:ref-firewall-reconciler-readme -->
<a id="ref-firewall-reconciler-readme"></a>

## Secure Transmission nftables firewall reconciler

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


This directory is an independently deployable Linux gateway firewall vertical
slice. It accepts only a signed, canonical, full policy snapshot and turns that
snapshot into one atomic, default-drop `nftables` transaction.

It is deliberately separate from the browser demo and the control-plane HTTP
server. There is no endpoint that accepts nftables expressions, shell
fragments, incremental rules, or an "allow all" instruction.

<a id="ref-firewall-reconciler-readme-implemented-security-properties"></a>
### Implemented security properties

- Ed25519 verification with an explicit signature context, trusted-keyring
  shape validation, and a reconciler-local snapshot of root-managed signing
  trust material.
- Closed JSON schemas: unknown properties, duplicate tuples, noncanonical IPs,
  mixed address families, arbitrary protocols, unsafe ports, and noncanonical
  signed JSON are rejected. The nftables compiler repeats tuple validation at
  the final interpolation boundary so future direct callers also fail closed
  before command text is emitted.
- Gateway targeting, signed policy epoch, issue time, expiry, maximum lifetime,
  maximum tuple count, clock skew, IPv6 enablement, and trusted-key validity are
  type-checked and range-checked before reconciliation.
- A durable, strictly increasing high-water generation rejects rollback and
  replay. The state directory is verified as private, state files are read only
  through opened handles with `O_NOFOLLOW`, private-file metadata revalidation,
  exact size/text checks, canonical JSON enforcement, and byte-for-byte
  final-file verification after atomic replacement. Reconciliation locks are
  read through opened handles too; stale malformed private locks can be
  recovered, while a lock owned by a live PID blocks a second reconciler.
- A configured `minimumPolicyEpoch` rejects otherwise valid signed snapshots
  from an older administrator-policy epoch.
- Successful kernel application is coupled back to the unprivileged gateway
  agent through a gateway-local Ed25519-signed acknowledgement. Before signing,
  the publisher requires exact schema-v3 canonical state keys, then binds the
  exact gateway, high-water generation, signed administrator-policy epoch,
  SHA-256 of the verified policy payload, snapshot expiry, kernel-apply time, and
  applied/degraded/fail-closed state. The publisher refuses unsafe kernel apply
  timestamps and refuses to sign an applied acknowledgement for a policy already
  expired at that apply time. Publication is atomic and fsync'd only after
  kernel commit and durable state save, and the final acknowledgement file is
  reopened through a protected handle to verify safe metadata and byte-for-byte
  signed-envelope contents before directory fsync; every watchdog enforcement
  refreshes liveness.
- A generation is fsync'd as `reserved` before the checked transaction changes
  the kernel. A crash in that phase recovers to deny-all instead of guessing
  which policy reached the kernel.
- Only exact `(tunnel source IP, application VIP, TCP/UDP, destination port)`
  request and reverse-response rules are accepted. There is no broad
  `established` shortcut.
- IPv6 tuple parsing stays available for future sites, but runtime application
  is disabled by default and the production configuration guard rejects
  `allowIpv6Tuples: true` until IPv6 no-bypass evidence is commissioned.
- The dedicated forward chain has `policy drop`, drops invalid conntrack state,
  and ends with an explicit counted drop.
- The same generated script is passed to `nft --check --file -` and then to
  `nft --file -`. The second invocation is one nftables netlink transaction.
- Removed tuples are denied by the new rules immediately. Matching conntrack
  entries are then deleted; failures are durably retained and retried.
- Expired policies, interrupted updates, absent state, and corrupt state result
  in a confirmed deny-all transaction. Corrupt state is not overwritten,
  because resetting an unknown high-water mark would permit rollback.
- Programs are executed directly with fixed argument vectors, `shell: false`,
  normalized absolute Linux executable paths, root working directory, and a
  deterministic low-influence environment (`LANG=C`, `LC_ALL=C`, `TZ=UTC`, and
  a fixed system `PATH`) instead of inheriting service loader/proxy overrides.
- Runtime configuration paths must be normalized absolute POSIX paths before
  the runtime is built, and nftables table/interface plus kernel binary fields
  are validated at the configuration boundary as well as by the compiler and
  adapters.

An invalid or replayed candidate never replaces a still-valid known policy.
Keeping that signed, unexpired policy prevents an attacker from causing an
outage merely by replaying an old file. If no valid active policy exists, the
enforced baseline is deny-all.

<a id="ref-firewall-reconciler-readme-what-this-component-does-not-prove"></a>
### What this component does not prove

This is a production-oriented implementation slice, not production acceptance:

- It has not yet been benchmarked with the project's final application,
  throughput, flow-count, rekey, and failover profile.
- It does not implement eBPF, NAT, VPN packet encryption, identity login,
  certificate enrollment, DNS, or Kubernetes orchestration.
- It protects forwarding on one dedicated gateway between exactly two
  interfaces. Host input/output policy and the on-premises network's no-bypass
  ACLs remain separate controls.
- It assumes the application VIP is visible at the forward hook (normally a
  routed `/32` or `/128`). If DNAT is introduced, the policy model and rules
  must be deliberately changed and retested.
- It intentionally does not allow ICMP through the protected forwarding path.
  The VPN MTU must avoid fragmentation/PMTU dependence, or a separately
  specified and reviewed ICMP policy must be added.

Do not call this production-ready until Linux-kernel interoperability,
performance, failover, soak, and security tests in `docs/OPERATIONS.md` pass on
the target environment.

<a id="ref-firewall-reconciler-readme-repository-layout"></a>
### Repository layout

- `src/signed-snapshot.mjs` — trust and signature boundary
- `src/schema.mjs` — closed snapshot and tuple validation
- `src/nft-compiler.mjs` — deterministic nftables compiler
- `src/state-store.mjs` — atomic persistent state and process lock
- `src/reconciler.mjs` — crash-safe state machine and expiry handling
- `src/kernel-adapters.mjs` — shell-free nft/conntrack adapters
- `bin/firewall-reconciler.mjs` — apply, enforce, and watchdog commands
- `docs/SNAPSHOT-FORMAT.md` — byte-level producer contract
- `docs/APPLY-ACKNOWLEDGEMENT-FORMAT.md` — authenticated local kernel-apply
  proof and consumer contract
- `docs/OPERATIONS.md` — installation, ordering, HA, and acceptance guidance
- `examples/` — configuration templates; not live credentials

The runtime has no npm dependencies. Node.js 22 or later is required.

<a id="ref-firewall-reconciler-readme-develop-and-test"></a>
### Develop and test

```text
cd firewall-reconciler
npm test
npm run check
```

From the repository root, collect local tuple-removal latency evidence:

```text
node scripts/assurance/run-firewall-tuple-removal-gate.mjs
```

The gate creates 300 in-memory session/application pairs by default, applies a
600-tuple policy, removes one application tuple per session, requires the
reduced 300-tuple policy to be durably applied within the five-second target,
and requires exactly the 300 removed tuples to be deleted from conntrack with
no pending cleanup. It writes machine-readable JSON under
`firewall-reconciler/test-evidence/`. This is reconciler path evidence only;
target nftables, conntrack, kernel, interface, packet, and integrated gateway
evidence remain separate acceptance gates.

Also collect the production-configuration guard evidence:

```text
node scripts/assurance/run-firewall-production-config-guard.mjs
```

The guard proves production-shaped configuration requires SignedEnvelopeV2
apply acknowledgements with Ed25519 plus ML-DSA-65 provider configuration, a
watchdog interval of at most one second, a pinned minimum signed policy epoch,
an acknowledgement key ID not present in the policy-signing keyring, disabled
IPv6 tuple application until commissioned, and an acknowledgement private key
path distinct from the policy keyring. The default run uses temporary
self-contained fixtures and writes machine-readable JSON under
`firewall-reconciler/test-evidence/`.

Also collect the cross-component acknowledgement-key rotation evidence:

```text
node scripts/assurance/run-firewall-gateway-ack-rotation-gate.mjs
```

The gate uses the real firewall acknowledgement publisher and gateway
acknowledgement reader with generated Ed25519 old/new keys. It proves old and
new ACK keys both verify during the planned overlap window, then proves retired
old-key material fails closed as an invalid firewall apply acknowledgement. This
is local component evidence only; target key distribution, service reload, DAC,
systemd, and live kernel acknowledgement rotation remain separate acceptance
evidence.

Also collect the static systemd/DAC packaging guard:

```text
node scripts/assurance/run-systemd-dac-guard.mjs
```

The guard checks the shipped firewall unit plus gateway/OpenVPN drop-ins for
fail-closed ordering, least-capability firewall execution, protected
runtime/state directories, and read-only policy inbox sharing. Target
`systemd-analyze verify`, real ownership/mode, restart/failure, and kernel
packet-path evidence remain separate acceptance gates.

The test suite uses fake kernel adapters and needs no administrator privileges.
It covers signatures, trusted-keyring validation, trust-material
snapshotting, verifier/startup policy-option validation, exact bounded signed-policy envelope digest binding, opened-handle acknowledgement private-key metadata validation, final acknowledgement-file opened-handle metadata and byte verification, opened-handle private firewall-state metadata plus canonical representation validation, stale malformed reconciliation-lock recovery with live-PID blocking, schema rejection including schema-v3 applied-state policy
epoch/payload digest binding and ACK-publisher malformed/duplicate/contradictory state plus unsafe/expired applied-ACK rejection, default drop, exact rules, replay,
durable high-water state, interrupted updates, expiry, corrupt state, removal,
conntrack cleanup failure, exact epoch/digest acknowledgement publication,
state upgrade, stale policy-epoch rejection, IPv6 tuple default rejection,
explicit IPv6 opt-in, normalized absolute kernel-command paths, deterministic
process-runner environment scrubbing, and acknowledgement-publication failure
coupling. A real Linux namespace test using the target `nft` and `conntrack`
versions is still an acceptance gate.

<a id="ref-firewall-reconciler-readme-command-summary"></a>
### Command summary

```text
node bin/firewall-reconciler.mjs enforce \
  --config /etc/secure-transmission/firewall.json

node bin/firewall-reconciler.mjs apply \
  --config /etc/secure-transmission/firewall.json \
  --snapshot /run/secure-transmission/gateway-policy.json

node bin/firewall-reconciler.mjs watch \
  --config /etc/secure-transmission/firewall.json \
  --snapshot /run/secure-transmission/gateway-policy.json
```

`watch` enforces the persisted baseline at startup, consumes a changed full
snapshot, and periodically reasserts the policy so expiry is enforced even
when the control plane is unavailable. The shipped example checks the atomic
inbox every second; paired with the gateway agent's three-second conditional
poll, this targets application-tuple removal within five seconds without
rewriting unchanged snapshots. Validate that end-to-end objective on the
production kernel and storage rather than treating timer configuration as
proof.

The `acknowledgement` configuration block is optional only for a staged
firewall-first upgrade. Production gateway agents require it and the
`acknowledgement.signedEnvelopeV2` child block so the firewall publishes dual
Ed25519 plus ML-DSA-65 ACK envelopes. If its signing key, ML-DSA provider
command or output cannot be validated safely, the reconciler exits rather than
claiming a healthy kernel apply.

See [docs/OPERATIONS.md](OPERATIONS.md#ref-firewall-reconciler-docs-operations) before running this on a gateway.


<!-- reference-chapter:ref-firewall-reconciler-docs-snapshot-format -->
<a id="ref-firewall-reconciler-docs-snapshot-format"></a>

## Signed gateway-policy snapshot format

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


<a id="ref-firewall-reconciler-docs-snapshot-format-envelope"></a>
### Envelope

The reconciler consumes this exact JSON object:

```json
{
  "algorithm": "Ed25519",
  "format": "secure-transmission.gateway-policy.v1",
  "keyId": "policy-2026-a",
  "payload": "<unpadded base64url>",
  "signature": "<unpadded base64url Ed25519 signature>"
}
```

No other fields are accepted. Whitespace in the outer envelope is irrelevant.

`payload` is the UTF-8 byte sequence of the restricted canonical JSON payload,
encoded with unpadded base64url. `signature` is exactly 64 bytes before
base64url encoding.

The bytes signed are:

```text
UTF8("SecureTransmission Gateway Policy Snapshot v1\0")
||
decoded_payload_bytes
```

The NUL byte at the end of the context is part of the input. Signatures made
over the base64url text, a hash rendered as text, or ordinary noncanonical JSON
will not verify.

<a id="ref-firewall-reconciler-docs-snapshot-format-canonical-payload"></a>
### Canonical payload

The decoded payload has exactly these keys:

```json
{
  "expiresAt": "2026-07-23T06:09:00.000Z",
  "gatewayId": "gateway-a",
  "generation": 42,
  "issuedAt": "2026-07-23T05:59:00.000Z",
  "policyEpoch": 42,
  "schemaVersion": 1,
  "tuples": [
    {
      "destinationIp": "10.80.0.20",
      "destinationPort": 443,
      "protocol": "tcp",
      "sourceIp": "10.64.0.10"
    }
  ]
}
```

Restricted canonical JSON means:

- object keys are sorted lexicographically;
- there is no insignificant whitespace;
- strings use `JSON.stringify` escaping;
- only null, booleans, strings, arrays, objects, and safe integer numbers are
  permitted;
- duplicate JSON keys cannot survive the canonical byte comparison.

The `canonicalJson()` and `createSignedSnapshotEnvelope()` exports in
`src/index.mjs` are the reference producer functions. They are also exercised
by the tests. The signing private key belongs in the control-plane signing
service or HSM, never on a VPN gateway.

<a id="ref-firewall-reconciler-docs-snapshot-format-snapshot-validation"></a>
### Snapshot validation

- `gatewayId` must exactly match the local gateway configuration.
- `generation` is a positive JavaScript-safe integer and must be strictly
  greater than the durable local high-water mark.
- `policyEpoch` is a positive JavaScript-safe integer signed into the payload.
  It must be at or above the configured `minimumPolicyEpoch`. This lets a site
  ratchet every firewall forward after an administrator grant/revoke or
  user-scope change, even if the resulting tuple set is byte-for-byte
  unchanged.
- Time values use UTC RFC 3339 with exactly millisecond precision.
- Expiry must be later than issue time, within the configured maximum lifetime,
  and later than the gateway's current time.
- A future issue time is accepted only inside the configured clock-skew bound.
- A tuple has exactly four fields and permits only canonical IPv4 or canonical
  lowercase/compressed IPv6, `tcp` or `udp`, and port 1 through 65535.
- Source and destination use the same address family.
- Runtime application of IPv6 tuples is disabled by default. Set
  `allowIpv6Tuples: true` only after the site has commissioned IPv6 tunnel
  pools, packet-path, conntrack, no-bypass, and HA failover evidence.
- Duplicate tuples are rejected instead of silently collapsed.
- The full snapshot replaces the preceding policy. An omitted tuple is a
  revocation.

Generation allocation and policy-epoch advancement must survive control-plane
failover. Use strongly-consistent database sequences or equivalent single
monotonic sources. Do not let each controller replica allocate generations or
epochs from local memory.

<a id="ref-firewall-reconciler-docs-snapshot-format-trusted-key-ring"></a>
### Trusted key ring

The root-managed key-ring file has this exact structure:

```json
{
  "schemaVersion": 1,
  "keys": [
    {
      "keyId": "policy-2026-a",
      "algorithm": "Ed25519",
      "notBefore": "2026-07-01T00:00:00.000Z",
      "notAfter": "2026-10-01T00:00:00.000Z",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
    }
  ]
}
```

For rotation, install overlapping old and new public keys first, begin signing
with the new key, verify every gateway has accepted it, and only then remove the
old key. Changing the key does not reset the policy generation or policy epoch.

The signature authenticates the snapshot independently of its transport. Use
authenticated, encrypted transport too, and write the inbox file by atomic
rename so the watcher never observes a partial file.

The broker may attach the strong HTTP validator
`"st-gateway-policy-<generation>"`. That ETag is transport metadata, not part
of the signed envelope. A gateway agent may revalidate it with
`If-None-Match` and avoid rewriting the inbox on an empty `304` only after it
has validated that the retained ETag, decoded payload generation, signed
policy epoch, and gateway binding match exactly. The reconciler continues to
trust only the signed payload, its durable generation high-water mark, and the
operator-configured minimum policy epoch.


<!-- reference-chapter:ref-firewall-reconciler-docs-apply-acknowledgement-format -->
<a id="ref-firewall-reconciler-docs-apply-acknowledgement-format"></a>

## Firewall kernel-apply acknowledgement v1

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


This protocol is a local, one-way trust boundary from the root-run firewall
reconciler to the unprivileged OpenVPN gateway agent. It is not a
control-plane assertion and must use a gateway-local signing key unrelated to
the policy-signing, tunnel, broker mTLS, or OpenVPN keys.

<a id="ref-firewall-reconciler-docs-apply-acknowledgement-format-envelope"></a>
### Envelope

The acknowledgement file is restricted canonical JSON followed by exactly
one LF:

```json
{"algorithm":"Ed25519","format":"secure-transmission.firewall-apply-ack.v1","keyId":"vpn-gw-01-firewall-ack-2026-a","payload":"BASE64URL","signature":"BASE64URL"}
```

The envelope has exactly five fields:

- `algorithm` is `Ed25519`.
- `format` is `secure-transmission.firewall-apply-ack.v1`.
- `keyId` selects one currently valid key in the gateway agent's pinned local
  acknowledgement keyring.
- `payload` is the unpadded canonical base64url encoding of the canonical JSON
  payload bytes.
- `signature` is the unpadded canonical base64url encoding of exactly 64
  Ed25519 signature bytes.

The signature input is:

```text
UTF8("SecureTransmission Firewall Kernel Apply Acknowledgement v1\0")
||
payload_bytes
```

<a id="ref-firewall-reconciler-docs-apply-acknowledgement-format-payload"></a>
### Payload

Every payload contains exactly:

```json
{
  "schemaVersion": 1,
  "gatewayId": "vpn-gw-01",
  "highWaterGeneration": 42,
  "generation": 42,
  "policyEpoch": 7,
  "policyPayloadSha256": "64-lowercase-hex",
  "policyExpiresAt": "2026-07-23T06:10:00.000Z",
  "kernelAppliedAt": "2026-07-23T06:00:00.000Z",
  "status": "applied"
}
```

For `applied` and `degraded`, `generation` equals
`highWaterGeneration`; `policyEpoch` equals the signed administrator-policy
epoch from the verified snapshot; `policyPayloadSha256` is SHA-256 over the
decoded payload bytes of the verified
`secure-transmission.gateway-policy.v1` envelope; and `policyExpiresAt` is
copied from that verified snapshot.

`degraded` means the exact nftables transaction is active but at least one
removed conntrack record could not be deleted. The gateway agent treats it as
not ready and drains sessions.

For `failClosed`, `generation`, `policyEpoch`, `policyPayloadSha256`, and
`policyExpiresAt` are JSON `null`, and `highWaterGeneration` must be at least
the generation the gateway agent is waiting on. It proves only that deny-all
was installed for that generation or a later reserved generation; the gateway
agent never treats it as authorization readiness.

<a id="ref-firewall-reconciler-docs-apply-acknowledgement-format-acceptance-rules"></a>
### Acceptance rules

The gateway agent accepts readiness only when all of these hold:

1. The file is a root-owned, non-symlink regular file not writable by group or
   others, and it remains the same inode throughout a no-follow read.
2. File, envelope, base64url, UTF-8, and payload encodings are canonical and
   within their fixed size limits.
3. The Ed25519 signature verifies under a pinned key valid both at
   `kernelAppliedAt` and at verification time.
4. `gatewayId`, `generation`, `policyEpoch`, and `policyPayloadSha256`
   exactly match the most recent broker response and atomically delivered
   policy envelope.
5. `kernelAppliedAt` is neither stale nor beyond configured clock skew, the
   policy is unexpired, and `status` is exactly `applied`.

Thus an old but valid acknowledgement cannot authorize a newer generation, a
different administrator-policy epoch, the same generation with substituted
payload bytes, another gateway, or a dead firewall watchdog.

<a id="ref-firewall-reconciler-docs-apply-acknowledgement-format-publication-and-crash-semantics"></a>
### Publication and crash semantics

The reconciler creates an exclusive temporary file in the root-owned runtime
directory, writes mode `0640`, fsyncs it, atomically renames it, and fsyncs the
directory. It publishes `applied` only after:

1. policy signature/schema/time verification;
2. `nft --check`;
3. durable high-water reservation;
4. atomic nftables commit;
5. conntrack cleanup; and
6. durable applied-state save including the exact signed policy epoch and
   payload digest.

Each watchdog reassertion refreshes `kernelAppliedAt`. An interrupted reserved
generation, apply failure, expiry, or durable-state failure produces
fail-closed state or removes the prior acknowledgement. If acknowledgement
publication fails, the reconciler process fails; systemd coupling withdraws
the gateway, and acknowledgement staleness independently drains sessions.

Schema-v1 firewall state from releases before this protocol has no payload
digest, and schema-v2 state has no explicit policy epoch. During staged
upgrade, the reconciler may adopt the missing digest/epoch only from a
currently valid signed envelope whose generation, expiry, digest when already
present, and canonical tuple set exactly equal that already-applied state. All
later duplicates remain replays.


<!-- reference-chapter:ref-server-contracts-integrations-readme -->
<a id="ref-server-contracts-integrations-readme"></a>

## Secure Transmission Integration Contract Test Kit

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


This kit is for HexDNS and HexShield integration testing. It contains
deterministic snapshots and a local mock server that exercise the Secure
Transmission polling contract without transferring secrets or duplicating the
external product authorities.

<a id="ref-server-contracts-integrations-readme-fixtures"></a>
### Fixtures

- `fixtures/hexshield-snapshot.v2.json` — positive complete HexShield v2
  application/proxy projection with a deterministic Ed25519 signature.
  `fixtures/hexshield-fixture-v2-public.pem` verifies it. The corresponding
  test private key is not stored; this public fixture identity is never valid
  for production trust.
- `fixtures/hexdns-snapshot.v1.json` — the exact current HexDNS v1 contract
  fixture for a retained application-record projection.
- `fixtures/forbidden-key-material-event.v1.json` — negative event fixture
  that must be rejected because it contains raw seed-shaped key material.

<a id="ref-server-contracts-integrations-readme-provisional-external-key-provider-seam"></a>
### Provisional external key-provider seam

`key-lifecycle-metadata.v1.schema.json` defines the deliberately narrow
metadata shape reserved for a future HexDNS `key.lifecycle` event: external custody,
non-exportability, key/rotation IDs, purpose, public-key fingerprint, validity,
and lifecycle state. It is a readiness contract, not a claim that HexDNS key
generation or rotation is already connected. The final HexDNS key-management
document may revise this schema before commissioning.

The live event route currently rejects `key.lifecycle` with
`KEY_LIFECYCLE_INTAKE_NOT_COMMISSIONED`. Shape validation alone is not source
authentication. Intake remains fail-closed until an approved HexDNS source
binding, pinned cryptographic envelope verification, retry/idempotency rules,
and recovery procedure are implemented and commissioned.

Private key bytes, raw seeds, entropy, PFX/PKCS#12, certificate private
material, passwords, OTPs, and API tokens never cross this API. Once
commissioned, a lifecycle event will record desired/observed metadata only; a separate approved rollout must
update pinned trust, prove overlap, verify every consumer, and only then retire
the predecessor.

`payloadDigestSha256` is the lowercase SHA-256 of canonical JSON `data`.
Secure Transmission verifies current HexDNS Ed25519 responses when the active
public key is locally pinned: HexDNS `signature.signature` uses canonical
padded Base64, while the older `signature.value` form uses unpadded base64url.
The HexShield fixture uses a deterministic public test identity only. Live
production acceptance still requires the released CA/client identity,
signing-key bundle, separately verified fingerprints, signed control-field
profile, and joint contract evidence.

<a id="ref-server-contracts-integrations-readme-commissioned-signed-control-profiles"></a>
#### Commissioned signed-control profiles

The current HexDNS v1 producer signs only `data`; `sourceGeneration`,
`observedAt`, and `validUntil` are outside that signature. Secure Transmission
therefore never uses those envelope fields as v1 security controls. After the
data signature is verified, the polling client derives its accepted high-water
generation from the maximum signed `records[].sourceGeneration` (or zero for an
empty complete projection). An empty projection is therefore rejected as a
rollback after any nonzero durable high-water mark. The client bounds the wire
`observedAt`/`validUntil` values at receipt, then persists local receipt time
and no source validity claim. Inflating an unsigned envelope generation or
refreshing its timestamps cannot advance high-water state; an older signed
projection is rejected once the signed-data high-water mark has advanced.

HexShield is commissioned only with schema v2. V2 signs the domain-separated
full envelope, including its global `sourceGeneration`, validity timestamps,
projection scope, digest, and data. It does not use the v1 derived
application-generation cursor or a v1 bootstrap digest. This avoids the v1
conflict where certificate, xDS/SDS, probe, or tombstone changes advance
HexShield's global stream without advancing any per-application generation.

HexDNS v1 first bootstrap is fail-closed unless the signed data digest exactly matches a
locally commissioned, out-of-band anchor. Production requires
`INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256`; the value is the
lowercase 64-character `payloadDigestSha256` from the approved commissioning
artifact, not a value learned from the endpoint being bootstrapped. A missing
anchor returns `INTEGRATION_POLL_BOOTSTRAP_ANCHOR_REQUIRED`; a mismatch returns
`INTEGRATION_POLL_BOOTSTRAP_ANCHOR_MISMATCH` and does not mutate durable state.
The anchored first HexDNS projection must also contain at least one `records[]`
entry with a positive signed `sourceGeneration`. An empty first projection is rejected with
`INTEGRATION_POLL_BOOTSTRAP_PROJECTION_EMPTY`; otherwise its derived generation
would remain zero and the one-time anchor boundary could not be distinguished
from an unbootstrapped source. Commission an approved non-empty snapshot before
starting the worker. A later deletion-to-empty transition must retain a signed
HexDNS record/tombstone representation carrying a positive source generation;
plain empty `records[]` derives zero and is treated as rollback. This paragraph
does not define HexShield v2 generation or retirement semantics.

The anchor prevents an arbitrary valid old v1 projection from becoming the
initial state, but v1 still cannot cryptographically prove the issuance time of
that specifically approved payload because its timestamps are unsigned.
Closing that residual HexDNS boundary requires a new, jointly versioned producer contract whose
signature covers at least `source`, `schemaVersion`, `sourceGeneration`,
`observedAt`, `validUntil`, `payloadDigestSha256`, and `data`. Secure
Transmission rejects unsupported snapshot schema versions, so that future
profile cannot silently fall back to v1. Until the producer implements and the
joint acceptance suite proves the full-envelope profile, v1 requires both the
out-of-band bootstrap anchor and pinned mTLS source channel and must not be
represented as complete cryptographic anti-replay proof.

Generic inbound writes are not a compatibility fallback. Both polling-owned
sources are rejected by `POST /integrations/events` and
`PUT /integrations/snapshots/{source}` with
`INTEGRATION_INBOUND_SOURCE_POLLING_OWNED`; only the pinned polling worker may
advance their durable source state. The provisional HexDNS `key.lifecycle`
event returns the more specific `503 KEY_LIFECYCLE_INTAKE_NOT_COMMISSIONED`;
it is still non-mutating and is not an alternate intake path.

<a id="ref-server-contracts-integrations-readme-offline-bootstrap-anchor-ceremony"></a>
#### Offline bootstrap-anchor ceremony

From `server/`, verify the candidate snapshot against the separately delivered
and fingerprint-checked Ed25519 public key:

```powershell
npm.cmd run build
```

```powershell
npm.cmd run verify:integration-snapshot -- --snapshot C:\commissioning\hexdns-snapshot.json --public-key C:\commissioning\hexdns-signing-public.pem --expected-source hexdns --expected-key-id CHANGE_ME_HEXDNS_SIGNING_KEY_ID
```

The verifier is offline: it accepts regular local files only, performs no
network lookup, validates the strict snapshot shape and canonical data digest,
verifies the Ed25519 signature with the explicitly supplied pinned key and key
ID, rejects an empty first projection, and prints
`bootstrapPayloadDigestSha256`. Copy that value to
`INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256` through the controlled
deployment workflow. For a HexShield v2 artifact, run the same tool with
`--expected-source hexshield`; it prints a full-envelope v2 approval record,
  including `projectionScopeSha256`, and no bootstrap digest is configured. Pin
  that scope hash as `INTEGRATION_HEXSHIELD_PROJECTION_SCOPE_SHA256`. For an
  approved scope add/remove, deploy one distinct
  `INTEGRATION_HEXSHIELD_NEXT_PROJECTION_SCOPE_SHA256` before HexShield changes
  its reader scope and advances the signed global source generation. After all
  replicas/workers converge, promote next to current and remove the old digest;
  rollback is allowed only during overlap. Never serve two scopes at one source
  generation. The verifier
rejects expired, too-old, or excessively future-dated v2 artifacts. The tool
never trusts `signature.publicKey` embedded in the snapshot. Only schema-v1
output labels `observedAt`, `validUntil`, and envelope `sourceGeneration` as
unsigned; HexShield v2 signs those fields and the projection scope.

<a id="ref-server-contracts-integrations-readme-mock-server"></a>
### Mock server

Run from the repository root:

```powershell
node server\contracts\integrations\mock-server.mjs --port 18081
```

Endpoints:

- `GET /hexshield/snapshot?after_generation=N&schema_version=2`
- `GET /hexdns/snapshot?after_generation=N&schema_version=1`

The mock server returns deterministic `application/json`, rejects unsupported
paths and schema versions, and never asks for tokens, passwords, PFX/PKCS#12,
private keys, OTPs, seeds, or entropy.


<!-- reference-chapter:ref-support-assistant-readme -->
<a id="ref-support-assistant-readme"></a>

## secureTransmission Support Assistant

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


This package is the owned on-premises support assistant surface for the Windows
VPN client. It is deliberately separate from the VPN broker, firewall
reconciler, gateway agent, CA/HSM paths, and administrator APIs.

Current implementation status: development skeleton with safety tests. The
commissioned 3-8B quantized model, inference hardware, site model digest,
licensing approval, and HA load evidence remain external/commissioning inputs.

Security boundaries:

- No VPN, firewall, certificate, shell, file, process, database, or admin tools.
- No Internet access by design; the service only answers from a signed local
  knowledge bundle and an optional locally commissioned inference adapter.
- Prompt and answer text are not retained. Telemetry keeps only correlation ID,
  outcome, latency, model version, knowledge version, and redaction count.
- `SupportSnapshotV1` is exact-shape and contains only safe enum/version/bucket
  fields plus a random correlation ID.
- If the client is not in the `protected` state, the caller must use the signed
  deterministic offline answer.
- Overload returns `429` with offline help; one active generation per user is
  enforced with a pseudonymous 64-hex principal hash.

Run local tests:

```powershell
cd support-assistant
npm.cmd test
```



<a id="technical-specification"></a>

## Technical specification

Text and tables preserved from the former Word export. Draft procurement quantities and blank purchaser thresholds are requirements to resolve, not claims of delivered capability.

SECTION B

TECHNICAL SPECIFICATION

Controlled Reachability and Constraint Plane

| Document reference | [TO BE ASSIGNED] |
| --- | --- |
| Tender reference | [TO BE ASSIGNED] |
| Revision / status | Draft 1.0 / Technical Issue |
| Issue date | 15 July 2026 |
| Classification | RESTRICTED - TECHNICAL PROCUREMENT |

CONTROLLED NOMENCLATURE

Coded functional terms are normative. Product mapping, physical addresses, credentials, key material, detailed topology and Section A scope are excluded from this issue. Bracketed performance values remain purchaser-controlled site parameters.

SECTION B - CONTROLLED REACHABILITY AND CONSTRAINT PLANE

| Ref. | Coded Component | Minimum Deployment Basis | Normative Boundary |
| --- | --- | --- | --- |
| B.1 | Entropy-Derived Session Transit Fabric | 2 execution nodes across independent failure domains; endpoint quantity from site schedule | Authenticated, encrypted, application-scoped associations driven by current subject, device and policy state |
| B.2 | State-Indexed Constraint Adjudicator | 2 execution nodes as one resilient set | Default-restrictive, state-aware and object-exact inter-segment flow decisions |
| B.3 | Identity-Bound Entitlement Orchestration Surface | 1 site service; minimum 2 application-process instances | Subject, device, service-object, policy, change, audit and signed-publication governance |

Only B.1, B.2 and B.3 are components of this section. Shared services are interface dependencies only and are not supplied under this schedule unless explicitly stated.

B.1  ENTROPY-DERIVED SESSION TRANSIT FABRIC

Minimum Technical Specification

| Clause | Minimum Technical Specification | Verification Basis |
| --- | --- | --- |
| B.1.01 | Two independently deployable execution elements shall occupy purchaser-approved failure domains and expose logically separated service, control and operator paths. | Topology, interface matrix and failure-domain declaration |
| B.1.02 | Managed endpoints shall initiate authenticated protected associations without receiving ordinary routed presence inside protected server segments. | Endpoint flow and route-table evidence |
| B.1.03 | Association admission shall conjunctively resolve subject identity, device identity, credential state, subject group, device group, service object, source zone, posture vector, assurance strength, temporal condition and policy revision. | Decision-input schema and negative matrix |
| B.1.04 | Null, missing, unknown, disabled, revoked, expired, mismatched, stale, non-current or non-compliant admission dimensions shall collapse to a restrictive terminal state. | Fail-closed test evidence |
| B.1.05 | Resulting reachability shall be service-object, protocol and destination-port exact. General network, prefix-wide or server-segment carriage shall remain unavailable. | Effective path and denial tests |
| B.1.06 | Identity, trust-state and policy dependencies shall be locally reachable; normal operation, licensing and enforcement shall not require public connectivity or an external control service. | Offline architecture and licence statement |
| B.1.07 | Applicable control interfaces shall use TLS 1.3. Protected traffic shall use an approved AEAD profile and ephemeral X25519 or purchaser-approved ECDH with forward-secret establishment. | Exact release cryptographic profile |
| B.1.08 | Conditional capability: an independently reviewed native release may combine ML-KEM-768 with the classical component. Enablement shall remain gated by purchaser-approved interoperability and operational evidence; bespoke implementation is prohibited. | Independent review, exact release and feature-control statement |
| B.1.09 | Where the conditional profile is enabled, derivation shall bind both shared secrets and the negotiation transcript, resist downgrade, confirm key possession, re-key safely and reject failure without unapproved fallback. | Transcript, downgrade, confirmation and failure tests |
| B.1.10 | Peer-chain validation, certificate validity, local revocation state, anti-replay and configurable time- and volume-triggered re-key shall be enforced. | Certificate, replay and re-key tests |
| B.1.11 | Signed decision material shall be accepted only for the pinned signing identity, active state, valid application window and strictly increasing generation. A persistent high-water mark shall reject replay and downgrade; higher-generation disable material shall supersede prior state. | Consumer state design and generation tests |
| B.1.12 | Policy cache and association state shall be stateless or safely replicated. Loss of a dependency, node or control source shall not synthesize permissive state; stale-state behavior shall be declared. | State model and dependency-loss test |
| B.1.13 | Active health probes, maintenance drain and deterministic failover shall retain new-association service after loss of either execution element. Existing-association behavior and convergence shall be declared. | HA and drain test report |
| B.1.14 | Telemetry shall include association ID, subject, device, service object, policy/version, node, certificate identifier, algorithm profile, decision/reason, start/stop, re-key, counters and failure. Private keys, shared secrets, traffic keys, credentials and protected payload shall not be recorded. | Event schema and redacted sample |
| B.1.15 | Installation and update media shall be signed, checksum-verifiable and operable offline with SBOM, dependency inventory and controlled rollback. | Offline update and rollback procedure |
| B.1.16 | Bidder shall state licensed endpoints, concurrent associations, sustained protected throughput, establishment rate, P95 added latency, enabled profile and tested resource headroom against purchaser-entered thresholds. | Capacity calculation and reproducible performance report |

Acceptance Kernel

| Test Ref. | Technical Vector | Required Result |
| --- | --- | --- |
| B.1-A1 | Current subject + enrolled device + compliant posture + approved service object. | Protected application-scoped association established; correlation evidence complete. |
| B.1-A2 | Revoked/expired credential, disabled subject/device, wrong source zone, failed posture or unapproved service object. | Admission denied; no broad or alternate reachability; exact reason protected and logged. |
| B.1-A3 | Certificate error, replay, unsupported profile, re-key failure and conditional-profile downgrade. | Safe rejection without secret disclosure or weaker unapproved fallback. |
| B.1-A4 | Loss and maintenance drain of either execution element. | New associations continue within the purchaser threshold; existing-association behavior matches declaration. |
| B.1-A5 | New generation, disable generation, older generation, expired material and unexpected signing identity. | New/disable material accepted in order; replay, expiry, downgrade and wrong identity rejected without state regression. |

B.2  STATE-INDEXED CONSTRAINT ADJUDICATOR

Minimum Technical Specification

| Clause | Minimum Technical Specification | Verification Basis |
| --- | --- | --- |
| B.2.01 | Two execution elements shall form one resilient set across purchaser-approved failure domains with isolated state/heartbeat exchange and protected operator access. | HA topology and interface schedule |
| B.2.02 | Ordered, directional and state-aware constraint sets shall terminate unmatched inter-segment flows in deny. Permit shall require an explicit accepted rule. | Effective rule set and default-action proof |
| B.2.03 | Rule selectors shall be source object, destination object, protocol, destination service, direction and zone exact; optional schedule conditions shall be bound when supplied. | Rule schema and compiled policy sample |
| B.2.04 | Ordinary endpoint-origin segments shall have no direct path to protected server segments, management segments or application presentation addresses. Only purchaser-approved mediated source objects may reach the presentation boundary. | Segment matrix and bypass tests |
| B.2.05 | Each downstream permit shall bind the approved intermediary source group to one registered backend address, protocol and port. Broad source, destination or service wildcards are prohibited. | Per-service rule diff and negative scan |
| B.2.06 | Valid return flow shall depend on tracked state. Unsolicited reverse flow, expired state and invalid state shall receive the restrictive outcome. | State-table and reverse-flow tests |
| B.2.07 | Source plausibility and invalid-state controls shall reject spoofed or impossible segment-origin combinations before an allow rule can be selected. | Anti-spoof and invalid-state tests |
| B.2.08 | Operator, publication and diagnostic actions shall use named least-privilege roles through the approved management jump path; ordinary endpoint segments shall not expose the management plane. | RBAC matrix and path test |
| B.2.09 | Accepted rule material shall be integrity-protected, key-pinned, window-bounded and generation-monotonic. Persistent high-water state shall reject stale, replayed, expired or unexpected-key material. | Publication contract and replay tests |
| B.2.10 | Candidate sets shall pass syntax, object-reference and ordering validation before activation. Application shall be atomic or restore the immediately preceding accepted checkpoint. | Staging, validation and rollback test |
| B.2.11 | Loss of the publication source shall preserve the last accepted restrictive set and shall not create an implicit permit or erase a higher-generation disable state. | Control-loss and restart test |
| B.2.12 | Named emergency access shall require dual approval, jump-path restriction, bounded duration, complete logging and post-use review. | Emergency workflow and event record |
| B.2.13 | Decision telemetry shall record UTC time, element ID, accepted-set generation, rule ID, action, source/destination tuple, protocol/service, direction/zone and correlation value. Protected payload capture is outside the default requirement. | Event schema and sample records |
| B.2.14 | Configuration backup, clean restore, node replacement, signed offline update and controlled rollback shall be supported and tested. | Recovery and offline maintenance report |
| B.2.15 | Bidder shall state sustained decision throughput, new-state rate, concurrent-state capacity, P95 added latency, frame-size basis and failover interval against purchaser-entered thresholds. | Capacity calculation and test report |

Acceptance Kernel

| Test Ref. | Technical Vector | Required Result |
| --- | --- | --- |
| B.2-A1 | Unmatched inter-segment vectors followed by one approved object/port-exact exception. | Unmatched vectors denied; only the exact accepted vector admitted and logged. |
| B.2-A2 | Direct ordinary-endpoint and quarantine-origin attempts to protected presentation and backend addresses. | All bypass vectors denied; protected backend records show only approved intermediary sources. |
| B.2-A3 | Tracked return, unsolicited reverse, expired state, spoofed origin and invalid-state samples. | Only valid tracked return admitted; every invalid vector denied with responsible rule/state evidence. |
| B.2-A4 | Valid generation, higher disable generation, stale generation, wrong key, malformed set and forced apply failure. | Valid state applied atomically; invalid material rejected; failure restores the preceding accepted checkpoint. |
| B.2-A5 | Loss of either execution element and loss of the publication source. | Declared failover achieved with consistent accepted-set generation and no permissive transition. |
| B.2-A6 | Operator access from ordinary endpoint segment and approved jump path. | Ordinary path denied; named authorized jump-path action permitted and audited. |

B.3  IDENTITY-BOUND ENTITLEMENT ORCHESTRATION SURFACE

Minimum Technical Specification

| Clause | Minimum Technical Specification | Verification Basis |
| --- | --- | --- |
| B.3.01 | A protected browser-delivered governance surface and versioned REST interface shall manage subject, device, service-object, entitlement, change, signed-publication and audit lifecycles. | Interface inventory and API contract |
| B.3.02 | Production presentation shall use a local HTTPS endpoint with not less than two application-process instances. Shared transactional state shall use the purchaser-approved resilient relational endpoint. | Deployment topology and readiness test |
| B.3.03 | Operator authentication shall use bounded server-side sessions, hashed opaque tokens, Secure/HttpOnly/SameSite cookie controls, request-forgery protection, logout revocation and current identity-security epochs. | Session design and security tests |
| B.3.04 | Production login shall require MFA. Failed authentication shall be rate-limited and lockable; credential, MFA, role or status mutation shall invalidate stale in-flight and established operator sessions. | Authentication concurrency and lockout tests |
| B.3.05 | RBAC shall separate full administration, security governance, network governance, service ownership, operation and audit. Privilege-sensitive mutation shall require a named operator session. | Role-permission matrix and denial tests |
| B.3.06 | Subject records shall maintain active/disabled/locked state, groups, roles, attributes and MFA state. Device records shall maintain ownership, group, certificate serial/state/validity, posture, attributes and active/revoked/lost/quarantined/retired state. | Schema and lifecycle tests |
| B.3.07 | Service objects shall maintain owner, criticality, approved backend set, transport mode, certificate metadata, logging profile, version and draft/review/approved/published/suspended/retired state. | Schema and transition tests |
| B.3.08 | Entitlement evaluation shall consume subject, subject groups, device group, device certificate, source zone, posture, MFA, service-object state, time condition and policy priority from one coherent transactional snapshot. | Decision trace with record versions |
| B.3.09 | Explicit deny shall precede allow. An allow definition lacking a subject or subject group, device group, source zone or explicit posture requirement shall be rejected at write time. | Unsafe-policy rejection tests |
| B.3.10 | Each decision shall return allow/deny, protected reason, policy identifier and bounded session lifetime where applicable, and shall persist the subject, device, service-object and policy versions used. | Positive/negative decision fixtures and audit record |
| B.3.11 | Change execution shall bind immutable external evidence ID and SHA-256 digest, exact proposed patch and expected version, independent approver, bounded implementation window and atomic approval consumption. A requester shall not self-approve. | Maker/checker and exact-patch tests |
| B.3.12 | Deterministic signed publication shall include global generation, artifact identity, pinned signing-key identity, issue/application deadline, service-object version/state and complete policy revision set. Review state shall not be enforceable; disabled state shall be a higher-generation deny instruction. | Canonical output, signature and state fixtures |
| B.3.13 | Administrative mutations and decisions shall create ordered tamper-evident audit events with actor, action, target, result, source, request/correlation value, prior hash and event authentication value; complete-chain verification shall be exposed. | Audit schema and chain verification test |
| B.3.14 | The local chain shall be exported to the purchaser-provided independent immutable evidence sink; local tamper evidence shall not be represented as independent immutability. | Export interface and out-of-band anchor evidence |
| B.3.15 | The service shall not retain certificate-authority private keys, device private keys, protected-session traffic keys, plaintext passwords or raw OTP values. Stored credentials and MFA material shall use approved hashing or field protection. | Data inventory and secret-scan evidence |
| B.3.16 | Strict schema validation, parameterized persistence, structured errors, security headers, global and authentication-specific rate limits, authenticated metrics and liveness/readiness probes shall be present. | Security configuration and negative tests |
| B.3.17 | Transactional migrations, encrypted backup, isolated restore, rollback, support bundle, checksum, SBOM and signed offline release workflows shall be supplied. | Release, backup/restore and rollback evidence |
| B.3.18 | One-time bootstrap shall create named operator and least-privilege service identities without default credentials; service-token secrets shall be returned once, stored hashed and independently revocable. | Bootstrap and token lifecycle tests |

Acceptance Kernel

| Test Ref. | Technical Vector | Required Result |
| --- | --- | --- |
| B.3-A1 | Role matrix across subject/device/service/policy/change/publication/audit operations. | Every permitted action succeeds only for its named role; all cross-role and anonymous attempts are denied and audited. |
| B.3-A2 | Valid and invalid subject-device-service combinations, including revoked certificate, wrong zone, failed posture, missing input and suspended object. | One valid fixture allows; every incomplete or non-current vector denies from one coherent version snapshot. |
| B.3-A3 | Self-approval, altered patch, stale expected version, missing evidence digest, expired window and valid independent approval. | Invalid changes rejected; valid exact mutation consumes approval atomically and is fully audited. |
| B.3-A4 | Active publication, review publication, higher-generation disable, replayed generation, expired material and wrong signing identity. | Only active current material and higher disable state are consumable; review/replay/expiry/wrong identity are rejected. |
| B.3-A5 | Credential, MFA, role and status change concurrent with login and an established operator session. | Stale authentication state becomes unusable; no privilege survives its originating identity-security epoch. |
| B.3-A6 | Audit mutation, chain verification, event alteration and independent export. | Complete chain verifies before alteration, fails at the changed sequence after alteration, and external evidence is correlated. |
| B.3-A7 | Loss of either application-process instance followed by encrypted backup and isolated clean restore. | Management service remains ready after process loss; restored counts, login, decisions and audit verification match the accepted checkpoint. |

END OF SECTION B


<a id="procurement-schedule"></a>

## Procurement schedule

Text and tables preserved from the former Word export. Draft procurement quantities and blank purchaser thresholds are requirements to resolve, not claims of delivered capability.

SECTION B

CONTROLLED SESSION ACCESS LAYER

Technical Compliance and Bill of Quantities Schedule

| Document reference | [TO BE ASSIGNED] |
| --- | --- |
| Tender reference | [TO BE ASSIGNED] |
| Revision / status | Draft 1.0 / For Tender |
| Issue date | 15 July 2026 |
| Classification | RESTRICTED - PROCUREMENT |

CONTROLLED DISTRIBUTION NOTICE

Neutral functional labels are used throughout. Product names, deployment addresses, topology diagrams, credentials, cryptographic keys and Section A requirements are intentionally excluded. Detailed implementation mapping shall be issued only through the purchaser-controlled design schedule.

SECTION B - CONTROLLED SESSION ACCESS LAYER

Bidder response basis: C = Comply; PC = Partially Comply; NC = Non-Comply; NA = Not Applicable. Every response shall cite version-specific evidence. A roadmap item, future release or unsupported declaration is not compliance.

Quantities are minimums. Values shown as [____] or TBD shall be completed in the purchaser site workbook and bidder response; they shall not be invented by the bidder.

B.1 PROTECTED MEDIATION SUBSYSTEM

B.1.1 Scope

| Ref. | Minimum Scope Requirement |
| --- | --- |
| B.1.1(a) | Supply, licence, install, configure, integrate, test, commission, document and support the complete redundant subsystem. |
| B.1.1(b) | Bind every protected session to the authenticated user, enrolled device, approved application, source zone, posture state, authentication strength and current policy. |
| B.1.1(c) | Enforce default-deny operation and permit only approved application destinations, protocols and ports. |
| B.1.1(d) | Do not provide general network or subnet reachability and do not place an endpoint directly into a protected server network. |
| B.1.1(e) | Operate fully on premises without public connectivity or external control dependency. |
| B.1.1(f) | Use an independently reviewed, standards-based implementation. Bespoke cryptographic protocols are not acceptable. |
| B.1.1(g) | Section A scope and purchaser-furnished shared services are excluded except for the interfaces expressly stated in this schedule. |

B.1.2 Technical BOQ

| Item No. | Minimum Requirement | Qty. | Unit | C/PC/NC/NA | Offered Make / Model / Version | Required Evidence / Bidder Ref. |
| --- | --- | --- | --- | --- | --- | --- |
| B.1.01 | Production enforcement nodes; hardened; independently deployable; separate management and traffic functions; deployed across two independent failure domains. | 2 | No. |  |  | Datasheet, architecture and failure-domain statement |
| B.1.02 | High-availability service entry, cluster formation, active health checks, automatic failover, maintenance drain and split-brain protection. | 1 | Lot |  |  | HA design and version-specific test evidence |
| B.1.03 | Site software licence covering management, policy enforcement, session establishment, audit and redundancy functions. | 1 | Site |  |  | Licence entitlement schedule |
| B.1.04 | Managed endpoint software supporting device-bound identity, centrally controlled configuration, approved-application traffic capture, signed upgrade, rollback and fail-closed operation. | TBD | Endpoint |  |  | Supported-platform and lifecycle matrix |
| B.1.05 | Licensed capacity for not less than [____] enrolled endpoints and [____] simultaneous sessions. | 1 | Lot |  |  | Licence and capacity statement |
| B.1.06 | Integration with a local identity authority using supported open standards; consume user status and group claims; enforce or pass through purchaser-approved multi-factor authentication. | 1 | Lot |  |  | Connector guide and demonstrated flow |
| B.1.07 | Device trust integration covering certificate chain, validity, expiry, revocation, device status and device group. Device private keys remain in TPM or approved protected storage where supported. | 1 | Lot |  |  | Certificate flow and key-storage evidence |
| B.1.08 | Posture inputs include certificate state, approved operating system, endpoint software version, revocation state, storage encryption, host firewall and malware-protection state where available. | 1 | Lot |  |  | Supported-signal matrix |
| B.1.09 | Policy binding includes user, user group, device, device group, application, source zone, posture, authentication strength, time condition and policy version. Missing, unknown, disabled, stale or invalid inputs are denied. | 1 | Lot |  |  | Interface specification and negative-test matrix |
| B.1.10 | Signed policy consumption verifies pinned signing identity, generation, application deadline and active state; persists a high-water mark; rejects replay, downgrade, expiry and unexpected signing identity; applies a higher-generation disable instruction. | 1 | Lot |  |  | Consumer-state design and replay-test evidence |
| B.1.11 | Application-scoped enforcement is limited to approved destinations, protocols and ports. General network or subnet reachability is prohibited. | 1 | Lot |  |  | Policy and traffic-enforcement design |
| B.1.12 | TLS 1.3 for applicable control interfaces; protected traffic uses modern AEAD, forward secrecy, anti-replay, certificate validation and configurable time- and volume-based rekey. | 1 | Lot |  |  | Version-specific cryptographic profile |
| B.1.13 | Supported traffic algorithms include AES-256-GCM or ChaCha20-Poly1305 and an approved ephemeral classical key-agreement profile such as X25519 or equivalent. | 1 | Lot |  |  | Product security documentation |
| B.1.14 | Conditional option: where natively supported in an independently reviewed release, hybrid classical plus ML-KEM-768 establishment, transcript-bound derivation, downgrade resistance, key confirmation, controlled rekey and fail-safe error handling. No custom implementation. | 1 | Option |  |  | Exact release, review and interoperability evidence |
| B.1.15 | Integration with the local certificate authority for service and device certificate issuance, renewal, trust-chain validation, revocation checking and controlled replacement. | 1 | Lot |  |  | Integration and revocation procedure |
| B.1.16 | Audit events include session ID, user, device, application, source zone, policy/version, decision/reason, authentication strength, node, certificate identifier, algorithm profile, start/stop, rekey, traffic counters and failure. | 1 | Lot |  |  | Event schema and redacted sample |
| B.1.17 | Structured event export to the local monitoring platform; protected buffering during collector interruption; configurable retention; no passwords, private keys, shared secrets, session keys or raw authentication values in logs. | 1 | Lot |  |  | Logging guide, buffer limit and sample |
| B.1.18 | Operational monitoring covers node health, cluster state, active sessions, establishment failures, authentication errors, policy failures, latency, throughput, CPU, memory, storage and certificate expiry. | 1 | Lot |  |  | Monitoring interface and metric catalogue |
| B.1.19 | Security hardening follows an applicable vendor, CIS or equivalent benchmark; unused services removed; least-privilege administration, RBAC, administrator MFA, configuration audit and no default credentials. | 1 | Lot |  |  | Completed hardening checklist |
| B.1.20 | Signed offline installation and update packages, checksums, SBOM, dependency inventory, offline licence activation, controlled rollback and no mandatory external telemetry or service dependency. | 1 | Lot |  |  | Offline supply-chain procedure |
| B.1.21 | Encrypted configuration backup with documented restore, node replacement, cluster rebuild and disaster-recovery procedures. | 1 | Lot |  |  | Backup, restore and rebuild evidence |
| B.1.22 | Bidder sizing for [____] simultaneous sessions, [____] Gbit/s aggregate traffic, [____] new sessions/s and [____] ms maximum added P95 latency, with declared resource headroom. | 1 | Lot |  |  | Sizing calculation and performance report |
| B.1.23 | Installation, integration, configuration, migration support, commissioning and controlled production cutover. | 1 | Lot |  |  | Method statement and cutover plan |
| B.1.24 | Administrator and operator training covering fault isolation, certificate events, policy denials, failover, backup, restore, upgrade and rollback. | 1 | Batch |  |  | Training plan and syllabus |
| B.1.25 | Warranty, security updates, technical support and defect correction for [____] months from final acceptance. | 1 | Term |  |  | Support and escalation schedule |

NA is permitted only for Item B.1.14 where the offered release has no independently reviewed native conditional capability. Any partial compliance, exclusion, dependency or qualification shall be cross-referenced to the deviation schedule.

B.1.3 Mandatory Acceptance Schedule

| Test ID | Acceptance Test | Required Result | Compliance | Evidence Ref. |
| --- | --- | --- | --- | --- |
| B-AT-01 | Approved user, enrolled device, compliant posture, approved application and permitted source zone. | Application-scoped protected session established. |  |  |
| B-AT-02 | Approved user with unknown, disabled or unapproved device. | Denied by default; exact reason protected and logged. |  |  |
| B-AT-03 | Approved device with unknown, disabled or unapproved user. | Denied by default; exact reason protected and logged. |  |  |
| B-AT-04 | Expired or revoked device certificate. | Denied within the purchaser-approved revocation propagation limit. |  |  |
| B-AT-05 | Failed posture, disallowed source zone, suspended application, stale policy or missing policy input. | Denied by default with correlated audit evidence. |  |  |
| B-AT-06 | Attempt to access an unapproved application, port or protected backend address. | Blocked; no broad network reachability established. |  |  |
| B-AT-07 | Policy change, user/device disable, role change or access revocation. | New and stale session state is denied within [____] seconds. |  |  |
| B-AT-08 | Older signed policy generation, expired instruction or unexpected signing identity. | Rejected without changing active consumer state; higher-generation disable instruction accepted. |  |  |
| B-AT-09 | Loss of either production node. | New sessions continue within [____] seconds; existing-session behavior declared and demonstrated. |  |  |
| B-AT-10 | Planned node maintenance and drain. | No new sessions placed on drained node; service remains available. |  |  |
| B-AT-11 | Invalid service certificate, invalid device certificate, replay, unsupported algorithm or failed rekey. | Connection rejected safely and event logged without secret disclosure. |  |  |
| B-AT-12 | Conditional hybrid profile, where offered and approved. | Interoperability, transcript binding, downgrade resistance, key confirmation, rekey and failure handling demonstrated. |  |  |
| B-AT-13 | Contracted concurrency, establishment rate and throughput test. | Capacity and latency thresholds achieved with declared resource headroom. |  |  |
| B-AT-14 | Monitoring-platform interruption. | Events buffered and forwarded after recovery without loss beyond [____] or secret disclosure. |  |  |
| B-AT-15 | Offline installation, signed update, failed-update rollback and licence validation. | Completed without external connectivity. |  |  |
| B-AT-16 | Encrypted configuration backup and clean restore. | Functional service and configuration restored within the approved RTO and RPO. |  |  |
| B-AT-17 | Administrative RBAC, MFA, denied action, approved change and logout. | Controls enforced and complete correlated audit trail produced. |  |  |

Each test record shall include test ID, exact offered release/version, UTC start/end time, engineer, test identity/device/application/source context, procedure, expected and actual result, correlation identifiers, evidence checksum and pass/fail/exception status. Unset numeric thresholds are unresolved production gates.

B.1.4 Deliverables

| Item No. | Deliverable | Qty. | Unit | Compliance | Required Format / Evidence |
| --- | --- | --- | --- | --- | --- |
| B-D-01 | Approved high-level, low-level and as-built architecture. | 1 | Set |  | Editable source and PDF |
| B-D-02 | Final hardware, virtual-resource, software, licence and dependency schedule. | 1 | Set |  | Spreadsheet and signed PDF |
| B-D-03 | Installation, configuration, hardening and secure-build guides. | 1 | Set |  | Editable source and PDF |
| B-D-04 | Endpoint packages, signed hashes, deployment settings, supported-platform matrix, upgrade guide and rollback guide. | 1 | Set |  | Signed offline media and PDF |
| B-D-05 | Identity, device trust, certificate, policy, logging and monitoring integration documents. | 1 | Set |  | Editable source and PDF |
| B-D-06 | Cryptographic profile, enabled/disabled algorithm list, certificate requirements, rekey values and version-specific conditional capability declaration. | 1 | Set |  | Signed declaration and PDF |
| B-D-07 | Configuration baseline, encrypted backup, restore procedure and recovery validation report. | 1 | Set |  | Protected offline media and PDF |
| B-D-08 | SBOM, dependency inventory, release signatures, checksums, vulnerability status and third-party notices. | 1 | Set |  | Machine-readable files and PDF |
| B-D-09 | Capacity calculation, performance report, HA report and security acceptance report. | 1 | Set |  | Signed report with evidence checksums |
| B-D-10 | Operations, monitoring, incident, maintenance, upgrade, rollback and troubleshooting runbooks. | 1 | Set |  | Editable source and PDF |
| B-D-11 | Training material, attendance record and knowledge-transfer completion report. | 1 | Set |  | Editable source and PDF |
| B-D-12 | Warranty, support contacts, escalation matrix, response targets, release policy and end-of-support roadmap. | 1 | Set |  | Signed schedule |

B.1.5 Bidder Response Schedule

| Parameter | Bidder Response | Evidence Ref. |
| --- | --- | --- |
| Manufacturer, product, edition and exact offered version |  |  |
| Deployment model: appliance, virtual machine, container or combination |  |  |
| Per-node CPU, memory, storage, interfaces and power requirement |  |  |
| Supported endpoint operating systems, versions and lifecycle dates |  |  |
| Included enrolled-endpoint and simultaneous-session capacity |  |  |
| Maximum tested traffic throughput and new-session rate |  |  |
| HA mode and behavior of active sessions during node failure |  |  |
| Supported local identity and multi-factor integration standards |  |  |
| Supported device-certificate and revocation mechanisms |  |  |
| Supported posture signals |  |  |
| Policy interface, signed-generation handling, cache behavior and default-deny handling |  |  |
| Event formats, monitoring interfaces and buffering capacity |  |  |
| Standard cryptographic profile |  |  |
| Conditional ML-KEM capability, exact release, maturity and feature-control method |  |  |
| Security certification or independent review references |  |  |
| Offline installation, update, licensing and operation method |  |  |
| Mandatory external services or telemetry |  |  |
| Backup method, RPO, RTO and restore method |  |  |
| Warranty and support period |  |  |
| Product end-of-sale and end-of-support dates |  |  |
| Assumptions, exclusions and deviations |  |  |

All mandatory external dependencies, telemetry, licence checks, assumptions and limitations shall be disclosed. Silence shall be treated as no stated deviation, without limiting the bidder obligations in this schedule.

B.1.6 Commercial Summary

Currency: [__________]     Price basis: [__________]     Offer validity: [__________] days

| Item | Commercial Description | Qty. | Unit | Unit Rate | Taxes / Duties | Total Price |
| --- | --- | --- | --- | --- | --- | --- |
| B-C-01 | Two production enforcement nodes, including required hardware or virtual subscriptions. | 2 | No. |  |  |  |
| B-C-02 | HA, management, session-enforcement and site software licences. | 1 | Site |  |  |  |
| B-C-03 | Managed endpoint software licences. | TBD | Endpoint |  |  |  |
| B-C-04 | Simultaneous-session or throughput capacity licences, where separately applicable. | 1 | Lot |  |  |  |
| B-C-05 | Identity, device trust, certificate, policy, logging and monitoring integration. | 1 | Lot |  |  |  |
| B-C-06 | Installation, hardening, commissioning, acceptance testing and controlled cutover. | 1 | Lot |  |  |  |
| B-C-07 | Conditional hybrid cryptographic capability, where offered and approved. | 1 | Option |  |  |  |
| B-C-08 | Documentation, training and knowledge transfer. | 1 | Lot |  |  |  |
| B-C-09 | Warranty and support for the initial [____]-month term. | 1 | Term |  |  |  |
| B-C-10 | Annual support renewal after the initial term. | [__] | Year |  |  |  |
|  | SUBTOTAL |  |  |  |  |  |
|  | TAXES AND DUTIES |  |  |  |  |  |
|  | GRAND TOTAL |  |  |  |  |  |

Rates shall include all licences, subscriptions, accessories, media, delivery, installation, integration, testing, documentation, training and incidental items required for a complete accepted system. Taxes and duties shall be identified separately.

B.1.7 Bidder Declaration

The bidder confirms that this response is complete, version-specific and inclusive of every dependency required to meet the stated requirements, except for deviations expressly listed and cross-referenced.

| Bidder legal name |  |
| --- | --- |
| Authorized representative |  |
| Designation |  |
| Signature and seal |  |
| Date |  |
| Offer validity |  |

