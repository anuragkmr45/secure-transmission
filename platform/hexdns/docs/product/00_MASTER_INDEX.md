# 00 - Master Index and Executive Product Blueprint

> **Historical blueprint.** Use the split canonical HexDNS V1 requirements set and `docs/architecture/DOCUMENT_SUPERSESSION_MAP.md` for current authority. Recommendations in this file are not proof of implemented behavior.

## 1. Product summary

**Working product name:** HexDNS Airgap
**Category:** Enterprise on-premises DNS management and secure resolver platform for air-gapped and restricted networks.  
**Primary buyers:** Government, defense, manufacturing, telecom, banking, critical infrastructure, labs, private cloud operators, regulated enterprises.  
**Primary users:** Network administrators, platform/SRE teams, security operations, infrastructure architects, application owners, compliance teams.

HexDNS Airgap is a branded enterprise platform that packages, deploys, manages, monitors, and secures private DNS infrastructure across air-gapped and on-premises networks. The product does not try to replace mature DNS engines in v1. Instead, it uses battle-tested open-source DNS components under the hood and productizes them with an enterprise-grade control plane, branded UI, offline installation, RBAC, auditability, zone workflow, monitoring, backup/restore, and deployment automation.

## 2. Recommended stack decision

### MVP stack

```text
Authoritative DNS:   PowerDNS Authoritative + PostgreSQL backend
Recursive resolver:  Unbound
DNS edge/LB:         dnsdist
Product backend:     Go services, REST/gRPC, PostgreSQL
Node agent:          Go agent, mTLS to manager
Frontend:            React + TypeScript + Tailwind + shadcn/ui generated via Lovable
Installer:           Offline bundle + systemd packages first; Helm/Kubernetes as secondary
Observability:       Prometheus-compatible metrics, Grafana dashboards, structured logs
```

### Why this stack

- **PowerDNS Authoritative** is more product-friendly than raw zone-file-only setups because it supports dynamic backends such as PostgreSQL and has a JSON/REST HTTP API for zones, metadata, statistics, and DNSSEC key material.
- **Unbound** is a strong recursive/caching resolver with DNSSEC validation and encrypted DNS support.
- **dnsdist** gives the product a DNS-aware front door: load balancing, filtering, ACLs, DoS/abuse protection features, runtime management, metrics, and future secure DNS transports.
- **Go for control-plane and agent** keeps binary deployment easy for air-gapped environments.
- **PostgreSQL** is mature, supportable, easy to back up, and familiar to enterprise operators.

## 3. Product principles

1. **Use proven DNS engines; build the enterprise product layer.** DNS protocol correctness is hard. The first sellable product should focus on operational excellence and brandable management.
2. **Air-gap first, not cloud-first.** No forced cloud activation, telemetry, public dependency pulls, or online license checks.
3. **Secure by default.** Recursion locked to trusted networks, DNS roles separated, zone transfers authenticated, management plane over mTLS.
4. **Observable by default.** Operators should immediately see resolver latency, query volume, SERVFAIL/NXDOMAIN, replication health, cert expiry, and node health.
5. **Workflow and audit are differentiators.** Approval, rollback, who/what/when, and compliance export should be first-class features.
6. **Frontend should feel premium, calm, and reliable.** Use deep navy, muted indigo, blue-gray, and warm sand palette from the supplied image.

## 4. Working brand direction

### Recommended working name

**HexDNS Airgap**

Meaning: HexDNS names the DNS control plane directly. "Hex" reflects compact infrastructure identifiers, DNS is explicit and searchable, and Airgap clarifies the deployment segment.

### Name alternatives for trademark review

| Name | Positioning |
|---|---|
| HexDNS | Security-first enterprise DNS |
| BastionDNS | Defense/security focused DNS |
| VaultDNS | Secure internal DNS and zone control |
| AnchorDNS | Stability and infrastructure reliability |
| SentryDNS | Monitoring/security-first DNS |
| CitadelDNS | Air-gapped critical infrastructure |
| HavenDNS | Calm, private internal DNS |
| LatticeDNS | Network topology and infrastructure operations |

**Do not finalize a name before trademark/domain clearance.**

## 5. Deployment vision

### Single-site HA

```mermaid
flowchart TB
  subgraph Control[Control Plane]
    M[HexDNS Manager UI/API]
    DB[(PostgreSQL)]
    M --> DB
  end

  subgraph Auth[Authoritative Tier]
    HP[Hidden Primary<br/>PowerDNS Auth]
    AS1[Auth Secondary 1]
    AS2[Auth Secondary 2]
    HP -->|AXFR/IXFR + TSIG| AS1
    HP -->|AXFR/IXFR + TSIG| AS2
  end

  subgraph Rec[Resolver Tier]
    R1[Unbound Resolver 1]
    R2[Unbound Resolver 2]
  end

  subgraph Edge[DNS Edge]
    D1[dnsdist/VIP 10.x.x.53]
  end

  M -->|mTLS agent/API| HP
  M -->|mTLS agent/API| AS1
  M -->|mTLS agent/API| AS2
  D1 --> R1
  D1 --> R2
  R1 --> AS1
  R1 --> AS2
  R2 --> AS1
  R2 --> AS2
  Clients[Clients, servers, apps] --> D1
```

### Multi-site HA

Each site gets local recursive resolvers and a local DNS VIP. Authoritative secondary nodes exist per site. The hidden primary and manager can run in the primary site with DR standby in a second site.

## 6. Document map

Read in this order:

1. `docs/product/01_PRD_BRD.md` - Business/product why, scope, users, MVP requirements.
2. `docs/technical/02_TRD_Technical_Requirements.md` - How to build it safely and supportably.
3. `docs/frontend/03_UI_UX_Requirements_and_Design_System.md` - How it should look and behave.
4. `docs/product/04_Phase_Wise_End_to_End_Development_Plan.md` - How to deliver it in phases.
5. `docs/frontend/05_Lovable_Prompts.md` - How to generate the frontend with Lovable.
6. `docs/operations/06_Deployment_Runbook_and_Production_Checklists.md` - How to install and operate it.
7. `docs/product/07_Backlog_User_Stories_and_Acceptance_Criteria.md` - Engineering breakdown.
8. `docs/legal/08_Open_Source_Evaluation_and_Licensing_Notes.md` - Component and license strategy.

## 7. MVP vs future scope

### MVP must include

- Authoritative DNS zone and record management.
- Recursive resolver deployment and access control.
- DNS edge/VIP layer for clients.
- Offline installer and upgrade bundle.
- RBAC, audit log, approvals, and rollback.
- DNS node health, replication status, and query metrics.
- Backup/restore and disaster recovery runbooks.
- TSIG-secured zone transfers.
- Management plane mTLS.

### MVP should not overreach

- Do not write a custom recursive resolver.
- Do not implement a DNS protocol engine from scratch.
- Do not make public Internet resolver service the first release.
- Do not require a cloud service.
- Do not block launch on DNSSEC, DoH, DoT, or DoQ if the base DNS platform is not yet stable.

### Future security pack

- DNS-over-TLS.
- DNS-over-HTTPS.
- DNS-over-QUIC.
- DNSSEC signing and validation workflows.
- XFR-over-TLS.
- Policy DNS/RPZ.
- DNS tunneling/exfiltration detection.
- Client identity for approved DoH/DoT clients where practical.

## 8. Key official references used

- PowerDNS Authoritative documentation: https://doc.powerdns.com/authoritative
- PowerDNS Authoritative HTTP API: https://doc.powerdns.com/authoritative/http-api
- PowerDNS Generic PostgreSQL backend: https://doc.powerdns.com/authoritative/backends/generic-postgresql.html
- Unbound about page: https://www.nlnetlabs.nl/projects/unbound/about/
- Unbound DoH documentation: https://unbound.docs.nlnetlabs.nl/en/latest/topics/privacy/dns-over-https.html
- Unbound DoQ documentation: https://unbound.docs.nlnetlabs.nl/en/latest/topics/privacy/dns-over-quic.html
- dnsdist documentation: https://www.dnsdist.org/
- dnsdist DoH documentation: https://www.dnsdist.org/guides/dns-over-https.html
- dnsdist DoQ documentation: https://www.dnsdist.org/guides/dns-over-quic.html
- ICANN .internal private-use process: https://www.icann.org/en/public-comment/proceeding/proposed-top-level-domain-string-for-private-use-24-01-2024
- IANA Special-Use Domain Names: https://www.iana.org/assignments/special-use-domain-names
- RFC 7858 DoT: https://datatracker.ietf.org/doc/html/rfc7858
- RFC 8484 DoH: https://datatracker.ietf.org/doc/html/rfc8484
- RFC 9250 DoQ: https://datatracker.ietf.org/doc/html/rfc9250
- RFC 2845 TSIG: https://datatracker.ietf.org/doc/html/rfc2845
