# Consolidated Airgap DNS Product Documentation Pack

> **Historical compilation.** This combined pack is preserved for context and must not override the split canonical BRD, PRD, FRD, NFR, TRD, Production GA Requirements, RTM, or current executable evidence. See `docs/architecture/DOCUMENT_SUPERSESSION_MAP.md`.

Working product name: HexDNS Airgap. Trademark/legal clearance required before launch.



---


# 00 - Master Index and Executive Product Blueprint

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



---


# 01 - PRD/BRD: HexDNS Airgap

## 1. Document control

| Field | Value |
|---|---|
| Document | Product Requirements Document + Business Requirements Document |
| Product | HexDNS Airgap, working name only |
| Version | 0.1 Draft |
| Target release | MVP / v1.0 |
| Deployment target | On-premises, offline, restricted, and air-gapped networks |
| Primary strategy | Productize proven open-source DNS engines with a branded enterprise management/control plane |

## 2. Executive summary

Enterprises with air-gapped or restricted networks need internal DNS that is reliable, secure, auditable, easy to operate, and deployable without Internet access. Traditional DNS tools are powerful but operationally fragmented: BIND/PowerDNS/Unbound/dnsdist require skilled operators, manual configuration, separate monitoring, separate backup logic, and custom deployment automation. Many air-gapped organizations still operate DNS using scripts, raw zone files, spreadsheets, and tribal knowledge.

HexDNS Airgap solves this by delivering a packaged, branded DNS platform for on-premises environments. It will deploy and manage authoritative DNS, recursive DNS, DNS edge/load balancing, zone workflows, DNS records, reverse DNS, audit logs, RBAC, monitoring, backup/restore, and offline upgrades. It will use proven open-source DNS engines under the hood and differentiate through enterprise workflows, air-gap packaging, security, and operational simplicity.

## 3. Business requirements summary

### BR-1: Enable private DNS operations for air-gapped networks

The product must let customers deploy a full internal DNS system without Internet connectivity after installation media is imported into the environment.

### BR-2: Reduce operational risk

The product must reduce manual zone-editing mistakes, unmanaged DNS sprawl, untracked changes, and single-node DNS failures.

### BR-3: Create a sellable branded product quickly

The first product should reuse mature open-source engines and focus engineering effort on the branded control plane, installer, security hardening, and customer experience.

### BR-4: Support enterprise compliance

The product must support audit history, role-based access control, approval workflows, configuration export, backup/restore, and evidence reporting.

### BR-5: Support HA from the first serious release

DNS is a critical infrastructure dependency. The product must support redundant authoritative nodes, redundant recursive resolvers, local DNS VIPs, and safe restart/upgrade behavior.

### BR-6: Keep future security extensibility

The product should start with classic DNS over UDP/TCP 53 and strong management security, then add DoT/DoH/DoQ, DNSSEC, XFR-over-TLS, policy DNS, and advanced threat analytics in later releases.

## 4. Product vision

**Vision:** Become the default private DNS management platform for air-gapped and on-premises networks.

**Product promise:** Deploy secure internal DNS in hours, operate it safely for years, and prove every change with audit evidence.

**Tagline options:**

- Private DNS, built for disconnected networks.
- Enterprise DNS control for air-gapped infrastructure.
- Calm, secure, auditable DNS for critical networks.
- A DNS control plane your security team can trust.

## 5. Target customer profiles

### 5.1 Defense/government air-gapped network

- Needs offline deployment.
- Needs strict audit and change approval.
- Needs internal domain naming, reverse DNS, and service records.
- May require PKI integration, STIG/CIS hardening, and evidence export.
- Often has separated enclaves and multiple security zones.

### 5.2 Manufacturing plant / OT network

- Needs local DNS resilience even when WAN links fail.
- Needs predictable static records for PLCs, HMIs, historians, gateways, and plant services.
- Needs simple operator UI with minimal risk of accidental deletion.
- May have low-bandwidth or no external connectivity.

### 5.3 Private cloud / platform team

- Needs API-driven DNS, lifecycle automation, Kubernetes/private cloud integration.
- Needs delegated zones per environment or tenant.
- Needs rollback, change review, and integration with CI/CD and IPAM.

### 5.4 Bank/regulated enterprise

- Needs compliance reporting, audit trails, approval chains, HA, backup, and DR.
- Needs integration with enterprise identity provider and security monitoring.
- Needs strict change control and access segregation.

## 6. Personas

### Platform Administrator

Owns deployment, node lifecycle, upgrades, backups, and HA. Wants simple operational workflows and strong observability.

### DNS Administrator

Owns zones, records, reverse DNS, delegation, replication, resolver behavior, and troubleshooting.

### Security Administrator

Owns RBAC, audit, certificate trust, mTLS, hardening, query logging policy, threat controls, and compliance evidence.

### Application Owner

Requests DNS records for applications. Needs safe self-service without full DNS admin access.

### Auditor / Compliance Reviewer

Needs immutable evidence of who changed what, when, why, and whether approval occurred.

### Support Engineer

Needs health bundle export, logs, config snapshots, and troubleshooting workflows that work offline.

## 7. Problems to solve

| Problem | Current pain | Product response |
|---|---|---|
| Manual DNS changes | Zone files edited over SSH, scripts, tribal knowledge | UI/API workflow with validation, approval, audit, rollback |
| Air-gap deployment difficulty | Package dependencies not available, online repos blocked | Signed offline bundles with all packages/images |
| Weak audit | Changes logged in tickets only or not at all | Immutable audit trail and evidence export |
| DNS outage risk | One DNS server, no health view, no HA plan | HA topology, replication status, resolver pools, DNS VIP |
| Security ambiguity | Recursion open by accident, weak transfer controls | ACL defaults, TSIG, separation of recursive/auth roles |
| No product experience | Open-source tools are powerful but fragmented | Branded console, installer, dashboards, runbooks |
| App team dependency | Every DNS change needs manual admin task | Request portal and approval workflow |
| Poor observability | No p95 latency, SERVFAIL, NXDOMAIN, node health | Metrics, dashboards, alert rules, query analytics |

## 8. Product scope

### 8.1 MVP in scope

#### Core DNS

- Manage authoritative internal zones.
- Manage A, AAAA, CNAME, TXT, MX, NS, SOA, SRV, PTR, CAA records.
- Manage reverse DNS zones.
- Import/export zones.
- Validate record names, record content, TTL, and conflicts.
- Create hidden-primary/secondary model.
- Configure resolver forwarding/stub to internal zones.
- Configure resolver ACLs for trusted networks.
- Configure site-local DNS VIP/edge.

#### Control plane

- Branded web UI.
- REST API.
- Admin CLI.
- PostgreSQL control-plane database.
- Node inventory and node health.
- Zone lifecycle and record lifecycle.
- Approval workflow for risky changes.
- Audit log with user, action, object, old value, new value, reason, timestamp.
- Backup/restore.
- Configuration export.

#### Deployment

- Single-node lab installer.
- Three-node HA installer.
- Offline bundle.
- Systemd service deployment.
- Optional Kubernetes deployment spec after MVP core is stable.
- Signed package and checksum verification.
- Upgrade and rollback.

#### Security

- Management-plane TLS and mTLS.
- Role-based access control.
- DNS ACLs.
- TSIG for zone transfers.
- Secrets stored encrypted or via customer secret store integration where available.
- Admin session security.
- Offline license activation, if commercial licensing is required.

#### Observability

- Node health dashboard.
- DNS query count.
- SERVFAIL/NXDOMAIN rate.
- Resolver latency.
- Auth secondary serial sync status.
- Cache hit ratio where available.
- Top zones and record counts.
- Certificate expiry.
- Backup status.

### 8.2 Explicitly out of MVP scope

- Writing a DNS protocol engine from scratch.
- Becoming a public recursive resolver.
- Internet-scale anycast/BGP DNS service.
- Full DDI suite equivalent to Infoblox on day one.
- Public certificate issuance.
- Full malware/threat-intelligence DNS security product.
- Multi-tenant SaaS.
- Browser-level DoH policy management.
- Automated public Internet domain registrar integration.

### 8.3 Future scope

- DNS-over-TLS, DNS-over-HTTPS, DNS-over-QUIC.
- DNSSEC signing workflow.
- XFR-over-TLS.
- Policy DNS/RPZ.
- DHCP/IPAM deep integration.
- Private ACME / PKI integration.
- Kubernetes external-dns style integration.
- Self-service developer portal.
- Multi-tenant delegated admin.
- DNS tunneling and exfiltration detection.
- Anycast/ECMP integration for large environments.
- FIPS-ready cryptographic mode, if required by target market.

## 9. Product requirements

### PR-1: Namespace management

The product must allow administrators to create and manage private DNS namespaces such as:

```text
corp.internal.
prod.corp.internal.
dev.corp.internal.
infra.corp.internal.
dc1.corp.internal.
dc2.corp.internal.
```

The product should recommend either `.internal` or a subdomain of a domain the organization owns. It should warn about risky private TLDs such as `.local`, `.lan`, and random unregistered names.

### PR-2: Zone management

Administrators must be able to:

- Create primary zones.
- Create secondary zones.
- Import a zone file.
- Export a zone file.
- View zone SOA and serial.
- View all records in a zone.
- Search records across zones.
- Assign zone ownership.
- Delegate subzones.
- Lock protected zones.
- View zone replication health.

### PR-3: Record management

Administrators and authorized users must be able to:

- Create records.
- Edit records.
- Delete records.
- Bulk import records.
- Bulk export records.
- Validate record name and content.
- Prevent duplicate/conflicting CNAME rules.
- Prevent accidental apex record deletion.
- Require approval for high-risk changes.
- Roll back to a previous version.

### PR-4: Reverse DNS

The product must support reverse DNS for private IPv4 ranges:

```text
10.in-addr.arpa.
16.172.in-addr.arpa. through 31.172.in-addr.arpa.
168.192.in-addr.arpa.
```

The UI must make PTR creation easier by letting users enter IP addresses and hostnames instead of manually editing reverse labels.

### PR-5: Resolver management

The product must let admins configure:

- Trusted client networks.
- Local zones/stub zones.
- Forward zones if needed.
- Refuse/deny external namespaces in a true air-gap mode.
- Cache settings.
- Negative TTL behavior.
- Logging level.
- Query access policy.

### PR-6: Node management

The product must show every DNS node with:

- Role: manager, hidden primary, auth secondary, recursive resolver, dnsdist edge.
- Hostname.
- Site.
- IP addresses.
- Software versions.
- Health status.
- Last heartbeat.
- Configuration version.
- Certificate expiry.
- Service status.
- Upgrade status.

### PR-7: Offline installer

The product must install without Internet access using a signed bundle.

The bundle must include:

- Product binaries.
- Required packages.
- Container images if Kubernetes mode is used.
- Database migrations.
- Default configs.
- SBOM.
- License notices.
- Checksums.
- Signature.
- Upgrade and rollback metadata.

### PR-8: RBAC

Minimum roles:

| Role | Capabilities |
|---|---|
| Super Admin | Everything, including license, security, users, break-glass |
| Platform Admin | Nodes, deployment, upgrades, backup, health |
| DNS Admin | Zones, records, resolver policy, replication |
| Zone Owner | Manage assigned zones, submit/approve depending policy |
| Requester | Submit DNS requests, view own requests |
| Security Auditor | Read audit, security config, evidence exports |
| Read Only | View dashboards and zones, no mutation |

### PR-9: Approval workflow

Risky changes must support approval:

- Delete zone.
- Delete many records.
- Change NS/SOA.
- Change resolver ACL.
- Change root/private namespace behavior.
- Disable DNSSEC if enabled.
- Change TSIG key.
- Change DNS edge listener.

The workflow must capture:

- Requester.
- Reviewer/approver.
- Reason.
- Ticket/reference ID.
- Diff.
- Scheduled execution time.
- Execution result.
- Rollback link.

### PR-10: Audit log

The audit log must be append-only from the application perspective. Each event must include:

```text
event_id
correlation_id
actor_user_id
actor_role
source_ip
user_agent or cli_agent
action
object_type
object_id
before_value
after_value
risk_level
approval_id
result
created_at
```

### PR-11: Monitoring

The product must include dashboards and alert rules for:

- DNS edge up/down.
- Resolver up/down.
- Authoritative server up/down.
- Zone serial mismatch.
- High SERVFAIL rate.
- High NXDOMAIN rate.
- High latency.
- Backup failure.
- Certificate nearing expiry.
- Offline bundle signature failure.
- Node version drift.

### PR-12: Backup and restore

The product must support:

- Scheduled DB backup.
- Manual backup.
- Export zones and configs.
- Encrypted backup at rest.
- Restore to new manager.
- Restore to previous config version.
- Validate backup integrity.
- DR drill mode.

### PR-13: Branding and white-label-ready packaging

The product must support:

- Product name and logo in UI.
- Branded installer messages.
- Branded reports.
- Custom favicon.
- Branded offline bundle names.
- License notices for embedded OSS.

Branding must not misrepresent open-source components as proprietary original code. The product should clearly expose an "Open Source Notices" page.

## 10. Business model options

### Option A: Per-site subscription

- Simple for air-gapped customers.
- Price based on number of physical/logical sites.
- Include a maximum number of nodes/records per tier.

### Option B: Per-managed-node subscription

- Aligns cost to DNS infrastructure size.
- More flexible for large deployments.
- Can become confusing if every role counts differently.

### Option C: Per-enclave / per-network subscription

- Good for defense/government where networks are segmented.
- Can map to compliance/security domains.

### Recommended packaging

| Edition | Target | Includes |
|---|---|---|
| Community Lab | Internal demo/non-production | Single-node, limited records, no HA |
| Standard | Small/medium on-prem | HA DNS, UI/API, backup, audit |
| Enterprise Airgap | Regulated/disconnected | Offline bundle, advanced RBAC, DR, signed upgrades, support bundle |
| Secure DNS Pack | Add-on | DoT, DoH, DoQ, DNSSEC workflows, policy DNS |
| DDI Pack | Future add-on | DHCP/IPAM integrations |

## 11. Customer success metrics

### Adoption metrics

- Number of zones managed.
- Number of records managed.
- Number of active admins/requesters.
- Number of successful deployments.
- Number of nodes enrolled.

### Reliability metrics

- DNS service availability.
- p95/p99 resolver latency.
- Mean time to detect DNS node failure.
- Mean time to restore DNS service.
- Backup success rate.
- Zone replication lag.

### Safety metrics

- Percentage of changes with approval.
- Number of prevented invalid record changes.
- Number of successful rollbacks.
- Number of stale/orphan records detected.
- Number of zones with replication drift.

### Business metrics

- Time to first successful DNS query after install.
- Time to create first HA deployment.
- Time saved vs manual DNS change workflow.
- Renewal rate.
- Support tickets per deployment.

## 12. User journeys

### Journey 1: First-time install in air-gapped lab

1. Admin imports signed offline bundle into environment.
2. Runs preflight checker.
3. Installs manager.
4. Creates admin account or connects to local identity provider.
5. Enrolls first DNS node.
6. Creates `corp.internal.` zone.
7. Creates `repo.corp.internal` A record.
8. Tests resolution from client.
9. Exports install report.

### Journey 2: Create a production record with approval

1. App owner requests `app.prod.corp.internal -> 10.20.10.55`.
2. Product validates name, record type, TTL, duplicate/conflict risk.
3. DNS admin reviews diff and approves.
4. Change is applied to hidden primary.
5. Secondaries sync.
6. Resolvers answer new record.
7. Audit event captures all steps.
8. Requester gets completion status.

### Journey 3: DNS node outage

1. dnsdist/manager detects resolver node unavailable.
2. Traffic remains served by healthy resolver.
3. Dashboard shows degraded state.
4. Alert fires to local monitoring/SIEM.
5. Operator opens node details and sees service logs.
6. Operator restarts service or removes node from pool.
7. Service recovers and alert clears.

### Journey 4: Air-gapped upgrade

1. Security team verifies new signed bundle and SBOM outside air gap.
2. Bundle is imported through controlled media process.
3. Product verifies signature and checksums.
4. Pre-upgrade backup is created.
5. Upgrade is staged on standby node.
6. Health check passes.
7. Rolling upgrade proceeds.
8. Operator receives upgrade report and rollback option.

## 13. MVP acceptance criteria

The MVP is accepted when:

- A three-node HA deployment can be installed offline from a signed bundle.
- Users can create zones and records through UI and API.
- Clients can resolve internal records through DNS VIP.
- Recursive resolver refuses unapproved client networks.
- Hidden-primary/secondary replication works with authenticated transfers.
- Audit logs capture all UI/API changes.
- Backups can be created and restored in a clean environment.
- Basic dashboards show node health, query volume, latency, and replication health.
- Upgrade can be performed from one MVP build to another in a test environment.
- Open-source notices and SBOM are included in the delivered bundle.

## 14. Business risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| GPL obligations misunderstood | Legal/product risk | Legal review, license notices, source-offer process, avoid proprietary modifications to GPL engines unless prepared to publish them |
| DNS outages due to product bugs | High customer impact | Separate control-plane changes from data-plane serving; strong rollback; canary config; HA defaults |
| Air-gap dependency failures | Install failure | Bundle every dependency; preflight; reproducible builds; offline package repo |
| UI too complex | Low adoption | Role-based navigation, guided workflows, defaults, import/export |
| Security features delayed | Buyer concerns | Ship strong core controls first: mTLS management, RBAC, audit, ACL, TSIG |
| Scope creep into full DDI | Delayed launch | Keep MVP DNS-focused; keep DHCP/IPAM as integration/future pack |
| Hard to support many customer OSs | Support burden | Start with two supported Linux LTS families and container option |

## 15. Product naming and branding requirements

### Brand feel

- Secure but not aggressive.
- Premium but not flashy.
- Calm operations console, not gamer/cyberpunk.
- Enterprise credibility.
- Smooth, minimal UI.
- Deep navy for trust and infrastructure depth.
- Warm sand for comfort and reduced visual fatigue.

### Brand colors from supplied image

| Token | Hex | Usage |
|---|---|---|
| Navy 900 | `#111844` | Primary header, hero, sidebar, critical brand surfaces |
| Indigo 700 | `#4B5694` | Primary buttons, selected nav, charts |
| Steel 500 | `#7288AE` | Secondary actions, panels, graph lines, subtle badges |
| Sand 100 | `#EAE0CF` | Background warmth, cards, empty states, onboarding |

## 16. Product assumptions

- Customer environment can run Linux VMs or bare-metal servers.
- Customer has internal NTP/time source. This matters for certificates, audit, DNSSEC later, and token expiry.
- Customer has internal CA or wants the product to bootstrap a local product CA for management-plane mTLS.
- Customer has defined internal IP ranges and routing between DNS nodes.
- Customer accepts bundled open-source components with clear notices.
- Customer understands that air-gapped DNS should point to internal mirrors, not public Internet services.

## 17. References

- PowerDNS Authoritative HTTP API: https://doc.powerdns.com/authoritative/http-api
- PowerDNS PostgreSQL backend: https://doc.powerdns.com/authoritative/backends/generic-postgresql.html
- Unbound project information: https://www.nlnetlabs.nl/projects/unbound/about/
- dnsdist overview: https://www.dnsdist.org/
- ICANN private-use `.internal` proceeding: https://www.icann.org/en/public-comment/proceeding/proposed-top-level-domain-string-for-private-use-24-01-2024
- IANA Special-Use Domain Names registry: https://www.iana.org/assignments/special-use-domain-names



---


# 02 - TRD: Technical Requirements and Architecture

## 1. Technical objective

Build a production-grade on-premises / air-gapped DNS management platform using proven open-source DNS engines and a branded enterprise control plane.

The system must:

- Deploy without Internet connectivity.
- Serve internal DNS reliably in HA mode.
- Separate authoritative DNS, recursive DNS, and DNS edge functions.
- Allow safe UI/API-driven DNS changes.
- Provide audit, RBAC, approval workflow, backup/restore, observability, and offline upgrade.
- Support future encrypted DNS and DNSSEC without redesign.

## 2. Architecture principles

### 2.1 DNS data plane must survive control-plane failure

If the management UI/API or PostgreSQL control plane is down, existing DNS resolution should continue. DNS engines should keep serving last-known-good configuration.

### 2.2 Separate DNS roles

Do not casually mix authoritative and recursive functions on the same exposed service endpoint. Use:

```text
Authoritative tier -> owns zones
Recursive tier     -> answers clients and caches
DNS edge tier      -> VIP/load balancing/policy/encrypted transport
Control plane      -> manages configuration and workflow
```

### 2.3 Air-gap by design

The product cannot assume:

- Public package repositories.
- Public container registry.
- Public certificate authority.
- Public NTP.
- Cloud telemetry endpoint.
- Online license server.

### 2.4 Safe change pipeline

Every DNS-impacting change must flow through:

```text
Input -> validation -> policy -> approval if required -> plan/diff -> apply -> verify -> audit -> rollback point
```

### 2.5 Open-source component encapsulation

Treat PowerDNS, Unbound, dnsdist, BIND, etc. as replaceable data-plane engines. The HexDNS Manager owns the product UX, workflow, RBAC, audit, deployment automation, and desired-state model.

## 3. Recommended system components

| Component | Recommended technology | Purpose |
|---|---|---|
| Manager UI | React/TypeScript/Tailwind/shadcn | Branded admin console |
| Manager API | Go | Product backend, RBAC, zone workflow, API |
| Control DB | PostgreSQL | Product desired state, audit, users, workflow |
| DNS authoritative | PowerDNS Authoritative + PostgreSQL | Serve internal authoritative zones |
| Recursive resolver | Unbound | Client resolver and caching layer |
| DNS edge | dnsdist | DNS VIP/LB, ACL, metrics, DoT/DoH/DoQ future |
| Node agent | Go | Enroll/manage nodes, apply configs, health, mTLS |
| Installer | Bash/Ansible + packages, later Helm | Offline install/upgrade |
| Metrics | Prometheus-compatible exporters | Observability |
| Logs | Structured JSON logs | Audit and troubleshooting |

## 4. High-level architecture

```mermaid
flowchart LR
  subgraph Users[Users]
    Admin[DNS Admin]
    AppOwner[App Owner]
    Auditor[Auditor]
  end

  subgraph Manager[HexDNS Manager]
    UI[Web UI]
    API[Manager API]
    DB[(Control PostgreSQL)]
    Queue[Job/Workflow Engine]
    UI --> API
    API --> DB
    API --> Queue
  end

  subgraph Nodes[DNS Nodes]
    Agent1[Node Agent]
    Agent2[Node Agent]
    Agent3[Node Agent]
    PDNS[PowerDNS Auth]
    UB[Unbound Resolver]
    DD[dnsdist Edge]
    Agent1 --- PDNS
    Agent2 --- UB
    Agent3 --- DD
  end

  subgraph Clients[Network Clients]
    Workstations[Workstations]
    Servers[Servers]
    K8s[Kubernetes/CoreDNS]
  end

  Admin --> UI
  AppOwner --> UI
  Auditor --> UI
  API -->|mTLS desired-state jobs| Agent1
  API -->|mTLS desired-state jobs| Agent2
  API -->|mTLS desired-state jobs| Agent3
  Clients --> DD
  DD --> UB
  UB --> PDNS
```

## 5. Deployment topologies

### 5.1 Single-node lab mode

Purpose: demos, developer environments, proof of concept.

```text
One VM:
  Manager UI/API
  PostgreSQL
  PowerDNS Auth
  Unbound
  dnsdist
```

Constraints:

- Not production supported.
- Useful for customer demos and internal testing.
- No HA guarantees.

### 5.2 Three-node production starter

```text
Node 1: Manager + PostgreSQL primary + hidden primary auth
Node 2: Auth secondary + resolver + dnsdist
Node 3: Auth secondary + resolver + dnsdist
VIP:    DNS service IP across Node 2/3
```

Useful for small on-prem networks.

### 5.3 Five-node production HA

```text
Node 1: Manager API/UI
Node 2: PostgreSQL primary + backup
Node 3: Hidden primary authoritative
Node 4: Auth secondary + resolver + dnsdist
Node 5: Auth secondary + resolver + dnsdist
```

Better separation for regulated environments.

### 5.4 Multi-site enterprise

```text
Primary site:
  Manager active
  PostgreSQL primary
  Hidden primary authoritative
  Site-local auth secondaries
  Site-local resolver pool
  Site-local dnsdist/VIP

Secondary site:
  Manager standby optional
  PostgreSQL replica or backup restore target
  Auth secondaries
  Resolver pool
  dnsdist/VIP
```

Design objective: local site DNS keeps working even if WAN to primary site is down.

## 6. DNS namespace design

### 6.1 Recommended internal namespace

Use one of:

```text
corp.internal.
<company-owned-subdomain>.example.com.
```

The product should recommend `.internal` for private-use internal applications or a subdomain of a real domain owned by the organization. Avoid `.local` because it conflicts with multicast DNS usage.

### 6.2 Zone structure

Example:

```text
internal.
corp.internal.
infra.corp.internal.
prod.corp.internal.
dev.corp.internal.
dc1.corp.internal.
dc2.corp.internal.
0.10.in-addr.arpa.
1.10.in-addr.arpa.
2.10.in-addr.arpa.
```

### 6.3 Core records

```text
ns1.infra.corp.internal.       A       10.0.0.10
ns2.infra.corp.internal.       A       10.0.0.11
dns.dc1.corp.internal.         A       10.1.0.53
repo.corp.internal.            A       10.0.20.10
registry.corp.internal.        A       10.0.20.11
git.corp.internal.             A       10.0.20.12
ntp.corp.internal.             A       10.0.30.10
ca.corp.internal.              A       10.0.30.11
ldap.corp.internal.            A       10.0.30.12
```

## 7. Open-source DNS engine choice

### 7.1 Primary recommendation: PowerDNS Authoritative

Reasons:

- Supports dynamic backends including PostgreSQL.
- Provides HTTP JSON/REST API.
- Can manage zone content, metadata, DNSSEC material, and statistics via API.
- Easier to productize than raw zone-file generation.

### 7.2 Recursive resolver: Unbound

Reasons:

- Validating, recursive, caching resolver.
- Mature and common in production.
- Supports DoT and DoH; DoQ available when compiled with required support.
- Easy to configure for private-only namespaces.

### 7.3 DNS edge: dnsdist

Reasons:

- DNS-aware load balancer and policy layer.
- Metrics and runtime configuration.
- Can route to best backend and protect/filter abusive DNS traffic.
- Supports incoming DoT, DoH, DoQ, and DoH3 in supported builds.

### 7.4 Alternative stack: BIND + Unbound + dnsdist

Use when:

- Customer strongly prefers BIND.
- License strategy prefers MPL 2.0 for authoritative engine.
- Existing BIND zone files need to be managed with minimal migration.

Tradeoff: building a product-grade UI around raw zone files requires more custom validation, serial management, zone generation, and deployment logic.

## 8. Component responsibilities

### 8.1 HexDNS Manager API

Responsibilities:

- Authentication and authorization.
- Tenant/environment/site model.
- Zone and record desired-state model.
- Validation and policy checks.
- Change approval workflow.
- Audit logging.
- Node enrollment and inventory.
- Agent job dispatch.
- Backup/restore orchestration.
- Health aggregation.
- API for UI/CLI/automation.

Non-responsibilities:

- It should not answer DNS queries.
- It should not implement recursive resolution.
- It should not become a single point of DNS data-plane failure.

### 8.2 HexDNS Node Agent

Responsibilities:

- Register node with manager.
- Maintain mTLS connection or polling channel.
- Apply desired configuration.
- Template Unbound/dnsdist configs.
- Restart/reload services safely.
- Run local health checks.
- Collect service versions.
- Push metrics/log summaries.
- Manage local certificates and keys.
- Perform preflight checks.

Agent rules:

- Pull model is preferred in strict air-gapped networks because nodes initiate outbound to manager.
- Agent must store last-known-good config.
- Agent must support rollback if reload fails.
- Agent must never blindly apply unsigned configuration.

### 8.3 PowerDNS Authoritative

Responsibilities:

- Serve authoritative answers for internal zones.
- Use PostgreSQL backend for zone data where chosen.
- Support primary/secondary operation.
- Support zone transfers and NOTIFY.
- Support DNSSEC in future.

### 8.4 Unbound

Responsibilities:

- Receive DNS queries from dnsdist or directly from clients in simple mode.
- Resolve/caches internal zones by forwarding/stubbing to internal authoritative servers.
- Refuse unknown/external zones in strict air-gap mode.
- Validate DNSSEC when enabled.
- Support DoT/DoH later if dnsdist is not terminating those protocols.

### 8.5 dnsdist

Responsibilities:

- Provide DNS edge IP/listener.
- Load balance resolver backends.
- Apply source IP ACLs/rate limits.
- Expose metrics.
- Terminate DoT/DoH/DoQ in future security releases.
- Support health checks for backend resolver pool.

## 9. Data model

### 9.1 Core entities

```mermaid
erDiagram
  USERS ||--o{ USER_ROLES : has
  ROLES ||--o{ USER_ROLES : assigned
  SITES ||--o{ NODES : contains
  NODES ||--o{ NODE_SERVICES : runs
  ZONES ||--o{ RECORD_SETS : contains
  RECORD_SETS ||--o{ RECORD_VALUES : contains
  ZONES ||--o{ ZONE_ASSIGNMENTS : delegated_to
  USERS ||--o{ CHANGE_REQUESTS : creates
  CHANGE_REQUESTS ||--o{ CHANGE_APPROVALS : requires
  CHANGE_REQUESTS ||--o{ AUDIT_EVENTS : produces
  CONFIG_VERSIONS ||--o{ NODE_CONFIG_APPLIES : applied_to
```

### 9.2 Tables

#### users

```sql
id uuid primary key
username text unique not null
display_name text
email text
status text check (status in ('active','disabled','locked'))
last_login_at timestamptz
created_at timestamptz not null
updated_at timestamptz not null
```

#### roles

```sql
id uuid primary key
name text unique not null
description text
permissions jsonb not null
created_at timestamptz not null
```

#### sites

```sql
id uuid primary key
name text unique not null
code text unique not null
location text
network_cidrs cidr[]
created_at timestamptz not null
```

#### nodes

```sql
id uuid primary key
site_id uuid references sites(id)
hostname text not null
management_ip inet not null
roles text[] not null
status text not null
agent_version text
last_heartbeat_at timestamptz
certificate_not_after timestamptz
created_at timestamptz not null
updated_at timestamptz not null
```

#### zones

```sql
id uuid primary key
name text unique not null
kind text check (kind in ('primary','secondary','stub','reverse'))
status text check (status in ('active','disabled','locked','pending_delete'))
default_ttl integer not null
soa_mname text
soa_rname text
soa_serial bigint
soa_refresh integer
soa_retry integer
soa_expire integer
soa_minimum integer
dnssec_enabled boolean default false
owner_team text
created_at timestamptz not null
updated_at timestamptz not null
```

#### record_sets

```sql
id uuid primary key
zone_id uuid references zones(id)
name text not null
record_type text not null
ttl integer not null
status text not null
created_at timestamptz not null
updated_at timestamptz not null
unique(zone_id, name, record_type)
```

#### record_values

```sql
id uuid primary key
record_set_id uuid references record_sets(id)
content text not null
priority integer
weight integer
port integer
disabled boolean default false
metadata jsonb
created_at timestamptz not null
updated_at timestamptz not null
```

#### change_requests

```sql
id uuid primary key
requester_id uuid references users(id)
status text check (status in ('draft','pending_approval','approved','rejected','scheduled','running','succeeded','failed','rolled_back'))
risk_level text check (risk_level in ('low','medium','high','critical'))
summary text not null
reason text
ticket_ref text
planned_diff jsonb not null
execution_result jsonb
scheduled_for timestamptz
created_at timestamptz not null
updated_at timestamptz not null
```

#### audit_events

```sql
id uuid primary key
correlation_id uuid
event_type text not null
actor_user_id uuid
source_ip inet
action text not null
object_type text not null
object_id text
before_value jsonb
after_value jsonb
result text
created_at timestamptz not null
```

## 10. API requirements

### 10.1 API style

- REST for UI and external integrations.
- gRPC optional for agent communication.
- OpenAPI spec generated and shipped offline.
- All mutation APIs require idempotency key.
- All mutation APIs create audit events.
- All dangerous mutation APIs must support dry-run/diff.

### 10.2 API examples

#### Zones

```http
GET    /api/v1/zones
POST   /api/v1/zones
GET    /api/v1/zones/{zoneId}
PATCH  /api/v1/zones/{zoneId}
DELETE /api/v1/zones/{zoneId}
POST   /api/v1/zones/{zoneId}/import
GET    /api/v1/zones/{zoneId}/export
POST   /api/v1/zones/{zoneId}/validate
GET    /api/v1/zones/{zoneId}/health
```

#### Records

```http
GET    /api/v1/zones/{zoneId}/records
POST   /api/v1/zones/{zoneId}/records
PATCH  /api/v1/zones/{zoneId}/records/{recordSetId}
DELETE /api/v1/zones/{zoneId}/records/{recordSetId}
POST   /api/v1/zones/{zoneId}/records:bulkImport
POST   /api/v1/zones/{zoneId}/records:bulkDelete
GET    /api/v1/search/records?q=repo&type=A
```

#### Change workflow

```http
POST   /api/v1/change-requests
GET    /api/v1/change-requests
GET    /api/v1/change-requests/{id}
POST   /api/v1/change-requests/{id}/submit
POST   /api/v1/change-requests/{id}/approve
POST   /api/v1/change-requests/{id}/reject
POST   /api/v1/change-requests/{id}/execute
POST   /api/v1/change-requests/{id}/rollback
```

#### Nodes

```http
GET    /api/v1/nodes
POST   /api/v1/nodes/enrollment-token
GET    /api/v1/nodes/{id}
POST   /api/v1/nodes/{id}/drain
POST   /api/v1/nodes/{id}/reload
POST   /api/v1/nodes/{id}/upgrade
GET    /api/v1/nodes/{id}/logs
GET    /api/v1/nodes/{id}/health
```

#### Security

```http
GET    /api/v1/rbac/roles
POST   /api/v1/rbac/roles
GET    /api/v1/audit-events
GET    /api/v1/certificates
POST   /api/v1/certificates/rotate
GET    /api/v1/oss-notices
```

### 10.3 API response pattern

```json
{
  "data": {},
  "meta": {
    "requestId": "uuid",
    "timestamp": "2026-06-06T12:00:00Z"
  },
  "errors": []
}
```

### 10.4 Error model

```json
{
  "errors": [
    {
      "code": "DNS_RECORD_CONFLICT",
      "message": "A CNAME record cannot coexist with other records at the same name.",
      "field": "record_type",
      "severity": "error"
    }
  ]
}
```

## 11. DNS validation requirements

### 11.1 Record validation

- FQDN format.
- Zone membership.
- TTL within policy bounds.
- IP format for A/AAAA.
- CNAME exclusivity.
- MX priority and target hostname.
- SRV priority/weight/port/target.
- TXT length handling.
- CAA syntax.
- PTR reverse IP correctness.
- NS target cannot be obviously missing unless external/out-of-zone allowed.

### 11.2 Risk scoring

Low risk:

- Add A/AAAA/TXT under user-owned zone.
- Edit TTL within normal range.

Medium risk:

- Change record target for production zone.
- Bulk import under existing zone.

High risk:

- Delete records.
- Change NS/MX/SRV for shared services.
- Change reverse zones.
- Change resolver ACLs.

Critical risk:

- Delete zone.
- Disable primary authoritative node.
- Rotate TSIG key.
- Change root/private namespace behavior.
- Disable DNSSEC when enabled.

## 12. Security architecture

### 12.1 Security boundaries

```text
Admin browser -> Manager UI/API: HTTPS
CLI/automation -> Manager API: HTTPS, token, optional client cert
Manager -> Node Agent: mTLS
Node Agent -> Local services: localhost, Unix socket, restricted permissions
Zone transfers: TSIG from primary to secondaries
Clients -> DNS Edge: UDP/TCP 53, future DoT/DoH/DoQ
```

### 12.2 Authentication

MVP options:

- Local admin accounts.
- LDAP/Active Directory integration.
- OIDC/SAML as enterprise feature if offline identity provider exists.

Session requirements:

- Secure cookies.
- CSRF protection.
- MFA-ready architecture.
- Password policy for local accounts.
- Account lockout.
- Audit log for auth events.

### 12.3 Authorization

Use permission-based RBAC, not only hardcoded roles.

Examples:

```text
zones:create
zones:read
zones:update
zones:delete
records:create
records:update
records:delete
changes:approve
nodes:enroll
nodes:upgrade
security:manage
backup:create
backup:restore
audit:read
```

### 12.4 Management-plane mTLS

The node agent must authenticate the manager, and the manager must authenticate the node.

Certificate strategy:

- Product bootstraps local internal CA during install, or integrates with customer CA.
- Node enrollment token permits one-time CSR approval.
- Node certificate contains node ID and roles.
- Rotation before expiry.
- Revocation list for removed nodes.

### 12.5 DNS client transport security

MVP:

- UDP/53 and TCP/53.
- ACLs for trusted client networks.
- No open resolver.

Future security pack:

- DoT on TCP/853.
- DoH on HTTPS/443 or alternate port.
- DoQ on UDP/853.
- DNSSEC validation and internal signing.

Important: mTLS for general DNS clients is not broadly practical across normal OS stub resolvers. Use mTLS for management plane first. For controlled clients, DoH with client certificate or CoreDNS-based mTLS patterns can be explored later.

### 12.6 DNSSEC

DNSSEC provides authenticity/integrity for DNS data, not confidentiality. It should be a future enterprise feature after the product has stable core zone lifecycle.

Future DNSSEC requirements:

- Per-zone enablement.
- KSK/ZSK key creation.
- Key rollover plan.
- Trust anchor export/import.
- DNSSEC status dashboard.
- Scheduled resigning.
- Alerts for expired signatures.
- Backup of key material.

### 12.7 Secrets management

Secrets:

- DB credentials.
- API tokens.
- TLS private keys.
- Node private keys.
- TSIG keys.
- DNSSEC keys.
- Offline license secrets.

Requirements:

- Encrypt secrets at rest.
- Minimize local file permissions.
- Rotate secrets.
- Never log secrets.
- Support external secret stores later.

## 13. Air-gapped supply-chain requirements

### 13.1 Offline bundle layout

```text
hexdns-airgap-bundle-1.0.0.tar.gz
  manifest.yaml
  checksums.txt
  signature.sig
  sbom.spdx.json
  licenses/
  packages/
    rpm/
    deb/
  containers/
    images.tar
  binaries/
    hexdns-manager
    hexdns-agent
    hexdns-cli
  configs/
  migrations/
  dashboards/
  docs/
  scripts/
    install.sh
    preflight.sh
    upgrade.sh
    rollback.sh
```

### 13.2 Bundle verification

Installer must:

1. Verify vendor public key.
2. Verify bundle signature.
3. Verify checksums.
4. Validate SBOM exists.
5. Validate OS support.
6. Validate dependency closure.
7. Validate ports and hostnames.
8. Validate disk/CPU/memory.
9. Validate NTP/time source.
10. Validate SELinux/AppArmor/firewall mode where applicable.

### 13.3 SBOM and CVE process

- Generate SBOM at build time.
- Include license list.
- Track component versions.
- Maintain CVE triage workflow.
- Provide offline security advisories as bundle artifacts.
- Provide customer-readable component inventory.

## 14. Configuration management

### 14.1 Desired state

Manager stores desired state. Agents apply desired state.

```text
Desired state -> render config -> validate config -> apply to staging -> reload service -> health check -> promote to current
```

### 14.2 Last-known-good

Every node must keep:

```text
/etc/hexdns/configs/current/
/etc/hexdns/configs/previous/
/etc/hexdns/configs/staged/
```

If health checks fail after reload, agent must roll back to previous config.

### 14.3 Config drift detection

Agents report hashes of:

- Rendered config files.
- Service versions.
- Listening sockets.
- TLS cert fingerprints.
- Zone serials.

Manager shows drift and can reconcile.

## 15. Observability requirements

### 15.1 Metrics

Minimum metrics:

```text
hexdns_node_up
hexdns_agent_last_heartbeat_seconds
hexdns_config_apply_total
hexdns_config_apply_failure_total
hexdns_dns_queries_total
hexdns_dns_query_duration_seconds
hexdns_dns_response_rcode_total
hexdns_zone_serial
hexdns_zone_serial_mismatch
hexdns_backup_success_total
hexdns_certificate_expiry_seconds
hexdns_approval_pending_total
```

### 15.2 Logs

Logs must be structured JSON with:

```text
timestamp
level
service
node_id
correlation_id
actor
message
fields
```

### 15.3 Audit logs vs operational logs

Audit logs are compliance records. Operational logs are troubleshooting records. Do not mix retention policies blindly.

### 15.4 Dashboards

Required dashboards:

- Executive health overview.
- DNS traffic overview.
- Zone and replication health.
- Resolver performance.
- Node inventory.
- Security and audit.
- Backup and DR.
- Certificate status.

## 16. Performance and scale targets

Initial targets should be validated in lab tests.

### MVP target profile

| Dimension | MVP target |
|---|---|
| Zones | 1,000 |
| Records | 250,000 |
| DNS nodes | 50 |
| Sites | 10 |
| Sustained QPS per resolver node | 10k, hardware dependent |
| p95 resolver latency for cached internal answers | < 20 ms in LAN lab |
| Config apply for small record change | < 30 seconds end to end |
| UI search response | < 1 second for common queries |
| Backup RPO | 24 hours default, configurable |
| DNS service RTO | < 5 minutes for single-node failure when HA deployed |

### Enterprise target profile

| Dimension | Later target |
|---|---|
| Zones | 10,000+ |
| Records | 5 million+ |
| DNS nodes | 500+ |
| Sites | 100+ |
| Multi-site DR | Supported |
| Encrypted DNS | DoT/DoH/DoQ support |
| Policy DNS | RPZ/threat feed support |

## 17. Installer technical requirements

### 17.1 Preflight checks

- OS version.
- CPU architecture.
- Disk space.
- Memory.
- Kernel parameters.
- Ports available.
- Hostname and FQDN.
- DNS bootstrap resolution.
- NTP/time sync.
- Firewall rules.
- SELinux/AppArmor status.
- PostgreSQL availability.
- Existing DNS service conflicts.

### 17.2 Install modes

```bash
./install.sh single-node --domain corp.internal --dns-vip 10.0.0.53
./install.sh manager --site dc1
./install.sh node --manager https://manager.infra.corp.internal --token <enrollment-token>
./install.sh ha --inventory inventory.yaml
```

### 17.3 Uninstall and cleanup

Uninstall must not accidentally delete zone data without explicit confirmation.

## 18. Backup and restore technical requirements

### 18.1 Backup contents

- Control DB dump.
- Zone exports.
- PowerDNS backend DB dump if separate.
- Config snapshots.
- TSIG keys.
- TLS CA and cert metadata.
- DNSSEC keys if enabled.
- License file.
- Bundle version metadata.

### 18.2 Restore modes

- Restore manager only.
- Restore full control plane.
- Restore zones only.
- Restore node config.
- Restore into DR site.

### 18.3 Backup verification

- Check backup manifest.
- Verify checksum.
- Test DB restore into temp DB.
- Verify zone parse.
- Verify secrets are present and decryptable by authorized restore process.

## 19. Upgrade requirements

### 19.1 Upgrade process

```text
Import bundle -> verify signature -> compatibility check -> pre-upgrade backup -> migration dry-run -> canary node -> health check -> rolling upgrade -> post-upgrade validation -> report
```

### 19.2 Rollback

- Must support rollback from failed agent/config apply.
- Product version rollback may require DB migration rollback or restore from pre-upgrade backup.
- DNS data-plane should continue serving during manager upgrade.

### 19.3 Version matrix

Manager must track supported versions of:

- Manager API.
- Manager UI.
- Agent.
- PowerDNS.
- Unbound.
- dnsdist.
- PostgreSQL.
- OS packages.

## 20. Testing strategy

### 20.1 Unit tests

- Record validators.
- Zone parser/importer.
- Policy engine.
- RBAC permission evaluation.
- API handlers.
- Diff engine.
- Audit event creation.

### 20.2 Integration tests

- PowerDNS API integration.
- PostgreSQL backend integration.
- Unbound config generation.
- dnsdist config generation.
- Agent registration and mTLS.
- Zone transfer with TSIG.
- Backup/restore.

### 20.3 System tests

- Single-node offline install.
- Three-node HA install.
- Multi-site simulation.
- Node failure.
- Resolver failure.
- Authoritative secondary failure.
- Manager failure.
- DB failure.
- Upgrade/rollback.

### 20.4 DNS correctness tests

Use tools such as:

```text
dig
kdig
dnsperf/resperf
zonemaster or equivalent validation where applicable
custom query regression suite
```

Test:

- A/AAAA/CNAME/MX/TXT/SRV/PTR/CAA.
- NXDOMAIN and NODATA.
- TTL behavior.
- TCP fallback.
- Large responses.
- EDNS behavior.
- ACL refusal.
- Reverse DNS.
- Delegation.

### 20.5 Security tests

- Authentication bypass tests.
- RBAC matrix tests.
- CSRF/XSS/API injection tests.
- mTLS invalid cert tests.
- Secret leakage tests.
- Open resolver tests.
- Zone transfer unauthorized tests.
- Bundle tamper tests.
- Audit tamper tests.

### 20.6 Performance tests

- Query QPS.
- p95/p99 latency.
- Zone import scale.
- Record search scale.
- Config apply time.
- Dashboard load with large data.
- Agent heartbeat at scale.

## 21. Production hardening requirements

- Run services as non-root where possible.
- Bind DNS ports with least privilege/capabilities.
- Restrict API listening addresses.
- Firewall default deny.
- No default passwords.
- Rotate initial bootstrap secrets.
- Protect private keys with file permissions.
- Disable public recursion by default.
- Disable unauthenticated zone transfers.
- Separate logs/audit retention.
- Rate-limit login attempts.
- Use secure headers in UI/API.
- Provide CIS/STIG hardening guide where relevant.

## 22. Failure modes and expected behavior

| Failure | Expected behavior |
|---|---|
| Manager UI/API down | DNS continues serving; UI unavailable; agents keep last-known-good config |
| PostgreSQL down | DNS continues serving; mutations unavailable; health alerts fire |
| Hidden primary down | Existing secondaries continue serving; changes paused; alert fires |
| One resolver down | dnsdist routes to healthy resolvers |
| One auth secondary down | Resolver uses healthy authoritative server |
| Bad config generated | Agent validation fails before apply; no service impact |
| Bad config applied | Health check fails; agent rolls back |
| Expired management cert | Node marked unhealthy; renewal runbook needed |
| Time source wrong | Certificate validation/audit/DNSSEC risk; preflight and alert |

## 23. Future secure DNS architecture

### 23.1 DoT/DoH/DoQ via dnsdist

Preferred future approach:

```text
Client -> dnsdist DoT/DoH/DoQ listener -> Unbound resolver -> Auth authoritative
```

Why:

- dnsdist centralizes encrypted DNS termination and policy.
- Unbound can continue as resolver backend.
- Certificate management is concentrated at edge.
- Easier to introduce per-site secure DNS endpoints.

### 23.2 Internal certificate integration

Secure DNS requires TLS server certificates for DNS names such as:

```text
dns.dc1.corp.internal
dns.dc2.corp.internal
dns.corp.internal
```

The product should integrate with:

- Customer internal CA.
- Product local CA for lab/closed deployments.
- Private ACME in future.

### 23.3 DNS mTLS future

Potential use cases:

- Admin CLI to Manager API.
- Node Agent to Manager API.
- DoH endpoint for highly controlled clients.
- Service mesh sidecar to DNS proxy.

Not recommended as default for all DNS clients because OS stub resolver support is inconsistent.

## 24. References

- PowerDNS Authoritative documentation: https://doc.powerdns.com/authoritative
- PowerDNS Authoritative HTTP API: https://doc.powerdns.com/authoritative/http-api
- PowerDNS PostgreSQL backend: https://doc.powerdns.com/authoritative/backends/generic-postgresql.html
- Unbound DoH docs: https://unbound.docs.nlnetlabs.nl/en/latest/topics/privacy/dns-over-https.html
- Unbound DoQ docs: https://unbound.docs.nlnetlabs.nl/en/latest/topics/privacy/dns-over-quic.html
- dnsdist overview: https://www.dnsdist.org/
- dnsdist DoH docs: https://www.dnsdist.org/guides/dns-over-https.html
- dnsdist DoQ docs: https://www.dnsdist.org/guides/dns-over-quic.html
- RFC 7858 DoT: https://datatracker.ietf.org/doc/html/rfc7858
- RFC 8484 DoH: https://datatracker.ietf.org/doc/html/rfc8484
- RFC 9250 DoQ: https://datatracker.ietf.org/doc/html/rfc9250
- RFC 2845 TSIG: https://datatracker.ietf.org/doc/html/rfc2845



---


# 03 - UI/UX Requirements, Inspiration, and Design System

## 1. UI goal

Design a premium, smooth, minimal, enterprise-grade DNS management console for air-gapped/on-premises infrastructure. The interface should feel calm, serious, precise, and trustworthy. It must not feel like a consumer app or a noisy cybersecurity dashboard.

The product controls critical infrastructure. The UI must make dangerous changes obvious, guide operators through safe workflows, and provide confidence through visual health, clear diffs, auditability, and fast search.

## 2. Visual inspiration from attached palette

The supplied image provides a calm four-color palette:

| Color | Hex | RGB | Product usage |
|---|---|---|---|
| Deep Navy | `#111844` | rgb(17, 24, 68) | Brand base, sidebar, header, hero panels, dark surfaces |
| Muted Indigo | `#4B5694` | rgb(75, 86, 148) | Primary actions, selected nav, important charts, focus states |
| Steel Blue | `#7288AE` | rgb(114, 136, 174) | Secondary actions, neutral graph lines, informational badges |
| Warm Sand | `#EAE0CF` | rgb(234, 224, 207) | Background warmth, cards, empty states, subtle panels |

### Design direction

```text
Premium enterprise + calm infrastructure + minimal visual noise + strong hierarchy.
```

The palette should be used with lots of whitespace, soft shadows, rounded cards, and restrained motion. Avoid neon colors, harsh red-heavy dashboards, high-gloss gradients, and crowded tables.

## 3. Brand expression

### Personality

- Secure.
- Calm.
- Precise.
- Reliable.
- Premium.
- Minimal.
- Enterprise-ready.

### UI adjectives

- Smooth.
- Soft contrast.
- Quiet confidence.
- Operational clarity.
- Low cognitive load.
- Audit-friendly.

### Visual metaphor

A shielded control room for DNS infrastructure.

## 4. Design tokens

### 4.1 Color tokens

```css
:root {
  --color-navy-900: #111844;
  --color-indigo-700: #4B5694;
  --color-steel-500: #7288AE;
  --color-sand-100: #EAE0CF;

  --color-surface: #F7F4EC;
  --color-surface-elevated: #FFFFFF;
  --color-ink: #111827;
  --color-muted-ink: #5B6478;
  --color-border: rgba(17, 24, 68, 0.12);
  --color-border-strong: rgba(17, 24, 68, 0.22);

  --color-success: #2E7D5B;
  --color-warning: #A06A1B;
  --color-danger: #A64040;
  --color-info: #4267B2;

  --radius-sm: 8px;
  --radius-md: 12px;
  --radius-lg: 18px;
  --radius-xl: 24px;

  --shadow-card: 0 8px 28px rgba(17,24,68,0.08);
  --shadow-floating: 0 18px 60px rgba(17,24,68,0.16);
}
```

### 4.2 Tailwind theme suggestion

```ts
export const hexDNSTheme = {
  colors: {
    navy: { 900: '#111844' },
    indigo: { 700: '#4B5694' },
    steel: { 500: '#7288AE' },
    sand: { 100: '#EAE0CF' },
    surface: '#F7F4EC',
    elevated: '#FFFFFF',
    ink: '#111827',
    muted: '#5B6478',
    success: '#2E7D5B',
    warning: '#A06A1B',
    danger: '#A64040'
  },
  borderRadius: {
    card: '18px',
    panel: '24px'
  },
  boxShadow: {
    card: '0 8px 28px rgba(17,24,68,0.08)',
    floating: '0 18px 60px rgba(17,24,68,0.16)'
  }
}
```

### 4.3 Typography

Recommended:

- Primary: Inter, system UI fallback.
- Monospace: JetBrains Mono or SFMono for DNS records, IPs, logs, diffs.

Type scale:

| Token | Size | Usage |
|---|---|---|
| Display | 40-48px | Landing/empty hero only |
| H1 | 28-32px | Page title |
| H2 | 22-24px | Section title |
| H3 | 18-20px | Card title |
| Body | 14-16px | Main content |
| Caption | 12-13px | Metadata, helper text |
| Mono | 13-14px | DNS records, config snippets |

## 5. Layout system

### 5.1 App shell

```text
+--------------------------------------------------------------+
| Top bar: product, environment, global search, alerts, user    |
+------------------+-------------------------------------------+
| Sidebar          | Page header                               |
| - Overview       | Filters / actions                         |
| - Zones          |                                           |
| - Records        | Main content cards/tables                 |
| - Requests       |                                           |
| - Nodes          |                                           |
| - Resolver       |                                           |
| - Security       |                                           |
| - Audit          |                                           |
| - Settings       |                                           |
+------------------+-------------------------------------------+
```

### 5.2 Responsive behavior

Desktop-first but responsive for tablets. Mobile can be read-only/limited operations for MVP.

Breakpoints:

- Desktop: 1280px+ full sidebar and wide tables.
- Tablet: collapsible sidebar, stacked cards.
- Mobile: health and approvals only; complex zone editor can be blocked or simplified.

### 5.3 Information density

Default density should be comfortable. Provide compact table density setting for expert DNS admins.

## 6. Navigation model

Primary navigation:

1. Overview
2. Zones
3. Records
4. Requests
5. Nodes
6. Resolver
7. Security
8. Audit
9. Backups
10. Settings
11. Open Source Notices

Secondary nav inside zones:

- Records
- Reverse DNS
- Delegations
- Replication
- DNSSEC, future
- Settings
- Audit

## 7. Screen requirements

### 7.1 Login screen

Purpose: enterprise login with calm branded first impression.

UI requirements:

- Deep navy left/hero panel.
- Warm sand background.
- Login card with product mark.
- Local login plus SSO placeholder.
- Air-gapped mode indicator.
- Build/version footer.

Security requirements:

- Do not reveal whether username exists.
- Show lockout state safely.
- Include offline support link text, not external link dependency.

### 7.2 First-run setup wizard

Steps:

1. Welcome and deployment mode.
2. Admin account / identity provider.
3. Internal domain setup, e.g. `corp.internal.`.
4. Site setup.
5. DNS VIP and trusted client networks.
6. Certificate/CA setup.
7. Offline bundle verification.
8. Summary and apply.

Design:

- Stepper component.
- Preflight checklist.
- Clear warnings for `.local` and unsupported TLDs.
- Summary diff before apply.

### 7.3 Overview dashboard

Must show:

- Global health score.
- DNS service status.
- Query volume.
- p95 latency.
- SERVFAIL rate.
- NXDOMAIN rate.
- Nodes up/down.
- Zones count.
- Records count.
- Pending approvals.
- Backup status.
- Certificate expiry warnings.

Layout:

- Top row: 4 KPI cards.
- Middle: query volume chart and response code chart.
- Right column: health timeline and alerts.
- Bottom: recent changes and top zones.

### 7.4 Zones list

Columns:

- Zone name.
- Type: primary/secondary/reverse/stub.
- Status.
- Records count.
- SOA serial.
- Replication status.
- Owner.
- Last changed.
- Actions.

Features:

- Search.
- Filter by site/type/status/owner.
- Create zone button.
- Import zone.
- Export selected.
- Bulk health check.

### 7.5 Zone detail

Header:

- Zone name.
- Status badge.
- Record count.
- SOA serial.
- Replication indicator.
- Primary actions: Add record, Import, Export, Settings.

Tabs:

- Records.
- Reverse DNS if reverse zone.
- Delegation.
- Health.
- Settings.
- Audit.
- DNSSEC future.

### 7.6 Record table

Columns:

- Name.
- Type.
- TTL.
- Value.
- Status.
- Last changed.
- Owner.
- Actions.

Features:

- Inline search by name/value.
- Type filter.
- TTL filter.
- Bulk select.
- Diff preview for edits.
- Validation on edit.
- Copy record.
- Rollback to previous version.

Visual details:

- Use monospace for DNS names and values.
- Use subtle badges for record type.
- Long values truncated with expand/copy.
- Dangerous actions hidden behind menu and confirmation.

### 7.7 Record create/edit drawer

Fields:

- Zone.
- Record name.
- Type.
- TTL.
- Values.
- Comment/reason.
- Ticket/reference.
- Owner/team.

Behavior:

- Dynamic fields by record type.
- Live FQDN preview.
- Live validation.
- Conflict warnings.
- Risk score.
- Submit as change request or apply directly if permitted.

### 7.8 Reverse DNS wizard

Purpose: make PTR simple.

Fields:

- IP address.
- Hostname.
- TTL.
- Zone auto-detected.

Behavior:

- Validate IP belongs to known reverse zone.
- Preview PTR label.
- Option to create matching A/AAAA if missing.
- Warn if forward/reverse mismatch exists.

### 7.9 Change requests

Views:

- My requests.
- Pending approval.
- Scheduled.
- Executed.
- Failed.

Request detail:

- Summary.
- Risk level.
- Requester.
- Reason.
- Ticket ref.
- DNS diff.
- Validation results.
- Approval timeline.
- Execution log.
- Rollback button where allowed.

Diff view:

- Green add.
- Amber modify.
- Red delete.
- Monospace record formatting.

### 7.10 Nodes dashboard

Node cards:

- Hostname.
- Site.
- Role.
- IP.
- Status.
- Version.
- Services.
- Last heartbeat.
- Config version.
- Certificate expiry.

Node detail tabs:

- Overview.
- Services.
- Logs.
- Metrics.
- Config.
- Certificates.
- Upgrade.

Actions:

- Drain.
- Reload.
- Restart service.
- Rotate cert.
- Upgrade.
- Remove node.

Dangerous actions require confirmation and permission.

### 7.11 Resolver settings

Sections:

- Trusted client networks.
- Local zones.
- Stub/forward zones.
- External resolution policy.
- Cache settings.
- Logging.
- Secure DNS future settings: DoT/DoH/DoQ.

For strict air-gap mode, the UI should show:

```text
External DNS resolution: Disabled
Unknown zones: REFUSED
Allowed namespaces: corp.internal, reverse zones
```

### 7.12 Security center

Cards:

- RBAC roles.
- Users/groups.
- Management certificates.
- TSIG keys.
- Session policy.
- API tokens.
- Secure DNS future.
- Open-source notices.
- Hardening checklist.

### 7.13 Audit explorer

Features:

- Search by actor/object/action.
- Filter by date, zone, node, risk level.
- View before/after JSON.
- Export CSV/JSON/PDF later.
- Link to change requests.
- Tamper-evidence status future.

### 7.14 Backups and DR

Features:

- Backup schedule.
- Last backup status.
- Backup size/checksum.
- Manual backup.
- Restore wizard.
- DR drill mode.
- Export backup manifest.

### 7.15 Open-source notices

Must be visible in Settings/About.

Show:

- Component name.
- Version.
- License.
- Source link or source-offer instructions.
- Copyright notice.
- SBOM download.

## 8. Component library

### 8.1 Core components

- AppShell.
- SidebarNav.
- TopBar.
- Breadcrumbs.
- PageHeader.
- HealthBadge.
- StatusPill.
- RiskBadge.
- MetricCard.
- DataTable.
- SearchCommandPalette.
- RecordTypeBadge.
- DNSRecordMonoBlock.
- DiffViewer.
- ApprovalTimeline.
- EmptyState.
- PreflightChecklist.
- NodeHealthCard.
- ServiceStatusRow.
- CertificateExpiryBadge.
- AuditEventRow.
- ConfirmDangerDialog.
- FormDrawer.
- Stepper.
- Toast/notification.

### 8.2 Status colors

Use status colors sparingly.

| Status | Color guidance |
|---|---|
| Healthy | Success green, low saturation |
| Warning | Muted amber |
| Critical | Muted red |
| Info | Steel/indigo |
| Disabled | Neutral gray |

Avoid bright red backgrounds except for final destructive confirmations.

### 8.3 Form behavior

- Validate on blur and submit.
- Show DNS-specific helper text.
- Keep advanced options collapsed.
- Use preview panel for final DNS record.
- Warn when a change requires approval.
- Require reason for high-risk changes.

## 9. UX flows

### 9.1 Add record flow

```text
Zone detail -> Add record -> choose type -> enter name/value/TTL -> validate -> show preview -> risk score -> apply or submit for approval -> status -> audit link
```

### 9.2 Bulk import flow

```text
Zones -> Import -> upload zone file/CSV -> parse -> show validation issues -> map options -> preview diff -> submit change request -> approve -> apply -> replication verification
```

### 9.3 Node enrollment flow

```text
Nodes -> Generate enrollment token -> copy offline command -> run on node -> node appears pending -> approve node -> assign role/site -> agent applies config -> health check
```

### 9.4 Resolver policy update flow

```text
Resolver -> Edit trusted networks -> dry-run impact -> high-risk approval -> apply to dnsdist/unbound -> verify test query -> audit
```

## 10. Accessibility requirements

- Minimum WCAG AA contrast.
- Keyboard navigable tables and forms.
- Visible focus states using indigo/steel ring.
- Do not rely on color alone for status.
- Use icons + labels for critical states.
- Support reduced motion.
- Announce form errors clearly.
- Provide accessible labels for DNS abbreviations.

## 11. Empty, loading, and error states

### Empty states

Examples:

- No zones yet: show guided CTA "Create your first internal zone".
- No records in zone: explain record types and provide Add Record.
- No nodes enrolled: show enrollment command wizard.
- No backups: prompt to configure backup schedule.

### Loading states

- Use skeleton cards/tables.
- Avoid spinners-only screens for long operations.
- Show progress and logs for installer/upgrade.

### Error states

- Use plain language.
- Include error code for support.
- Provide next action.
- Include downloadable support bundle where useful.

## 12. Microcopy guide

### Tone

- Calm and precise.
- Avoid blame.
- Avoid over-alarming unless destructive.
- Explain DNS consequences.

Examples:

Bad: `Invalid input.`  
Good: `A CNAME record cannot share the same name with A, AAAA, MX, TXT, or other record types.`

Bad: `Failed.`  
Good: `The resolver configuration was not applied because validation failed. The previous working configuration is still active.`

Bad: `Delete zone?`  
Good: `Delete prod.corp.internal.? This removes all records in this zone and requires approval. Existing DNS answers may stop working after caches expire.`

## 13. Data visualization requirements

Charts:

- Query volume over time.
- Response code split.
- Latency p50/p95/p99.
- Cache hit ratio.
- Top queried zones.
- Node health timeline.

Chart style:

- Use indigo/steel palette.
- Keep axes subtle.
- Avoid rainbow charts.
- Use tooltips with exact values.
- Use table fallback for accessibility.

## 14. Frontend implementation requirements

Recommended for Lovable-generated frontend:

```text
React
TypeScript
Tailwind CSS
shadcn/ui
Lucide icons
Recharts for charts
TanStack Table for data-heavy tables
React Hook Form + Zod validation
React Router or Next.js App Router
Mock API service layer
```

Rules:

- No hardcoded backend URLs in components.
- Create typed API client abstraction.
- Use mock data for first generated prototype.
- Keep UI production-like, not demo-only.
- Centralize design tokens.
- Create reusable components before pages.
- Use role-based navigation states.

## 15. Suggested frontend route map

```text
/login
/setup
/overview
/zones
/zones/:zoneId
/zones/:zoneId/records
/zones/:zoneId/health
/zones/:zoneId/settings
/records/search
/requests
/requests/:requestId
/nodes
/nodes/:nodeId
/resolver
/security
/security/users
/security/roles
/security/certificates
/security/tsig
/audit
/backups
/settings
/settings/oss-notices
```

## 16. UI quality bar

A screen is not accepted unless:

- It has realistic DNS data.
- Empty, loading, and error states exist.
- Dangerous actions are protected.
- Tables support search/filter/sort where relevant.
- The layout is responsive.
- Color palette is consistently applied.
- The UI does not feel crowded.
- Text is precise and DNS-aware.
- Audit and rollback links are present for changes.

## 17. Design review checklist

- Does this screen make the safest path obvious?
- Can an admin understand impact before applying a change?
- Are destructive operations visibly different?
- Is the record value readable in monospace?
- Is there enough whitespace?
- Is status visible without relying on color only?
- Does the screen work in air-gapped context without external dependencies?
- Can a screenshot be used in sales/demo material?
- Can an auditor understand the history from the UI?

## 18. Product mood board as text

Imagine a dashboard that combines:

- The calm hierarchy of a premium cloud infrastructure console.
- The precision of a network appliance UI.
- The polish of a modern design system.
- The warmth of sand-toned backgrounds instead of sterile gray.
- The trust of deep navy, not black.
- The softness of muted indigo and steel-blue controls.

Avoid:

- Neon cyber dashboards.
- Crowded network maps.
- Excessive gradients.
- Tiny unreadable tables.
- Consumer SaaS playfulness.
- Generic admin template feel.



---


# 04 - Phase-wise End-to-End Development Plan

## 1. Delivery strategy

The fastest safe path is to ship a branded DNS management product around proven DNS engines. The project should be divided into small validation gates so that the team proves DNS correctness, air-gap installation, HA behavior, and operational safety early.

Recommended overall timeline for v1.0 GA: **24 to 32 weeks**, depending on team size and production-hardening expectations.

## 2. Team model

### Core team

| Role | Count | Responsibilities |
|---|---:|---|
| Product Manager | 1 | Scope, users, roadmap, acceptance criteria, customer discovery |
| Solution Architect | 1 | Overall architecture, deployment models, security boundaries |
| DNS/Network SME | 1 | DNS correctness, resolver/auth config, protocol behavior |
| Backend Engineers | 2-3 | Manager API, data model, workflows, RBAC, audit |
| Systems/Agent Engineer | 1-2 | Node agent, installer, service management, upgrades |
| Frontend Engineer/UI Engineer | 1-2 | Console, design system, dashboard, UX flows |
| DevOps/Release Engineer | 1 | Offline bundles, CI/CD, SBOM, signing, packages |
| QA/SDET | 1-2 | Test automation, system tests, failure tests |
| Security Engineer | 0.5-1 | Threat model, mTLS, hardening, dependency scans |
| Technical Writer | 0.5 | Runbooks, install docs, admin docs |

### Minimum founding team

If resources are constrained:

```text
1 product/architect hybrid
1 DNS/systems engineer
1 backend engineer
1 frontend engineer
1 QA/release hybrid
```

But production readiness will take longer.

## 3. Phase 0 - Discovery and product framing

**Duration:** 1-2 weeks

### Objectives

- Finalize target buyer and first deployment scenario.
- Choose working product name and brand direction.
- Choose MVP stack.
- Define first demo scenario.
- Validate license strategy with legal.

### Activities

- Interview 5-10 target operators if possible.
- Collect current DNS pain points.
- Confirm air-gap constraints.
- Choose primary internal namespace recommendation.
- Decide if MVP uses PowerDNS or BIND as authoritative engine.
- Define support matrix: OS, deployment modes, node counts.
- Produce first product architecture diagram.

### Deliverables

- PRD/BRD v0.2.
- TRD v0.2.
- UI direction and theme tokens.
- OSS license review checklist.
- MVP demo script.

### Exit criteria

- Team agrees on MVP scope.
- Stack decision documented.
- License risks known.
- Customer demo scenario defined.

## 4. Phase 1 - Architecture spike and DNS engine proof of concept

**Duration:** 2-3 weeks

### Objectives

Prove the selected open-source DNS components can serve the desired architecture.

### Technical scope

- PowerDNS Authoritative + PostgreSQL setup.
- Create `corp.internal.` zone.
- Create A/AAAA/CNAME/TXT/SRV/PTR records.
- Configure hidden primary and two secondaries.
- Configure TSIG-authenticated transfer.
- Configure Unbound to resolve internal zones only.
- Configure dnsdist in front of Unbound.
- Run basic health checks and metrics scrape.

### Deliverables

- Docker Compose or VM lab environment.
- Working DNS query demo using `dig`.
- Config templates.
- Proof-of-concept scripts.
- Known issues list.
- Component version matrix.

### Exit criteria

- Clients resolve internal records through dnsdist VIP.
- Unknown/external names are refused in strict air-gap mode.
- Zone transfer works with TSIG.
- Failure of one backend resolver does not break service.
- All configs are reproducible from scripts.

## 5. Phase 2 - Control-plane foundation

**Duration:** 3-4 weeks

### Objectives

Build the core product backend and data model.

### Backend scope

- PostgreSQL schema.
- User/auth foundation.
- RBAC permissions.
- Zone CRUD.
- Record CRUD.
- Record validation.
- Change request model.
- Audit event model.
- OpenAPI generation.
- Mock agent interface.

### Frontend scope

- App shell.
- Login screen.
- Overview stub.
- Zones list.
- Zone detail.
- Record table.
- Record create/edit drawer.
- Design system components.

### Deliverables

- Manager API service.
- Initial web console.
- API documentation.
- Seed data and demo mode.
- Unit test suite.

### Exit criteria

- User can create zone/record in Manager data model.
- Validation catches basic DNS errors.
- Audit event created for mutation.
- UI can search/filter zones and records.
- RBAC blocks unauthorized mutation.

## 6. Phase 3 - Node agent and config application

**Duration:** 3-4 weeks

### Objectives

Connect the control plane to real DNS nodes safely.

### Scope

- Node enrollment token.
- Agent bootstrap command.
- Agent mTLS identity.
- Heartbeat and health reporting.
- Desired-state polling.
- Config render templates for PowerDNS, Unbound, dnsdist.
- Local validation before apply.
- Safe reload/restart.
- Last-known-good rollback.
- Node inventory UI.

### Deliverables

- `hexdns-agent` binary.
- Node enrollment UI/API.
- Agent config format.
- Config application logs.
- Node health dashboard.

### Exit criteria

- New node can enroll offline.
- Manager can assign node role.
- Agent applies config and reports success/failure.
- Bad config does not break service.
- Node health is visible in UI.

## 7. Phase 4 - DNS lifecycle and workflow hardening

**Duration:** 3-4 weeks

### Objectives

Make DNS changes production-safe.

### Scope

- Diff engine.
- Approval workflow.
- Risk scoring.
- Scheduled changes.
- Rollback to previous config/record version.
- Bulk import/export.
- Reverse DNS wizard.
- Zone replication health.
- Record history.
- Audit explorer.

### Deliverables

- Change request UI.
- Diff viewer.
- Approval timeline.
- Reverse DNS UI.
- Zone import/export.
- Audit explorer.

### Exit criteria

- High-risk changes require approval.
- Diff is accurate and human-readable.
- Successful change is applied to DNS engine.
- Replication status updates after change.
- Rollback works in test case.

## 8. Phase 5 - Offline installer and packaging

**Duration:** 3-5 weeks

### Objectives

Make the product installable and upgradable in air-gapped environments.

### Scope

- Offline bundle structure.
- Package or image build pipeline.
- SBOM generation.
- License notices.
- Signing and checksum verification.
- Preflight script.
- Single-node installer.
- Three-node HA installer.
- Upgrade script.
- Rollback script.
- Support bundle export.

### Deliverables

- `hexdns-airgap-bundle-x.y.z.tar.gz`.
- `install.sh`.
- `preflight.sh`.
- `upgrade.sh`.
- `rollback.sh`.
- Offline docs.
- Support bundle command.

### Exit criteria

- Fresh air-gapped VM can install without Internet.
- Bundle verification blocks tampered package.
- Preflight catches common environment issues.
- Three-node install produces working DNS VIP.
- Support bundle contains logs/config/version info without secrets.

## 9. Phase 6 - Observability, backup, and operations

**Duration:** 2-3 weeks

### Objectives

Make the product operable by real infrastructure teams.

### Scope

- Metrics exporters.
- Dashboards.
- Alert rules.
- Backup schedule.
- Manual backup.
- Restore wizard/CLI.
- Certificate expiry monitoring.
- Node version drift.
- Health reports.
- DR drill guide.

### Deliverables

- Overview dashboard production version.
- Backup/restore UI and CLI.
- Prometheus/Grafana bundle or built-in dashboard.
- Alert rule examples.
- DR runbook.

### Exit criteria

- Backup and restore tested on clean environment.
- Node failure alert fires.
- Query metrics visible.
- Zone serial mismatch visible.
- Certificate expiry alert visible.

## 10. Phase 7 - Security hardening and release candidate

**Duration:** 3-4 weeks

### Objectives

Prepare for production/customer pilot.

### Scope

- Threat model review.
- RBAC matrix testing.
- Auth/session hardening.
- mTLS invalid-cert tests.
- Secret handling review.
- Open resolver testing.
- Unauthorized AXFR testing.
- Dependency/SBOM scan.
- UI security headers.
- Audit immutability review.
- Package hardening.
- Documentation review.

### Deliverables

- Security test report.
- Threat model document.
- Hardening guide.
- Release candidate bundle.
- Known limitations.
- Upgrade/rollback tested from previous build.

### Exit criteria

- No critical/high security issues open.
- No critical DNS data-plane instability open.
- Installer passes on supported OSs.
- Docs sufficient for pilot install.
- Product has clear OSS notices and SBOM.

## 11. Phase 8 - Pilot/Beta

**Duration:** 4-8 weeks

### Objectives

Test in realistic customer or internal production-like environment.

### Scope

- Install in air-gapped lab.
- Import realistic zone data.
- Simulate node failures.
- Simulate upgrade.
- Validate operator workflows.
- Collect feedback.
- Performance baseline.
- Support process test.

### Deliverables

- Beta report.
- Bug backlog.
- Performance report.
- UI usability report.
- Updated runbooks.

### Exit criteria

- Pilot admins can operate core workflows without engineering help.
- DNS service remains stable through planned tests.
- High-severity issues resolved or accepted with workaround.
- Support bundle is useful for troubleshooting.

## 12. Phase 9 - GA release

**Duration:** 2-3 weeks

### Objectives

Ship v1.0.

### Scope

- Final release notes.
- Final signed bundle.
- Support docs.
- Security notes.
- Upgrade notes.
- Backup/restore docs.
- Open-source notices.
- Product screenshots and demo environment.

### Exit criteria

- Final bundle signed and archived.
- Release notes complete.
- Internal support handoff complete.
- Reproducible build artifacts stored.
- Known limitations documented.

## 13. Version roadmap

### v1.0 - Core Airgap DNS

- Authoritative DNS management.
- Recursive resolver management.
- dnsdist edge.
- Offline installer.
- HA topology.
- RBAC/audit/workflow.
- Backup/restore.
- Monitoring.

### v1.1 - Secure DNS Pack foundation

- DoT via dnsdist.
- DoH via dnsdist.
- Certificate management UI.
- Secure DNS endpoint dashboard.
- Client onboarding guide.

### v1.2 - DNSSEC and advanced security

- DNSSEC zone signing workflow.
- Trust anchor export.
- DNSSEC dashboard.
- XFR-over-TLS research/implementation where supported.
- Advanced query policy.

### v1.3 - Integration Pack

- Kea DHCP integration.
- IPAM integration API.
- LDAP/AD/OIDC improvements.
- Kubernetes/CoreDNS forwarding profiles.

### v2.0 - Enterprise DDI and policy DNS

- Full DNS/DHCP/IPAM workflows.
- Policy/RPZ feeds.
- DNS tunneling analytics.
- Multi-enclave tenancy.
- Advanced DR and multi-site active-active manager.

## 14. Production readiness checklist

### DNS readiness

- [ ] Authoritative and recursive roles separated.
- [ ] Recursion limited to trusted networks.
- [ ] Zone transfers authenticated.
- [ ] Reverse DNS supported.
- [ ] TCP/53 tested.
- [ ] Large responses tested.
- [ ] NXDOMAIN/NODATA behavior tested.
- [ ] CNAME conflict validation tested.
- [ ] Resolver failover tested.

### Air-gap readiness

- [ ] Offline bundle includes all dependencies.
- [ ] No installer Internet calls.
- [ ] No UI external fonts/scripts/CDNs.
- [ ] Bundle signature verified.
- [ ] SBOM included.
- [ ] License notices included.
- [ ] Offline docs included.
- [ ] Upgrade works offline.

### Security readiness

- [ ] mTLS manager-agent.
- [ ] RBAC tested.
- [ ] Audit tested.
- [ ] Secrets not logged.
- [ ] Open resolver tests passed.
- [ ] Unauthorized AXFR blocked.
- [ ] CSRF/XSS/API tests complete.
- [ ] Default passwords removed.
- [ ] Certificate expiry alerts.

### Operations readiness

- [ ] Backup works.
- [ ] Restore works.
- [ ] Node failure alert works.
- [ ] Manager failure mode documented.
- [ ] DB failure mode documented.
- [ ] Support bundle created.
- [ ] DR runbook tested.
- [ ] Upgrade rollback tested.

### UI readiness

- [ ] All MVP screens implemented.
- [ ] Empty/loading/error states.
- [ ] Responsive desktop/tablet.
- [ ] Accessible status indicators.
- [ ] Dangerous action confirmations.
- [ ] Diff view readable.
- [ ] Audit links present.
- [ ] Open-source notices page.

## 15. Major risks by phase

| Phase | Risk | Mitigation |
|---|---|---|
| 1 | DNS components do not fit desired topology | Spike early; keep BIND fallback |
| 2 | Data model incompatible with DNS engine | Build adapters and sync tests early |
| 3 | Agent can break DNS service | Last-known-good, dry-run, validation, rollback |
| 4 | Workflow slows expert admins | Allow low-risk direct apply with RBAC policy |
| 5 | Offline bundle misses dependencies | Reproducible install test in clean isolated VM |
| 6 | Metrics are inconsistent across engines | Normalize manager-level metrics and expose raw details |
| 7 | Security findings delay release | Threat model in phase 2, not at end |
| 8 | Customer zone import messy | Build robust importer and validation reports |
| 9 | Support unprepared | Support bundle, known issues, runbooks, internal training |

## 16. Suggested sprint structure

Two-week sprints.

### Sprint ceremonies

- Sprint planning with epics and acceptance criteria.
- Architecture review for infrastructure-impacting changes.
- DNS correctness review for resolver/auth changes.
- Security review for auth, agent, installer, secrets.
- Demo every sprint with working artifact.
- Release candidate every 2-3 sprints.

### Definition of done

A story is done only when:

- Code merged.
- Tests added.
- Audit behavior considered.
- RBAC behavior considered.
- UI empty/error states included if applicable.
- Docs/runbook updated if operational.
- Air-gap implications considered.
- No external dependency introduced without approval.

## 17. Phase-wise milestone demos

| Milestone | Demo |
|---|---|
| M1 | Resolve `repo.corp.internal` through dnsdist/Unbound/PowerDNS |
| M2 | Create zone and record in UI mock/API |
| M3 | Enroll node and apply generated config |
| M4 | Create approved change request and see audit trail |
| M5 | Install from offline bundle on clean VM |
| M6 | Break a resolver node and show failover/alert |
| M7 | Restore from backup into new environment |
| M8 | Pilot import of real customer-style zone |
| M9 | Signed GA bundle install + upgrade demo |



---


# 05 - Lovable Frontend Prompts

## 1. How many frontend projects?

Recommended frontend project split:

1. **Admin Console** - the main product UI for platform admins, DNS admins, security teams, and auditors. This is required for MVP.
2. **Self-Service Request Portal** - a lighter UI for application teams to request DNS records. This can be part of v1.1/v1.2, but generating it separately keeps the admin console clean.

The **first-run setup wizard** should be part of the Admin Console project, not a separate web project, unless your installer team wants a standalone local setup UI.

## 2. General Lovable rules

Use these rules in every prompt:

- Build React + TypeScript + Tailwind + shadcn/ui.
- Use local mock data and a typed mock API layer.
- No external APIs, no external fonts/CDNs, no cloud-only dependencies.
- Product is for on-prem/air-gapped DNS management.
- Use supplied premium palette: `#111844`, `#4B5694`, `#7288AE`, `#EAE0CF`.
- UI must feel premium, smooth, minimal, calm, enterprise-grade.
- Use realistic DNS/network data.
- Include empty/loading/error states.
- Include responsive layout.
- Include dangerous-action confirmations.
- Use monospace for DNS records, IPs, diffs, logs.
- Build reusable components, not only static pages.

## 3. Prompt 1 - Admin Console MVP

Copy/paste this into Lovable:

```text
Build a production-grade React + TypeScript + Tailwind + shadcn/ui web app for an enterprise on-prem/air-gapped DNS management product named "HexDNS Airgap". It productizes open-source DNS engines: PowerDNS Authoritative, Unbound resolver, and dnsdist edge. This is an admin console, not a marketing site.

Design style: premium, smooth, minimal, calm enterprise infrastructure UI. Use palette: deep navy #111844, muted indigo #4B5694, steel blue #7288AE, warm sand #EAE0CF. Background warm sand/off-white, elevated white cards, navy sidebar/header, indigo primary actions, steel secondary accents. Use Inter/system font and monospace for DNS names/IPs/record values/logs/diffs. Avoid neon/cyberpunk/crowded UI.

Tech requirements: React TS, Tailwind, shadcn/ui, lucide-react icons, recharts charts, TanStack-style tables if available, mock API service layer with typed data. No real backend. No external CDN. Make reusable components: AppShell, SidebarNav, TopBar, PageHeader, MetricCard, HealthBadge, RiskBadge, RecordTypeBadge, DataTable, DiffViewer, ApprovalTimeline, NodeHealthCard, PreflightChecklist, ConfirmDangerDialog, FormDrawer, EmptyState.

Routes/screens:
/login: branded login, air-gapped mode badge, build version.
/setup: first-run wizard steps: deployment mode, admin account, internal domain, site, DNS VIP/trusted networks, local CA/certificates, offline bundle verification, summary.
/overview: health dashboard with KPI cards: DNS health, query volume, p95 latency, SERVFAIL/NXDOMAIN, nodes up, zones, records, pending approvals, backup status, cert expiry. Include query volume chart, response code chart, recent changes, active alerts.
/zones: searchable/filterable zones table: zone, type primary/secondary/reverse/stub, status, records, SOA serial, replication, owner, last changed, actions. Create zone/import/export buttons.
/zones/:id: zone detail with header and tabs Records, Reverse DNS, Delegation, Health, Settings, Audit. Records table with name,type,ttl,value,status,last changed,owner. Add/edit record drawer with dynamic fields for A,AAAA,CNAME,TXT,MX,SRV,PTR,CAA. Live validation, FQDN preview, conflict warnings, risk score, reason/ticket fields.
/records/search: global record search across zones.
/requests: change requests with filters My Requests/Pending/Scheduled/Executed/Failed. Request detail page with DNS diff, risk, requester, reason, approval timeline, execution log, rollback action.
/nodes: node inventory cards/table. Roles: manager, hidden primary, auth secondary, resolver, dnsdist edge. Show site, IP, status, service versions, heartbeat, config version, certificate expiry. Node detail tabs Overview, Services, Logs, Metrics, Config, Certificates, Upgrade.
/resolver: trusted client networks, local zones, stub/forward zones, strict airgap mode toggle, cache settings, logging, future secure DNS cards for DoT/DoH/DoQ disabled/coming soon.
/security: users, roles, API tokens, management certificates, TSIG keys, hardening checklist.
/audit: audit explorer with filters actor/action/object/date/risk and before/after JSON diff.
/backups: backup status, schedule, manual backup, restore wizard, DR drill.
/settings: product settings, sites, branding placeholder, Open Source Notices page with component/version/license/SBOM download.

Realistic mock data: zones corp.internal, prod.corp.internal, dev.corp.internal, infra.corp.internal, 0.10.in-addr.arpa; records repo/git/registry/ntp/ca/ldap; nodes dns-auth-1, dns-auth-2, dns-rec-1, dns-rec-2, dns-edge-1; sites DC1/DC2; alerts for cert expiry and zone serial mismatch.

UX details: every mutation creates/links audit event; dangerous actions require confirmation; high-risk changes go through approval; show clear empty/loading/error states; show strict airgap mode explanation: external DNS disabled, unknown zones REFUSED. Use polished spacing, rounded 18-24px cards, subtle shadows, accessible contrast, keyboard-friendly controls. Produce a complete navigable prototype with mock interactions and clean component structure.
```

## 4. Prompt 2 - Self-Service DNS Request Portal

Copy/paste this into Lovable when ready for the second frontend project:

```text
Build a separate React + TypeScript + Tailwind + shadcn/ui self-service DNS request portal for "HexDNS Airgap", an on-prem/air-gapped enterprise DNS management platform. This portal is for application owners who need to request DNS records without becoming DNS admins. Use the same premium palette: #111844 deep navy, #4B5694 muted indigo, #7288AE steel blue, #EAE0CF warm sand. Design should be minimal, warm, calm, enterprise, not crowded. Use mock API data only.

Primary users: app owners, developers, service teams. They can request A/AAAA/CNAME/TXT/MX/SRV/PTR/CAA records, track approvals, see owned records, and request changes/deletions. Admin-only functions must not appear.

Routes/screens:
/dashboard: simple cards: my active records, pending requests, approved this month, expiring/stale review items. Show recent request status timeline.
/new-request: guided wizard. Step 1 choose request type: create/change/delete record. Step 2 choose environment/zone from allowed list. Step 3 enter DNS details with dynamic fields by record type. Step 4 validation preview showing FQDN, TTL, value, conflict warnings. Step 5 reason/ticket/owner/expiry optional. Step 6 review and submit.
/my-records: searchable table of records owned by user/team: name,type,value,ttl,zone,environment,last changed,status,actions request change/delete.
/my-requests: list with statuses draft,pending approval,approved,rejected,scheduled,completed,failed. Detail page with DNS diff, comments, approval timeline, execution result, audit link.
/help: internal DNS naming rules, record type explanations, examples, air-gapped mirror naming patterns like repo.corp.internal, registry.corp.internal, maven.corp.internal.
/profile: teams, notification preferences placeholder.

Components: SelfServiceShell, RequestWizard, DNSRecordPreview, ValidationPanel, RequestStatusBadge, ApprovalTimeline, RecordOwnershipCard, EmptyState, ConfirmDialog. Use monospace for DNS records/IPs. Include realistic mock zones: prod.corp.internal, dev.corp.internal, apps.corp.internal. Include mock teams Payments, Identity, Platform. Include validation errors such as CNAME conflict and IP outside approved subnet. No real backend. Make polished responsive UI with empty/loading/error states.
```

## 5. Prompt 3 - Standalone setup/installer UI, optional

Use this only if the installer team wants a separate local web setup interface rather than including setup in Admin Console.

```text
Create a standalone local setup wizard web UI for "HexDNS Airgap", an on-prem/air-gapped DNS platform. React + TypeScript + Tailwind + shadcn/ui. Premium minimal enterprise design using #111844, #4B5694, #7288AE, #EAE0CF. This UI runs locally during offline installation and does not require Internet.

Wizard steps: 1 Welcome/deployment mode single-node or HA, 2 Preflight checks OS/CPU/memory/disk/ports/time/firewall, 3 Manager hostname/IP, 4 internal domain recommendation with corp.internal default and warning for .local/.lan/random TLD, 5 site and DNS VIP, 6 trusted client CIDRs, 7 local CA or upload customer CA cert, 8 admin account/identity provider placeholder, 9 offline bundle verification showing signature/checksum/SBOM/license notices, 10 final summary and install progress logs.

Include components: InstallerShell, Stepper, PreflightChecklist, CIDRInput, DomainInputWithWarnings, CertificateChoiceCard, BundleVerificationPanel, InstallProgressConsole, SuccessSummary, ErrorRecoveryPanel. Use mock install progress and realistic errors. Make it production-polished, calm, accessible, and suitable for screenshots in docs.
```

## 6. Prompt 4 - Design system extraction/refinement

Use this after Prompt 1 if Lovable creates inconsistent screens.

```text
Refactor the existing HexDNS Airgap UI into a consistent design system. Keep the app functionality, but standardize tokens, spacing, buttons, cards, tables, forms, badges, dialogs, drawers, charts, and status states. Palette: #111844 navy, #4B5694 indigo, #7288AE steel, #EAE0CF sand. Use warm off-white background, white elevated cards, navy sidebar, indigo primary buttons, steel secondary accents, subtle borders, 18-24px radii, soft shadows. Use monospace for DNS data. Create reusable components: AppShell, PageHeader, MetricCard, HealthBadge, RiskBadge, RecordTypeBadge, DataTable, FormDrawer, DiffViewer, ApprovalTimeline, EmptyState, ConfirmDangerDialog, NodeHealthCard, PreflightChecklist. Ensure all pages have consistent headers, actions, filters, empty/loading/error states, accessible contrast, and responsive layout.
```

## 7. Prompt 5 - Make UI demo-ready with realistic data

Use this near the end to improve demo quality.

```text
Make the HexDNS Airgap prototype demo-ready with realistic mock data and interactions. Add zones corp.internal, infra.corp.internal, prod.corp.internal, dev.corp.internal, 0.10.in-addr.arpa. Add records repo, git, registry, ntp, ca, ldap, k8s-api, maven, pypi with realistic A/AAAA/CNAME/SRV/PTR/TXT values. Add nodes across DC1/DC2: manager-1, dns-auth-primary-1, dns-auth-secondary-1/2, dns-rec-1/2, dns-edge-1/2. Add one warning: zone serial mismatch on dev.corp.internal and certificate expiry in 12 days. Add change requests: pending high-risk resolver ACL change, approved prod A record change, failed bulk import with validation errors. Ensure charts, tables, audit timeline, node health, backup page, and setup wizard all show realistic content. Keep the premium calm minimal design.
```

## 8. Backend contract to give frontend developer after Lovable output

The Lovable prototype should use a mock API service shaped like this:

```ts
interface Zone {
  id: string;
  name: string;
  kind: 'primary' | 'secondary' | 'reverse' | 'stub';
  status: 'active' | 'disabled' | 'locked' | 'degraded';
  recordCount: number;
  serial: number;
  replication: 'synced' | 'lagging' | 'failed' | 'unknown';
  owner: string;
  updatedAt: string;
}

interface RecordSet {
  id: string;
  zoneId: string;
  name: string;
  type: 'A'|'AAAA'|'CNAME'|'TXT'|'MX'|'SRV'|'PTR'|'CAA'|'NS'|'SOA';
  ttl: number;
  values: string[];
  status: 'active'|'disabled'|'pending';
  owner: string;
  updatedAt: string;
}

interface Node {
  id: string;
  hostname: string;
  site: string;
  roles: Array<'manager'|'auth-primary'|'auth-secondary'|'resolver'|'edge'>;
  managementIp: string;
  status: 'healthy'|'warning'|'critical'|'offline';
  services: ServiceStatus[];
  lastHeartbeat: string;
  configVersion: string;
  certExpiresAt: string;
}

interface ChangeRequest {
  id: string;
  title: string;
  status: 'draft'|'pending'|'approved'|'rejected'|'scheduled'|'running'|'succeeded'|'failed'|'rolled_back';
  risk: 'low'|'medium'|'high'|'critical';
  requester: string;
  approver?: string;
  reason: string;
  ticketRef?: string;
  diff: DnsDiff[];
  createdAt: string;
  updatedAt: string;
}
```

## 9. Design QA prompt

Use after the UI is generated:

```text
Audit this HexDNS Airgap UI for product quality. Fix visual inconsistency, weak spacing, poor contrast, missing empty/loading/error states, dangerous actions without confirmations, DNS record readability, unrealistic mock data, and any screen that feels like a generic admin template. Preserve the premium minimal palette #111844 #4B5694 #7288AE #EAE0CF. Ensure all critical DNS operations show validation, diff, approval/audit link, and rollback context.
```



---


# 06 - Air-gapped Deployment Runbook and Production Checklists

## 1. Purpose

This runbook explains how to deploy HexDNS Airgap across an on-premises or air-gapped network using the recommended architecture:

```text
HexDNS Manager -> Node Agents -> PowerDNS Authoritative -> Unbound -> dnsdist/VIP -> Clients
```

The runbook is written for production planning and should be adapted into official install documentation after implementation.

## 2. Deployment assumptions

- Customer has Linux VMs or bare-metal servers.
- Customer can assign static IPs.
- Customer has internal time source/NTP.
- Customer has internal routing between DNS nodes.
- Customer can configure firewalls.
- Customer has internal CA or accepts product-generated local CA for management plane.
- Customer can distribute DNS resolver IPs through DHCP, static config, group policy, or endpoint management.
- Network is air-gapped or restricted; no public Internet access is assumed.

## 3. Recommended production topology

### 3.1 Minimum HA topology

```text
Node A - Manager + control DB + hidden primary authoritative
Node B - authoritative secondary + recursive resolver + dnsdist edge
Node C - authoritative secondary + recursive resolver + dnsdist edge
VIP    - site-local DNS service IP, e.g. 10.1.0.53
```

### 3.2 Preferred enterprise topology

```text
Node 1 - Manager UI/API
Node 2 - PostgreSQL primary
Node 3 - hidden primary authoritative
Node 4 - authoritative secondary + resolver
Node 5 - authoritative secondary + resolver
Node 6 - dnsdist edge/VIP member
Node 7 - dnsdist edge/VIP member
```

### 3.3 Multi-site topology

Each site should have:

- Local dnsdist/VIP.
- At least two recursive resolvers.
- At least one authoritative secondary.
- Local monitoring scrape/forwarding.

The primary site should have:

- Manager.
- Control DB.
- Hidden primary authoritative.

The DR site should have:

- Manager standby or restore target.
- Backup copies.
- Auth secondaries.

## 4. Ports and firewall requirements

| Source | Destination | Port | Protocol | Purpose |
|---|---|---:|---|---|
| Clients | dnsdist VIP | 53 | UDP/TCP | Classic DNS |
| Future clients | dnsdist VIP | 853 | TCP | DNS-over-TLS |
| Future clients | dnsdist VIP | 443 | TCP | DNS-over-HTTPS |
| Future clients | dnsdist VIP | 853 | UDP | DNS-over-QUIC |
| dnsdist | Unbound | 53 | UDP/TCP | Backend resolver queries |
| Unbound | Authoritative secondaries | 53 | UDP/TCP | Internal authoritative lookup |
| Auth primary | Auth secondaries | 53 | TCP | AXFR/IXFR zone transfer |
| Manager | Node agents or agents -> Manager | 443/8443 | TCP | mTLS control plane |
| Admin browsers | Manager UI/API | 443 | TCP | Admin console |
| Metrics scraper | Nodes | 9100/metrics ports | TCP | Metrics |
| Backup host | Manager/DB | Custom | TCP/SSH/S3-compatible internal | Backup storage |

Adapt ports to product implementation.

## 5. Air-gapped bundle intake process

### 5.1 Outside air gap

1. Download release bundle from vendor-controlled source.
2. Download signature and checksum file.
3. Download public signing key or verify pinned signing key.
4. Verify bundle signature.
5. Scan bundle according to organization policy.
6. Review SBOM and license notices.
7. Approve media transfer.

### 5.2 Inside air gap

1. Copy bundle to staging host.
2. Verify signature again.
3. Verify checksums.
4. Extract bundle.
5. Run preflight.
6. Archive bundle in internal release repository.

Example:

```bash
sha256sum -c checksums.txt
hexdns bundle verify hexdns-airgap-bundle-1.0.0.tar.gz --key vendor-public.pem
./preflight.sh --inventory inventory.yaml
```

## 6. Preflight checklist

### Infrastructure

- [ ] Hostnames assigned and resolvable or present in `/etc/hosts` during bootstrap.
- [ ] Static IPs assigned.
- [ ] Reverse DNS plan available.
- [ ] Internal NTP reachable.
- [ ] Firewalls opened.
- [ ] Disk capacity validated.
- [ ] Memory/CPU validated.
- [ ] OS version supported.
- [ ] SELinux/AppArmor mode understood.
- [ ] No conflicting DNS service on port 53 unless expected.

### Security

- [ ] Initial admin credentials handled securely.
- [ ] Customer CA available or local product CA approved.
- [ ] Node enrollment process approved.
- [ ] TSIG key storage location approved.
- [ ] Backup encryption policy approved.
- [ ] Audit retention requirements defined.

### DNS design

- [ ] Internal namespace chosen.
- [ ] `.internal` or owned subdomain chosen.
- [ ] `.local` avoided unless existing dependency requires migration plan.
- [ ] Zones identified.
- [ ] Reverse zones identified.
- [ ] DNS VIPs per site identified.
- [ ] Client CIDRs identified.
- [ ] External resolution policy decided: disabled/refused/forwarded to internal mirror resolver.

## 7. Example inventory

```yaml
product_domain: corp.internal
management_domain: infra.corp.internal
strict_airgap_mode: true
sites:
  - name: DC1
    code: dc1
    dns_vip: 10.1.0.53
    trusted_client_cidrs:
      - 10.1.0.0/16
      - 10.10.0.0/16
  - name: DC2
    code: dc2
    dns_vip: 10.2.0.53
    trusted_client_cidrs:
      - 10.2.0.0/16
nodes:
  - hostname: hexdns-manager-1.infra.corp.internal
    ip: 10.0.0.10
    site: DC1
    roles: [manager, database]
  - hostname: dns-auth-primary-1.infra.corp.internal
    ip: 10.0.0.11
    site: DC1
    roles: [auth-primary]
  - hostname: dns-auth-secondary-1.infra.corp.internal
    ip: 10.1.0.11
    site: DC1
    roles: [auth-secondary]
  - hostname: dns-rec-1.infra.corp.internal
    ip: 10.1.0.21
    site: DC1
    roles: [resolver]
  - hostname: dns-edge-1.infra.corp.internal
    ip: 10.1.0.31
    site: DC1
    roles: [edge]
```

## 8. Installation workflow

### 8.1 Install manager

```bash
./install.sh manager \
  --hostname hexdns-manager-1.infra.corp.internal \
  --listen-ip 10.0.0.10 \
  --product-domain corp.internal \
  --offline-bundle ./hexdns-airgap-bundle-1.0.0.tar.gz
```

Expected result:

- Manager service running.
- UI available over HTTPS.
- Control DB initialized.
- Local CA initialized or customer CA configured.
- Initial admin created.
- Audit log initialized.

### 8.2 Enroll hidden primary authoritative node

From Manager UI:

1. Go to Nodes -> Generate enrollment token.
2. Select role: `auth-primary`.
3. Select site.
4. Copy enrollment command.

On node:

```bash
./install.sh node \
  --manager https://hexdns-manager-1.infra.corp.internal \
  --token <one-time-token> \
  --roles auth-primary
```

Expected result:

- Node appears pending approval.
- Admin approves node.
- Agent receives certificate.
- PowerDNS Authoritative installed/configured.
- Health shows green.

### 8.3 Enroll authoritative secondaries

Repeat node enrollment with role `auth-secondary`.

Expected result:

- Secondary receives zone-transfer config.
- TSIG configured.
- Zone transfer from hidden primary works.
- Serial sync visible in UI.

### 8.4 Enroll recursive resolver nodes

Repeat with role `resolver`.

Expected result:

- Unbound installed.
- Strict air-gap mode configured if enabled.
- Internal zones configured as stub/forward to authoritative secondaries.
- ACLs restrict client networks.

### 8.5 Enroll dnsdist edge nodes

Repeat with role `edge`.

Expected result:

- dnsdist installed.
- DNS listeners configured.
- Backend resolver pool configured.
- ACL/rate rules applied.
- DNS VIP configured by keepalived/VRRP or external load balancer.

## 9. Initial DNS setup

### 9.1 Create zones

Recommended first zones:

```text
corp.internal.
infra.corp.internal.
prod.corp.internal.
dev.corp.internal.
0.10.in-addr.arpa.
1.10.in-addr.arpa.
```

### 9.2 Create core records

```text
dns.dc1.corp.internal.         A       10.1.0.53
dns.dc2.corp.internal.         A       10.2.0.53
repo.corp.internal.            A       10.0.20.10
registry.corp.internal.        A       10.0.20.11
git.corp.internal.             A       10.0.20.12
ntp.corp.internal.             A       10.0.30.10
ca.corp.internal.              A       10.0.30.11
ldap.corp.internal.            A       10.0.30.12
```

### 9.3 Validate queries

From a client or test host:

```bash
dig @10.1.0.53 repo.corp.internal A
dig @10.1.0.53 git.corp.internal A
dig @10.1.0.53 -x 10.0.20.10
dig @10.1.0.53 example.com A
```

Expected in strict air-gap mode:

- Internal names resolve.
- External names return REFUSED or configured policy response.

## 10. Client rollout

### 10.1 DHCP

Configure DHCP option 6:

```text
DC1 clients -> 10.1.0.53, fallback 10.2.0.53
DC2 clients -> 10.2.0.53, fallback 10.1.0.53
```

### 10.2 Static servers

Linux `/etc/resolv.conf` example:

```text
search corp.internal
nameserver 10.1.0.53
nameserver 10.2.0.53
options timeout:2 attempts:3
```

### 10.3 Kubernetes

Configure CoreDNS forward/stub domains to use HexDNS VIP for internal zones.

Example conceptual CoreDNS pattern:

```text
corp.internal:53 {
  forward . 10.1.0.53 10.2.0.53
}
```

Actual config depends on Kubernetes distribution.

### 10.4 Windows/AD environments

Options:

- Forward relevant zones from Microsoft DNS to HexDNS.
- Or integrate HexDNS as authoritative for non-AD zones.
- Avoid disrupting AD-integrated DNS zones unless migration is planned.

## 11. Security hardening

### 11.1 DNS hardening

- [ ] Recursion limited to trusted CIDRs.
- [ ] Authoritative servers not exposed as open resolvers.
- [ ] AXFR/IXFR allowed only between primary and approved secondaries.
- [ ] TSIG enabled for transfers.
- [ ] dnsdist ACLs configured.
- [ ] Rate limits configured where appropriate.
- [ ] TCP/53 allowed and tested.
- [ ] Logs do not expose secrets.

### 11.2 Management hardening

- [ ] HTTPS only.
- [ ] mTLS manager-agent.
- [ ] Default admin password changed.
- [ ] Local accounts locked down.
- [ ] RBAC least privilege.
- [ ] API tokens scoped and expiring.
- [ ] Audit log retention configured.
- [ ] Backups encrypted.
- [ ] Certificate expiry alerts enabled.

### 11.3 Host hardening

- [ ] Non-root service users.
- [ ] Minimal packages.
- [ ] Firewall default deny.
- [ ] SSH restricted.
- [ ] File permissions on keys.
- [ ] OS patches from approved internal repo.
- [ ] Time sync enforced.

## 12. Backup runbook

### 12.1 Manual backup

```bash
hexdns backup create --name pre-change-$(date +%Y%m%d-%H%M)
```

Backup should include:

- Manager DB.
- Zone exports.
- Config snapshots.
- Certificates metadata.
- TSIG keys.
- Product version manifest.

### 12.2 Scheduled backup

Recommended default:

```text
Full backup daily at 02:00 local time
Retention: 30 daily, 12 monthly
Encryption: enabled
Integrity verification: enabled
```

### 12.3 Restore test

At least quarterly:

1. Provision clean test VM.
2. Install same product version.
3. Restore latest backup.
4. Validate zones and records.
5. Query test records.
6. Document RTO/RPO.

## 13. Upgrade runbook

### 13.1 Pre-upgrade

- [ ] Read release notes.
- [ ] Verify bundle signature.
- [ ] Review SBOM changes.
- [ ] Run pre-upgrade compatibility check.
- [ ] Create backup.
- [ ] Confirm rollback plan.
- [ ] Notify stakeholders.

### 13.2 Upgrade

```bash
hexdns bundle import hexdns-airgap-bundle-1.1.0.tar.gz
hexdns upgrade plan
hexdns upgrade apply --rolling
```

### 13.3 Post-upgrade validation

- [ ] UI loads.
- [ ] API health ok.
- [ ] Agents connected.
- [ ] DNS query test ok.
- [ ] Zone serials synced.
- [ ] Metrics flowing.
- [ ] Backup job works.
- [ ] Audit event created.

### 13.4 Rollback

If manager upgrade fails:

- Restore pre-upgrade backup.
- Reinstall previous bundle.
- Verify data-plane nodes continue serving.

If node upgrade fails:

- Agent reverts service package/config where possible.
- Remove failed node from dnsdist backend pool.
- Keep healthy nodes serving.

## 14. Troubleshooting runbook

### 14.1 Internal name not resolving

Check:

```bash
dig @<dns-vip> name.corp.internal A +trace
dig @<resolver-ip> name.corp.internal A
dig @<auth-secondary-ip> name.corp.internal A +norecurse
```

UI checks:

- Record exists.
- Zone status active.
- Zone serial synced.
- Resolver has stub/forward for zone.
- dnsdist backend healthy.

### 14.2 SERVFAIL spike

Check:

- Authoritative servers reachable.
- Resolver config recently changed.
- DNSSEC validation state if enabled.
- Time sync.
- Zone syntax.
- Backend pool health.

### 14.3 NXDOMAIN spike

Check:

- Application typo or deployment issue.
- Missing zone delegation.
- Recent deleted records.
- Search suffix behavior.
- Client points to correct DNS VIP.

### 14.4 Zone serial mismatch

Check:

- Hidden primary reachable from secondary over TCP/53.
- TSIG key matches.
- Zone transfer ACL.
- SOA serial incremented.
- Secondary service logs.

### 14.5 Client cannot query DNS

Check:

- Client CIDR allowed in dnsdist/Unbound ACL.
- Firewall allows UDP/TCP 53.
- Client has correct DNS server IP.
- dnsdist listener active.
- VIP ownership active.

## 15. Support bundle

Support bundle should include:

- Product version.
- Component versions.
- Node inventory.
- Sanitized configs.
- Recent logs.
- Recent audit metadata, not sensitive content unless allowed.
- Metrics snapshot.
- Zone health summary.
- Bundle verification status.
- OS information.

Command:

```bash
hexdns support-bundle create --since 24h --sanitize
```

## 16. DR plan

### 16.1 Manager loss

DNS data plane should continue serving. Restore manager from backup.

Steps:

1. Provision new manager host.
2. Install same product version.
3. Restore latest backup.
4. Reconnect agents or rotate manager endpoint.
5. Verify node inventory.
6. Validate DNS changes can be applied.

### 16.2 Hidden primary loss

Existing secondaries serve current zones. DNS changes should be paused.

Steps:

1. Promote/rebuild hidden primary from backup or secondary data.
2. Re-establish TSIG transfers.
3. Verify serials.
4. Resume changes.

### 16.3 Site loss

Other sites serve using local resolvers and local authoritative secondaries if reachable/available.

Steps:

1. Confirm client failover DNS settings.
2. Confirm WAN routing.
3. Restore lost site nodes when possible.
4. Resync zones.

## 17. Production acceptance checklist

Before go-live:

- [ ] Internal zones created.
- [ ] Reverse zones created.
- [ ] DNS VIP tested from all major subnets.
- [ ] Client DHCP/static config plan complete.
- [ ] HA failover tested.
- [ ] Backup/restore tested.
- [ ] Upgrade dry-run tested.
- [ ] Security hardening complete.
- [ ] Monitoring alerts integrated.
- [ ] Support bundle generated successfully.
- [ ] Runbooks reviewed by ops/security.
- [ ] Admin training complete.
- [ ] Rollback plan approved.



---


# 07 - Product Backlog, User Stories, and Acceptance Criteria

## 1. Backlog structure

Backlog levels:

```text
Initiative -> Epic -> Feature -> User Story -> Task/Test
```

MVP initiatives:

1. DNS core management.
2. Control plane foundation.
3. Node agent and deployment.
4. Air-gap installer and release bundle.
5. Security, RBAC, audit.
6. Observability, backup, operations.
7. UI/UX and workflows.
8. Testing and production readiness.

## 2. Initiative 1 - DNS core management

### Epic 1.1 - Zone lifecycle

#### Story: Create internal zone

As a DNS Admin, I want to create an internal authoritative zone so that applications can resolve private service names.

Acceptance criteria:

- User can create zone with name, kind, default TTL, SOA fields, owner.
- Zone name must be valid FQDN and end with dot internally.
- Product warns for `.local`, `.lan`, unknown unregistered TLDs.
- Product allows `.internal` and owned-subdomain style names.
- Audit event is created.
- Zone appears in zone list.
- Zone can be served by authoritative engine after apply.

#### Story: Import zone file

As a DNS Admin, I want to import a BIND-style zone file so that I can migrate existing DNS data.

Acceptance criteria:

- User can upload zone file.
- Parser detects record types and TTLs.
- Parser reports invalid records with line numbers.
- User sees diff before applying.
- User can cancel safely.
- Successful import creates audit event.
- Import supports A, AAAA, CNAME, TXT, MX, NS, SOA, SRV, PTR, CAA.

#### Story: Export zone

As a DNS Admin, I want to export a zone so that I can back it up or inspect it offline.

Acceptance criteria:

- User can export selected zone as zone file.
- Export contains SOA and NS.
- Exported file can be parsed by standard tools.
- Export action is audited.

### Epic 1.2 - Record lifecycle

#### Story: Add A record

As a DNS Admin, I want to add an A record so that a hostname maps to an IPv4 address.

Acceptance criteria:

- User selects zone.
- User enters relative or absolute name.
- User enters IPv4 address.
- TTL defaults to zone default.
- Validation rejects invalid IP.
- Validation warns if name has CNAME conflict.
- Preview shows final FQDN.
- Change applies directly or through approval based on policy.
- Record resolves through DNS VIP after apply.

#### Story: Add CNAME record

Acceptance criteria:

- CNAME target validates as hostname.
- CNAME cannot coexist with other record types at same owner name.
- UI explains CNAME exclusivity.
- Record resolves as expected.

#### Story: Bulk delete records

Acceptance criteria:

- User can select multiple records.
- Product shows destructive warning.
- High-risk approval required above configured threshold.
- Diff shows all deleted records.
- Rollback point created.
- Audit captures record IDs and values.

### Epic 1.3 - Reverse DNS

#### Story: Create PTR by IP address

As a DNS Admin, I want to create PTR records using normal IP addresses so that reverse DNS is not error-prone.

Acceptance criteria:

- User enters IP and hostname.
- Product finds matching reverse zone.
- Product calculates PTR label.
- Product validates hostname.
- Product warns if forward record does not match.
- Record resolves with `dig -x`.

## 3. Initiative 2 - Control plane foundation

### Epic 2.1 - Authentication

#### Story: Local admin login

Acceptance criteria:

- Initial admin can log in.
- Password policy enforced.
- Failed login audit event created.
- Successful login audit event created.
- Session cookie secure and HTTP-only.
- User can logout.

### Epic 2.2 - RBAC

#### Story: Role permission enforcement

Acceptance criteria:

- Roles have permission set.
- API enforces permissions.
- UI hides unauthorized actions.
- Unauthorized API mutation returns 403.
- Test matrix covers all default roles.

### Epic 2.3 - Audit

#### Story: Audit all mutations

Acceptance criteria:

- Every create/update/delete emits audit event.
- Event includes actor, source IP, object type, before/after, result, timestamp.
- Audit explorer can filter by actor/action/object/date.
- Audit export available as JSON/CSV in MVP or v1.1.

## 4. Initiative 3 - Change workflow

### Epic 3.1 - Diff and risk

#### Story: Show DNS diff before apply

Acceptance criteria:

- Add/change/delete are visually distinct.
- Record values shown in monospace.
- SOA/NS changes highlighted as high risk.
- Bulk changes summarized.
- Diff is stored with change request.

#### Story: Risk scoring

Acceptance criteria:

- Low/medium/high/critical risk assigned by policy.
- Risk is visible in UI and API.
- Critical changes require approval.
- Policy can be configured by admin later.

### Epic 3.2 - Approval

#### Story: Approve high-risk change

Acceptance criteria:

- Requester submits high-risk change.
- Approver sees request in pending queue.
- Approver can approve/reject with comment.
- Requester cannot approve own request if policy forbids.
- Approval is audited.
- Approved request can execute.

### Epic 3.3 - Rollback

#### Story: Roll back record change

Acceptance criteria:

- User can select previous successful change.
- Product shows rollback diff.
- Rollback follows same approval policy.
- After rollback, DNS answers previous value.
- Audit links original and rollback changes.

## 5. Initiative 4 - Node agent and DNS engine integration

### Epic 4.1 - Node enrollment

#### Story: Generate enrollment token

Acceptance criteria:

- Admin generates one-time token.
- Token has expiry.
- Token is scoped to role/site.
- Use of token is audited.
- Expired token rejected.

#### Story: Agent enrolls with mTLS

Acceptance criteria:

- Agent connects to manager.
- Agent submits CSR or cert request.
- Manager approves/enrolls node.
- Node receives certificate.
- Heartbeat appears in UI.
- Invalid cert rejected.

### Epic 4.2 - Config apply

#### Story: Apply Unbound config

Acceptance criteria:

- Manager renders desired resolver config.
- Agent validates config before apply.
- Agent stages config.
- Agent reloads Unbound.
- Health query succeeds.
- Agent promotes config to current.
- On failure, previous config remains active.

#### Story: Apply dnsdist config

Acceptance criteria:

- Agent renders dnsdist listener/backend config.
- ACLs configured from trusted client CIDRs.
- Backend health checks active.
- Metrics endpoint configured.
- Rollback works after bad backend config.

#### Story: Apply PowerDNS authoritative config

Acceptance criteria:

- PowerDNS service configured.
- PostgreSQL backend configured.
- Zone serving validated.
- Transfer ACL and TSIG configured.
- Service reports healthy.

## 6. Initiative 5 - Air-gap installer

### Epic 5.1 - Offline bundle

#### Story: Build signed offline bundle

Acceptance criteria:

- Bundle includes all dependencies.
- Bundle includes SBOM.
- Bundle includes license notices.
- Bundle includes checksums and signature.
- Bundle verification fails if modified.
- Bundle works without Internet.

### Epic 5.2 - Preflight

#### Story: Run preflight checks

Acceptance criteria:

- Checks OS, CPU, memory, disk, ports, time sync, firewall, existing DNS services.
- Reports pass/warn/fail.
- Provides remediation guidance.
- Install blocks on critical failures unless force flag used by authorized admin.

### Epic 5.3 - HA install

#### Story: Install three-node HA deployment

Acceptance criteria:

- Inventory file accepted.
- Manager installed.
- Nodes enrolled.
- DNS VIP configured.
- Internal test zone resolves.
- Node failure test passes.

## 7. Initiative 6 - Observability and operations

### Epic 6.1 - Metrics

#### Story: Show DNS health dashboard

Acceptance criteria:

- Dashboard shows query count, latency, response codes, node health, zone count, record count.
- Metrics refresh automatically.
- Empty state appears before metrics available.
- Alert states are visible.

### Epic 6.2 - Backups

#### Story: Create backup

Acceptance criteria:

- Admin can trigger backup.
- Backup includes DB, zone export, config, key metadata.
- Backup manifest generated.
- Checksum generated.
- Success/failure visible.
- Audit event created.

#### Story: Restore backup

Acceptance criteria:

- Restore wizard/CLI validates backup.
- Restore can run in clean environment.
- Zones and records restored.
- Product version compatibility checked.
- Restore action audited.

### Epic 6.3 - Support bundle

#### Story: Generate support bundle

Acceptance criteria:

- Bundle includes sanitized logs/config/version info.
- Secrets redacted.
- User chooses time range.
- Support bundle created offline.
- Audit event created.

## 8. Initiative 7 - Security

### Epic 7.1 - DNS security baseline

#### Story: Prevent open resolver configuration

Acceptance criteria:

- Default resolver ACL allows only configured private CIDRs.
- UI warns if `0.0.0.0/0` is entered.
- Security policy can block broad CIDRs.
- Test confirms external/untrusted clients refused.

#### Story: Block unauthorized zone transfers

Acceptance criteria:

- AXFR from unauthorized source fails.
- AXFR from authorized secondary with TSIG succeeds.
- TSIG mismatch logged and alerted.

### Epic 7.2 - Management security

#### Story: Rotate node certificate

Acceptance criteria:

- Admin can trigger rotation.
- Agent obtains new cert.
- Old cert retired.
- Connection remains healthy.
- Certificate expiry updated.
- Audit event created.

### Epic 7.3 - OSS notices

#### Story: View open-source notices

Acceptance criteria:

- UI lists component name/version/license.
- SBOM downloadable.
- Source-offer instructions available when required.
- Page works offline.

## 9. Initiative 8 - UI/UX

### Epic 8.1 - Design system

#### Story: Implement app shell and theme

Acceptance criteria:

- Sidebar/topbar layout.
- Palette applied consistently.
- Responsive layout.
- Accessible focus states.
- Reusable components.

### Epic 8.2 - DNS admin screens

#### Story: Zone detail screen

Acceptance criteria:

- Header shows zone status, serial, record count, replication.
- Tabs available.
- Record table searchable.
- Add/edit/delete record flows accessible.
- Loading/error/empty states exist.

### Epic 8.3 - Requests and audit

#### Story: Change request detail

Acceptance criteria:

- Shows request metadata.
- Shows diff.
- Shows approval timeline.
- Shows execution logs.
- Shows rollback action if allowed.

## 10. Non-functional acceptance criteria

### Reliability

- DNS continues to answer existing records if Manager is down.
- Single resolver failure does not interrupt DNS service in HA mode.
- Bad config apply rolls back automatically.

### Security

- No default open recursion.
- No unauthenticated zone transfers.
- Manager-agent uses mTLS.
- API enforces RBAC.
- Secrets are redacted from logs/support bundles.

### Performance

- Zone list loads under 1 second for 1,000 zones in lab.
- Record search returns under 2 seconds for 250,000 records in lab.
- Small DNS change applies under 30 seconds in HA lab.
- Cached DNS response p95 target under 20 ms in LAN lab.

### Air-gap

- Install works without Internet.
- UI loads without external CDNs/fonts.
- Bundle verification works offline.
- Docs available offline.

### Operability

- Backup and restore tested.
- Support bundle generated.
- Alerts available for critical failures.
- Upgrade and rollback runbook tested.

## 11. Test matrix

| Test area | Tests |
|---|---|
| DNS records | A, AAAA, CNAME, TXT, MX, SRV, PTR, CAA, NS, SOA |
| DNS protocol | UDP/53, TCP/53, large answer, NXDOMAIN, NODATA, TTL |
| Resolver ACL | trusted client, untrusted client, broad CIDR warning |
| Zone transfer | authorized TSIG, unauthorized no TSIG, bad TSIG |
| HA | resolver down, edge down, auth secondary down, manager down |
| Workflow | low-risk direct, high-risk approval, rejection, rollback |
| Audit | create/update/delete/login/backup/restore/node enroll |
| Installer | clean VM, missing port, no NTP, tampered bundle, unsupported OS |
| Security | XSS, CSRF, auth bypass, RBAC, cert expiry, secret redaction |
| Performance | QPS, zone import, record search, config apply, dashboard load |

## 12. Backlog priority for MVP

### P0 - Cannot ship without

- Offline installer.
- Zone/record CRUD.
- DNS engine integration.
- Resolver ACLs.
- HA topology.
- RBAC.
- Audit.
- Backup/restore.
- Node health.
- Open-source notices/SBOM.

### P1 - Strongly needed for v1.0

- Approval workflow.
- Diff viewer.
- Reverse DNS wizard.
- Support bundle.
- Upgrade/rollback.
- Metrics dashboard.
- Import/export.

### P2 - Can move to v1.1

- DoT/DoH.
- Advanced DNSSEC.
- Self-service portal.
- External identity advanced integration.
- Policy DNS/RPZ.
- Kubernetes integration templates.

### P3 - Future

- DoQ.
- DDI suite.
- DNS tunneling detection.
- Multi-tenant MSP mode.
- Anycast/BGP automation.



---


# 08 - Open-source Evaluation and Licensing Notes

## 1. Purpose

This document evaluates open-source DNS components that can be used to build a branded on-premises/air-gapped DNS product. It also explains productization and licensing concerns.

This is not legal advice. Have counsel review all redistribution, modification, attribution, source-offer, and branding requirements before shipping commercially.

## 2. Recommended productization approach

Do not simply rename open-source DNS software and ship it as if it is original proprietary software. Instead:

```text
HexDNS Airgap = your proprietary/branded management platform
PowerDNS/Unbound/dnsdist/etc. = bundled open-source DNS engines
```

Your differentiated product layer:

- Branded UI.
- API and CLI.
- RBAC.
- Audit.
- Approval workflow.
- DNS validation.
- Offline installer.
- HA automation.
- Backup/restore.
- Node agent.
- Monitoring dashboards.
- Support bundle.
- Air-gap upgrade process.
- Commercial support.

Open-source engine notices must remain clear and compliant.

## 3. Component evaluation matrix

| Component | Role | Strengths | Weaknesses / watchouts | Recommendation |
|---|---|---|---|---|
| PowerDNS Authoritative | Authoritative DNS | API-friendly, DB backends, productizable, PostgreSQL support | GPL obligations; operational expertise required | Best MVP authoritative engine if license strategy is accepted |
| Unbound | Recursive/caching resolver | Mature, validating, caching, BSD license, DoT/DoH support | Not authoritative-focused | Best MVP resolver |
| dnsdist | DNS edge/load balancer | DNS-aware LB, metrics, ACLs, DoT/DoH/DoQ support | GPL obligations; Lua config complexity | Best edge layer |
| BIND 9 | Authoritative/recursive | Mature, widely known, MPL 2.0, very feature-rich | Less API/product-friendly if using zone files; should separate roles | Strong fallback/enterprise option |
| NSD | Authoritative | Fast, authoritative-only, simple | Less dynamic product backend | Consider for high-performance auth-only mode |
| Knot DNS | Authoritative | High performance, modern | More specialized; team familiarity may vary | Consider as future alternative engine |
| CoreDNS | Plugin-based DNS | Great for Kubernetes/custom plugins, Apache 2.0 | Not ideal as full enterprise DNS/IPAM product by itself | Use for Kubernetes integration or custom plugin scenarios |
| Technitium DNS | All-in-one DNS product | Fast demo, UI exists, open-source | More like a complete DNS product; rebranding/modification/legal complexity | Good lab demo, not primary white-label foundation |

## 4. Recommended stack

### Preferred MVP stack

```text
PowerDNS Authoritative + PostgreSQL
Unbound
PowerDNS dnsdist
HexDNS Manager + Agent
PostgreSQL control plane
```

This is the most product-friendly stack because PowerDNS Authoritative has database backends and HTTP API support, while Unbound and dnsdist handle recursive DNS and DNS edge roles cleanly.

### License-sensitive fallback stack

```text
BIND 9
Unbound
dnsdist or CoreDNS edge/custom layer
HexDNS Manager + Agent
```

BIND's MPL 2.0 license may be simpler for some proprietary product strategies than GPL components, but the product must build more custom management around zone files or BIND automation.

## 5. Component notes

### 5.1 PowerDNS Authoritative

Best fit:

- Product UI-driven authoritative DNS.
- PostgreSQL-backed zones.
- API-based management.
- DNSSEC future.

Key official capabilities:

- PowerDNS Authoritative supports backends, including dynamic/database backends.
- Its built-in webserver exposes a JSON/REST API for functions including statistics, zone content, metadata, and DNSSEC key material.
- The Generic PostgreSQL backend has a documented schema and supports primary/secondary operations.

Product usage pattern:

```text
HexDNS Manager -> desired state -> PowerDNS API/DB adapter -> PowerDNS Authoritative -> zone transfer to secondaries
```

Watchouts:

- GPL obligations for redistribution/modification.
- Be careful with direct DB writes vs API calls; define one consistent adapter strategy.
- Need backup strategy for both control-plane DB and PowerDNS backend DB if separate.

### 5.2 Unbound

Best fit:

- Recursive/caching resolver.
- DNSSEC validation.
- Private-zone resolution.
- Strict air-gap resolver mode.
- Future DoT/DoH/DoQ support where compiled/supported.

Product usage pattern:

```text
Client -> dnsdist -> Unbound -> internal authoritative zones
```

Strict air-gap pattern:

```text
corp.internal.       -> internal auth servers
10.in-addr.arpa.     -> internal auth servers
unknown public names -> REFUSED or policy response
```

Watchouts:

- Avoid unexpected public recursion in air-gapped environments.
- Tune cache and thread settings after load testing.
- DoQ support may depend on build options/libraries.

### 5.3 dnsdist

Best fit:

- DNS edge/VIP layer.
- Load balancing resolver backends.
- ACL and rate limiting.
- Metrics.
- Future DoT/DoH/DoQ termination.

Product usage pattern:

```text
Clients -> dnsdist site VIP -> resolver backend pool
```

Watchouts:

- Config is powerful but Lua/YAML may need careful templating.
- Secure DNS listeners require certificate lifecycle management.
- Keep DNS edge config simple in MVP.

### 5.4 BIND 9

Best fit:

- Customers who already standardize on BIND.
- Environments requiring a very familiar DNS server.
- License-sensitive alternatives.

Watchouts:

- If used as backend, decide whether the product generates zone files, uses dynamic update, or integrates through management channels.
- Keep authoritative and recursive roles separated in production.

### 5.5 CoreDNS

Best fit:

- Kubernetes integration.
- Custom DNS plugins.
- Service discovery use cases.
- Lightweight forwarding/proxying.

Watchouts:

- Do not assume CoreDNS alone replaces an enterprise DNS management plane.
- Great adjunct; not necessarily the main authoritative DNS product backend.

## 6. Licensing strategy

### 6.1 General rules

- Keep a component inventory.
- Track exact version and license.
- Include license texts.
- Include copyright notices.
- Include source links or source-offer instructions where required.
- Avoid modifying GPL components unless prepared to satisfy source disclosure obligations for those modifications.
- Separate your proprietary management code from GPL engine code via process boundaries and standard APIs where possible.
- Do legal review before commercial distribution.

### 6.2 Product boundary recommendation

Use process boundaries:

```text
HexDNS Manager proprietary service
  communicates with
PowerDNS/Unbound/dnsdist processes via documented APIs/config/files
```

Avoid statically linking GPL libraries into proprietary code unless legally reviewed.

### 6.3 Open-source notices page

UI should include:

```text
Settings -> About -> Open Source Notices
```

Fields:

- Component.
- Version.
- License.
- Copyright.
- Source URL or source-offer path.
- Build hash.
- SBOM link.

### 6.4 Bundle contents

Every offline bundle should include:

```text
licenses/
sbom.spdx.json
component-manifest.yaml
source-offer.txt
checksums.txt
signature.sig
```

## 7. Rebranding and naming constraints

You can brand your platform, installer, UI, docs, and management services. Be careful about:

- Removing open-source copyright notices.
- Misrepresenting open-source components as proprietary original work.
- Using upstream trademarks/logos in a way that implies endorsement.
- Modifying upstream software and hiding the modification.
- Failing to provide source where required.

Recommended naming pattern:

```text
Product: HexDNS Airgap
Bundled components: PowerDNS Authoritative, Unbound, dnsdist, PostgreSQL, etc.
```

## 8. SBOM and vulnerability management

### 8.1 Build-time requirements

- Generate SBOM for every release.
- Scan OS packages and container images.
- Scan Go/Node dependencies.
- Track DNS engine versions.
- Record source commit/build hash.

### 8.2 Release-time requirements

- Include SBOM in bundle.
- Include human-readable component list.
- Include vulnerability triage notes for accepted risks.
- Sign bundle.
- Sign checksums.

### 8.3 Post-release requirements

- Monitor upstream security advisories.
- Maintain offline advisory process.
- Provide patched bundles.
- Provide upgrade notes.
- Provide emergency hotfix path.

## 9. Component source references

### PowerDNS

- PowerDNS Authoritative documentation: https://doc.powerdns.com/authoritative
- PowerDNS Authoritative HTTP API: https://doc.powerdns.com/authoritative/http-api
- PowerDNS zones API: https://doc.powerdns.com/authoritative/http-api/zone.html
- PowerDNS PostgreSQL backend: https://doc.powerdns.com/authoritative/backends/generic-postgresql.html
- PowerDNS/dnsdist license page: https://www.dnsdist.org/common/license.html

### Unbound

- Unbound about: https://www.nlnetlabs.nl/projects/unbound/about/
- Unbound DoH docs: https://unbound.docs.nlnetlabs.nl/en/latest/topics/privacy/dns-over-https.html
- Unbound DoQ docs: https://unbound.docs.nlnetlabs.nl/en/latest/topics/privacy/dns-over-quic.html
- Unbound config docs: https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html

### dnsdist

- dnsdist overview: https://www.dnsdist.org/
- dnsdist DoH docs: https://www.dnsdist.org/guides/dns-over-https.html
- dnsdist DoQ docs: https://www.dnsdist.org/guides/dns-over-quic.html
- dnsdist TLS certificate management: https://www.dnsdist.org/advanced/tls-certificates-management.html

### BIND

- ISC BIND page: https://www.isc.org/bind/
- BIND 9 docs: https://bind9.readthedocs.io/
- BIND license info: https://bind9.net/

### Standards

- RFC 7858 DNS-over-TLS: https://datatracker.ietf.org/doc/html/rfc7858
- RFC 8484 DNS-over-HTTPS: https://datatracker.ietf.org/doc/html/rfc8484
- RFC 9250 DNS-over-QUIC: https://datatracker.ietf.org/doc/html/rfc9250
- RFC 2845 TSIG: https://datatracker.ietf.org/doc/html/rfc2845
- RFC 4033 DNSSEC intro: https://datatracker.ietf.org/doc/html/rfc4033
- IANA special-use domain names: https://www.iana.org/assignments/special-use-domain-names
- ICANN `.internal` private-use proceeding: https://www.icann.org/en/public-comment/proceeding/proposed-top-level-domain-string-for-private-use-24-01-2024

## 10. Recommended legal/compliance checklist

Before shipping:

- [ ] Legal confirms redistribution obligations for every component.
- [ ] GPL/MPL/BSD/Apache obligations mapped.
- [ ] Upstream trademarks reviewed.
- [ ] Open-source notices page complete.
- [ ] SBOM complete.
- [ ] Source-offer process complete where needed.
- [ ] Modified upstream source, if any, archived and releasable.
- [ ] Customer EULA does not conflict with OSS licenses.
- [ ] Commercial support terms distinguish your product support from upstream warranties.
- [ ] Vulnerability response process documented.

## 11. Final recommendation

For fastest product launch:

```text
Ship HexDNS Airgap v1.0 with:
  PowerDNS Authoritative + PostgreSQL
  Unbound
  dnsdist
  HexDNS Manager UI/API
  HexDNS Node Agent
  Offline signed bundle
  SBOM + OSS notices
```

Keep BIND as a supported alternative or future backend adapter for customers who require it.
