# 01 - PRD/BRD: HexDNS Airgap

> **Superseded for normative requirements.** Preserve this historical combined document, but use `docs/product/BRD_HexDNS_Airgap.md` and `docs/product/PRD_HexDNS_Airgap.md` for the current HexDNS V1 requirements baseline. See `docs/architecture/DOCUMENT_SUPERSESSION_MAP.md`.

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
