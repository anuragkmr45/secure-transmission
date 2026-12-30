# 02 - TRD: Technical Requirements and Architecture

> **Superseded for normative requirements.** Preserve this historical baseline, but use `docs/technical/TRD_HexDNS_Airgap.md` and accepted ADRs for the current HexDNS V1 technical baseline. See `docs/architecture/DOCUMENT_SUPERSESSION_MAP.md`.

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
