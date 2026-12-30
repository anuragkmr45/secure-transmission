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
