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
- [ ] Agent node bearer credentials expiring via `HEXDNS_NODE_CREDENTIAL_TTL_HOURS` and rotating with bounded `HEXDNS_NODE_CREDENTIAL_ROTATION_OVERLAP_MINUTES`; if file custody is used, `HEXDNS_AGENT_NODE_CREDENTIAL_FILE` points to a regular owner-only mode-0600 file and no literal `HEXDNS_AGENT_NODE_CREDENTIAL` is configured.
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

## 18. Slice 11 offline bundle foundation

Slice 11 adds a production-style offline bundle foundation. It is not the final HA installer.

Operator rehearsal flow:

```bash
make offline-bundle
make verify-offline-bundle
make installer-preflight-smoke
make installer-dry-run-smoke
make lab-dr-drill
```

Bundle behavior:

- Generated bundles are written under `.hexdns-airgap-bundles/` and must not be committed.
- `manifest.json`, `manifest.sha256`, and `checksums.sha256` are required.
- Verification fails if files are changed after manifest generation.
- Signing is disabled by default; explicit dev Ed25519 signing is available for rehearsals.
- Signing private keys, private cert keys, tokens, and DB passwords must never be placed in bundles.
- Lab deploy files included in bundles are sanitized and use environment placeholders.

Installer behavior:

- `preflight.sh`, `install.sh`, `upgrade.sh`, `rollback.sh`, `uninstall.sh`, and `verify-install.sh` are included.
- Install and upgrade are dry-run by default.
- Mutating install/upgrade actions require `--yes`.
- Uninstall is intentionally non-destructive in this slice.
- Supported modes are `compose-lab` and `single-node-dev`.
- Production HA install remains deferred.

DR drill behavior:

- `make lab-dr-drill` creates and verifies a backup, generates a restore plan, and confirms restore execution remains disabled by default. `make restore-plan-smoke` additionally proves the explicit non-destructive archive/artifact rehearsal path.
- The drill does not destructively restore over the active lab.

## 19. Slice 12 observability and acceptance foundation

Slice 12 adds local, air-gap-safe observability assets. It does not add public telemetry, SaaS dependencies, or a production monitoring appliance.

Operator rehearsal flow:

```bash
make metrics-smoke
make observability-smoke
make acceptance-smoke
make installer-acceptance-smoke
make log-redaction-smoke
```

Runtime surfaces:

- Manager `/metrics` emits Prometheus-compatible text metrics and is public by default unless `HEXDNS_METRICS_REQUIRE_AUTH=true`.
- Protected ops APIs expose status, diagnostics, metrics summary, active alerts, and acceptance runs.
- Agent `metrics`, `diagnostics`, and `config-dump --redacted` commands provide local node visibility.
- Support bundles include sanitized metrics, ops status, diagnostics, active alerts, acceptance summaries, and a redaction report.
- Slice 13 agents report config validation, service reload/status, DNS probes, health-gate, and rollback details through node health and config-apply APIs.

Deployment assets:

- `deploy/observability/prometheus/prometheus.yml`
- `deploy/observability/prometheus/alerts.yml`
- `deploy/observability/alertmanager/alertmanager.yml`
- `deploy/observability/alertmanager/README.md`
- `deploy/observability/grafana/dashboards/*.json`
- `docs/operations/OBSERVABILITY.md`
- `docs/operations/ALERTS.md`
- `docs/operations/DIAGNOSTICS.md`
- `docs/operations/ACCEPTANCE_CHECKS.md`

Limitations:

- Metrics are process-local and reset on restart unless scraped by customer-provided Prometheus or equivalent.
- Alert rules are local and are also wired to an optional Alertmanager with severity-based routing to local receivers.
- External policy-driven notification channels and ticketing integrations remain outside this local configuration.
- Dashboard JSON files are importable assets and do not require Grafana to run in the lab.
- Acceptance checks are install-time and support diagnostics, not a replacement for production HA monitoring.

## 20. Slice 13 service reload and live health validation

Slice 13 adds production-style single-node service validation foundations. Real reload remains disabled by default.

## 21. Slice 14 HA and multi-site topology foundation

Slice 14 adds a topology model and lab profile for hidden primary authoritative DNS, authoritative secondaries, site-local Unbound resolver pools, site-local dnsdist edge pools, zone replication policy/status, redacted TSIG key metadata, failover planning/simulation/event recording, topology validation, and desired-state planning.

Production safety defaults remain unchanged:

- `HEXDNS_ENABLE_TOPOLOGY_APPLY=false`
- direct DNS apply disabled by default
- workflow execution/rollback disabled by default
- service reload disabled by default
- restore execution disabled by default

Lab validation:

```bash
make lab-ha-smoke
make lab-zone-replication-smoke
make lab-tsig-transfer-smoke
make lab-failover-smoke
```

The HA lab uses high loopback ports and does not require host port 53 or host systemd. Slice 15 updates the lab to prove PowerDNS AXFR from an isolated hidden primary database to an isolated secondary database using runtime TSIG metadata. Slice 16 adds TSIG encryption-at-rest foundations, replication SLO/history APIs, an IXFR honesty smoke, and dry-run HA install/upgrade/rollback planners. Anycast/BGP, VRRP/keepalived, multi-Manager HA, and automated production upgrade execution remain open production tasks.

HA hardening rehearsal:

```bash
make lab-ixfr-smoke
make installer-ha-plan-smoke
make installer-ha-upgrade-plan-smoke
make installer-ha-rollback-plan-smoke
```

Agent defaults:

```bash
HEXDNS_AGENT_SERVICE_CONTROLLER=noop
HEXDNS_AGENT_ALLOW_SERVICE_RELOAD=false
HEXDNS_AGENT_ALLOW_SERVICE_RESTART=false
HEXDNS_AGENT_ENABLE_CONFIG_VALIDATION=true
HEXDNS_AGENT_ENABLE_DNS_PROBES=true
HEXDNS_AGENT_REQUIRE_DNS_PROBE_SUCCESS=true
HEXDNS_AGENT_AUTO_ROLLBACK_ON_HEALTH_FAILURE=false
```

Operator rehearsal flow:

```bash
make lab-service-health-smoke
```

Service-control behavior:

- `noop` never mutates services and reports reload skipped.
- `command` runs only explicitly configured commands without shell interpolation.
- `systemd` and `container` are foundations and require explicit configuration.
- Staged config validation blocks promotion/reload on manifest, checksum, empty-file, or role-file failures.
- With real apply enabled, required DNS observation requires an enabled health gate and DNS probes. For polled apply, each Manager desired-state request must contain at least one valid required `activationProbes` entry; the Manager persists and signs the list, and the Agent validates it before promotion. All required probes must pass afterward before terminal success or last-known-good marking; restart recovery and active-version no-op acknowledgement repeat the signed expectations. The local probe file is reserved for manual/periodic diagnostics.
- Safe dry-run does not require probe configuration and reports probing as skipped. `HEXDNS_AGENT_REQUIRE_DNS_PROBE_SUCCESS=false` is an explicit opt-out for bounded non-serving transport/render laboratories, not a production recommendation or activation proof.
- DNS probes can validate configured internal answers and strict air-gap refusal behavior, but API-supplied signed expectations are not desired-content-derived independent read-back or secondary/resolver convergence evidence; additional unconfigured answers do not fail the current subset match.
- Last-known-good is updated only after the health gate passes.
- Automatic rollback after health failure requires explicit enablement and remains a production policy decision. When it is disabled or fails, a post-promotion probe failure is reported failed/uncertain but may leave promoted local files.

## Production HA Deployment Validation

Slice 17 adds dry-run production HA deployment validation before any topology promotion:

```bash
scripts/airgap/installer/validate-ha-inventory.sh --inventory examples/topology/production-two-site-ha.yaml
make lab-production-ha-validation-smoke
make lab-deployment-plan-smoke
make lab-ha-runbook-smoke
make installer-ha-acceptance-smoke
```

Production topology apply remains disabled by default and, when explicitly enabled, requires a validated and accepted deployment plan. The plan writes node desired state only; it does not perform remote orchestration or service reload.

## Slice 19 Enterprise Security Rehearsal

Slice 19 adds disabled-by-default enterprise identity foundations, MFA-ready policy reporting, local audit export anchoring, and executable backup archive encryption.

Operator rehearsal flow:

```bash
make identity-smoke
make audit-anchor-smoke
make encrypted-backup-smoke
make compliance-smoke
```

Production defaults:

```bash
HEXDNS_IDENTITY_PROVIDER=local
HEXDNS_LDAP_ENABLED=false
HEXDNS_OIDC_ENABLED=false
HEXDNS_MFA_ENABLED=false
HEXDNS_BACKUP_ENCRYPTION_MODE=disabled
HEXDNS_AUDIT_ANCHOR_DIR=./.hexdns-audit-anchors
```

Security notes:

- Local auth remains available as the fallback identity provider.
- LDAP/OIDC provider configuration is modeled and validated, but runtime enterprise login remains future work.
- MFA is a policy placeholder until TOTP/WebAuthn enrollment and recovery are implemented.
- Audit anchors are local files containing export hashes, not WORM storage.
- Backup encryption keys are never included in backup archives, support bundles, diagnostics, logs, or metrics.

## Slice 20 DNSSEC Rehearsal

Slice 20 adds disabled-by-default DNSSEC planning, provider capability checks, public trust-anchor export, and Unbound trust-anchor rendering for internal zones.

Operator rehearsal flow:

```bash
make lab-dnssec-smoke
```

Production notes:

- `HEXDNS_DNSSEC_ENABLED=false` by default.
- DNSSEC enable/disable requires `dns:apply`, an idempotency key, and explicit configuration.
- Planning and validation are non-mutating and safe for lab acceptance.
- Private DNSSEC signing keys are not returned by Manager APIs and must not appear in logs, metrics, diagnostics, backups, or support bundles.
- DNSSEC private-key custody, rollover execution, and recovery procedure remain production policy decisions.
