# HexDNS Airgap User Training Manual

Version: `0.22.0-rc3`  
Audience: internal UAT, demo, onboarding, and role training  
Status: ready for internal UAT/demo with limitations; not production GA

## 1. Document Purpose

### Who This Manual Is For

This manual is for anyone learning HexDNS Airgap for the first time:

| Audience | Why this manual helps |
|---|---|
| Non-technical UAT participants | Understand what the product does and how to navigate the Admin Console. |
| App Owners | Learn how to request DNS records and follow approval status. |
| DNS Admins | Learn how to review, approve, and manage DNS changes safely. |
| DNS Operators | Learn how to monitor health, execute safe lab changes, and respond to rollback or alert scenarios. |
| Platform Admins | Learn the control-plane, security, backup, topology, and release/UAT surfaces. |
| Auditors and Security Reviewers | Learn where to find audit evidence, compliance state, support bundles, and security controls. |
| Infrastructure Operators | Learn how the lab stack, HA topology, agents, and air-gapped bundle concepts fit together. |
| Trainers | Use this as a talk track and exercise book for internal UAT. |

### What This Manual Teaches

This manual explains:

- What HexDNS Airgap is.
- What DNS means in simple language.
- How roles and permissions work.
- How to use the Admin Console pages.
- How common DNS workflows are supposed to work.
- What is ready for UAT and what is not production ready.
- How HA, TSIG, AXFR/IXFR, backup, audit, DNSSEC foundation, and secure DNS foundation fit together.
- How to run training exercises and collect UAT feedback.

### How To Use This Manual During UAT

Use this manual in three passes:

1. Read Sections 1 through 8 before logging in.
2. Use Sections 9 through 18 while walking through the Admin Console.
3. Use Sections 19 through 25 for limitation review, FAQ, role exercises, and trainer-led sessions.

For UAT, do not skip the limitations. HexDNS Airgap `0.22.0-rc3` is suitable for internal UAT/demo, but it is not a production GA release.

## 2. Product Overview In Simple Terms

### What HexDNS Airgap Is

HexDNS Airgap is an on-premises DNS management platform for organizations that need internal DNS without relying on public cloud or SaaS services.

It provides:

- A Manager API and database for DNS control-plane data.
- An Admin Console for users and operators.
- A workflow system for reviewed DNS changes.
- DNS engine integration using PowerDNS, Unbound, and dnsdist.
- Node agent foundations for desired-state delivery and health reporting.
- HA topology modeling for hidden primary, secondaries, resolvers, and edge DNS.
- Security, audit, backup, support bundle, observability, and UAT readiness tools.

### What Problem It Solves

Internal platforms often need names such as:

```text
repo.corp.internal.      -> 10.20.4.11
git.corp.internal.       -> 10.20.4.12
registry.corp.internal.  -> internal registry IP
```

Without a controlled DNS platform, teams may rely on manual DNS edits, tribal knowledge, or unreviewed changes. HexDNS Airgap adds:

- Change requests.
- Approval and audit.
- Safer execution and rollback planning.
- Health checks.
- Support evidence.
- Air-gapped bundle and lab validation.

### What "Air-Gapped" And "On-Prem" Mean

Air-gapped means the system is designed to operate without relying on public Internet or cloud services at runtime. On-prem means the software runs inside your own infrastructure, such as a datacenter, lab, secure enclave, or internal platform environment.

In the lab:

- Internal names under `corp.internal.` resolve.
- External names such as `example.com` are refused or blocked by design.
- Offline bundles and local scripts are used instead of SaaS dependencies.

### What DNS Means In Simple Language

DNS is the phone book of a network. It turns a name into an address.

Example:

```text
Name:    repo.corp.internal.
Address: 10.20.4.11
```

When an internal server or user asks, "Where is `repo.corp.internal.`?", DNS answers, "Use `10.20.4.11`."

### Example DNS Journey

```text
User or application
  asks for repo.corp.internal.
    -> dnsdist edge receives the query
    -> Unbound resolver checks local policy and cache
    -> PowerDNS authoritative answers for corp.internal.
    -> result returns as 10.20.4.11
```

## 3. What This Software Is Not

HexDNS Airgap `0.22.0-rc3` is not:

- A public DNS provider.
- A cloud SaaS platform.
- A replacement for every enterprise PKI or certificate management system.
- A production GA release.
- A fully automated production installer.
- A fully automated production HA orchestrator.
- A complete LDAP/OIDC/MFA runtime integration.
- A production DNSSEC signing and rollover system.
- A production DoT/DoH/DoQ secure DNS listener deployment.

Important foundation areas:

| Area | Current state in `0.22.0-rc3` |
|---|---|
| LDAP/OIDC/MFA | Foundation models and disabled-by-default policy surfaces exist. Runtime enterprise integration is not complete. |
| DNSSEC | Control-plane foundation exists and is disabled by default. Production signing and rollover are not complete. |
| Secure DNS transports | DoT/DoH/DoQ planning and status foundations exist. Live production proof is not complete; DoQ is documented unsupported/foundation. |
| Production installer | Bundle and dry-run planning exist. Full production execution is not complete. |
| Restore execution | Restore planning exists. Restore execution is guarded/disabled by default. |
| HA orchestration | Lab HA proof and dry-run planning exist. Production orchestration is not complete. |

## 4. Main Users And Roles

### Role Summary

| Role | Main responsibility | Main pages | Can do | Should not do | Example tasks |
|---|---|---|---|---|---|
| Platform Admin | Owns platform setup, safety, release, security, and broad administration. | Overview, Security, Audit, Backup, Ops, Release/UAT, Settings, Topology. | View all areas, run admin-level checks, manage security foundations, review backups and UAT state. | Use UAT build as production GA. | Validate release readiness, review compliance, create support bundle. |
| DNS Admin | Owns DNS zones, records, and operational DNS workflows. | DNS Operations, Zones, Records, Workflows, Requests, Fleet, Topology, Backup, Ops. | Review DNS requests, manage lab DNS data, approve/execute allowed workflows in lab. | Bypass workflow or claim production apply is enabled by default. | Add a record through workflow, review replication state. |
| DNS Operator | Monitors and executes safe operational tasks. | Overview, DNS Operations, Workflows, Fleet, Topology, Ops. | Monitor DNS health, inspect nodes, run safe checks, follow rollback guidance. | Change security policy or restore production systems. | Check service health, verify DNS resolution, monitor alerts. |
| Auditor | Reviews evidence and compliance without changing system state. | Overview, Security/Compliance, Audit, Backup, Ops, DNS read views. | View audit logs, compliance state, support bundle evidence, backup state. | Mutate DNS, security, topology, or backup state. | Export audit evidence, inspect integrity status. |
| App Owner | Requests DNS changes for applications. | Overview, Requests, Workflows. | Submit and track change requests. | Change DNS directly, approve own production change, manage topology. | Request `app.corp.internal.` record, respond to rejection feedback. |
| Security Reviewer | Reviews access, secret handling, audit integrity, and compliance posture. | Security/Compliance, Audit, Backup, Ops, Release/UAT. | Review policies, audit integrity, secret scan state, backup encryption status. | Treat foundation identity features as production SSO. | Verify break-glass disabled, review compliance report. |
| Infrastructure Operator | Understands lab, bundle, agent, and DNS engine operation. | Fleet, Nodes, Topology, Backup, Ops, Release/UAT. | Review node health, HA topology, service status, bundle readiness. | Run unsupported production orchestration. | Run lab smoke evidence, inspect agent heartbeat. |
| UAT Evaluator | Tests the product and records feedback. | All assigned pages depending on role. | Execute scripted UAT tasks and report issues. | Treat demo behavior as production sign-off. | Follow the UAT checklist and capture feedback. |

## 5. Role Permission Overview

This table is a simplified training view. The Manager API remains the authority for real server-side RBAC.

| Capability | Platform Admin | DNS Admin | DNS Operator | Auditor | App Owner |
|---|---:|---:|---:|---:|---:|
| View dashboard | Yes | Yes | Yes | Yes | Yes |
| Manage zones | Yes | Yes | Limited | No | No |
| Manage records | Yes | Yes | Limited | No | Request only |
| Submit change request | Yes | Yes | Yes | No | Yes |
| Approve changes | Yes | Yes, where permitted | No | No | No |
| Execute/rollback changes | Yes | Yes, where permitted | Usually guarded | No | No |
| View nodes | Yes | Yes | Yes | Read-only/no, depending page | No |
| Enroll/disable nodes | Yes | DNS Admin where permitted | No | No | No |
| View topology | Yes | Yes | Yes | Limited/read-only | No |
| Manage security | Yes | No | No | Read-only evidence | No |
| View audit | Yes | Limited | No | Yes | No |
| Create backup/support bundle | Yes | Yes, where permitted | No | Read-only | No |
| Run acceptance checks | Yes | Yes, where permitted | Limited | Read-only | No |

## 6. Key Product Concepts

### Zone

A zone is a managed DNS namespace. Example:

```text
corp.internal.
```

Everything under that name, such as `repo.corp.internal.`, belongs to the zone.

### Record

A record is one DNS answer inside a zone. Example:

```text
repo.corp.internal.  A  10.20.4.11
```

### Common Record Types

| Type | Plain meaning | Example |
|---|---|---|
| A | Name to IPv4 address. | `repo.corp.internal. -> 10.20.4.11` |
| AAAA | Name to IPv6 address. | `app.corp.internal. -> fd00::10` |
| CNAME | Alias to another name. | `docs.corp.internal. -> wiki.corp.internal.` |
| TXT | Text value for validation or metadata. | `owner=platform-team` |
| MX | Mail exchanger. | Mail routing for a domain. |
| SRV | Service discovery record. | Service host and port. |
| PTR | Reverse lookup from IP to name. | `10.20.4.11 -> repo.corp.internal.` |
| CAA | Certificate authority authorization. | Limits which CA can issue certificates. |

### TTL

TTL means "time to live." It tells resolvers how long they may cache a DNS answer.

Short TTL:

- Faster change visibility.
- More DNS queries.

Long TTL:

- Fewer DNS queries.
- Slower change visibility.

### Resolver

A resolver receives DNS questions from clients and finds answers. In HexDNS lab, Unbound acts as the resolver.

### Authoritative DNS

An authoritative DNS server is the source of truth for a zone. In HexDNS lab, PowerDNS Authoritative serves `corp.internal.`

### dnsdist Edge

dnsdist is the DNS edge service. It receives client DNS traffic, applies policy, and forwards to resolver pools.

### PowerDNS

PowerDNS is the authoritative DNS engine used by the lab for zone data.

### Unbound

Unbound is the recursive/caching resolver used by the lab. It is configured for strict internal behavior.

### Node Agent

The node agent is the component that can enroll with Manager, poll desired state, render config, apply guarded changes, report health, and support last-known-good rollback foundations.

### Desired State

Desired state is the configuration Manager wants a node to have.

### Last-Known-Good

Last-known-good is the most recent configuration that passed validation and health checks. It is used as a safer rollback target.

### Workflow

A workflow is the controlled process for requesting, reviewing, approving, executing, and possibly rolling back DNS changes.

### Approval Quorum

Approval quorum means the required number of approvals before a change can proceed.

### Risk Score

Risk score indicates how risky a DNS change appears. A simple record addition is usually lower risk than deleting many records or changing critical names.

### Rollback

Rollback returns a change to a previous safe state when needed. In this RC, rollback is proven in lab and remains guarded outside lab/dev.

### Hidden Primary

A hidden primary is the authoritative DNS source that is not directly queried by normal clients. It transfers zones to secondary authoritative servers.

### Secondary Authoritative Server

A secondary authoritative server receives zone data from the primary and serves answers to resolvers or edge paths.

### AXFR And IXFR

AXFR is a full zone transfer. IXFR is an incremental zone transfer. The HA lab proves transfer behavior for `corp.internal.` with TSIG protection.

### TSIG

TSIG is a shared-secret method used to authenticate DNS zone transfers. HexDNS redacts TSIG secrets from APIs, logs, support bundles, and UI surfaces.

### DNSSEC Foundation

DNSSEC helps prove DNS data authenticity. In this RC, DNSSEC is a disabled-by-default foundation. Production signing and rollover are not complete.

### Secure DNS Foundation

Secure DNS transports include DoT, DoH, and DoQ. In this RC, secure DNS transport support is foundation/planning/rendering oriented and disabled by default.

### Support Bundle

A support bundle collects sanitized diagnostic information for troubleshooting. It must not include raw secrets.

### Airgap Bundle

An airgap bundle packages software, manifests, checksums, docs, migrations, and scripts for offline installation or validation.

### UAT vs GA

UAT means user acceptance testing. GA means general availability for production. HexDNS Airgap `0.22.0-rc3` is ready for internal UAT/demo, not production GA.

## 7. High-Level Architecture

```text
                         User browser
                              |
                              v
                  HexDNS Admin Console
                  API mode or mock mode
                              |
                              v
                       Manager API
                  auth, RBAC, workflow,
             topology, backup, audit, ops APIs
                              |
                              v
                         PostgreSQL
                 control-plane state and audit
                              |
        +---------------------+---------------------+
        |                                           |
        v                                           v
  HexDNS Node Agents                       Backup / Support /
 desired state, health,                     Offline RC bundles
 config rendering, apply
        |
        v
+------------------+       +------------------+
| DC1 / Site A     |       | DC2 / Site B     |
|                  |       |                  |
| dnsdist edge     |       | dnsdist edge     |
| Unbound resolver |       | Unbound resolver |
| PowerDNS second. |<----->| PowerDNS second. |
+------------------+       +------------------+
        ^
        |
 Hidden primary PowerDNS
 not client-facing
 TSIG-secured AXFR/IXFR
```

### What Each Piece Does

| Component | Role |
|---|---|
| Admin Console | Browser UI for users and operators. |
| Manager API | Backend control plane for auth, DNS, workflow, topology, backup, security, and observability. |
| PostgreSQL | Stores control-plane data, audit events, policies, topology, and workflow state. |
| PowerDNS | Authoritative DNS engine for internal zones. |
| Unbound | Resolver for internal DNS queries. |
| dnsdist | DNS edge and routing layer. |
| Node agent | Applies desired state and reports health. |
| Backup/support/offline bundle tools | Package data, evidence, diagnostics, and release artifacts for air-gapped use. |

## 8. Login And Navigation

### Login Page

The Login page is where users start. In API mode, the console uses the Manager API:

- `POST /api/v1/auth/login`
- `GET /api/v1/auth/me`

In mock mode, the console can be used for role walkthroughs without a running Manager.

### API Mode vs Mock Mode

| Mode | Meaning | Use during UAT |
|---|---|---|
| API mode | Browser talks to the running Manager API. | Use for real UAT proof. |
| Mock mode | Browser uses demo data and role switching. | Use for visual walkthroughs and role training. |

The console should not silently claim live API data when it is using mock or foundation data. Source badges and UAT reports identify this behavior.

### Airgapped Badge

The Airgapped badge reminds users that the system is intended for on-prem/offline operation and should not depend on public SaaS services.

### Sidebar Sections

The sidebar groups product areas:

- Command.
- DNS Operations.
- Workflow.
- Fleet.
- HA Topology.
- Security.
- Backup & DR.
- Observability.
- Release / UAT.
- Settings.

Visible sections depend on role.

### Topbar

The topbar shows context such as mode, user/role, and operational status. Exact visual details may evolve, but it is the main place to confirm who is signed in and whether the UI is in API or mock mode.

### User And Role Menu

In API mode, role comes from the authenticated Manager actor. In mock mode, demo role switching is available for training.

### Forbidden Or Restricted Pages

If a user opens a page their role should not access, the console shows a restricted or forbidden state. The backend still remains the final authority for authorization.

## 9. Page-By-Page User Guide

### Login

| Item | Details |
|---|---|
| Purpose | Sign in to the Admin Console. |
| Who uses it | All users. |
| What users see | Username/password form, airgap context, and mock role selector in mock mode. |
| Common actions | Log in, select demo role in mock mode, verify API mode. |
| Warning | Mock mode is for training and visual demo, not proof of live backend behavior. |
| UAT status | API login is covered by Playwright E2E. |

### Command Center / Overview

| Item | Details |
|---|---|
| Purpose | High-level status view. |
| Who uses it | All roles. |
| What users see | Operational state, recent alerts, node/backup/request summaries. |
| Common actions | Check health, identify what needs attention, navigate to deeper pages. |
| Warning | Some cards summarize multiple backend areas. Use detailed pages for evidence. |
| UAT status | API-backed route covered by E2E. |

### DNS Operations

| Item | Details |
|---|---|
| Purpose | Operational DNS command surface. |
| Who uses it | DNS Admins, DNS Operators, Platform Admins, Auditors read-only. |
| What users see | Zone and record summaries, DNS health, internal DNS examples. |
| Common actions | Open zones, search records, review DNS status. |
| Warning | Changes should go through workflow unless explicitly lab-safe. |
| UAT status | API-backed route covered by E2E. |

### Zones

| Item | Details |
|---|---|
| Purpose | Manage DNS zones such as `corp.internal.` |
| Who uses it | DNS Admins, Platform Admins, Auditors read-only. |
| What users see | Zone list, zone metadata, create-zone action where allowed. |
| Common actions | Create a lab-safe zone, open zone detail, inspect zone records. |
| Warning | Production zone changes need workflow and policy review. |
| UAT status | Zone form and seeded zone search pass browser tests. |

### Records Search

| Item | Details |
|---|---|
| Purpose | Find records across zones. |
| Who uses it | DNS Admins, DNS Operators, Auditors, Platform Admins. |
| What users see | Search controls and matching records. |
| Common actions | Search `repo.corp.internal.`, inspect record type and value. |
| Warning | Caches may delay observed deletion depending on TTL. |
| UAT status | Record search is covered by browser tests. |

### Change Workflow / Requests

| Item | Details |
|---|---|
| Purpose | Request, review, approve, execute, and rollback DNS changes. |
| Who uses it | App Owners, DNS Admins, DNS Operators, Platform Admins. |
| What users see | Change request list, risk/diff context, status, approval state. |
| Common actions | Create request, submit, approve, reject, execute where allowed, inspect rollback. |
| Warning | Execution and rollback are disabled by default outside lab/dev. |
| UAT status | Workflow lifecycle and guard visibility pass browser and lab smokes. |

### Request Detail

| Item | Details |
|---|---|
| Purpose | Inspect one change request. |
| Who uses it | Requester, approver, DNS Admin, Auditor read-only. |
| What users see | Description, requested change, risk, diff, approvals, execution status. |
| Common actions | Review details, approve/reject, see rollback status. |
| Warning | Do not approve unclear changes without owner/reason/ticket context. |
| UAT status | Request detail is covered by route and workflow tests. |

### Node & Agent Fleet

| Item | Details |
|---|---|
| Purpose | View enrolled nodes and agent health. |
| Who uses it | Platform Admins, DNS Admins, DNS Operators. |
| What users see | Node list, roles, heartbeat, health state, enrollment action where allowed. |
| Common actions | Inspect node health, create enrollment token in lab, check service health. |
| Warning | Disabling nodes is a dangerous action and should be confirmed carefully. |
| UAT status | Fleet health and enrollment visibility pass browser tests. |

### Node Detail

| Item | Details |
|---|---|
| Purpose | View details for one node. |
| Who uses it | Platform Admins, DNS Admins, DNS Operators. |
| What users see | Health, config applies, heartbeat, desired state details. |
| Common actions | Check last health report, inspect config apply history. |
| Warning | Real production reload commands are not production-certified in this RC. |
| UAT status | Node list and detail are covered by E2E. |

### HA Topology

| Item | Details |
|---|---|
| Purpose | Model and inspect hidden primary, secondaries, resolvers, and edge pools. |
| Who uses it | Platform Admins, DNS Admins, DNS Operators, Auditors read-only. |
| What users see | DC1/DC2 style topology, replication status, TSIG custody, failover planning. |
| Common actions | Validate topology, inspect replication, review TSIG redaction. |
| Warning | Production topology apply is disabled by default and requires deployment planning. |
| UAT status | HA topology, replication, and TSIG redaction pass tests in lab. |

### Security & Compliance

| Item | Details |
|---|---|
| Purpose | Review security posture and compliance summary. |
| Who uses it | Platform Admins, Auditors, Security Reviewers. |
| What users see | Password/session/token policy, break-glass status, identity foundation, audit integrity, compliance summary. |
| Common actions | Review report, verify break-glass disabled, check identity foundation status. |
| Warning | LDAP/OIDC/MFA are foundations, not production runtime integrations. |
| UAT status | Compliance and security summary pass E2E and smokes. |

### Audit

| Item | Details |
|---|---|
| Purpose | Review and export audit evidence. |
| Who uses it | Auditors, Platform Admins, Security Reviewers. |
| What users see | Audit integrity state, export/anchor actions, event evidence. |
| Common actions | Verify hash-chain status, export local audit evidence, anchor audit hash. |
| Warning | External WORM/notary integration is not production-complete. |
| UAT status | Audit integrity and anchor smokes pass. |

### Backup, DR & Support

| Item | Details |
|---|---|
| Purpose | Create backups, verify backups, plan restore, and create support bundles. |
| Who uses it | Platform Admins, DNS Admins, Auditors read-only. |
| What users see | Backup list, encryption status, restore plan, support bundle actions. |
| Common actions | Create backup, verify backup, create restore plan, create support bundle. |
| Warning | Restore execution is disabled/guarded by default. |
| UAT status | Backup, encrypted backup, restore plan, and support bundle smokes pass. |

### Observability & Ops

| Item | Details |
|---|---|
| Purpose | View operational health, metrics, alerts, and acceptance runs. |
| Who uses it | Platform Admins, DNS Admins, DNS Operators, Auditors read-only. |
| What users see | Metrics summaries, active alerts, diagnostics, acceptance state. |
| Common actions | Run acceptance check, inspect alert state, verify health. |
| Warning | Production long-term monitoring integration is not complete. |
| UAT status | Metrics, observability, and acceptance smokes pass. |

### Release / UAT

| Item | Details |
|---|---|
| Purpose | Show release readiness, UAT state, limitations, and validation evidence. |
| Who uses it | Platform Admins, UAT Evaluators, trainers. |
| What users see | RC version, readiness state, known limitations, UAT guidance. |
| Common actions | Confirm `0.22.0-rc3`, review gates, prepare demo. |
| Warning | Do not represent UAT-ready as production GA-ready. |
| UAT status | Release/UAT route passes browser tests. |

### DNSSEC Foundation

| Item | Details |
|---|---|
| Purpose | Show DNSSEC planning/status foundation. |
| Who uses it | Platform Admins, DNS Admins, Auditors read-only. |
| What users see | DNSSEC status, trust-anchor/validation foundation, disabled state. |
| Common actions | Review status, run safe plan/validate where exposed. |
| Warning | Production signing and rollover are not complete. |
| UAT status | DNSSEC foundation smoke and E2E pass. |

### Secure DNS Foundation

| Item | Details |
|---|---|
| Purpose | Show secure DNS transport foundation for DoT/DoH/DoQ. |
| Who uses it | Platform Admins, DNS Admins, Auditors read-only. |
| What users see | Secure DNS status, certificate/listener foundation, DoQ unsupported/foundation state. |
| Common actions | Review status, validate listener plan where exposed. |
| Warning | Live production DoT/DoH proof is incomplete; secure DNS is disabled by default. |
| UAT status | Secure DNS foundation smoke and E2E pass. |

### Enterprise Integrations Foundation

| Item | Details |
|---|---|
| Purpose | Show identity provider and enterprise integration foundations. |
| Who uses it | Platform Admins, Security Reviewers, Auditors. |
| What users see | Local, LDAP, OIDC, FreeIPA/AD profiles, MFA-ready policy placeholders. |
| Common actions | Review disabled defaults and group-mapping validation foundation. |
| Warning | Runtime LDAP/OIDC/MFA integration is not production-complete. |
| UAT status | Foundation route passes E2E. |

### Settings

| Item | Details |
|---|---|
| Purpose | Platform settings and notices. |
| Who uses it | Platform Admins. |
| What users see | Settings pages and notices foundation. |
| Common actions | Review notices and release-related settings. |
| Warning | Advanced settings may be foundation/partial. |
| UAT status | Settings route passes browser route coverage. |

## 10. Common Workflows

### A. App Owner Requests A DNS Record

Goal: request a DNS record without direct DNS access.

Steps:

1. Log in as App Owner or use mock App Owner role during training.
2. Open Workflow or Requests.
3. Create a change request.
4. Enter a clear reason, application name, and requested DNS name.
5. Example request:
   - Zone: `corp.internal.`
   - Record: `registry.corp.internal.`
   - Type: `A`
   - Value: internal registry IP
   - TTL: approved internal TTL
6. Submit the request.
7. Track status on the request list or detail page.

Expected result:

- Request is visible.
- Status indicates submitted or waiting for review.
- App Owner cannot directly change production DNS.

### B. DNS Admin Reviews Request

Steps:

1. Open Workflows or Requests.
2. Filter or select the new request.
3. Review owner, reason, record data, risk, and diff.
4. Check for conflicts such as invalid CNAME combinations.
5. Approve or reject with a reason.

Expected result:

- Clear approval/rejection state.
- Audit event is recorded.

### C. Approver Approves Request

Steps:

1. Open request detail.
2. Review risk and diff.
3. Confirm the change is valid.
4. Approve if policy allows.

Expected result:

- Approval count updates.
- Request can proceed only if quorum and safety gates are satisfied.

### D. DNS Admin Or Operator Executes Change

Steps:

1. Confirm the request is approved.
2. Confirm lab/dev execution is enabled where appropriate.
3. Execute through the UI if exposed and permitted.
4. Watch status and result.

Expected result:

- In lab, DNS change applies through the workflow path.
- Outside lab/dev, execution remains guarded/disabled by default.

### E. Operator Verifies DNS Resolution

Steps:

1. Use the DNS Operations page to inspect the record.
2. In lab, query the DNS path if instructed by trainer.
3. Verify example answers:

```text
repo.corp.internal. -> 10.20.4.11
git.corp.internal.  -> 10.20.4.12
```

Expected result:

- Internal records resolve.
- External names are refused or blocked in the lab path.

### F. Roll Back A Record Change

Steps:

1. Open the completed request.
2. Review rollback information.
3. Confirm rollback is allowed in the environment.
4. Trigger rollback only in lab/dev UAT exercises.
5. Verify state after rollback.

Expected result:

- Rollback is planned and audited.
- Lab rollback proof can show authoritative deletion even if resolver cache temporarily holds a positive answer until TTL expiry.

### G. View HA Replication State

Steps:

1. Open HA Topology.
2. Find replication status for `corp.internal.`
3. Review source primary, target secondary, SOA serial match, and lag state.
4. Confirm TSIG custody is redacted.

Expected result:

- Replication state is visible.
- Raw TSIG secret is not visible.

### H. Verify TSIG-Secured AXFR/IXFR

Steps:

1. Review topology and zone replication status.
2. Confirm the HA lab proof states AXFR/IXFR behavior.
3. Verify that no-key or wrong-key transfer does not expose zone records.

Expected result:

- Transfer proof is TSIG-protected in lab.
- Secrets remain redacted.

### I. Check Node Agent Health

Steps:

1. Open Fleet or Nodes.
2. Select a node.
3. Review heartbeat, service health, desired-state, and config applies.
4. Check last-known-good status where visible.

Expected result:

- Agent health is visible.
- Unhealthy or stale nodes are identifiable.

### J. Create Backup

Steps:

1. Open Backup, DR & Support.
2. Choose create backup where your role permits.
3. Confirm the action.
4. Review backup status and checksum.

Expected result:

- Backup is created and can be verified.
- Encryption metadata is visible where enabled.

### K. Create Support Bundle

Steps:

1. Open Backup, DR & Support.
2. Create support bundle.
3. Review manifest or status.
4. Confirm that secrets are redacted.

Expected result:

- Support bundle is created.
- No raw secrets are included.

### L. Run Acceptance Check

Steps:

1. Open Observability & Ops.
2. Run acceptance where allowed.
3. Review results and failures.

Expected result:

- Acceptance run is recorded.
- Failures include actionable details.

### M. Review Audit Integrity

Steps:

1. Open Audit or Security & Compliance.
2. Review audit integrity status.
3. Export or anchor audit evidence if allowed.

Expected result:

- Hash-chain status is visible.
- Legacy or unverifiable events are disclosed if present.

### N. Review Compliance Status

Steps:

1. Open Security & Compliance.
2. Review password, session, token, backup encryption, TSIG custody, audit, and identity foundation status.
3. Generate compliance report where allowed.

Expected result:

- Compliance state is visible.
- Foundation/disabled controls are honest.

### O. Prepare For UAT Demo

Steps:

1. Confirm version `0.22.0-rc3`.
2. Confirm `make rc-validate` evidence is available.
3. Confirm E2E evidence is available:
   - `make e2e-all`
   - `make lab-e2e-smoke`
   - `make lab-e2e-full-contract`
4. Prepare limitation list.
5. Walk users through role-specific exercises.

Expected result:

- Demo is accurate.
- Limitations are disclosed before feedback is collected.

## 11. Role-Specific Training Modules

### Platform Admin Training

Focus:

- Setup mindset.
- Security and compliance.
- Backup and DR.
- Release/UAT readiness.
- High-level topology.

Core lessons:

1. Start at Overview and Ops.
2. Review Release/UAT page and version.
3. Review Security & Compliance.
4. Verify break-glass is disabled by default.
5. Review audit integrity.
6. Create backup/support evidence in lab.
7. Explain production GA limitations.

Do not claim:

- Production remote orchestration.
- Production restore execution.
- Production LDAP/OIDC/MFA.

### DNS Admin Training

Focus:

- Zones.
- Records.
- Workflows.
- HA topology.
- TSIG/replication.

Core lessons:

1. Open Zones and inspect `corp.internal.`
2. Search for `repo.corp.internal.`
3. Create or review a DNS change request.
4. Approve a safe lab request.
5. Review request diff and risk.
6. Inspect HA replication and TSIG status.

Do not bypass:

- Workflow review.
- Confirmation dialogs.
- Approval expectations.

### DNS Operator Training

Focus:

- Monitoring.
- Safe execution.
- Rollback.
- Node health.
- Alerts.

Core lessons:

1. Start in Ops.
2. Review alerts and metrics.
3. Open Fleet and inspect agent heartbeat.
4. Check Node Detail.
5. Review workflow status.
6. Understand rollback guardrails.

Important:

- Operators should not change security policy.
- Operators should not restore production systems in this RC.

### Auditor Training

Focus:

- Read-only views.
- Audit logs.
- Compliance.
- Support bundle.
- Evidence collection.

Core lessons:

1. Open Audit.
2. Review audit integrity.
3. Open Security & Compliance.
4. Review compliance status.
5. Open Backup and support evidence.
6. Confirm no raw secrets are visible.

Expected behavior:

- Auditor sees read-only evidence.
- Mutation buttons should be hidden, disabled, or blocked by backend RBAC.

### App Owner Training

Focus:

- Requesting DNS records.
- Tracking status.
- Understanding approval/rejection.
- Knowing boundaries.

Core lessons:

1. Open Requests or Workflows.
2. Create a DNS change request.
3. Add clear owner/reason context.
4. Submit and track status.
5. Read rejection reason if rejected.

App Owners cannot:

- Directly edit DNS engines.
- Manage topology.
- Disable nodes.
- Manage backups or security.

## 12. Safety Model

### Why Direct DNS Apply Is Guarded

Direct DNS apply can change critical name resolution. A bad DNS change can break deployments, package mirrors, service discovery, and internal tools. HexDNS uses workflow and guarded execution so changes are visible, reviewed, and auditable.

### Why Workflow Approval Exists

Approval:

- Catches mistakes.
- Adds accountability.
- Provides audit evidence.
- Gives operators a chance to review risk and rollback.

### Why Idempotency Keys Matter

An idempotency key prevents accidental duplicate mutation if a user double-clicks or the network retries a request. The backend can recognize the repeated action as the same request.

### Why Rollback Plans Exist

Rollback plans provide a known path back when a change causes issues. They reduce panic during incidents.

### Why Dangerous Actions Need Confirmation

Actions such as delete, rollback, disable node, restore, or apply topology can affect many users. Confirmation protects against accidental clicks.

### Why Backend RBAC Is Authoritative

The frontend hides or disables obvious actions by role, but real authorization must be enforced by the Manager API. A user cannot rely on the browser alone for security.

### Why Secrets Are Redacted

Secrets such as API tokens, TSIG keys, private keys, database passwords, and node credentials must not appear in:

- UI text.
- Logs.
- Support bundles.
- Metrics labels.
- Audit exports.

## 13. Air-Gapped Operations

### No Public Internet Dependency During Runtime

HexDNS Airgap is designed for internal runtime operation. The lab demonstrates that internal names resolve while external names are refused or blocked.

### Internal Names

Examples:

```text
repo.corp.internal.
git.corp.internal.
registry.corp.internal.
```

### External Names Blocked Or Refused

In the lab path, `example.com` is expected to be refused or blocked. This proves the resolver is not acting as an open Internet resolver.

### Offline Bundles

An offline bundle contains release artifacts, checksums, docs, migrations, scripts, and supporting assets for air-gapped deployment validation.

### Support Bundles

Support bundles collect diagnostic data while redacting secrets. They help operators provide evidence without exposing sensitive material.

### Image And Package Mirroring

Air-gapped environments often mirror container images and packages internally. HexDNS includes bundle and installer foundations to support this direction, but production install execution is not complete in this RC.

### Why UAT Uses Lab Profiles

Lab profiles let UAT users test realistic DNS paths without touching production systems or host port 53.

## 14. HA And Replication Operations

### DC1 And DC2

The HA model uses site concepts such as DC1 and DC2. Each site may have:

- dnsdist edge.
- Unbound resolver.
- Authoritative secondary.

### Hidden Primary

The hidden primary is the source for zone transfers but is not normally client-facing.

### Secondary Authoritative Servers

Secondaries receive zone data and serve DNS answers. This protects the client path if the hidden primary is not available.

### Resolver Pools

Resolver pools contain Unbound resolvers for a site. They prefer local authoritative paths and refuse external recursion where configured.

### dnsdist Edge

dnsdist receives client DNS traffic and sends it to resolver backends.

### TSIG-Secured Zone Transfer

TSIG protects AXFR/IXFR transfer between primary and secondary. The HA lab proves:

- Correct TSIG transfer works.
- Transfer without a key or with the wrong key does not expose zone records.

### AXFR And IXFR

| Transfer | Meaning |
|---|---|
| AXFR | Full zone transfer. |
| IXFR | Incremental zone transfer. |

The lab includes proof paths for transfer behavior, but production operations still require custody, rotation, and real environment validation.

### Failover Smoke Meaning

The failover smoke proves a lab path can continue answering through a transferred secondary when a backend is stopped or restored as part of the test.

### Replication SLOs

Replication SLOs describe expected lag and health status. They help operators distinguish healthy, lagging, critical, failed, or unknown replication.

### HA Limitations

- Production anycast/BGP/VRRP execution is not implemented.
- Production remote orchestration is not complete.
- Topology apply is disabled by default.
- HA planning/runbooks are primarily validation, planning, and dry-run oriented.

## 15. Security And Compliance Operations

### Local Auth

Local authentication is implemented for UAT and lab use.

### LDAP/OIDC Foundation

LDAP/OIDC identity provider models and validation foundations exist, but production runtime integration is not complete.

### MFA Foundation

MFA policy placeholders exist and are disabled by default. Production MFA is not complete.

### Session And Token Policy

Security hardening includes password policy, failed-login lockout, session listing/revocation, API token lifecycle, and token rotation foundations.

### Break-Glass

Break-glass is disabled by default. If future emergency access is enabled, it must be time-limited, visible, and heavily audited.

### Audit Hash Chain

Audit events can be chained with hashes. This helps detect tampering or missing events where possible.

### Audit Export And Anchor

Audit export and local/offline anchor foundations exist. External WORM or notarization integration is not production-complete.

### Secret Scan

Secret scanning checks for high-confidence secrets in repo, bundle, and support contexts.

### Backup Encryption

Backup encryption exists as an execution foundation with file-key/dev modes. Production key custody and encrypted restore ceremonies remain incomplete.

### TSIG Custody

TSIG metadata and encryption foundations exist. Raw TSIG secrets must stay out of UI, logs, support bundles, metrics, and normal APIs.

### Production Limitations

Security and compliance are UAT-ready as foundations, but production GA requires deeper enterprise identity, key custody, restore, legal, and security review.

## 16. Backup And DR Operations

### Backup Create And Verify

Backups can be created and verified in lab/UAT. Operators should review checksum and status.

### Restore Plan

Restore planning is available. It shows what would be restored and why.

### Restore Execution

Restore execution is disabled/guarded by default in this RC. Do not claim full production restore readiness.

### Support Bundle

Support bundles collect sanitized diagnostics. Use them during UAT to prove evidence collection and redaction.

### DR Drill

DR drill foundations exist for planning and acceptance. Real production DR execution remains future work.

### Encrypted Backup Foundation

Encrypted backup smoke passes, but production key custody and restore-with-key handling are not complete.

### What Operators Should Do During UAT

- Create a lab backup.
- Verify backup status.
- Create a restore plan.
- Create a support bundle.
- Confirm no raw secrets are visible.
- Record any confusing labels or missing evidence.

## 17. Observability And Troubleshooting

### Health Status

Health status shows whether services, nodes, and operations appear healthy, degraded, or failing.

### Metrics

Metrics provide numerical health and operational signals. In this RC they are local/lab-oriented and suitable for UAT review.

### Alerts

Alerts highlight problems such as service health, replication, topology, security, or acceptance issues.

### Acceptance Runs

Acceptance runs execute checks that prove important system paths still work.

### Service Health

Service health includes validation, reload, probes, and health-gate information. Production reload is still disabled by default and not fully certified.

### Agent Heartbeat

Agent heartbeat shows whether enrolled nodes are still reporting.

### Support Bundles

If troubleshooting needs deeper evidence, create a support bundle and review the redacted manifest.

### Common Issues And What To Check

| Symptom | First checks |
|---|---|
| Record not visible | Check workflow status, zone detail, record search, TTL/cache note. |
| DNS query fails | Check dnsdist path, Unbound resolver, PowerDNS authoritative, lab ports. |
| Request blocked | Check approval, risk, direct apply guard, execution config. |
| Node unhealthy | Check heartbeat, config apply result, service health, desired state. |
| Backup warning | Check encryption status, checksum, verify result. |
| Role cannot see page | Confirm role, sidebar section, route guard, backend RBAC. |
| Secure DNS not live | Remember secure DNS is foundation/disabled by default. |

## 18. UAT Guide For Users

### UAT Checklist

| Check | What to verify |
|---|---|
| Login | API mode login works. |
| Role test | Role sidebar and restricted pages behave correctly. |
| DNS operations | `corp.internal.` and seeded records are visible. |
| Workflow | Request, review, approval, guarded execution, rollback visibility. |
| HA topology | DC1/DC2 concepts, hidden primary, secondaries, replication, TSIG redaction. |
| Backup/support | Backup, verify, restore plan, support bundle. |
| Security/compliance | Audit integrity, compliance summary, break-glass disabled, identity foundation. |
| Observability | Metrics, alerts, acceptance run. |
| Frontend API mode | Source badges and browser API proof are available. |
| Playwright/E2E status | `make e2e-all`, `make lab-e2e-smoke`, `make lab-e2e-full-contract` pass. |
| Feedback capture | Record issues, confusing copy, missing workflows, and production concerns. |

### Feedback Template

```text
Role:
Page:
Task attempted:
Expected result:
Actual result:
Severity:
Screenshot or notes:
Production concern? yes/no:
```

## 19. Known Limitations For v0.22.0-rc3

HexDNS Airgap `0.22.0-rc3` is ready for internal UAT/demo with limitations.

It is not production GA.

Known limitations:

- Production installer execution is not complete.
- Production restore execution and key custody are not complete.
- LDAP/OIDC/MFA runtime integration is not complete.
- DNSSEC production signing and rollover are not complete.
- Live production DoT/DoH secure DNS proof is not complete.
- DoQ remains unsupported/foundation.
- Production HA orchestration is not complete.
- Production topology apply remains disabled/gated.
- Production service reload commands are not fully validated.
- Some advanced editors are foundation/partial.
- Legal-complete SBOM/license review is pending.
- Performance, scale, soak, and chaos evidence are not complete.

Do not present this RC as production-ready.

## 20. FAQ

1. **What is DNS?**  
   DNS turns names into addresses, such as `repo.corp.internal.` into `10.20.4.11`.

2. **What is a zone?**  
   A zone is a DNS namespace managed as a unit, such as `corp.internal.`

3. **What is a record?**  
   A record is one DNS entry inside a zone, such as an A record for `repo.corp.internal.`

4. **What is an A record?**  
   It maps a name to an IPv4 address.

5. **What is a CNAME record?**  
   It makes one name an alias for another name.

6. **What is TTL?**  
   TTL tells resolvers how long to cache a DNS answer.

7. **Why do I need approval?**  
   DNS changes can break internal services. Approval adds review and accountability.

8. **Can App Owners change production DNS directly?**  
   No. App Owners request changes through workflow.

9. **Can auditors change anything?**  
   Auditors should be read-only. Backend RBAC enforces final authorization.

10. **What happens if a DNS change fails?**  
    The workflow and apply result should show the failure. Operators review health, probes, and rollback options.

11. **What is rollback?**  
    Rollback returns state toward a previously known safe configuration or reverses a change.

12. **What is last-known-good?**  
    It is the last configuration that passed validation and health checks.

13. **What is TSIG?**  
    TSIG authenticates DNS zone transfers using a shared secret.

14. **What is AXFR?**  
    AXFR is a full DNS zone transfer.

15. **What is IXFR?**  
    IXFR is an incremental DNS zone transfer.

16. **Why is external DNS refused?**  
    The lab is designed for internal air-gapped behavior and should not act as an open Internet resolver.

17. **What is air-gapped?**  
    It means the system is designed to run without public Internet or cloud dependencies at runtime.

18. **What is a support bundle?**  
    A support bundle is a sanitized diagnostic package for troubleshooting.

19. **Can support bundles include secrets?**  
    They should not. Redaction and secret scans are part of the safety model.

20. **Is this production ready?**  
    No. `0.22.0-rc3` is internal UAT/demo ready, not production GA.

21. **What does UAT-ready mean?**  
    It means users can test workflows, pages, and lab behavior to provide feedback.

22. **What is PowerDNS?**  
    PowerDNS is the authoritative DNS engine used in the lab.

23. **What is Unbound?**  
    Unbound is the resolver used in the lab.

24. **What is dnsdist?**  
    dnsdist is the DNS edge layer that receives queries and forwards them to resolver paths.

25. **What is a hidden primary?**  
    It is the authoritative source that transfers zones to secondaries but is not normally queried by clients.

26. **What is DNSSEC?**  
    DNSSEC helps prove DNS data authenticity. In this RC it is a disabled-by-default foundation.

27. **What are DoT, DoH, and DoQ?**  
    They are encrypted DNS transports. In this RC they are foundation/limited and disabled by default.

28. **What is break-glass access?**  
    Emergency access for rare incidents. It is disabled by default and should be highly audited if ever enabled.

29. **What is audit anchoring?**  
    It records or exports a hash proof so audit integrity can be checked later.

30. **What should I report during UAT?**  
    Report unclear workflows, missing fields, confusing role behavior, failed checks, and any mismatch between expected and actual behavior.

## 21. Glossary

| Term | Definition |
|---|---|
| Acceptance check | Automated check proving key system behavior. |
| Admin Console | Browser UI for HexDNS users. |
| Agent | Node-side component that receives desired state and reports health. |
| Airgap bundle | Offline package of release artifacts and verification metadata. |
| Air-gapped | Designed to run without public Internet/cloud dependency at runtime. |
| API mode | Frontend mode that talks to Manager API. |
| Audit hash chain | Tamper-evidence mechanism linking audit events by hashes. |
| Authoritative DNS | DNS server that is source of truth for a zone. |
| AXFR | Full zone transfer. |
| Break-glass | Emergency access mechanism, disabled by default in this RC. |
| CAA | DNS record restricting certificate authority issuance. |
| CNAME | Alias record. |
| DC1/DC2 | Example datacenter/site names. |
| Desired state | Configuration Manager wants a node to have. |
| DNSSEC | DNS security extension for data authenticity. |
| DoH | DNS over HTTPS. |
| DoQ | DNS over QUIC. |
| DoT | DNS over TLS. |
| dnsdist | DNS edge and load-balancing component. |
| GA | General availability for production. |
| Hidden primary | Primary authoritative server not exposed to normal clients. |
| Idempotency key | Request key preventing duplicate mutation effects. |
| IXFR | Incremental zone transfer. |
| Last-known-good | Last configuration that passed health checks. |
| Mock mode | Frontend demo mode using mock data. |
| PowerDNS | Authoritative DNS engine used by the lab. |
| Resolver | Service that answers DNS client queries by finding authoritative data or cache. |
| Rollback | Reversal path after a bad or undesired change. |
| SOA serial | Version number for a DNS zone. |
| Support bundle | Sanitized diagnostics package. |
| TSIG | Shared-secret authentication for DNS transfers. |
| TTL | DNS cache lifetime. |
| UAT | User acceptance testing. |
| Unbound | Resolver used by the lab. |
| Zone | DNS namespace managed by HexDNS. |

## 22. Training Exercises

### Platform Admin Exercise

Goal: confirm UAT readiness and safety posture.

Steps:

1. Log in as Platform Admin.
2. Open Release / UAT.
3. Confirm version `0.22.0-rc3`.
4. Open Security & Compliance.
5. Confirm break-glass disabled and audit integrity visible.
6. Open Backup, DR & Support.
7. Create or inspect backup/support evidence.

Expected result:

- UAT readiness is visible.
- Production limitations are clear.

Feedback to record:

- Any unclear readiness wording.
- Any missing evidence for sign-off.

### DNS Admin Exercise

Goal: review DNS data and create a safe request.

Steps:

1. Open Zones.
2. Inspect `corp.internal.`
3. Search for `repo.corp.internal.`
4. Open Workflows.
5. Create a lab-safe request.
6. Review risk/diff.

Expected result:

- DNS data is visible.
- Request has clear status.

Feedback to record:

- Missing form fields.
- Confusing validation messages.

### DNS Operator Exercise

Goal: monitor DNS and node health.

Steps:

1. Open Ops.
2. Review metrics and alerts.
3. Open Fleet.
4. Inspect node health.
5. Open Topology and review replication state.

Expected result:

- Health and replication state are understandable.

Feedback to record:

- Any alert text that is hard to interpret.

### Auditor Exercise

Goal: gather read-only evidence.

Steps:

1. Open Audit.
2. Review integrity status.
3. Open Security & Compliance.
4. Review compliance summary.
5. Open Backup page and inspect evidence.

Expected result:

- Evidence is visible without mutation.
- Secrets are not exposed.

Feedback to record:

- Any action that appears incorrectly available to Auditor.

### App Owner Exercise

Goal: request a DNS record.

Steps:

1. Open Requests or Workflows.
2. Create a record request.
3. Include reason and owner context.
4. Submit.
5. Track status.

Expected result:

- Request is created.
- App Owner cannot access topology, security, or backup administration.

Feedback to record:

- Whether the request form is understandable.

## 23. Trainer Script

### 30-Minute Version

1. 5 minutes: Explain HexDNS Airgap and UAT scope.
2. 5 minutes: Show login, API mode, mock mode, and roles.
3. 8 minutes: Walk through DNS Operations, Zones, Records, and Workflow.
4. 5 minutes: Show Topology, TSIG replication, and node health.
5. 4 minutes: Show Backup, Audit, Security, and Ops.
6. 3 minutes: Review limitations and collect questions.

Key message:

```text
This RC is ready for internal UAT/demo. It is not production GA.
```

### 60-Minute Version

1. 10 minutes: Product overview and architecture.
2. 10 minutes: Role model and navigation.
3. 15 minutes: DNS request-to-approval workflow.
4. 10 minutes: HA topology, TSIG, AXFR/IXFR, and failover proof.
5. 10 minutes: Backup, audit, compliance, observability.
6. 5 minutes: UAT checklist and limitations.

### 2-Hour Workshop Version

1. 15 minutes: Product overview and glossary.
2. 15 minutes: Architecture and lab stack.
3. 20 minutes: App Owner and DNS Admin workflow exercises.
4. 15 minutes: DNS Operator monitoring exercise.
5. 15 minutes: Auditor evidence exercise.
6. 15 minutes: HA and replication walkthrough.
7. 15 minutes: Backup/DR/support and security/compliance walkthrough.
8. 15 minutes: UAT feedback collection.
9. 5 minutes: Production GA blockers and next phase.

## 24. Quick Reference Tables

### Role-To-Page Table

| Page | Platform Admin | DNS Admin | DNS Operator | Auditor | App Owner |
|---|---:|---:|---:|---:|---:|
| Overview | Yes | Yes | Yes | Yes | Yes |
| DNS Operations | Yes | Yes | Yes | Yes/read-only | No/limited |
| Zones | Yes | Yes | Yes/limited | Yes/read-only | No |
| Records Search | Yes | Yes | Yes | Yes/read-only | No/limited |
| Workflows | Yes | Yes | Yes | No/read-only if exposed | Yes |
| Requests | Yes | Yes | Yes | No/read-only if exposed | Yes |
| Fleet/Nodes | Yes | Yes | Yes | No/limited | No |
| Topology | Yes | Yes | Yes | Limited/read-only | No |
| Security & Compliance | Yes | No/limited | No | Yes | No |
| Audit | Yes | No/limited | No | Yes | No |
| Backup/DR | Yes | Yes | No/limited | Yes/read-only | No |
| Ops | Yes | Yes | Yes | Yes/read-only | No/limited |
| Release/UAT | Yes | Limited | Limited | Limited | No/limited |
| Settings | Yes | No | No | No | No |

### Page-To-Purpose Table

| Page | Purpose |
|---|---|
| Login | Sign in or choose mock role. |
| Overview | High-level command center. |
| DNS Operations | DNS operating surface. |
| Zones | Manage zones. |
| Records Search | Find records. |
| Workflows | Manage change flow. |
| Requests | Track requests. |
| Fleet/Nodes | Inspect agents and node health. |
| Topology | Review HA topology and replication. |
| Security & Compliance | Review security posture. |
| Audit | Review audit integrity and exports. |
| Backup/DR | Backup, restore planning, support bundles. |
| Ops | Metrics, alerts, diagnostics, acceptance. |
| Release/UAT | RC readiness and limitation state. |
| DNSSEC | DNSSEC foundation status. |
| Secure DNS | DoT/DoH/DoQ foundation status. |
| Integrations | Enterprise identity foundation. |
| Settings | Platform settings and notices. |

### Action-To-Role Table

| Action | Primary roles |
|---|---|
| Request DNS record | App Owner, DNS Admin, Platform Admin |
| Review DNS request | DNS Admin, Platform Admin |
| Approve request | DNS Admin, Platform Admin where permitted |
| Execute lab workflow | DNS Admin, Platform Admin where enabled |
| Inspect node health | DNS Operator, DNS Admin, Platform Admin |
| Create enrollment token | Platform Admin, DNS Admin where permitted |
| Review audit | Auditor, Platform Admin |
| Create backup | Platform Admin, DNS Admin where permitted |
| Create support bundle | Platform Admin, DNS Admin where permitted |
| Run acceptance | Platform Admin, DNS Admin where permitted |
| Review compliance | Platform Admin, Auditor, Security Reviewer |

### Status Badge Meaning Table

| Badge | Meaning |
|---|---|
| Healthy | Check passed or system appears normal. |
| Warning | Action needed soon or foundation/limitation exists. |
| Degraded | Service works with reduced confidence or partial failure. |
| Failed | Check failed and needs investigation. |
| Unknown | No current evidence. |
| Mock | Data is demo/mock data. |
| API/Live | Browser is using Manager API data. |
| Foundation | Capability is modeled or planned but not production-complete. |
| Disabled | Capability exists but is turned off by default. |

### Risk Level Meaning Table

| Risk | Meaning |
|---|---|
| Low | Routine or narrow change. |
| Medium | Needs review; may affect important names. |
| High | Could affect multiple users or services. |
| Critical | Broad or dangerous change; requires strong review and rollback planning. |

### DNS Record Type Table

| Type | Use |
|---|---|
| A | IPv4 address. |
| AAAA | IPv6 address. |
| CNAME | Alias. |
| TXT | Text metadata or validation. |
| MX | Mail routing. |
| SRV | Service discovery. |
| PTR | Reverse DNS. |
| CAA | Certificate authority policy. |

## 25. Final UAT Readiness Statement

HexDNS Airgap `0.22.0-rc3` is ready for internal UAT and demo use with disclosed limitations.

It is not production GA.

During UAT, users can evaluate:

- Admin Console login and navigation.
- API mode and mock mode.
- Role-based page visibility.
- DNS zones and records.
- Change workflow and rollback guardrails.
- Agent/node health.
- HA topology and TSIG-secured replication proof.
- Backup, restore plan, support bundle, and observability.
- Security, audit, compliance, DNSSEC foundation, secure DNS foundation, and identity foundation.

Do not claim:

- Complete production install/upgrade/rollback.
- Complete production restore execution.
- Complete enterprise SSO/MFA.
- Complete production DNSSEC.
- Complete live production secure DNS.
- Complete production HA orchestration.

How to give feedback:

1. Identify your role.
2. Name the page and workflow.
3. Describe what you expected.
4. Describe what happened.
5. Note whether it blocks UAT, production readiness, or only usability.

Recommended next phase after UAT:

- Close production installer execution.
- Certify production service reload and restore.
- Finalize key custody.
- Complete enterprise identity runtime.
- Complete production DNSSEC and secure DNS proof.
- Add production HA orchestration.
- Add performance, scale, chaos, legal, and security GA evidence.

## Source Documents Used

This manual was prepared from current HexDNS `0.22.0-rc3` repository documentation and implementation evidence, including:

- `docs/product/README.md`
- `docs/release/FINAL_RC_REPORT.md`
- `docs/release/RC3_CHANGELOG.md`
- `docs/release/UAT_GUIDE.md`
- `docs/release/OPERATOR_QUICKSTART.md`
- `docs/release/DEMO_SCRIPT.md`
- `docs/release/CLIENT_DEPLOYMENT_SUMMARY.md`
- `docs/release/UAT_VS_PRODUCTION_READINESS.md`
- `docs/release/ACTUAL_USE_READINESS_AUDIT.md`
- `docs/release/FEATURE_COMPLETION_MATRIX.md`
- `docs/release/PRODUCTION_GAP_REGISTER.md`
- `docs/frontend/FINAL_FRONTEND_RUNTIME_CERTIFICATION.md`
- `docs/frontend/PLAYWRIGHT_E2E_RESULTS.md`
- `docs/frontend/USER_JOURNEY_COVERAGE_MATRIX.md`
- `docs/operations/HA_TOPOLOGY.md`
- `docs/operations/FAILOVER_RUNBOOK.md`
- `docs/operations/ZONE_REPLICATION.md`
- `docs/operations/TSIG_KEY_MANAGEMENT.md`
- `docs/operations/SECURITY_HARDENING.md`
- `docs/operations/AUDIT_INTEGRITY.md`
- `docs/operations/BACKUP_ENCRYPTION.md`
- `docs/operations/DNSSEC.md`
- `docs/operations/SECURE_DNS_TRANSPORTS.md`
- `docs/operations/OBSERVABILITY.md`
- `docs/operations/ACCEPTANCE_CHECKS.md`
- `docs/operations/DIAGNOSTICS.md`
- `hexdns-console/src/routes/`
- `hexdns-console/src/lib/role.tsx`
- `services/manager-api/openapi/openapi.yaml`
# HEXDNS-IAM-USER-PROVISIONING User Addendum

Platform Admins can use Security > Users to review HexDNS human users, create local users, update profile details, replace assigned roles, and enable or disable accounts. The role list comes from the Manager role catalog and uses the canonical names `Platform Admin`, `DNS Admin`, `DNS Operator`, `Auditor`, and `App Owner`.

Granting `Platform Admin` requires an elevation confirmation. Disabling a user requires confirmation, and the Manager rejects self-disable or disabling the final active Platform Admin. Auditors and non-security roles can review only the data allowed by Manager RBAC.

# DNS Queries Received User Addendum

Users with `ops:read` open **Overview** to review DNS Queries Received. The range buttons select 1 hour, 6 hours, 1 day, 7 days, or 30 days; site and plane controls prevent recursive client demand from being confused with authoritative workload.

The KPI total is an estimate derived from Prometheus counters. `GOOD` indicates fresh coverage. `PARTIAL` names incomplete target coverage, `STALE` retains the last sample with its timestamp, and `UNAVAILABLE` shows no numeric value. A displayed zero means valid samples covered the range and measured no traffic.

Operators use Grafana for local troubleshooting, while browser users use the Manager-backed overview. Per-zone and per-name analytics are unavailable unless a later privacy-approved detailed analytics phase is deployed.
