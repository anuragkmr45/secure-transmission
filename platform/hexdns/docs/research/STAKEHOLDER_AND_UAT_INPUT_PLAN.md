# Stakeholder And UAT Input Plan

Purpose: identify the decisions and feedback needed before final HexDNS Airgap BRD, PRD, and TRD authoring.

Current product state: `v0.22.0-rc3` is internal UAT/demo ready and not production GA.

## 1. Stakeholder Input Matrix

| Stakeholder | Questions to ask | Decisions they own | Document sections influenced | UAT feedback to capture |
|---|---|---|---|---|
| Product owner | What market/customer segment is primary? Is the next target UAT, pilot, or GA? What is MVP vs future? | Scope, personas, release goals, prioritization. | BRD objectives, PRD scope/personas, roadmap. | Whether UAT validates business value and user journeys. |
| Platform Admin | What platform controls are mandatory before pilot? What admin workflows must be complete? | Platform administration, release gates, operational sign-off. | BRD stakeholder requirements, PRD admin requirements, TRD operations. | Admin console usability, readiness evidence, missing controls. |
| DNS Admin | Which DNS workflows are required for real operations? Which record types and policies are mandatory? | DNS feature priorities, workflow details, zone/record policies. | PRD DNS requirements, TRD DNS provider requirements. | DNS CRUD, workflow, risk/diff, replication, record validation. |
| DNS Operator | What day-2 operations must be safe and fast? What alerts and rollback evidence are required? | Operational workflow, monitoring, rollback expectations. | PRD operator journeys, TRD observability/reload/rollback. | Node health, service health, alerts, acceptance checks. |
| Auditor | What evidence is required for audit sign-off? What exports and retention are expected? | Audit evidence, read-only workflow, retention expectations. | BRD compliance, PRD audit pages, TRD audit integrity/export. | Audit integrity, export/anchor, support bundle redaction. |
| Security team | What auth, identity, MFA, encryption, and custody controls are mandatory? | Security gates, identity scope, key custody, secret handling. | BRD risk/compliance, PRD security behavior, TRD security controls. | RBAC, secret redaction, break-glass, TSIG/backup custody. |
| Infrastructure/SRE team | What deployment targets and operational runbooks are supported? What HA model is required? | OS/container runtime, install/upgrade/reload/restore/HA requirements. | BRD transition requirements, TRD deployment/operations/NFRs. | Lab realism, installer dry-run gaps, reload/restore concerns. |
| App Owner/developer | What request workflow is usable? What fields are required to submit a useful DNS request? | Request form usability, ownership fields, notification expectations. | PRD personas, UX, workflow requirements. | Request creation, status tracking, rejection feedback. |
| Release/installer owner | What is the official packaging and validation path? What artifacts must ship? | Bundle format, installer scope, release checklist, RC/GA gates. | BRD release scope, TRD bundle/installer, PRD Release/UAT. | Bundle validation, installer acceptance, documentation gaps. |
| Compliance/legal | What license, SBOM, audit, support, and data handling evidence is required? | Legal release gates, SBOM/license obligations, compliance claims. | BRD legal/compliance, TRD release/security. | Evidence completeness, wording risk, export needs. |
| Support/operations | What evidence is needed to troubleshoot customer issues? What should a support bundle include/exclude? | Support bundle policy, diagnostics, escalation flow. | PRD support workflows, TRD diagnostics/support. | Support bundle content, redaction, troubleshooting clarity. |

## 2. Interview / Questionnaire Sections

### Business Value

1. What business problem is the product expected to solve first?
2. Which customer segment is primary for GA?
3. Which business risks must be reduced before pilot?
4. What metrics prove success: faster DNS change review, fewer incidents, audit readiness, deployment confidence, or reduced manual work?
5. Is the product expected to replace an existing internal DNS process or augment it?

### Operational Workflow

1. What is the current DNS change process?
2. Who can request, approve, execute, and roll back DNS changes?
3. What fields are required for every DNS request?
4. What is the expected emergency process?
5. Which actions must remain disabled by default?

### DNS Safety

1. Which record types must be supported for GA?
2. What validation rules are mandatory?
3. What names or zones are considered critical?
4. What risk scoring rules are required?
5. What rollback proof is sufficient?

### HA Expectations

1. Is single-site HA enough for MVP or must two-site HA be supported?
2. Is hidden primary mandatory?
3. Which failover scenarios must be tested?
4. Is anycast, VRRP, or manual failover required for GA?
5. What replication SLOs are acceptable?

### Identity Requirements

1. Is local auth acceptable for MVP?
2. Is LDAP/AD required for GA?
3. Is OIDC required for GA?
4. Is MFA mandatory for all roles or only privileged roles?
5. How should group-to-role mapping work?

### Compliance Requirements

1. What audit retention is required?
2. Is local audit anchoring enough or is WORM/notary required?
3. What compliance report format is required?
4. What evidence should support bundles include?
5. What evidence must never be exported?

### Installer / Deployment Requirements

1. What operating systems are officially supported?
2. Is Docker Compose acceptable or is systemd/package installation required?
3. What ports are allowed or forbidden?
4. What offline artifact format is required?
5. What rollback behavior is required for failed install or upgrade?

### Support / Backup / DR Requirements

1. How often must backups run?
2. What encryption mode is required?
3. Who owns backup keys?
4. What restore RTO/RPO is required?
5. What DR drill evidence is needed?

### Frontend Usability

1. Can each role find the pages they need?
2. Are dangerous actions clearly labeled and confirmed?
3. Are mock/foundation/API states clear?
4. Are error states understandable?
5. Which advanced editors are required before pilot?

## 3. Decisions Required Before Final Documents Are Locked

| Decision | Owner | Needed for |
|---|---|---|
| UAT-only vs pilot vs production GA scope | Product owner | BRD/PRD/TRD scope and readiness claims |
| Primary customer/persona priorities | Product owner | PRD personas and roadmap |
| Supported deployment model | Infrastructure/SRE, Release owner | TRD install/upgrade/support requirements |
| Production identity requirement | Security team | PRD/TRD auth requirements |
| Production key custody model | Security, Operations | TRD backup/TSIG/secret requirements |
| Restore execution scope | Operations, Backup owner | BRD continuity, TRD DR requirements |
| DNSSEC GA requirement | DNS Admin, Security | PRD/TRD DNSSEC scope |
| Secure DNS GA requirement | DNS Admin, Security, Infrastructure | PRD/TRD secure DNS scope |
| HA topology and failover scope | Infrastructure/SRE, DNS Admin | BRD resilience, PRD HA, TRD topology |
| SBOM/license/legal release gate | Compliance/legal | BRD compliance and release gates |

## 4. UAT Evidence To Capture

For each UAT session, capture:

- Participant role.
- Pages tested.
- Workflow tested.
- Expected result.
- Actual result.
- Severity.
- Whether the issue blocks UAT, pilot, or production GA.
- Screenshot or log reference if available.
- Requirement ID if already mapped.

## 5. Recommended Review Order

1. Product owner approves scope and primary personas.
2. DNS Admin and Platform Admin validate core product journeys.
3. Security and Auditor validate security/compliance assumptions.
4. Infrastructure/SRE validates deployment, HA, restore, and operations assumptions.
5. Release/legal validates bundle, SBOM, and customer-facing claims.
6. UAT team validates the proposed acceptance scenarios.

