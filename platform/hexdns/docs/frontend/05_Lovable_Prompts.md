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
