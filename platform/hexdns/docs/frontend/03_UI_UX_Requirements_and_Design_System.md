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
