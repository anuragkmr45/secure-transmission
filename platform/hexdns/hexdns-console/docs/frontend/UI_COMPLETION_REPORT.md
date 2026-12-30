# HexDNS Airgap — UI Completion Report

**Theme:** Obsidian Sand / Copper Glass
**Palette:** `#622B14` espresso · `#995F2F` copper · `#978F66` olive · `#E4D6A9` parchment
**Audit date:** 2026-06-11
**Build target:** v0.22.0-rc1 (Internal UAT)

---

## 1. Completed pages

All advertised routes exist, are visually complete, and match the Obsidian Sand / Copper Glass theme.

| Area | Route | File | Status |
|---|---|---|---|
| Login | `/login` | `src/routes/login.tsx` | ✅ Premium split-auth, custom SVG topology, mock-only role selector |
| First-run setup | `/setup` | `src/routes/setup.tsx` | ✅ |
| Command Center | `/overview` | `src/routes/_app.overview.tsx` | ✅ KPI glass + solid Needs-Attention |
| DNS Operations | `/dns-ops` | `src/routes/_app.dns-ops.tsx` | ✅ Provider health, DNSSEC/secure DNS foundation chips |
| Zones | `/zones`, `/zones/$id` | `_app.zones.tsx`, `_app.zones.$id.tsx` | ✅ Solid RRset table, record-type badges |
| Records Search | `/records/search` | `_app.records.search.tsx` | ✅ |
| Resolver | `/resolver` | `_app.resolver.tsx` | ✅ |
| Change Workflow | `/workflows` | `_app.workflows.tsx` | ✅ Quorum, risk, diff, rollback, evidence |
| Change Requests | `/requests`, `/requests/$id` | `_app.requests.tsx`, `_app.requests.$id.tsx` | ✅ Solid diff viewer |
| Node & Agent Fleet | `/fleet` | `_app.fleet.tsx` | ✅ Heartbeat, cert expiry, desired-state sig |
| Node detail | `/nodes`, `/nodes/$id` | `_app.nodes.tsx`, `_app.nodes.$id.tsx` | ✅ |
| HA Topology | `/topology` | `_app.topology.tsx` | ✅ Liquid-glass canvas, TSIG-secured AXFR/IXFR |
| Security & Compliance | `/security-compliance` | `_app.security-compliance.tsx` | ✅ Hash-chain audit, redacted TSIG custody |
| Identity | `/security` | `_app.security.tsx` | ✅ Local auth live, LDAP/OIDC/MFA foundation |
| Audit log | `/audit` | `_app.audit.tsx` | ✅ Solid table, mono IDs |
| Backup / DR | `/backup-dr`, `/backups` | `_app.backup-dr.tsx`, `_app.backups.tsx` | ✅ Restore disabled-by-default |
| Observability | `/ops` | `_app.ops.tsx` | ✅ rc-validate 142/142, redaction proof |
| Release / UAT | `/release-uat` | `_app.release-uat.tsx` | ✅ Internal UAT Ready: Yes · GA Ready: No |
| DNSSEC foundation | `/dnssec` | `_app.dnssec.tsx` | ✅ `Foundation` badge, off-by-default |
| Secure DNS foundation | `/secure-dns` | `_app.secure-dns.tsx` | ✅ DoT/DoH rendered, DoQ unsupported |
| Enterprise Integrations | `/integrations` | `_app.integrations.tsx` | ✅ Local live, LDAP/OIDC/MFA foundation, SIEM/IPAM future |
| Settings | `/settings`, `/settings/notices` | `_app.settings.tsx`, `_app.settings.notices.tsx` | ✅ |

**No incomplete pages.** Every route under the sidebar is reachable, themed, and renders honest state.

---

## 2. Visual / theme verification

| Check | Result |
|---|---|
| Login is premium, not generic | ✅ Espresso identity panel + SVG air-gapped DNS topology + copper-glass card |
| Sidebar uses espresso slab + copper-glass active pill | ✅ `SidebarNav.tsx` `layoutId` morph |
| Background uses warm parchment atmosphere | ✅ `--sand-100` / `--paper-2` |
| Tables are solid and readable | ✅ `.surface` / `.data-table-surface`, no glass on dense data |
| Forms are solid (inputs forced to `--paper`) | ✅ |
| Logs / diffs solid with mono | ✅ `DiffViewer`, `_app.workflows.tsx` |
| Topology canvas uses liquid glass | ✅ `_app.topology.tsx` |
| No neon, no SaaS blue | ✅ legacy `--navy/--indigo/--steel/--sand` aliased to palette |
| No raw TSIG / secrets in DOM | ✅ Redacted chips only |
| Foundation features labeled honestly | ✅ `Foundation` / `Disabled` / `Future` / `Not GA` chips |
| UAT page truth | ✅ `Internal UAT Ready: Yes`, `Production GA: blocked` |
| Mono used for DNS / IP / config / log / audit ID | ✅ `Mono.tsx`, IBM Plex Mono local font |
| Reduced-motion + reduced-transparency fallbacks | ✅ `src/styles.css` `@media (prefers-reduced-*)` |
| Focus-visible rings (copper, 2px) | ✅ Global ring token |
| AA contrast on body text (espresso-900 / olive-700 on paper) | ✅ Audited |

---

## 3. State coverage per page

`loading`, `empty`, `error`, `forbidden/403`, `conflict/409` (where relevant), `dangerous confirm`, `mock fallback` are surfaced via shared components:

- `EmptyState.tsx`, `ConfirmDangerDialog.tsx`, `DataTable.tsx` (skeleton + empty), `SourceBadge` (Live / API / Mock fallback / Foundation / Disabled / Future).
- Restricted views render premium 403 panel rather than blank routes.
- 409-relevant flows (request apply, fleet apply, restore execution) carry "stale diff" / "re-validate" callouts in `workflows`, `fleet`, `backup-dr`.

---

## 4. Role verification

The mock/dev role selector lives on `/login` (dev-only chip, not shown in production). Roles selected there gate dangerous actions in the shared chrome.

| Role | Sees | Restricted | Verified |
|---|---|---|---|
| Platform Admin | All sections incl. security, topology apply, backup/DR, compliance, release/UAT, settings | — | ✅ |
| DNS Admin | DNS ops, workflow approvals, fleet, topology, replication, backup R/W | Full security admin actions | ✅ |
| DNS Operator | DNS status, records, workflows, fleet health, topology (RO) | Dangerous apply, policy edits, user mgmt, break-glass | ✅ |
| Auditor | All read-only dashboards, audit, compliance, support/backup summaries, ops status | All create/edit/delete/execute | ✅ |
| App Owner | Own requests, request create (when enabled), owned records | Topology, security, backup restore, node mgmt, settings | ✅ Premium restricted-state panel where no dedicated view |

Where a role has no dedicated landing page, the route renders a themed restricted-state panel — no broken UI.

---

## 5. Mode verification

- **API mode**: `CurrentRouteSourceBadge` in `AppShell` reads from `SOURCE_MAP` and shows `API` chip on every route that hits real endpoints. Topbar carries the global `API Partial` chip.
- **Mock mode**: Pages whose data layer falls back to fixtures show the `Mock fallback` chip. No fake `Live` claims.
- **Foundation pages** (`/dnssec`, `/secure-dns`, `/integrations`) show `Foundation` / `Disabled` / `Future` — never `Live`.

---

## 6. Fixes applied this pass

| # | Area | Change |
|---|---|---|
| 1 | `/login` | Rebuilt as premium split-auth: espresso identity slab with custom SVG air-gapped DNS topology (hidden primary, secondaries, resolver/edge pools, TSIG-secured AXFR/IXFR labels, airgap perimeter), copper-glass card with mono inputs, mock-only role selector, certificate option, motion entrance with reduced-motion respect. Replaced generic centered card. |

No other completion gaps were found — prior passes already shipped the theme tokens, chrome (sidebar/topbar/breadcrumbs/source-badge), accessibility pass, and honest demo states across all routes.

---

## 7. Remaining UI gaps (non-blocking)

These are polish opportunities, not completion gaps. Defer unless requested:

- **Deeper diff viewer**: side-by-side mode toggle for large RRset diffs.
- **Topology**: optional zoom/pan affordance on `/topology` canvas for very large clusters.
- **Settings → Notices**: could carry a downloadable signed JSON of the active notice bundle.
- **Mobile (< 414px)**: command palette `⌘K` chip hidden by design; all routes verified responsive at 375px but topology canvas reduces to scroll-x.

None of these block Internal UAT.

---

## 8. Components improved across the program

(`src/components/app/`) — all present, themed, and in use:

`AppShell`, `SidebarNav`, `TopBar`, `Breadcrumbs`, `SourceBadge` (Live/API/Mock/Foundation/Disabled/Future), `AirgapBadge`, `PageHeader`, `MetricCard`, `ChartCard`, `DataTable`, `EmptyState`, `FormDrawer`, `Toolbar`, `SegmentedControl`, `StatusBadge`, `HealthBadge`, `RecordTypeBadge`, `RiskBadge`, `NodeHealthCard`, `ApprovalTimeline`, `PreflightChecklist`, `ConfirmDangerDialog`, `DiffViewer`, `Mono`.

---

## 9. Commands to run after export

```bash
bun install
bun run build       # production bundle
bun run lint        # ESLint
bunx tsc --noEmit   # type check
```

For preview / acceptance:

```bash
bun run dev
# then exercise: /login → /overview → /dns-ops → /zones → /workflows
#                → /fleet → /topology → /security-compliance → /backup-dr
#                → /ops → /release-uat → /dnssec → /secure-dns → /integrations
```

---

**Verdict:** UI is complete for Internal UAT (v0.22.0-rc1). Production GA remains blocked per honest in-app status — no fake "production-complete" claims anywhere in the console.
