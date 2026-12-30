# HexDNS Airgap — UI Audit & Completion Plan (PLAN MODE)

Build: v0.22.0-rc1 · Theme: Obsidian Sand / Copper Glass · Palette: #622B14 espresso · #995F2F copper · #978F66 olive · #E4D6A9 parchment. No code changes in this turn.

---

## 1. Verdict at a glance

| Dimension | Status |
|---|---|
| Route coverage (20+ pages) | Complete |
| Premium theme consistency | Complete — Obsidian Sand applied across shell, login, dashboards |
| Login uniqueness | Complete — split-auth + SVG air-gapped topology, mock-only role selector |
| Role-aware shell (sidebar/route gate/403) | Complete — `RoleProvider` + `canVisitRoute` + `ForbiddenPanel` |
| API / Mock mode badges | Complete — `SourceBadge` chips on every data surface |
| Honest Foundation / Disabled / Future labels | Complete — DNSSEC/Secure DNS/Integrations honest |
| UAT truth (Internal Yes / GA No) | Complete |
| Raw secrets | None in DOM (TSIG redacted) |
| **Remaining gaps** | **Premium polish + role-aware action gating + state coverage holes (see §4)** |

UI is **UAT-ready** for the Internal UAT gate, but **not yet "infrastructure-grade premium"** in a few specific places listed below.

---

## 2. Page-by-page audit

Legend: ✅ complete · ◐ polish gap · ✗ functional gap

| # | Page | Visual | Loading | Empty | Error | 403 | 409 | Confirm | Resp | A11y | Notes |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `/login` | ✅ | ✅ | n/a | ◐ | n/a | n/a | n/a | ◐ | ✅ | No inline auth-fail toast; <414px panel hides topology — acceptable |
| 2 | Sidebar / TopBar | ✅ | n/a | n/a | n/a | n/a | n/a | n/a | ◐ | ✅ | No mobile drawer (`<768px` sidebar hidden, no hamburger) |
| 3 | `/overview` Command Center | ✅ | ✅ | ✅ | ✅ | ✅ | n/a | n/a | ✅ | ✅ | Live activity rail is static — label as "demo timeline" or wire to mock stream |
| 4 | `/dns-ops` | ✅ | ✅ | ✅ | ◐ | ✅ | n/a | ✅ | ✅ | ✅ | Provider error state visually identical to warning |
| 5 | `/zones`, `/zones/$id` | ✅ | ✅ | ✅ | ◐ | ✅ | ◐ | ✅ | ✅ | ✅ | No 409 (concurrent edit) banner on RRset edit |
| 6 | `/records/search` | ✅ | ✅ | ✅ | ◐ | ✅ | n/a | n/a | ✅ | ✅ | No "no results" illustration variant |
| 7 | `/workflows`, `/requests`, `/requests/$id` | ✅ | ✅ | ✅ | ✅ | ✅ | ◐ | ✅ | ✅ | ✅ | Apply button visible to all roles — should be **disabled** for `dns-operator`/`auditor`/`app-owner` |
| 8 | `/fleet`, `/nodes`, `/nodes/$id` | ✅ | ✅ | ✅ | ✅ | ✅ | n/a | ✅ | ✅ | ✅ | Drain/cordon buttons not gated by `ROLE_CAN.apply` |
| 9 | `/topology` | ✅ | ✅ | ✅ | ◐ | ✅ | n/a | ✅ | ◐ | ◐ | No zoom/pan affordance; nodes not keyboard-focusable |
| 10 | `/security-compliance`, `/security`, `/integrations` | ✅ | ✅ | ✅ | ✅ | ✅ | n/a | ✅ | ✅ | ✅ | OK |
| 11 | `/audit` | ✅ | ✅ | ✅ | ✅ | ✅ | n/a | n/a | ✅ | ✅ | OK |
| 12 | `/backup-dr`, `/backups` | ✅ | ✅ | ✅ | ✅ | ✅ | n/a | ✅ | ✅ | ✅ | "Restore" not gated by `ROLE_CAN.restore` in UI |
| 13 | `/ops` | ✅ | ✅ | ✅ | ✅ | ✅ | n/a | n/a | ✅ | ✅ | OK |
| 14 | `/release-uat` | ✅ | ✅ | n/a | ✅ | ✅ | n/a | n/a | ✅ | ✅ | Honest GA=No |
| 15 | `/settings`, `/settings/notices` | ✅ | ✅ | ✅ | ✅ | ✅ | n/a | ✅ | ✅ | ✅ | OK |
| 16 | `/dnssec`, `/secure-dns` | ✅ | ✅ | ✅ | ✅ | ✅ | n/a | n/a | ✅ | ✅ | Foundation badge correct |

---

## 3. Role-based UI verification

Source: `src/lib/role.tsx` (`ROLE_SECTIONS`, `ROLE_ROUTES`, `ROLE_CAN`).

| Role | Sidebar | Route gate (403) | Action gating in pages |
|---|---|---|---|
| Platform Admin | All 10 sections ✅ | Open ✅ | All actions ✅ |
| DNS Admin | DNS/Workflow/Fleet/Topology/Backup/Obs ✅ | Security/Audit/UAT blocked ✅ | Apply/restore visible ✅ |
| DNS Operator | DNS/Workflow/Fleet/Topology/Obs ✅ | Security/Audit/Backup blocked ✅ | **✗ Apply/drain/cordon not disabled in page bodies** |
| Auditor | DNS/Security/Backup/Obs read views ✅ | Workflow/Fleet/Topology/UAT/Settings blocked ✅ | **✗ Edit/Apply/Restore buttons still rendered in allowed pages** |
| App Owner | Command + Workflow only ✅ | Everything else blocked ✅ | **✗ Can see "Approve" / "Execute" on requests** |

**Gap:** route gating works; **in-page action gating does not** — primary/destructive buttons need to call `useRole()` + `ROLE_CAN` and render `disabled` with a tooltip ("Requires DNS Admin"), not be hidden.

---

## 4. Premium / polish gaps (the "not generic" bar)

1. **Login** — auth error path is silent on bad creds; need a single inline copper-glass error chip + input shake (reduced-motion safe).
2. **Mobile shell** — `<768px` has no nav at all. Need a copper-glass top drawer + hamburger; current breakpoint makes the app unusable on phones.
3. **TopBar search** — placeholder only, no command-palette. A `⌘K` palette already implied by the `⌘K` chip — needs the actual dialog (zones/records/nodes/requests fuzzy search over mock data).
4. **Topology canvas** — static. Add subtle copper IXFR pulse along edges + keyboard focus rings on nodes + zoom/pan toolbar (no neon).
5. **DiffViewer** — unified only. Add side-by-side toggle for RRset / config diffs (workflows, requests/$id).
6. **Empty states** — generic `EmptyState` reused everywhere. Three contexts deserve bespoke art: zones (no zones), records search (no match), audit (filter empty).
7. **Live activity rail (Overview)** — visually static; tag as "demo stream" or animate a single-row insert every ~6s with reduced-motion guard.
8. **Forbidden panel** — premium, but lacks the role's `ROLE_LABEL` and a "Switch role (mock)" affordance in mock mode.
9. **Settings → Notices** — downloadable signed JSON is a placeholder link; show file size / signature fingerprint chip.
10. **Toast surface** — `sonner` default styling; should adopt copper-glass surface to match.

---

## 5. Accessibility & readability

- Focus rings: copper 2px present globally ✅
- Contrast: parchment-on-espresso ≈ 11:1 ✅; copper-on-parchment for body text deliberately avoided ✅
- **Gap:** topology SVG nodes lack `role="button"` + `tabindex="0"` + visible focus state.
- **Gap:** segmented controls rely on color alone for active state — add `aria-pressed` and a 1px copper underline.
- **Gap:** `prefers-reduced-transparency` honored in `styles.css` but topology liquid-glass layer still blurs — add a fallback flat fill.

---

## 6. API mode / mock mode gaps

- `SourceBadge` renders on every page header ✅
- `/dns-ops` shows `API` per-provider chip ✅
- **Gap:** Foundation pages (`/dnssec`, `/secure-dns`) should never carry an `API` chip; verify all surfaces show `Foundation` / `Mock fallback` only.
- **Gap:** On API failure, pages currently silently fall back to mock — add a one-line copper notice "Live endpoint unreachable — showing mock fallback" at the top of the page (dismissible).

---

## 7. Animation / motion rules to enforce

- Sidebar active pill: spring 380/32 ✅
- Login entrance: ease-out 480ms ✅
- New: IXFR edge pulse 4s loop, opacity 0.25→0.55
- New: KPI count-up on Overview mount (250ms), reduced-motion → static
- New: Toast slide-in 220ms copper-glass

---

## 8. Exact fixes — in implementation order

```text
P0  Role-aware action gating
    ├─ useRole + ROLE_CAN guard on:
    │   - workflows: Approve / Execute / Rollback
    │   - requests/$id: Approve / Reject / Execute
    │   - fleet & nodes/$id: Drain / Cordon / Restart agent
    │   - backups: Restore
    │   - zones/$id: Create / Edit / Delete RRset
    └─ Disabled state + tooltip "Requires <role>"

P0  Mobile nav drawer (<768px) — hamburger in TopBar + copper-glass sheet

P1  Inline auth-error chip on /login + reduced-motion shake

P1  Command palette dialog wired to ⌘K (zones, records, nodes, requests)

P1  API→mock fallback notice banner component

P2  Topology polish: IXFR pulse, keyboard-focusable nodes, zoom/pan toolbar

P2  DiffViewer side-by-side toggle

P2  Bespoke empty states (zones, records search, audit)

P3  Toast theme to copper-glass
P3  Overview KPI count-up + live activity demo stream
P3  Forbidden panel: show current role + mock-mode role switcher link
P3  Settings/notices: signature fingerprint chip + file size
```

---

## 9. What must NOT change

- Route structure under `src/routes/` and `routeTree.gen.ts` (do not hand-edit)
- `RoleProvider` API and `ROLE_CAN` matrix (extend, don't redefine)
- API integration layer / mock data shape (`src/lib/mock/*`)
- Honest status labels: never relabel Foundation/Disabled/Future as Live
- UAT page truth (`Internal UAT Ready: Yes`, `Production GA: No`)
- TSIG / secret redaction
- Palette tokens in `src/styles.css` (espresso/copper/olive/parchment)
- Login split-auth layout & SVG topology

---

## 10. Deliverables after implementation

- Updated `docs/frontend/UI_COMPLETION_REPORT.md` (close gaps in §4 / §6)
- Updated `docs/frontend/ROLE_QA_REPORT.md` (in-page action gating matrix)
- Post-export verification: `bun install && bun run build && bun run lint && bunx tsc --noEmit`

No code changes were made in this audit turn. Approve to proceed with P0 fixes.
