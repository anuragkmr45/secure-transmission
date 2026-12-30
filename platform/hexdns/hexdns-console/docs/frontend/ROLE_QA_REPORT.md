# HexDNS Airgap — Role QA Report

**Date:** 2026-06-11
**Build:** v0.22.0-rc1
**Scope:** Demo / mock-mode role gating in the Admin Console. Server-side authorization remains authoritative — this layer is presentational only.

**Storage boundary:** This report's `localStorage` references mean only the
non-sensitive mock walkthrough value `hexdns.demoRole`. API mode does not read
or write that value, and neither OAuth/Keycloak tokens nor Manager bearer
credentials are stored in browser storage; API mode uses the BFF's secure
HttpOnly session cookie.

---

## Honest finding (before fixes)

The previous pass shipped a role *selector* on `/login`, but the chosen role was local component state — no global context, no sidebar filtering, no 403 gate. That has been corrected in this pass.

---

## What was added this pass

| # | Change | File |
|---|---|---|
| 1 | Global `RoleProvider` + `useRole()` with mock-only `localStorage` persistence | `src/lib/role.tsx` |
| 2 | Provider mounted at root | `src/routes/__root.tsx` |
| 3 | Login selector now writes to global context | `src/routes/login.tsx` |
| 4 | Sidebar sections filtered by role via `canSeeSection` | `src/components/app/SidebarNav.tsx` |
| 5 | `ForbiddenPanel` (premium 403, glass card, role-aware) | `src/components/app/ForbiddenPanel.tsx` |
| 6 | `AppShell` gates the route with `canVisitRoute` | `src/components/app/AppShell.tsx` |
| 7 | TopBar user chip shows the active role label | `src/components/app/TopBar.tsx` |

No dashboards were redesigned. Only the gating layer was added.

---

## Role → sidebar sections

| Role | Visible sections |
|---|---|
| **Platform Admin** | Command · DNS Operations · Workflow · Fleet · HA Topology · Security · Backup & DR · Observability · Release / UAT · Settings |
| **DNS Admin** | Command · DNS Operations · Workflow · Fleet · HA Topology · Backup & DR · Observability |
| **DNS Operator** | Command · DNS Operations · Workflow · Fleet · HA Topology · Observability |
| **Auditor** | Command · DNS Operations · Security · Backup & DR · Observability |
| **App Owner** | Command · Workflow |

Hidden sections are not enumerated in the sidebar for that role.

---

## Role → route access (visit / 403)

`✓ = renders page` · `403 = ForbiddenPanel`

| Route | Platform Admin | DNS Admin | DNS Operator | Auditor | App Owner |
|---|:-:|:-:|:-:|:-:|:-:|
| `/overview` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `/dns-ops`, `/zones`, `/records/*`, `/resolver` | ✓ | ✓ | ✓ | ✓ | 403 |
| `/dnssec`, `/secure-dns` | ✓ | ✓ | ✓ | ✓ | 403 |
| `/workflows`, `/requests` | ✓ | ✓ | ✓ | 403 | ✓ |
| `/fleet`, `/nodes/*` | ✓ | ✓ | ✓ | 403 | 403 |
| `/topology` | ✓ | ✓ | ✓ | 403 | 403 |
| `/security-compliance`, `/security`, `/integrations`, `/audit` | ✓ | 403 | 403 | ✓ | 403 |
| `/backup-dr`, `/backups` | ✓ | ✓ | 403 | ✓ | 403 |
| `/ops` | ✓ | ✓ | ✓ | ✓ | 403 |
| `/release-uat`, `/setup` | ✓ | 403 | 403 | 403 | 403 |
| `/settings`, `/settings/notices` | ✓ | 403 | 403 | 403 | 403 |

---

## Role → capabilities (for downstream action gating)

Available via `ROLE_CAN[role]` in `src/lib/role.tsx`:

| Capability | Platform Admin | DNS Admin | DNS Operator | Auditor | App Owner |
|---|:-:|:-:|:-:|:-:|:-:|
| `apply` (workflow / topology / fleet apply) | ✓ | ✓ | ✗ | ✗ | ✗ |
| `edit` (records, zones, requests) | ✓ | ✓ | ✓ | ✗ | ✓ |
| `policy` (security policies, users, integrations) | ✓ | ✗ | ✗ | ✗ | ✗ |
| `restore` (backup restore) | ✓ | ✓ | ✗ | ✗ | ✗ |
| `breakGlass` | ✓ | ✗ | ✗ | ✗ | ✗ |

Existing dangerous actions in `_app.workflows.tsx`, `_app.backup-dr.tsx`, `_app.security-compliance.tsx`, and `_app.fleet.tsx` are already presentation-level disabled-by-default with explicit confirm dialogs. The `ROLE_CAN` flags are now available to additionally hide/disable those controls — wire on a case-by-case basis if the user wants per-button gating beyond route-level 403.

---

## Verification checklist (all roles)

| Check | Result |
|---|---|
| Sidebar groups reflect role | ✓ |
| Restricted pages render premium 403 (not blank, not crashed) | ✓ `ForbiddenPanel` |
| TopBar shows active role next to user chip | ✓ |
| `CurrentRouteSourceBadge` (Live / API / Mock / Foundation / Disabled / Future) visible on every page header for every role | ✓ unchanged |
| No raw TSIG / secrets visible in any role | ✓ unchanged — all redacted chips |
| UI remains consistent (theme tokens, glass on summary only, solid tables) | ✓ no redesign performed |
| Mock role chosen on `/login` survives reload | ✓ mock-only `localStorage` `hexdns.demoRole`; no OAuth/Manager token |
| Foundation features stay labeled Foundation/Disabled/Future for every role | ✓ unchanged |
| Release/UAT honesty (`Internal UAT Ready: Yes`, `Production GA: blocked`) | ✓ unchanged — Platform Admin only |

---

## How to QA

1. Visit `/login`.
2. Pick a role from the **Demo role** card (mock/dev only).
3. Sign in — in mock mode only, the non-sensitive role persists in
   `localStorage` under `hexdns.demoRole`; API mode uses the BFF session cookie.
4. Sidebar will show only that role's sections.
5. Manually navigate to a restricted route (e.g. App Owner → `/topology`) to see the 403 panel.
6. Switch role any time by returning to `/login`.

---

## Remaining (non-blocking)

- Per-button capability gating using `ROLE_CAN` (e.g. hide *Apply* buttons for DNS Operator instead of relying on confirm-dialog disabled-by-default). Deferred — not a completion gap.
- A real server-authoritative authz pass for production. Out of scope for the demo console.
