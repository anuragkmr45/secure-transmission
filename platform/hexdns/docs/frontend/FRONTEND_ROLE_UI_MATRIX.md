# Frontend Role UI Matrix

Source inspected:
- `hexdns-console/src/lib/role.tsx`
- `hexdns-console/src/components/app/AppShell.tsx`
- `hexdns-console/src/components/app/SidebarNav.tsx`
- current route files under `hexdns-console/src/routes`
- Manager RBAC/OpenAPI expectations from backend docs and API handlers

Current implementation note:

The current role system is a UI-only demo gate. `src/lib/role.tsx` explicitly notes that it is for client-side visibility and is not real authorization. It uses local storage and the login page demo role selector. In API mode, this must become a fallback only; real visibility should derive from `/api/v1/auth/me` permissions.

## Role Summary

| Role | Expected backend access | Current sidebar/route behavior | Dangerous action behavior | Restricted-state behavior | Status |
|---|---|---|---|---|---|
| Platform Admin | All sections and all administrative actions | `ROLE_SECTIONS` and `ROLE_ROUTES` allow all sections/routes | `ROLE_CAN` allows apply, edit, policy, restore, break-glass | Route-level forbidden state exists but is based on local role only | `PARTIAL` |
| DNS Admin | DNS operations, workflow, fleet/nodes, topology, backup/DR, ops; limited security/compliance | Allowed sections: overview, dns, workflow, fleet, topology, backup, ops, settings | `ROLE_CAN` allows apply/edit/policy but not restore/break-glass | No backend 403 mapping because API layer is missing | `PARTIAL` |
| DNS Operator | Operational DNS/workflow/fleet/topology read and limited operational actions; no security policy/user admin | Allowed sections: overview, dns, workflow, fleet, topology, ops | `ROLE_CAN` allows apply/edit but not policy/restore/break-glass | Read-only and mutation restrictions are not consistently enforced at component/action level | `PARTIAL` |
| Auditor | Read-only audit/compliance/ops/backups; no mutations | Allowed sections: overview, audit, ops, backup, security, settings | `ROLE_CAN` denies apply/edit/policy/restore/break-glass | Route-level access exists, but individual action hiding is incomplete because pages are mock/static | `PARTIAL` |
| App Owner | Own requests/owned records only; no topology/security/backup restore/node management/system settings | Allowed sections: overview, workflow only. Routes include overview, requests, workflows, request detail, settings | `ROLE_CAN` denies dangerous actions | Ownership filtering is not enforced because no API actor/owner data is wired | `PARTIAL` |

## Page Visibility Matrix

| Page / section | Platform Admin | DNS Admin | DNS Operator | Auditor | App Owner | Current evidence | Gap |
|---|---:|---:|---:|---:|---:|---|---|
| Overview | visible | visible | visible | visible | visible | `overview` section allowed for all roles | Data is fixture-backed; role is local only. |
| DNS Ops | visible | visible | visible | hidden | hidden | `dns` section allowed for Platform Admin, DNS Admin, DNS Operator | DNS mutations are not backed by real permissions. |
| Zones / zone detail | visible | visible | visible | hidden | hidden | routes included for DNS/admin/operator roles | No owner filtering or backend 403 handling. |
| Record search | visible | visible | visible | hidden | hidden | route included for DNS/admin/operator roles | Search data is mock. |
| Resolver | visible | visible | visible | hidden | hidden | route included for DNS/admin/operator roles | Resolver state is mock/static. |
| DNSSEC | visible | visible | visible | hidden | hidden | route included for DNS/admin/operator roles | DNSSEC status and enable/disable are static only. |
| Secure DNS | visible | visible | visible | hidden | hidden | route included for DNS/admin/operator roles | Secure DNS status is static only. |
| Workflows / requests | visible | visible | visible | hidden by section for Auditor, visible for App Owner | visible | workflow section allowed for Platform Admin, DNS Admin, DNS Operator, App Owner | Auditor may need read-only workflow/audit visibility depending product policy; App Owner ownership is not enforced. |
| Fleet / nodes | visible | visible | visible | hidden | hidden | fleet section allowed for Platform Admin, DNS Admin, DNS Operator | Node actions are not API/RBAC-backed. |
| Topology | visible | visible | visible | hidden | hidden | topology section allowed for Platform Admin, DNS Admin, DNS Operator | Topology apply/failover controls must be action-gated by backend permissions. |
| Security/compliance | visible | hidden/limited | hidden | visible | hidden | `security` section allowed for Platform Admin and Auditor | DNS Admin expected limited security read in earlier docs, but current route gate hides the section. |
| Integrations | visible | hidden | hidden | hidden | hidden | route allowed only to Platform Admin | Identity provider setup is static only. |
| Audit | visible | hidden | hidden | visible | hidden | audit section allowed for Platform Admin and Auditor | Audit export/anchor actions need backend permission gates. |
| Backup/DR and backups | visible | visible | hidden | visible | hidden | backup section allowed for Platform Admin, DNS Admin, Auditor | Restore execution and delete/expire actions need stricter action-level gates. |
| Ops | visible | visible | visible | visible | hidden | ops section allowed for Platform Admin, DNS Admin, DNS Operator, Auditor | Ops status is fixture/static; 403 state not API-driven. |
| Release/UAT | visible | hidden | hidden | hidden | hidden | route allowed only to Platform Admin | Acceptance APIs are not wired. |
| Settings/notices | visible | visible | visible | visible | visible | settings section allowed for all roles | Settings are mostly static; role-specific settings not enforced by backend actor. |

## Action Gate Matrix

| Action family | Expected behavior | Current `ROLE_CAN` behavior | Gap |
|---|---|---|---|
| DNS direct apply / topology apply | Hidden or disabled by default; require backend config, permission, idempotency, confirmation | `canApply` true for Platform Admin, DNS Admin, DNS Operator | UI gate is too broad without backend feature flags and permissions. |
| Policy changes | Platform Admin and selected DNS Admin flows only | `canPolicy` true for Platform Admin and DNS Admin | Needs endpoint-specific permission checks from `/auth/me`. |
| Restore execution | Disabled by default; Platform Admin only when explicitly enabled | `canRestore` true only for Platform Admin | Good high-level gate, but no API feature-flag/status wiring. |
| Break-glass | Disabled by default; Platform Admin only; local-only/TTL/audit warning | `canBreakGlass` true only for Platform Admin | Needs backend status and activation/deactivation API mapping. |
| Read-only audit/compliance | Auditor can read; no mutations | Auditor section access exists | Page controls are fixture/static, so action-level read-only behavior is not fully proven. |
| App Owner ownership | Own requests/records only | App Owner can see requests/workflows | No backend ownership filtering is wired. |

## Required API-Mode Behavior

In API mode, route and action visibility should be derived from backend actor data:

- `GET /api/v1/auth/me` should return actor identity, role, and permissions.
- Sidebar section visibility should use backend permissions, not only local role names.
- Mutating buttons should require explicit endpoint permissions and backend feature flags.
- Backend `403` responses should render a forbidden/restricted state rather than generic errors.
- Backend `409` conflict and `422` validation responses should render flow-specific remediation.
- Mock role switching can remain in mock mode only, clearly labeled as demo behavior.

## Verdict

Role UI is partially present as a demo visibility layer, but it is not a backend contract implementation. It is useful for visual UAT walkthroughs and mock-mode demos, but it is not sufficient for API-integrated RBAC until the auth provider and permission-driven route/action gates are restored.
