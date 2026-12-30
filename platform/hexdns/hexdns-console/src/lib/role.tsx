// Lightweight role context. Used for sidebar visibility + dangerous-action
// gating in the walkthrough UI. NOT a real authorization layer — server-side checks
// remain authoritative. Only the explicitly isolated mock walkthrough persists its
// selected role to localStorage; API mode derives roles from the Manager actor.

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { useAuth } from "@/lib/api/auth";
import { isMockMode } from "@/lib/api/config";

export type RoleId =
  | "platform-admin"
  | "dns-admin"
  | "dns-operator"
  | "auditor"
  | "app-owner"
  | "unmapped";

export const ROLE_LABEL: Record<RoleId, string> = {
  "platform-admin": "Platform Admin",
  "dns-admin": "DNS Admin",
  "dns-operator": "DNS Operator",
  auditor: "Auditor",
  "app-owner": "App Owner",
  unmapped: "Unmapped Manager role",
};

// Visible sidebar sections per role.
export const ROLE_SECTIONS: Record<RoleId, string[]> = {
  "platform-admin": [
    "Command",
    "DNS Operations",
    "Workflow",
    "Fleet",
    "HA Topology",
    "Security",
    "Backup & DR",
    "Observability",
    "Settings",
  ],
  "dns-admin": [
    "Command",
    "DNS Operations",
    "Workflow",
    "Fleet",
    "HA Topology",
    "Backup & DR",
    "Observability",
  ],
  "dns-operator": [
    "Command",
    "DNS Operations",
    "Workflow",
    "Fleet",
    "HA Topology",
    "Observability",
  ],
  auditor: ["Command", "DNS Operations", "Security", "Backup & DR", "Observability"],
  "app-owner": ["Command", "Workflow"],
  unmapped: [],
};

// Routes each role is allowed to visit (prefix match).
export const ROLE_ROUTES: Record<RoleId, string[]> = {
  "platform-admin": ["/"],
  "dns-admin": [
    "/overview",
    "/dns-ops",
    "/zones",
    "/records",
    "/resolver",
    "/dnssec",
    "/secure-dns",
    "/workflows",
    "/requests",
    "/fleet",
    "/nodes",
    "/topology",
    "/backup-dr",
    "/backups",
    "/ops",
  ],
  "dns-operator": [
    "/overview",
    "/dns-ops",
    "/zones",
    "/records",
    "/resolver",
    "/dnssec",
    "/secure-dns",
    "/workflows",
    "/requests",
    "/fleet",
    "/nodes",
    "/topology",
    "/ops",
  ],
  auditor: [
    "/overview",
    "/dns-ops",
    "/zones",
    "/records",
    "/resolver",
    "/dnssec",
    "/secure-dns",
    "/security-compliance",
    "/security",
    "/integrations",
    "/audit",
    "/backup-dr",
    "/backups",
    "/ops",
  ],
  "app-owner": ["/overview", "/requests", "/workflows"],
  unmapped: [],
};

// Minimum Manager permissions needed for a route to present useful API-backed
// content. These are convenience gates only: every Manager endpoint still
// performs the authoritative permission check. `anyOf` is intentional for
// aggregate pages that can present more than one independently authorized
// data source.
const ROUTE_PERMISSIONS: Array<{ prefix: string; anyOf: string[] }> = [
  {
    prefix: "/overview",
    anyOf: [
      "zones:read",
      "records:read",
      "requests:read",
      "nodes:read",
      "security:read",
      "audit:read",
      "backups:read",
      "ops:read",
      "topology:read",
    ],
  },
  { prefix: "/dns-ops", anyOf: ["zones:read", "records:read", "dns:plan", "dns:export"] },
  { prefix: "/zones", anyOf: ["zones:read"] },
  { prefix: "/records", anyOf: ["records:read"] },
  { prefix: "/resolver", anyOf: ["dns:plan"] },
  { prefix: "/dnssec", anyOf: ["dns:plan"] },
  { prefix: "/secure-dns", anyOf: ["dns:plan"] },
  { prefix: "/workflows", anyOf: ["requests:read"] },
  { prefix: "/requests", anyOf: ["requests:read"] },
  { prefix: "/fleet", anyOf: ["nodes:read"] },
  { prefix: "/nodes", anyOf: ["nodes:read"] },
  { prefix: "/topology", anyOf: ["topology:read"] },
  { prefix: "/security-compliance", anyOf: ["security:read", "audit:read"] },
  { prefix: "/security", anyOf: ["security:read"] },
  { prefix: "/integrations", anyOf: ["security:read", "hexshield:read"] },
  { prefix: "/audit", anyOf: ["audit:read"] },
  { prefix: "/backup-dr", anyOf: ["backups:read", "support:read"] },
  { prefix: "/backups", anyOf: ["backups:read"] },
  { prefix: "/ops", anyOf: ["ops:read"] },
  { prefix: "/settings", anyOf: ["settings:read"] },
];

// Capability gates for dangerous actions.
export const ROLE_CAN: Record<
  RoleId,
  {
    apply: boolean; // execute workflow/topology/fleet apply
    edit: boolean; // create/edit records, zones, requests
    policy: boolean; // security policies, users, integrations
    restore: boolean; // backup restore
    breakGlass: boolean;
  }
> = {
  "platform-admin": { apply: true, edit: true, policy: true, restore: true, breakGlass: true },
  "dns-admin": { apply: true, edit: true, policy: false, restore: true, breakGlass: false },
  "dns-operator": { apply: false, edit: true, policy: false, restore: false, breakGlass: false },
  auditor: { apply: false, edit: false, policy: false, restore: false, breakGlass: false },
  "app-owner": { apply: false, edit: true, policy: false, restore: false, breakGlass: false },
  unmapped: { apply: false, edit: false, policy: false, restore: false, breakGlass: false },
};

const KEY = "hexdns.demoRole";
const MOCK_DEFAULT: RoleId = "platform-admin";
const API_FALLBACK: RoleId = "unmapped";

function readStoredRole(): RoleId {
  if (!isMockMode()) return API_FALLBACK;
  if (typeof window === "undefined") return MOCK_DEFAULT;
  try {
    const v = window.localStorage.getItem(KEY) as RoleId | null;
    return v && v in ROLE_LABEL ? v : MOCK_DEFAULT;
  } catch {
    return MOCK_DEFAULT;
  }
}

const Ctx = createContext<{ role: RoleId; setRole: (r: RoleId) => void }>({
  role: API_FALLBACK,
  setRole: () => {},
});

export function RoleProvider({ children }: { children: ReactNode }) {
  const { actor } = useAuth();
  const [role, setRoleState] = useState<RoleId>(readStoredRole);
  useEffect(() => {
    if (!isMockMode()) return;
    const syncStoredRole = () => setRoleState(readStoredRole());
    syncStoredRole();
    window.addEventListener("storage", syncStoredRole);
    window.addEventListener("hexdns-role-change", syncStoredRole);
    return () => {
      window.removeEventListener("storage", syncStoredRole);
      window.removeEventListener("hexdns-role-change", syncStoredRole);
    };
  }, []);
  const apiRole = actor ? roleFromActor(actor.roles) : API_FALLBACK;
  const effectiveRole = isMockMode() ? role : apiRole;
  const setRole = (r: RoleId) => {
    if (!isMockMode()) return;
    setRoleState(r);
    try {
      localStorage.setItem(KEY, r);
      window.dispatchEvent(new Event("hexdns-role-change"));
    } catch {
      /* ignore */
    }
  };
  return <Ctx.Provider value={{ role: effectiveRole, setRole }}>{children}</Ctx.Provider>;
}

export function useRole() {
  return useContext(Ctx);
}

export function useRoleCapability(
  capability: "apply" | "edit" | "policy" | "restore" | "breakGlass",
  permission: string,
) {
  const { role } = useRole();
  const { can } = useAuth();
  // API permissions are already the Manager-computed role/scope intersection.
  // Applying the walkthrough role matrix again can incorrectly hide an action
  // that the authoritative Manager permission explicitly allows.
  return isMockMode() ? ROLE_CAN[role][capability] : can(permission);
}

export function canSeeSection(role: RoleId, section: string): boolean {
  return ROLE_SECTIONS[role].includes(section);
}

export function canVisitRoute(
  role: RoleId,
  pathname: string,
  hasPermission?: (permission: string) => boolean,
): boolean {
  if (hasPermission) {
    const requirement = ROUTE_PERMISSIONS.find(
      ({ prefix }) => pathname === prefix || pathname.startsWith(prefix + "/"),
    );
    return requirement ? requirement.anyOf.some(hasPermission) : false;
  }

  const allowed = ROLE_ROUTES[role];
  return (
    allowed.includes("/") || allowed.some((p) => pathname === p || pathname.startsWith(p + "/"))
  );
}

function roleFromActor(roles: string[]): RoleId {
  const normalized = new Set(roles.map((role) => role.trim().toLowerCase()));
  if (normalized.has("platform admin")) return "platform-admin";
  if (normalized.has("dns admin")) return "dns-admin";
  if (normalized.has("dns operator")) return "dns-operator";
  if (normalized.has("auditor")) return "auditor";
  if (normalized.has("app owner")) return "app-owner";
  return "unmapped";
}
