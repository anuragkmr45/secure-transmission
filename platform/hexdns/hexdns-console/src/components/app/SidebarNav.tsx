import { Link, useRouterState } from "@tanstack/react-router";
import { motion, LayoutGroup } from "framer-motion";
import { cn } from "@/lib/utils";
import {
  LayoutDashboard,
  Globe,
  Search,
  GitPullRequest,
  Server,
  Network,
  ShieldCheck,
  ScrollText,
  Database,
  Settings,
  ShieldOff,
  Workflow,
  Boxes,
  Share2,
  FileLock2,
  LifeBuoy,
  Gauge,
  ChevronLeft,
  KeyRound,
  Lock,
  Plug,
} from "lucide-react";
import { AirgapBadge } from "./AirgapBadge";
import { useSidebarChrome } from "./sidebar-context";
import { useRole, canSeeSection, canVisitRoute } from "@/lib/role";
import { useAuth } from "@/lib/api/auth";
import { apiConfig, isApiMode } from "@/lib/api/config";

type Item = { to: string; label: string; icon: typeof LayoutDashboard };
type Section = { label: string; items: Item[] };

const sections: Section[] = [
  {
    label: "Command",
    items: [{ to: "/overview", label: "Overview", icon: LayoutDashboard }],
  },
  {
    label: "DNS Operations",
    items: [
      { to: "/dns-ops", label: "DNS operations", icon: Globe },
      { to: "/zones", label: "Zones", icon: Globe },
      { to: "/records/search", label: "Record search", icon: Search },
      { to: "/resolver", label: "Resolver", icon: Network },
      { to: "/dnssec", label: "DNSSEC", icon: KeyRound },
      { to: "/secure-dns", label: "Secure DNS", icon: Lock },
    ],
  },
  {
    label: "Workflow",
    items: [
      { to: "/workflows", label: "Change workflow", icon: Workflow },
      { to: "/requests", label: "Change requests", icon: GitPullRequest },
    ],
  },
  {
    label: "Fleet",
    items: [
      { to: "/fleet", label: "Node & agent fleet", icon: Boxes },
      { to: "/nodes", label: "Nodes", icon: Server },
    ],
  },
  {
    label: "HA Topology",
    items: [{ to: "/topology", label: "HA topology", icon: Share2 }],
  },
  {
    label: "Security",
    items: [
      { to: "/security-compliance", label: "Compliance", icon: FileLock2 },
      { to: "/security", label: "Identity", icon: ShieldCheck },
      { to: "/integrations", label: "Integrations", icon: Plug },
      { to: "/audit", label: "Audit log", icon: ScrollText },
    ],
  },
  {
    label: "Backup & DR",
    items: [
      { to: "/backup-dr", label: "DR drills", icon: LifeBuoy },
      { to: "/backups", label: "Snapshots", icon: Database },
    ],
  },
  {
    label: "Observability",
    items: [{ to: "/ops", label: "Metrics & alerts", icon: Gauge }],
  },
  {
    label: "Settings",
    items: [{ to: "/settings", label: "Settings", icon: Settings }],
  },
];

export function SidebarNav() {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const { collapsed, toggle } = useSidebarChrome();
  const { role } = useRole();
  const { can } = useAuth();
  const permissionCheck = isApiMode() ? can : undefined;
  const visibleSections = sections.flatMap((section) => {
    if (!isApiMode() && !canSeeSection(role, section.label)) return [];
    const items = section.items.filter((item) => canVisitRoute(role, item.to, permissionCheck));
    return items.length > 0 ? [{ ...section, items }] : [];
  });

  return (
    <aside
      className={cn(
        "glass-nav fixed inset-y-0 left-0 z-40 hidden h-dvh shrink-0 flex-col transition-[width] duration-200 md:flex",
        collapsed ? "w-[68px]" : "w-[244px]",
      )}
      style={{ borderRight: "1px solid rgba(228,214,169,0.10)" }}
    >
      {/* Brand */}
      <div
        className={cn("flex items-center gap-2.5 px-4 py-5", collapsed && "justify-center px-2")}
      >
        <div
          className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-[#FFF7E8] shadow-[inset_0_1px_0_rgba(255,248,232,0.30),0_4px_12px_-6px_rgba(153,95,47,0.65)]"
          style={{ background: "linear-gradient(180deg,var(--copper-500),var(--copper-600))" }}
        >
          <ShieldOff className="h-4 w-4" />
        </div>
        {!collapsed && (
          <div className="min-w-0 leading-tight">
            <div className="truncate text-sm font-semibold tracking-tight text-[#FFF7E8]">
              HexDNS
            </div>
            <div
              data-testid="sidebar-product-version"
              className="text-[10px] uppercase tracking-[0.18em] text-[color:var(--olive-200)]/70"
            >
              Airgap · v{apiConfig.appVersion}
            </div>
          </div>
        )}
      </div>

      {!collapsed && (
        <div className="px-3 pb-2">
          <AirgapBadge className="w-full justify-center !border-[color:var(--olive-line)] !bg-[rgba(228,214,169,0.06)] !text-[color:var(--olive-200)]" />
        </div>
      )}

      <nav className="sidebar-scroll mt-1 flex-1 space-y-3 overflow-y-auto px-2 pb-3">
        <LayoutGroup id="sidebar-active">
          {visibleSections.map((section) => (
            <div key={section.label}>
              {!collapsed && (
                <div className="px-3 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.18em] text-[color:var(--olive-200)]/55">
                  {section.label}
                </div>
              )}
              {collapsed && <div className="mx-3 my-2 h-px bg-[rgba(228,214,169,0.10)]" />}
              <div className="space-y-0.5">
                {section.items.map((it) => {
                  const Icon = it.icon;
                  const active =
                    pathname === it.to || (it.to !== "/overview" && pathname.startsWith(it.to));
                  return (
                    <Link
                      key={it.to}
                      to={it.to}
                      title={collapsed ? it.label : undefined}
                      className={cn(
                        "group relative isolate flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium",
                        "transition-[color,background-color,transform] duration-200",
                        collapsed && "justify-center px-2",
                        active
                          ? "text-[#FFF7E8]"
                          : "text-[color:var(--olive-200)]/75 hover:-translate-y-px hover:bg-[rgba(228,214,169,0.06)] hover:text-[#FFF7E8]",
                      )}
                    >
                      {active && (
                        <>
                          {/* Copper glass pill */}
                          <motion.span
                            layoutId="sidebar-active-pill"
                            className="absolute inset-0 -z-10 rounded-lg border"
                            style={{
                              background:
                                "linear-gradient(180deg, rgba(153,95,47,0.42), rgba(98,43,20,0.55))",
                              borderColor: "rgba(214,154,101,0.45)",
                              boxShadow:
                                "inset 0 1px 0 rgba(255,248,232,0.22), 0 6px 18px -8px rgba(153,95,47,0.55), 0 0 0 1px rgba(214,154,101,0.22)",
                            }}
                            transition={{ type: "spring", stiffness: 380, damping: 32, mass: 0.7 }}
                          />
                          {/* Soft copper glow bar */}
                          <motion.span
                            layoutId="sidebar-active-bar"
                            className="absolute left-0 top-1/2 h-5 w-[2px] -translate-y-1/2 rounded-full"
                            style={{
                              background:
                                "linear-gradient(180deg,var(--copper-300),var(--copper-500))",
                              boxShadow: "0 0 10px rgba(214,154,101,0.70)",
                            }}
                            transition={{ type: "spring", stiffness: 420, damping: 34, mass: 0.6 }}
                          />
                        </>
                      )}
                      <Icon
                        className={cn(
                          "h-4 w-4 shrink-0 transition-colors duration-200",
                          active
                            ? "text-[color:var(--copper-300)]"
                            : "text-[color:var(--olive-200)]/65 group-hover:text-[color:var(--copper-300)]",
                        )}
                      />
                      {!collapsed && <span className="truncate">{it.label}</span>}
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </LayoutGroup>
      </nav>

      {/* Footer / collapse */}
      <div
        className={cn("flex items-center gap-2 px-3 py-2", collapsed && "justify-center")}
        style={{ borderTop: "1px solid rgba(228,214,169,0.10)" }}
      >
        <button
          onClick={toggle}
          className="flex h-8 w-8 items-center justify-center rounded-md text-[color:var(--olive-200)]/65 transition-colors hover:bg-[rgba(228,214,169,0.06)] hover:text-[#FFF7E8]"
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          <ChevronLeft className={cn("h-4 w-4 transition-transform", collapsed && "rotate-180")} />
        </button>
        {!collapsed && (
          <div className="font-mono text-[10px] text-[color:var(--olive-200)]/55">
            build 2026.06.07 · offline
          </div>
        )}
      </div>
    </aside>
  );
}
