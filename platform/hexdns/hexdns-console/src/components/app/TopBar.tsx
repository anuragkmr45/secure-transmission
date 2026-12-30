import { Bell, Search, ShieldOff, ChevronDown, Activity, MapPin } from "lucide-react";
import { Input } from "@/components/ui/input";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Link, useNavigate } from "@tanstack/react-router";
import { useRole, ROLE_LABEL } from "@/lib/role";
import { apiConfig } from "@/lib/api/config";
import { useAuth } from "@/lib/api/auth";

const ACTIVE_ALERTS = 3;
const SIGNED_LABEL = "signed · 2026.06.07";

const chipBase =
  "inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg border px-2.5 text-[11px] font-medium transition";
const chipStyle = {
  background: "linear-gradient(180deg, rgba(255,248,232,0.55), rgba(247,239,216,0.32))",
  borderColor: "var(--glass-border)",
  color: "var(--espresso-900)",
  boxShadow: "inset 0 1px 0 var(--glass-inner-hi)",
  backdropFilter: "blur(10px) saturate(130%)",
} as const;

const iconBtnBase =
  "relative inline-flex h-9 w-9 items-center justify-center rounded-lg border transition";
const iconBtnStyle = {
  background: "linear-gradient(180deg, rgba(255,248,232,0.55), rgba(247,239,216,0.32))",
  borderColor: "var(--glass-border)",
  color: "var(--espresso-800)",
  boxShadow: "inset 0 1px 0 var(--glass-inner-hi)",
  backdropFilter: "blur(10px) saturate(130%)",
} as const;

export function TopBar() {
  const { role } = useRole();
  const { actor, logout, status } = useAuth();
  const navigate = useNavigate();
  const displayName = actor?.displayName ?? "Carol Singh";
  const displayEmail = actor?.id?.includes("@") ? actor.id : "carol@hexdns.internal";
  const initials =
    displayName
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((part) => part[0]?.toUpperCase())
      .join("") || "AD";
  const apiModeLabel = apiConfig.mode === "api" ? "Manager" : "Walkthrough";
  const handleLogout = async () => {
    await logout();
    await navigate({ to: "/login" });
  };

  return (
    <header
      className="sticky top-0 z-30 glass-shell !rounded-none"
      style={{ borderLeft: 0, borderRight: 0, borderTop: 0 }}
    >
      <div className="flex h-14 items-center gap-2 px-3 sm:gap-2.5 sm:px-4 md:px-6">
        {/* Compact cluster context pill */}
        <Popover>
          <PopoverTrigger asChild>
            <button
              className={`${chipBase} group hover:-translate-y-px`}
              style={chipStyle}
              aria-label="Cluster context"
            >
              <span
                className="flex h-5 w-5 items-center justify-center rounded-md text-[#FFF7E8]"
                style={{
                  background: "linear-gradient(180deg,var(--copper-500),var(--copper-600))",
                }}
              >
                <ShieldOff className="h-3 w-3" />
              </span>
              <span className="hidden sm:inline">Air-gapped</span>
              <ChevronDown className="h-3 w-3 text-[color:var(--olive-700)] transition group-data-[state=open]:rotate-180" />
            </button>
          </PopoverTrigger>
          <PopoverContent align="start" className="w-72 p-0">
            <div className="border-b border-[color:var(--border-warm)] p-3">
              <div className="flex items-center gap-2">
                <span
                  className="flex h-7 w-7 items-center justify-center rounded-md text-[#FFF7E8]"
                  style={{
                    background: "linear-gradient(180deg,var(--copper-500),var(--copper-600))",
                  }}
                >
                  <ShieldOff className="h-3.5 w-3.5" />
                </span>
                <div className="leading-tight">
                  <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
                    Air-gapped cluster
                  </div>
                  <div className="text-[11px] text-[color:var(--olive-700)]">
                    No outbound network · offline trust
                  </div>
                </div>
              </div>
            </div>
            <dl className="grid grid-cols-[92px_1fr] gap-y-2 p-3 text-xs">
              <dt className="text-[color:var(--olive-700)]">Environment</dt>
              <dd className="font-medium text-[color:var(--espresso-900)]">
                {apiConfig.environment}
              </dd>
              <dt className="text-[color:var(--olive-700)]">Data source</dt>
              <dd className="text-[color:var(--espresso-900)]">
                {apiModeLabel} — {status}
              </dd>
              <dt className="text-[color:var(--olive-700)]">Version</dt>
              <dd
                data-testid="topbar-popover-product-version"
                className="font-mono text-[11px] text-[color:var(--espresso-900)]"
              >
                v{apiConfig.appVersion}
              </dd>
              <dt className="text-[color:var(--olive-700)]">Build</dt>
              <dd className="text-[color:var(--olive-700)]">{SIGNED_LABEL}</dd>
            </dl>
          </PopoverContent>
        </Popover>

        {/* Environment chip */}
        <div className={`${chipBase} hidden md:inline-flex`} style={chipStyle}>
          <MapPin className="h-3 w-3 text-[color:var(--olive-700)]" />
          <span>{apiConfig.environment}</span>
        </div>

        {/* API mode chip */}
        <div className={`${chipBase} hidden lg:inline-flex`} style={chipStyle}>
          <Activity className="h-3 w-3 text-[color:var(--copper-600)]" />
          <span className="text-[color:var(--olive-700)]">Source</span>
          <span
            data-testid={apiConfig.mode === "api" ? "api-mode-indicator" : "mock-mode-indicator"}
            data-api-mode={apiConfig.mode}
            data-api-base-url={apiConfig.baseUrl}
          >
            {apiModeLabel}
          </span>
        </div>

        {/* Version chip */}
        <div
          data-testid="topbar-product-version"
          className={`${chipBase} hidden xl:inline-flex font-mono tabular-nums`}
          style={chipStyle}
        >
          <span className="text-[color:var(--olive-700)]">v</span>
          <span>{apiConfig.appVersion}</span>
        </div>

        {/* Search — focal point */}
        <div className="relative ml-auto w-full min-w-0 max-w-md">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[color:var(--olive-700)]" />
          <Input
            placeholder="Search zones, records, nodes…"
            className="search-glass h-9 pl-9 pr-3 text-sm sm:pr-12"
          />
          <kbd
            className="pointer-events-none absolute right-2 top-1/2 hidden -translate-y-1/2 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium sm:block"
            style={{
              borderColor: "var(--border-warm)",
              background: "rgba(255,248,232,0.6)",
              color: "var(--olive-700)",
            }}
          >
            ⌘K
          </kbd>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {/* Alerts */}
          <Link
            to="/ops"
            className={`${iconBtnBase} hover:-translate-y-px`}
            style={iconBtnStyle}
            aria-label={`${ACTIVE_ALERTS} active alerts`}
          >
            <Bell className="h-4 w-4" />
            {ACTIVE_ALERTS > 0 && (
              <span
                className="absolute right-1 top-1 flex h-4 min-w-4 items-center justify-center rounded-full px-1 text-[9px] font-bold leading-none text-[#FFF7E8]"
                style={{
                  background: "var(--warning)",
                  boxShadow: "0 0 0 2px var(--paper)",
                }}
              >
                {ACTIVE_ALERTS}
              </span>
            )}
          </Link>

          {/* User menu */}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                className="inline-flex h-9 items-center gap-2 rounded-lg border pl-1.5 pr-2 transition hover:-translate-y-px"
                style={iconBtnStyle}
                aria-label="Account menu"
              >
                <span
                  className="flex h-6 w-6 items-center justify-center rounded-full text-[10px] font-bold text-[#FFF7E8]"
                  style={{
                    background: "linear-gradient(135deg,var(--copper-500),var(--espresso-700))",
                    boxShadow: "0 0 0 1px rgba(214,154,101,0.45)",
                  }}
                >
                  {initials}
                </span>
                <span className="hidden text-left leading-tight md:block">
                  <span className="block max-w-[120px] truncate text-xs font-medium text-[color:var(--espresso-900)]">
                    {displayName}
                  </span>
                  <span className="block text-[10px] text-[color:var(--olive-700)]">
                    {ROLE_LABEL[role]} · DC1
                  </span>
                </span>
                <ChevronDown className="hidden h-3 w-3 text-[color:var(--olive-700)] md:block" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56">
              <DropdownMenuLabel>
                <div className="text-sm font-medium text-[color:var(--espresso-900)]">
                  {displayName}
                </div>
                <div className="text-[11px] font-normal text-[color:var(--olive-700)]">
                  {displayEmail}
                </div>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem asChild>
                <Link to="/settings">Settings</Link>
              </DropdownMenuItem>
              <DropdownMenuItem asChild>
                <Link to="/security">Identity &amp; sessions</Link>
              </DropdownMenuItem>
              <DropdownMenuItem asChild>
                <Link to="/audit">My audit trail</Link>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                data-testid="logout-button"
                className="text-destructive focus:text-destructive"
                onClick={() => void handleLogout()}
              >
                Sign out
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>
    </header>
  );
}
