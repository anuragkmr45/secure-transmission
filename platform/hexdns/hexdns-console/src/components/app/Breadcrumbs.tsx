import { Link, useRouterState } from "@tanstack/react-router";
import { ChevronRight, Home } from "lucide-react";

const labels: Record<string, string> = {
  overview: "Overview",
  "dns-ops": "DNS operations",
  zones: "Zones",
  records: "Records",
  search: "Search",
  resolver: "Resolver",
  workflows: "Change workflow",
  requests: "Change requests",
  fleet: "Fleet",
  nodes: "Nodes",
  topology: "HA topology",
  "security-compliance": "Compliance",
  security: "Identity",
  audit: "Audit log",
  "backup-dr": "DR drills",
  backups: "Snapshots",
  ops: "Observability",
  settings: "Settings",
  notices: "Notices",
  dnssec: "DNSSEC",
  "secure-dns": "Secure DNS",
  integrations: "Integrations",
};

function pretty(seg: string) {
  return labels[seg] ?? seg.replace(/-/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function Breadcrumbs() {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const parts = pathname.split("/").filter(Boolean);
  if (parts.length === 0 || (parts.length === 1 && parts[0] === "overview")) {
    return (
      <nav className="mb-4 flex items-center gap-1.5 text-xs text-muted-foreground">
        <Home className="h-3 w-3" />
        <span className="text-[color:var(--navy)]">Overview</span>
      </nav>
    );
  }
  let acc = "";
  return (
    <nav className="mb-4 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
      <Link
        to="/overview"
        className="inline-flex items-center gap-1 hover:text-[color:var(--navy)]"
      >
        <Home className="h-3 w-3" /> Home
      </Link>
      {parts.map((seg, i) => {
        acc += "/" + seg;
        const last = i === parts.length - 1;
        return (
          <span key={acc} className="flex items-center gap-1.5">
            <ChevronRight className="h-3 w-3 opacity-50" />
            {last ? (
              <span className="text-[color:var(--navy)] font-medium">{pretty(seg)}</span>
            ) : (
              <span>{pretty(seg)}</span>
            )}
          </span>
        );
      })}
    </nav>
  );
}
