import { Link } from "@tanstack/react-router";
import { HealthBadge } from "./HealthBadge";
import { Mono } from "./Mono";
import type { Node } from "@/lib/mock/types";
import { Server, MapPin, Activity } from "lucide-react";
import { fmtRelative } from "@/lib/format";

const roleLabel: Record<Node["role"], string> = {
  manager: "Manager",
  "hidden-primary": "Hidden Primary",
  "auth-secondary": "Auth Secondary",
  resolver: "Resolver (Unbound)",
  edge: "Edge (dnsdist)",
};

export function NodeHealthCard({ node }: { node: Node }) {
  return (
    <Link to="/nodes/$id" params={{ id: node.id }} className="surface liquid-hover block p-5">
      <div className="mb-3 flex items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div
            className="rounded-lg p-2"
            style={{
              background: "linear-gradient(180deg, rgba(153,95,47,0.14), rgba(153,95,47,0.06))",
              color: "var(--copper-600)",
              border: "1px solid rgba(153,95,47,0.22)",
            }}
          >
            <Server className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
              {node.hostname}
            </div>
            <div className="text-xs text-[color:var(--olive-700)]">{roleLabel[node.role]}</div>
          </div>
        </div>
        <HealthBadge status={node.status} />
      </div>
      <div className="grid grid-cols-2 gap-y-2 text-xs">
        <div className="flex items-center gap-1.5 text-[color:var(--olive-700)]">
          <MapPin className="h-3 w-3" /> {node.site}
        </div>
        <div className="text-right">
          <Mono>{node.ip}</Mono>
        </div>
        <div className="flex items-center gap-1.5 text-[color:var(--olive-700)]">
          <Activity className="h-3 w-3" /> uptime
        </div>
        <div className="text-right text-[color:var(--espresso-900)]">
          {node.uptime || "not reported"}
        </div>
        <div className="text-[color:var(--olive-700)]">last heartbeat</div>
        <div className="text-right text-[color:var(--espresso-900)]">
          {node.heartbeat ? fmtRelative(node.heartbeat) : "not reported"}
        </div>
        <div className="text-[color:var(--olive-700)]">cert expiry</div>
        <div className="text-right font-mono text-[color:var(--espresso-900)]">
          {node.certExpiry ? new Date(node.certExpiry).toLocaleDateString() : "not reported"}
        </div>
      </div>
      <div
        className="mt-3 flex items-center gap-3 pt-3 text-xs"
        style={{ borderTop: "1px solid var(--border-warm)" }}
      >
        <div className="flex-1">
          <div className="text-[color:var(--olive-700)]">CPU</div>
          <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-[color:var(--paper-2)]">
            <div
              className="h-full rounded-full"
              style={{
                width: `${node.cpu}%`,
                background: "linear-gradient(90deg,var(--copper-500),var(--copper-600))",
              }}
            />
          </div>
        </div>
        <div className="flex-1">
          <div className="text-[color:var(--olive-700)]">Memory</div>
          <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-[color:var(--paper-2)]">
            <div
              className="h-full rounded-full"
              style={{
                width: `${node.mem}%`,
                background: "linear-gradient(90deg,var(--olive-500),var(--olive-700))",
              }}
            />
          </div>
        </div>
      </div>
    </Link>
  );
}
