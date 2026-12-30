import { createFileRoute } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { MetricCard } from "@/components/app/MetricCard";
import { DataTable } from "@/components/app/DataTable";
import { HealthBadge } from "@/components/app/HealthBadge";
import { NodeHealthCard } from "@/components/app/NodeHealthCard";
import { SegmentedControl } from "@/components/app/SegmentedControl";
import { StatusBadge } from "@/components/app/StatusBadge";
import { Mono } from "@/components/app/Mono";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useNodes } from "@/lib/api/queries";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import type { Node } from "@/lib/mock/types";
import { fmtRelative, fmtAbs } from "@/lib/format";
import {
  Server,
  ShieldOff,
  KeyRound,
  GitBranch,
  AlertTriangle,
  RefreshCw,
  Plus,
  PowerOff,
  Activity,
  Fingerprint,
} from "lucide-react";
import { useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { audit } from "@/lib/audit";

export const Route = createFileRoute("/_app/fleet")({
  head: () => ({ meta: [{ title: "Node & Agent Fleet — HexDNS" }] }),
  component: FleetPage,
});

const ROLES = ["manager", "hidden-primary", "auth-secondary", "resolver", "edge"] as const;
const roleLabel: Record<Node["role"], string> = {
  manager: "Manager",
  "hidden-primary": "Hidden Primary",
  "auth-secondary": "Auth Secondary",
  resolver: "Resolver",
  edge: "Edge",
};
const roleAccent: Record<Node["role"], string> = {
  manager: "bg-[color:var(--navy)]/10 text-[color:var(--navy)] border-[color:var(--navy)]/20",
  "hidden-primary":
    "bg-[color:var(--indigo)]/10 text-[color:var(--indigo)] border-[color:var(--indigo)]/20",
  "auth-secondary":
    "bg-[color:var(--steel)]/15 text-[oklch(0.4_0.05_260)] border-[color:var(--steel)]/30",
  resolver:
    "bg-[oklch(0.65_0.13_180)]/15 text-[oklch(0.4_0.1_180)] border-[oklch(0.65_0.13_180)]/30",
  edge: "bg-[oklch(0.7_0.15_300)]/15 text-[oklch(0.4_0.15_300)] border-[oklch(0.7_0.15_300)]/30",
};

function daysUntil(iso: string) {
  return Math.round((new Date(iso).getTime() - Date.now()) / 86400000);
}

// Mock per-fleet config apply history
const applyHistory = [
  {
    id: "h1",
    version: "cfg-2026-06-07-a",
    at: "2026-06-07T10:14:00Z",
    actor: "carol@corp",
    scope: "all 7 nodes",
    status: "ok",
    detail: "Reconciled clean (avg apply 1.4s)",
  },
  {
    id: "h2",
    version: "cfg-2026-06-06-c",
    at: "2026-06-06T22:01:00Z",
    actor: "system",
    scope: "7/7 nodes",
    status: "ok",
    detail: "Scheduled rotation",
  },
  {
    id: "h3",
    version: "cfg-2026-06-06-b",
    at: "2026-06-06T15:33:00Z",
    actor: "alice@corp",
    scope: "resolver-*",
    status: "partial",
    detail: "1 node rolled back: resolver-2 (timeout)",
  },
  {
    id: "h4",
    version: "cfg-2026-06-05-d",
    at: "2026-06-05T18:00:00Z",
    actor: "carol@corp",
    scope: "edge-*",
    status: "ok",
    detail: "dnsdist 1.9.6 → 1.9.7",
  },
  {
    id: "h5",
    version: "cfg-2026-06-04-a",
    at: "2026-06-04T09:20:00Z",
    actor: "system",
    scope: "all 7 nodes",
    status: "failed",
    detail: "Aborted: certificate chain mismatch on auth-secondary-2",
  },
];

function FleetPage() {
  const canEnroll = useRoleCapability("apply", "nodes:enroll");
  const canSetDesiredState = useRoleCapability("apply", "nodes:desired_state");
  const canDisable = useRoleCapability("apply", "nodes:disable");
  const apiMode = isApiMode();
  const queryClient = useQueryClient();
  const nodesQuery = useNodes();
  const nodes = nodesQuery.data;
  const [view, setView] = useState<"cards" | "table">("cards");
  const [role, setRole] = useState<"all" | Node["role"]>("all");
  const [selectedId, setSelectedId] = useState<string>(nodes[0]?.id ?? "");
  const [confirm, setConfirm] = useState<null | "resync" | "disable" | "enroll">(null);
  const [enrollError, setEnrollError] = useState("");
  const [enrolling, setEnrolling] = useState(false);
  const [issuedToken, setIssuedToken] = useState("");
  const [enrollForm, setEnrollForm] = useState({
    allowedRoles: ["resolver"],
    allowedSite: "DC1",
    expiryMinutes: "15",
  });

  const selected = useMemo(
    () => nodes.find((n) => n.id === selectedId) ?? nodes[0] ?? emptyNode(),
    [nodes, selectedId],
  );
  const filtered = role === "all" ? nodes : nodes.filter((n) => n.role === role);

  const healthy = nodes.filter((n) => n.status === "healthy").length;
  const offline = nodes.filter((n) => n.status === "down").length;
  const certExp = nodes.filter((n) => daysUntil(n.certExpiry) <= 30).length;
  const drifted = nodes.filter((n) => n.configVersion !== "cfg-2026-06-07-a").length;
  const applyFailures = applyHistory.filter((a) => a.status === "failed").length;

  return (
    <>
      <PageHeader
        title="Node & Agent Fleet"
        description="Manager, hidden primary, secondaries, resolvers, and edge load balancers."
        actions={
          <>
            {canEnroll && (
              <Button variant="outline" onClick={() => setConfirm("enroll")}>
                <Plus className="h-4 w-4" /> Enroll node
              </Button>
            )}
            {canSetDesiredState && !apiMode && (
              <Button variant="outline" onClick={() => setConfirm("resync")}>
                <RefreshCw className="h-4 w-4" /> Re-sync agents
              </Button>
            )}
          </>
        }
      />

      {apiMode ? (
        <ManagerFleetState
          nodes={nodes}
          selected={selected}
          loading={nodesQuery.isLoading}
          failed={nodesQuery.isError}
          canDisable={canDisable}
          onSelect={setSelectedId}
          onDisable={() => setConfirm("disable")}
        />
      ) : (
        <>
          {/* Liquid-glass fleet health summary */}
          <div className="glass-shell liquid-border mb-4 p-5">
            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-5">
              <MetricCard
                label="Nodes healthy"
                value={`${healthy}/${nodes.length}`}
                icon={<Server className="h-4 w-4" />}
                accent={healthy === nodes.length ? "success" : "warning"}
                sub={
                  healthy === nodes.length
                    ? "all green"
                    : `${nodes.length - healthy} need attention`
                }
              />
              <MetricCard
                label="Offline"
                value={offline}
                icon={<ShieldOff className="h-4 w-4" />}
                accent={offline ? "danger" : "success"}
                sub={offline ? "agent heartbeats missing" : "none"}
              />
              <MetricCard
                label="Cert expiring"
                value={certExp}
                icon={<KeyRound className="h-4 w-4" />}
                accent={certExp ? "warning" : "success"}
                sub={certExp ? "within 30 days" : "rotation healthy"}
              />
              <MetricCard
                label="Config drift"
                value={drifted}
                icon={<GitBranch className="h-4 w-4" />}
                accent={drifted ? "warning" : "success"}
                sub={
                  drifted ? `${drifted} node(s) not on cfg-2026-06-07-a` : "all on cfg-2026-06-07-a"
                }
              />
              <MetricCard
                label="Apply failures"
                value={applyFailures}
                icon={<AlertTriangle className="h-4 w-4" />}
                accent={applyFailures ? "danger" : "success"}
                sub="last 7d"
              />
            </div>

            {/* Role chips */}
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <button
                onClick={() => setRole("all")}
                className={`glass-chip rounded-full px-3 py-1 text-[11px] font-medium ${role === "all" ? "liquid-active" : ""}`}
              >
                All <span className="ml-1 font-mono text-muted-foreground">{nodes.length}</span>
              </button>
              {ROLES.map((r) => {
                const count = nodes.filter((n) => n.role === r).length;
                return (
                  <button
                    key={r}
                    onClick={() => setRole(r)}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${roleAccent[r]} ${role === r ? "ring-2 ring-[color:var(--indigo)]/40" : "opacity-80 hover:opacity-100"}`}
                  >
                    {roleLabel[r]} <span className="font-mono opacity-70">{count}</span>
                  </button>
                );
              })}
              <div className="ml-auto">
                <SegmentedControl
                  size="sm"
                  value={view}
                  onChange={setView}
                  options={[
                    { value: "cards", label: "Cards" },
                    { value: "table", label: "Table" },
                  ]}
                />
              </div>
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
            {/* Left: cards or table */}
            <div className="space-y-4">
              {view === "cards" ? (
                <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-2">
                  {filtered.map((n) => (
                    <div
                      key={n.id}
                      onClick={() => setSelectedId(n.id)}
                      className={`cursor-pointer rounded-3xl transition ${n.id === selectedId ? "ring-2 ring-[color:var(--indigo)]/50" : ""}`}
                    >
                      <NodeHealthCard node={n} />
                    </div>
                  ))}
                </div>
              ) : (
                <div className="surface overflow-hidden">
                  <DataTable
                    rows={filtered}
                    getKey={(n) => n.id}
                    onRowClick={(n) => setSelectedId(n.id)}
                    empty="No nodes match this filter"
                    columns={[
                      {
                        key: "host",
                        header: "Hostname",
                        cell: (n) => (
                          <Mono
                            className={
                              n.id === selectedId ? "font-semibold text-[color:var(--indigo)]" : ""
                            }
                          >
                            {n.hostname}
                          </Mono>
                        ),
                      },
                      {
                        key: "role",
                        header: "Role",
                        cell: (n) => (
                          <span
                            className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-medium ${roleAccent[n.role]}`}
                          >
                            {roleLabel[n.role]}
                          </span>
                        ),
                      },
                      {
                        key: "site",
                        header: "Site",
                        cell: (n) => <span className="text-sm">{n.site}</span>,
                      },
                      { key: "ip", header: "IP", cell: (n) => <Mono>{n.ip}</Mono> },
                      {
                        key: "status",
                        header: "Status",
                        cell: (n) => <HealthBadge status={n.status} />,
                      },
                      {
                        key: "hb",
                        header: "Heartbeat",
                        cell: (n) => (
                          <span className="text-xs text-muted-foreground">
                            {fmtRelative(n.heartbeat)}
                          </span>
                        ),
                      },
                      {
                        key: "ver",
                        header: "Agent",
                        cell: (n) => <Mono data-testid="fleet-agent-version">{n.version}</Mono>,
                      },
                      {
                        key: "cfg",
                        header: "Config",
                        cell: (n) => (
                          <StatusBadge
                            tone={n.configVersion === "cfg-2026-06-07-a" ? "success" : "warning"}
                          >
                            {n.configVersion}
                          </StatusBadge>
                        ),
                      },
                      {
                        key: "cert",
                        header: "Cert",
                        cell: (n) => {
                          const d = daysUntil(n.certExpiry);
                          return (
                            <StatusBadge tone={d <= 30 ? "warning" : "success"}>{d}d</StatusBadge>
                          );
                        },
                      },
                    ]}
                  />
                </div>
              )}

              {/* Config apply history */}
              <div className="surface p-5">
                <div className="mb-3 flex items-center justify-between">
                  <div className="text-sm font-semibold text-[color:var(--navy)]">
                    Config apply history
                  </div>
                  <span className="text-xs text-muted-foreground">
                    desired: <Mono>cfg-2026-06-07-a</Mono>
                  </span>
                </div>
                <ol className="space-y-2">
                  {applyHistory.map((h) => (
                    <li
                      key={h.id}
                      className="flex items-start gap-3 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] p-3"
                    >
                      <div
                        className={`mt-0.5 h-2 w-2 flex-shrink-0 rounded-full ${
                          h.status === "ok"
                            ? "bg-[color:var(--success)]"
                            : h.status === "partial"
                              ? "bg-[color:var(--warning)]"
                              : "bg-destructive"
                        }`}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-baseline gap-x-2">
                          <Mono className="text-xs font-semibold">{h.version}</Mono>
                          <StatusBadge
                            tone={
                              h.status === "ok"
                                ? "success"
                                : h.status === "partial"
                                  ? "warning"
                                  : "danger"
                            }
                          >
                            {h.status}
                          </StatusBadge>
                          <span className="text-xs text-muted-foreground">{h.scope}</span>
                        </div>
                        <div className="text-[11px] text-muted-foreground">{h.detail}</div>
                      </div>
                      <div className="text-right text-[11px] text-muted-foreground">
                        <div>{fmtRelative(h.at)}</div>
                        <div>
                          <Mono>{h.actor}</Mono>
                        </div>
                      </div>
                    </li>
                  ))}
                </ol>
              </div>
            </div>

            {/* Right: selected node detail */}
            <div className="space-y-4">
              <div className="surface p-5">
                <div className="mb-3 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <Server className="h-4 w-4 text-[color:var(--indigo)]" />
                      <Mono className="text-base font-semibold text-[color:var(--navy)]">
                        {selected.hostname}
                      </Mono>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-medium ${roleAccent[selected.role]}`}
                      >
                        {roleLabel[selected.role]}
                      </span>
                      <span className="text-xs text-muted-foreground">
                        site {selected.site} · <Mono>{selected.ip}</Mono>
                      </span>
                    </div>
                  </div>
                  <HealthBadge status={selected.status} />
                </div>

                <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
                  <dt className="text-muted-foreground inline-flex items-center gap-1.5">
                    <Activity className="h-3 w-3" /> Heartbeat
                  </dt>
                  <dd className="text-right">{fmtRelative(selected.heartbeat)}</dd>
                  <dt className="text-muted-foreground">Agent</dt>
                  <dd className="text-right">
                    <Mono>v{selected.version}</Mono>
                  </dd>
                  <dt className="text-muted-foreground">Active config</dt>
                  <dd className="text-right">
                    <Mono>{selected.configVersion}</Mono>
                  </dd>
                  <dt className="text-muted-foreground">Last-known-good</dt>
                  <dd className="text-right">
                    <Mono className="text-muted-foreground">cfg-2026-06-06-c</Mono>
                  </dd>
                  <dt className="text-muted-foreground inline-flex items-center gap-1.5">
                    <Fingerprint className="h-3 w-3" /> Desired-state sig
                  </dt>
                  <dd className="text-right">
                    <Mono className="break-all text-[10px]">sha256:9f81…4e22</Mono>
                  </dd>
                  <dt className="text-muted-foreground inline-flex items-center gap-1.5">
                    <KeyRound className="h-3 w-3" /> Cert expiry
                  </dt>
                  <dd className="text-right">
                    {(() => {
                      const d = daysUntil(selected.certExpiry);
                      return (
                        <StatusBadge tone={d <= 30 ? "warning" : "success"}>
                          {new Date(selected.certExpiry).toLocaleDateString()} · {d}d
                        </StatusBadge>
                      );
                    })()}
                  </dd>
                  <dt className="text-muted-foreground">Uptime</dt>
                  <dd className="text-right">{selected.uptime}</dd>
                </dl>

                <div className="mt-4 grid grid-cols-2 gap-3 border-t border-border/60 pt-3 text-xs">
                  <div>
                    <div className="text-muted-foreground">
                      CPU <span className="font-mono">{selected.cpu}%</span>
                    </div>
                    <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-muted">
                      <div
                        className="h-full rounded-full bg-[color:var(--indigo)]"
                        style={{ width: `${selected.cpu}%` }}
                      />
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">
                      Memory <span className="font-mono">{selected.mem}%</span>
                    </div>
                    <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-muted">
                      <div
                        className="h-full rounded-full bg-[color:var(--steel)]"
                        style={{ width: `${selected.mem}%` }}
                      />
                    </div>
                  </div>
                </div>

                {(canSetDesiredState || canDisable) && (
                  <div className="mt-4 flex flex-wrap gap-2 border-t border-border/60 pt-3">
                    {canSetDesiredState && (
                      <Button size="sm" variant="outline">
                        <RefreshCw className="h-4 w-4" /> Reconcile now
                      </Button>
                    )}
                    {canDisable && (
                      <Button
                        size="sm"
                        variant="outline"
                        className="text-destructive hover:bg-destructive/10"
                        onClick={() => setConfirm("disable")}
                      >
                        <PowerOff className="h-4 w-4" /> Disable node
                      </Button>
                    )}
                  </div>
                )}
              </div>

              {/* Service health */}
              <div className="surface p-5">
                <div className="mb-3 text-sm font-semibold text-[color:var(--navy)]">
                  Service health
                </div>
                {selected.services.length === 0 ? (
                  <div className="text-xs text-muted-foreground">No services reported.</div>
                ) : (
                  <ul className="space-y-2">
                    {selected.services.map((s) => (
                      <li
                        key={s.name}
                        className="flex items-center justify-between rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] p-2.5"
                      >
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-medium">{s.name}</span>
                          <Mono className="text-[11px] text-muted-foreground">v{s.version}</Mono>
                        </div>
                        <HealthBadge status={s.status} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </div>
        </>
      )}

      {/* Confirms */}
      <ConfirmDangerDialog
        open={!apiMode && canSetDesiredState && confirm === "resync"}
        onOpenChange={(v) => !v && setConfirm(null)}
        title="Re-sync all agents?"
        description="All fleet agents will re-fetch desired state and reconcile. In-flight zone transfers will be interrupted briefly."
        confirmText="Re-sync fleet"
        requirePhrase="RESYNC"
        onConfirm={() => {
          setConfirm(null);
          audit("you", "fleet.resync", "all-nodes", "medium");
          toast.success("Fleet re-sync dispatched to all agents");
        }}
      />
      <ConfirmDangerDialog
        open={canDisable && confirm === "disable"}
        onOpenChange={(v) => !v && setConfirm(null)}
        title={`Disable ${selected.hostname}?`}
        description={`Removes ${selected.hostname} from the active fleet. The node will stop receiving config applies and traffic will be drained over ~30s. State on disk is preserved.`}
        confirmText="Disable node"
        requirePhrase={selected.hostname}
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              await apiRequest(`/api/v1/nodes/${selected.id}/disable`, {
                method: "POST",
                idempotencyKey: true,
              });
              await queryClient.invalidateQueries({ queryKey: ["nodes"] });
            }
            setConfirm(null);
            audit("you", "node.disable", selected.hostname, "high");
            toast.success(`${selected.hostname} disabled`);
          } catch (error) {
            toast.error("Disable node failed", { description: apiErrorMessage(error) });
          }
        }}
      />
      <Dialog
        open={canEnroll && confirm === "enroll"}
        onOpenChange={(open) => {
          if (!open) {
            setConfirm(null);
            setEnrollError("");
            setIssuedToken("");
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Enroll new node</DialogTitle>
            <DialogDescription>
              Generates a one-time enrollment token. The raw token is shown once; Manager stores
              only a hash.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid gap-1.5">
              <Label>Allowed roles</Label>
              <div className="grid gap-2 sm:grid-cols-2">
                {ROLES.map((item) => (
                  <label key={item} className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={enrollForm.allowedRoles.includes(item)}
                      onChange={(event) =>
                        setEnrollForm((current) => ({
                          ...current,
                          allowedRoles: event.target.checked
                            ? Array.from(new Set([...current.allowedRoles, item]))
                            : current.allowedRoles.filter((roleName) => roleName !== item),
                        }))
                      }
                    />
                    {roleLabel[item]}
                  </label>
                ))}
              </div>
            </div>
            <div className="grid gap-1.5 sm:grid-cols-2">
              <div className="grid gap-1.5">
                <Label htmlFor="enroll-site">Allowed site</Label>
                <Input
                  id="enroll-site"
                  value={enrollForm.allowedSite}
                  onChange={(event) =>
                    setEnrollForm((current) => ({ ...current, allowedSite: event.target.value }))
                  }
                  placeholder="DC1"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="enroll-expiry">Expiry minutes</Label>
                <Input
                  id="enroll-expiry"
                  inputMode="numeric"
                  value={enrollForm.expiryMinutes}
                  onChange={(event) =>
                    setEnrollForm((current) => ({ ...current, expiryMinutes: event.target.value }))
                  }
                />
              </div>
            </div>
            {issuedToken && (
              <div className="rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/10 p-3">
                <div className="text-xs font-semibold text-[color:var(--espresso-900)]">
                  One-time token
                </div>
                <Mono className="mt-1 block break-all text-xs">{issuedToken}</Mono>
                <p className="mt-1 text-xs text-muted-foreground">
                  Store it in the agent enrollment command now. It cannot be recovered later.
                </p>
              </div>
            )}
            {enrollError && <p className="text-sm text-destructive">{enrollError}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfirm(null)}>
              Close
            </Button>
            <Button
              disabled={enrolling}
              onClick={async () => {
                const expiryMinutes = Number(enrollForm.expiryMinutes);
                if (!enrollForm.allowedRoles.length) {
                  setEnrollError("Select at least one allowed role.");
                  return;
                }
                if (!enrollForm.allowedSite.trim()) {
                  setEnrollError("Allowed site is required.");
                  return;
                }
                if (!Number.isFinite(expiryMinutes) || expiryMinutes <= 0) {
                  setEnrollError("Expiry must be a positive number of minutes.");
                  return;
                }
                setEnrolling(true);
                setEnrollError("");
                try {
                  if (isApiMode()) {
                    const result = await apiRequest<{
                      token?: string;
                      enrollmentToken?: { token?: string };
                    }>("/api/v1/nodes/enrollment-tokens", {
                      method: "POST",
                      idempotencyKey: true,
                      body: {
                        allowedRoles: enrollForm.allowedRoles,
                        allowedSite: enrollForm.allowedSite.trim(),
                        expiresAt: new Date(Date.now() + expiryMinutes * 60_000).toISOString(),
                      },
                    });
                    setIssuedToken(result.token ?? result.enrollmentToken?.token ?? "issued");
                    await queryClient.invalidateQueries({ queryKey: ["nodes"] });
                  } else {
                    setIssuedToken("enrollment-token-shown-once");
                  }
                  audit("you", "node.enroll", "pending", "medium");
                  toast.success("Enrollment token issued", {
                    description: `Expires in ${expiryMinutes} min`,
                  });
                } catch (error) {
                  setEnrollError(apiErrorMessage(error));
                } finally {
                  setEnrolling(false);
                }
              }}
            >
              {enrolling ? "Generating…" : "Generate enrollment token"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

function ManagerFleetState({
  nodes,
  selected,
  loading,
  failed,
  canDisable,
  onSelect,
  onDisable,
}: {
  nodes: Node[];
  selected: Node;
  loading: boolean;
  failed: boolean;
  canDisable: boolean;
  onSelect: (id: string) => void;
  onDisable: () => void;
}) {
  if (loading) {
    return <FleetBoundary title="Loading Manager node inventory…" />;
  }
  if (failed) {
    return (
      <FleetBoundary
        title="Manager node inventory unavailable"
        detail="No node health, desired-state, certificate or reconciliation state is inferred while the Manager response is unavailable."
      />
    );
  }

  const healthy = nodes.filter((node) => node.status === "healthy").length;
  const offline = nodes.filter((node) => node.status === "down").length;
  const hasSelection = selected.id !== "no-node";

  return (
    <div className="space-y-4">
      <section className="glass-shell liquid-border p-5">
        <div className="grid gap-4 md:grid-cols-3">
          <MetricCard
            label="Manager nodes"
            value={nodes.length}
            icon={<Server className="h-4 w-4" />}
            accent="indigo"
            sub="inventory rows returned"
          />
          <MetricCard
            label="Reported healthy"
            value={healthy}
            icon={<Activity className="h-4 w-4" />}
            accent={healthy === nodes.length && nodes.length > 0 ? "success" : "warning"}
            sub="Manager node status"
          />
          <MetricCard
            label="Reported offline"
            value={offline}
            icon={<ShieldOff className="h-4 w-4" />}
            accent={offline > 0 ? "danger" : "success"}
            sub="Manager node status"
          />
        </div>
        <p className="mt-4 text-xs text-muted-foreground">
          This is Manager node inventory only. Detailed health, desired state and config-apply
          history use separate endpoints and are not requested or inferred on this page.
        </p>
      </section>

      {nodes.length === 0 ? (
        <FleetBoundary
          title="No nodes returned by Manager"
          detail="The empty inventory does not prove that an Agent, DNS service or site is healthy or absent."
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
          <section className="surface p-5">
            <h2 className="mb-3 text-sm font-semibold text-[color:var(--navy)]">
              Manager node inventory
            </h2>
            <ul className="space-y-2">
              {nodes.map((node) => (
                <li key={node.id}>
                  <button
                    type="button"
                    onClick={() => onSelect(node.id)}
                    className={`w-full rounded-xl border p-3 text-left transition ${
                      node.id === selected.id
                        ? "border-[color:var(--indigo)]/50 bg-[color:var(--indigo)]/5"
                        : "border-border bg-card hover:bg-muted/40"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-3">
                      <Mono className="text-sm font-semibold">{node.hostname}</Mono>
                      <HealthBadge status={node.status} />
                    </div>
                    <div className="mt-1 text-xs text-muted-foreground">
                      {roleLabel[node.role]} · {node.site || "site not reported"} ·{" "}
                      <Mono>{node.ip || "IP not reported"}</Mono>
                    </div>
                  </button>
                </li>
              ))}
            </ul>
          </section>

          {hasSelection && (
            <section className="surface p-5">
              <div className="mb-4 flex items-start justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-[color:var(--navy)]">
                    Manager node fields
                  </h2>
                  <Mono className="mt-1 block text-sm">{selected.hostname}</Mono>
                </div>
                <HealthBadge status={selected.status} />
              </div>
              <dl className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-2 text-xs">
                <dt className="text-muted-foreground">Role</dt>
                <dd>{roleLabel[selected.role]}</dd>
                <dt className="text-muted-foreground">Site</dt>
                <dd>{selected.site || "not reported"}</dd>
                <dt className="text-muted-foreground">Management IP</dt>
                <dd>
                  <Mono>{selected.ip || "not reported"}</Mono>
                </dd>
                <dt className="text-muted-foreground">Agent version</dt>
                <dd>
                  <Mono data-testid="fleet-agent-version">
                    {selected.version || "not reported"}
                  </Mono>
                </dd>
                <dt className="text-muted-foreground">Active config</dt>
                <dd>
                  <Mono>{selected.configVersion || "not reported"}</Mono>
                </dd>
                <dt className="text-muted-foreground">Last-known-good</dt>
                <dd>
                  <Mono>{selected.lastKnownGoodVersion || "not reported"}</Mono>
                </dd>
                <dt className="text-muted-foreground">Heartbeat</dt>
                <dd>{selected.heartbeat ? fmtAbs(selected.heartbeat) : "not reported"}</dd>
                <dt className="text-muted-foreground">Certificate subject</dt>
                <dd className="break-all">{selected.certSubject || "not reported"}</dd>
                <dt className="text-muted-foreground">Certificate fingerprint</dt>
                <dd>
                  <Mono className="break-all text-[10px]">
                    {selected.certFingerprint || "not reported"}
                  </Mono>
                </dd>
                <dt className="text-muted-foreground">Certificate expiry</dt>
                <dd>{selected.certExpiry ? fmtAbs(selected.certExpiry) : "not reported"}</dd>
              </dl>

              {canDisable && (
                <div className="mt-4 border-t border-border/60 pt-3">
                  <Button
                    size="sm"
                    variant="outline"
                    className="text-destructive hover:bg-destructive/10"
                    onClick={onDisable}
                  >
                    <PowerOff className="h-4 w-4" /> Disable node
                  </Button>
                </div>
              )}
            </section>
          )}
        </div>
      )}

      <FleetBoundary
        title="No fleet-wide reconcile operation is exposed by Manager"
        detail="The current Manager contract can store a per-node desired state, but it has no re-sync-all or reconcile-now endpoint. API mode therefore does not present those walkthrough actions or claim dispatch."
      />
    </div>
  );
}

function FleetBoundary({ title, detail }: { title: string; detail?: string }) {
  return (
    <section className="rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4">
      <div className="flex items-start gap-3">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning)]" />
        <div className="space-y-1">
          <div className="text-sm font-semibold text-[color:var(--navy)]">{title}</div>
          {detail && <p className="text-xs text-muted-foreground">{detail}</p>}
        </div>
      </div>
    </section>
  );
}

function emptyNode(): Node {
  return {
    id: "no-node",
    hostname: "No node selected",
    role: "resolver",
    site: "n/a",
    ip: "n/a",
    status: "warning",
    version: "n/a",
    services: [],
    heartbeat: new Date(0).toISOString(),
    configVersion: "n/a",
    certExpiry: new Date(0).toISOString(),
    uptime: "n/a",
    cpu: 0,
    mem: 0,
  };
}
