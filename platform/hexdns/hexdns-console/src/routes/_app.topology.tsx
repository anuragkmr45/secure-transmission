import { createFileRoute } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { MetricCard } from "@/components/app/MetricCard";
import { HealthBadge } from "@/components/app/HealthBadge";
import { StatusBadge } from "@/components/app/StatusBadge";
import { Mono } from "@/components/app/Mono";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/app/EmptyState";
import type { Node, TsigKey, Zone } from "@/lib/mock/types";
import {
  useNodes,
  useReplicationStatus,
  useTopologyObservedStates,
  useTSIGKeys,
  useTopology,
  useTopologyHealth,
  useTSIGCustodyStatus,
  useZones,
} from "@/lib/api/queries";
import type { ZoneObservedState } from "@/lib/api/queries";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useAuth } from "@/lib/api/auth";
import { useRoleCapability } from "@/lib/role";
import {
  GitBranch,
  KeyRound,
  Activity,
  ArrowRightLeft,
  ShieldCheck,
  ShieldOff,
  Lock,
  EyeOff,
  RefreshCw,
  CheckCircle2,
  Hourglass,
  AlertTriangle,
  XCircle,
  Compass,
} from "lucide-react";
import { useState } from "react";
import { fmtRelative } from "@/lib/format";
import { toast } from "sonner";

export const Route = createFileRoute("/_app/topology")({
  head: () => ({ meta: [{ title: "HA Topology — HexDNS" }] }),
  component: TopologyPage,
});

type TopologyState = "ready" | "degraded" | "lagging" | "failover" | "failed";

/* ──────────────────────────────────────────────────────────────
   Palette helpers — Obsidian Sand / Copper Glass
   ────────────────────────────────────────────────────────────── */

type Tone = "espresso" | "copper" | "olive" | "warning" | "danger" | "planned";

const toneColor: Record<Tone, string> = {
  espresso: "var(--espresso-700)",
  copper: "var(--copper-600)",
  olive: "var(--olive-500)",
  warning: "var(--warning)",
  danger: "var(--destructive)",
  planned: "var(--olive-200)",
};

const toneRingClass: Record<Tone, string> = {
  espresso: "ring-[color:var(--espresso-700)]/40",
  copper: "ring-[color:var(--copper-600)]/45",
  olive: "ring-[color:var(--olive-600)]/45",
  warning: "ring-[color:var(--warning)]/55",
  danger: "ring-[color:var(--destructive)]/55",
  planned: "ring-[color:var(--olive-200)]/60",
};

/* ── Redacted TSIG chip — never render raw secret material ───── */
function TsigChip({
  name,
  algorithm,
  fingerprint,
}: {
  name: string;
  algorithm: string;
  fingerprint?: string;
}) {
  return (
    <span className="redacted-secret-chip inline-flex items-center gap-1.5 rounded-full border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] px-2 py-0.5 font-mono text-[10px] text-[color:var(--espresso-900)]">
      <Lock className="h-2.5 w-2.5 text-[color:var(--copper-600)]" />
      <span className="font-semibold">{name}</span>
      <span className="text-muted-foreground">·</span>
      <span className="text-muted-foreground">{algorithm}</span>
      {fingerprint && (
        <>
          <span className="text-muted-foreground">·</span>
          <span className="text-muted-foreground">
            fp:{fingerprint.slice(0, 4)}…{fingerprint.slice(-4)}
          </span>
        </>
      )}
      <span className="ml-0.5 inline-flex items-center gap-0.5 rounded bg-[color:var(--paper)] px-1 text-[9px] uppercase tracking-wider text-muted-foreground">
        <EyeOff className="h-2.5 w-2.5" /> redacted
      </span>
    </span>
  );
}

/* ── Glass node capsule on the SVG canvas ─────────────────────── */
function GlassNode({
  x,
  y,
  w = 150,
  label,
  host,
  sub,
  tone = "copper",
  planned = false,
  pulse = false,
}: {
  x: number;
  y: number;
  w?: number;
  label: string;
  host: string;
  sub?: string;
  tone?: Tone;
  planned?: boolean;
  pulse?: boolean;
}) {
  const dashed = planned ? "border border-dashed border-[color:var(--olive-line)]" : "";
  return (
    <foreignObject x={x} y={y} width={w} height={70}>
      <div
        className={`glass-card relative flex h-full w-full flex-col justify-center gap-0.5 rounded-2xl px-3 py-2 ring-1 ${toneRingClass[tone]} ${dashed}`}
        style={{
          boxShadow: planned
            ? "none"
            : `0 1px 0 rgba(255,255,255,0.5) inset, 0 8px 22px -16px ${toneColor[tone]}`,
        }}
      >
        <div className="flex items-center gap-1.5">
          <span
            className="h-1.5 w-1.5 rounded-full"
            style={{
              background: planned ? "var(--olive-200)" : toneColor[tone],
              boxShadow: pulse ? `0 0 0 0 ${toneColor[tone]}` : undefined,
              animation: pulse ? "node-pulse 2.4s ease-in-out infinite" : undefined,
            }}
          />
          <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-[color:var(--olive-700)]">
            {label}
          </div>
        </div>
        <div className="truncate font-mono text-[11px] font-semibold text-[color:var(--espresso-900)]">
          {host}
        </div>
        {sub && <div className="truncate font-mono text-[9px] text-muted-foreground">{sub}</div>}
      </div>
    </foreignObject>
  );
}

/* ── Animated SVG edge with flowing dash ──────────────────────── */
function FlowEdge({
  d,
  tone = "copper",
  dashed = false,
  degraded = false,
  planned = false,
  width = 1.4,
  label,
}: {
  d: string;
  tone?: Tone;
  dashed?: boolean;
  degraded?: boolean;
  planned?: boolean;
  width?: number;
  label?: string;
}) {
  const stroke = planned ? toneColor.planned : degraded ? toneColor.warning : toneColor[tone];
  const halo = planned ? 0.08 : 0.16;
  return (
    <g>
      {/* halo */}
      <path d={d} fill="none" stroke={stroke} strokeOpacity={halo} strokeWidth={width + 5} />
      <path
        d={d}
        fill="none"
        stroke={stroke}
        strokeOpacity={planned ? 0.7 : 0.95}
        strokeWidth={width}
        strokeLinecap="round"
        strokeDasharray={planned ? "2 5" : dashed ? "5 4" : "4 7"}
        style={{
          animation: planned
            ? undefined
            : dashed
              ? "topology-flow 1.6s linear infinite"
              : "topology-flow 3s linear infinite",
        }}
      />
      {label && (
        <text fontSize={9} className="fill-[color:var(--olive-700)] font-mono" textAnchor="middle">
          <textPath href={`#${label}`}>{label}</textPath>
        </text>
      )}
    </g>
  );
}

function APITopologyView({
  nodes,
  zones,
  topology,
  topologyHealth,
  observedStates,
  replicationRows,
  tsigKeys,
  tsigCustody,
  canCheckReplication,
  canPlanTSIG,
  canReadNodes,
  canReadZones,
  canReadTSIG,
}: {
  nodes: Node[];
  zones: Zone[];
  topology: unknown;
  topologyHealth: unknown;
  observedStates: ZoneObservedState[];
  replicationRows: unknown[];
  tsigKeys: TsigKey[];
  tsigCustody: Record<string, unknown>;
  canCheckReplication: boolean;
  canPlanTSIG: boolean;
  canReadNodes: boolean;
  canReadZones: boolean;
  canReadTSIG: boolean;
}) {
  const topologyObject = asObject(topology);
  const sites = asArray(topologyObject.sites);
  const healthRows = asArray(topologyHealth);
  const custodyWarnings = Array.isArray(tsigCustody.warnings)
    ? tsigCustody.warnings.map(String)
    : [];
  const hasTopology =
    (canReadNodes && nodes.length > 0) ||
    (canReadZones && zones.length > 0) ||
    sites.length > 0 ||
    replicationRows.length > 0 ||
    (canReadTSIG && tsigKeys.length > 0);

  return (
    <>
      <TopologyHeader
        description="Manager-authorized topology, replication, node, zone, and TSIG sources."
        nodes={nodes}
        zones={zones}
        tsigKeys={tsigKeys}
        canCheckReplication={canCheckReplication}
        canPlanTSIG={canPlanTSIG}
      />

      <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <MetricCard
          label="Sites"
          value={sites.length}
          sub="Manager topology"
          icon={<Compass className="h-4 w-4" />}
        />
        {canReadNodes && (
          <MetricCard
            label="Nodes"
            value={nodes.length}
            sub="Registered agents"
            icon={<Activity className="h-4 w-4" />}
          />
        )}
        {canReadZones && (
          <MetricCard
            label="Zones"
            value={zones.length}
            sub="Manager zones"
            icon={<GitBranch className="h-4 w-4" />}
          />
        )}
        <MetricCard
          label="Replication rows"
          value={replicationRows.length}
          sub={replicationRows.length ? "Manager status rows" : "Not configured"}
          icon={<ArrowRightLeft className="h-4 w-4" />}
          accent={replicationRows.length ? "success" : "warning"}
        />
        {canReadTSIG && (
          <MetricCard
            label="TSIG keys"
            value={tsigKeys.length}
            sub={`custody ${String(tsigCustody.mode ?? "not reported")}`}
            icon={<KeyRound className="h-4 w-4" />}
            accent={tsigCustody.productionReadyForTsigSecret === true ? "success" : "warning"}
          />
        )}
      </div>

      {!hasTopology ? (
        <EmptyState
          icon={<Compass className="h-5 w-5" />}
          title="No topology configured"
          description="Manager API returned no data for the topology sources authorized to this credential."
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {canReadNodes && (
            <BackendList
              title="Registered nodes"
              empty="No nodes returned by Manager API."
              rows={nodes.map((node) => ({
                id: node.id,
                title: node.hostname,
                detail: `${node.role} · ${node.site} · ${node.ip} · ${node.status}`,
              }))}
            />
          )}
          {canReadZones && (
            <BackendList
              title="Managed zones"
              empty="No zones returned by Manager API."
              rows={zones.map((zone) => ({
                id: zone.id,
                title: zone.name,
                detail: `${zone.type} · replication ${zone.replication} · serial ${zone.serial}`,
              }))}
            />
          )}
          <BackendList
            title="Replication status"
            empty="No replication rows returned by Manager API."
            rows={replicationRows.map((row, index) => {
              const item = asObject(row);
              return {
                id: String(item.id ?? item.policyId ?? `replication-${index}`),
                title: String(item.zoneName ?? item.zoneId ?? "Replication row"),
                detail: `status ${String(item.status ?? "unknown")} · lag ${String(item.lagSeconds ?? "not reported")}s · serial match ${String(item.serialMatch ?? "not reported")}`,
              };
            })}
          />
          {canReadTSIG && (
            <BackendList
              title="TSIG custody"
              empty="No TSIG keys returned by Manager API."
              rows={tsigKeys.map((key) => ({
                id: key.id,
                title: key.name,
                detail: `${key.algorithm} · created ${key.createdAt || "not reported"}`,
              }))}
            />
          )}
          <ObservedStateList observedStates={observedStates} />
        </div>
      )}

      <div className="mt-4 surface p-4 text-sm">
        <div className="font-semibold">Backend health and custody notes</div>
        <div className="mt-1 text-xs text-muted-foreground">
          {healthRows.length} topology health row{healthRows.length === 1 ? "" : "s"} returned.
        </div>
        {canReadTSIG && custodyWarnings.length > 0 && (
          <ul className="mt-3 space-y-1 text-xs text-[color:var(--warning-foreground)]">
            {custodyWarnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}

function ObservedStateList({ observedStates }: { observedStates: ZoneObservedState[] }) {
  return (
    <section className="surface p-5">
      <h2 className="text-sm font-semibold">Observed DNS evidence</h2>
      {observedStates.length === 0 ? (
        <p className="mt-3 text-xs text-muted-foreground">
          No independent observed-state artifacts returned by Manager API.
        </p>
      ) : (
        <ul className="mt-3 divide-y">
          {observedStates.map((state) => {
            const sourceCount = state.observations.length + state.failedObservations.length;
            return (
              <li key={state.id} className="py-3 first:pt-0 last:pb-0">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-mono text-sm font-medium">
                      {state.fqdn || state.zoneName}
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {state.recordType || "record"} · SOA {state.soaSerial || "unknown"} ·{" "}
                      {sourceCount} source
                      {sourceCount === 1 ? "" : "s"}
                    </div>
                  </div>
                  <StatusBadge tone={state.driftState === "NO_DRIFT" ? "success" : "warning"}>
                    {state.driftState || "not reported"}
                  </StatusBadge>
                </div>
                <div className="mt-2 grid gap-2 text-xs sm:grid-cols-2">
                  <ObservedField label="RRset evidence" value={state.convergenceState} />
                  <ObservedField label="Gateway/VIP answer" value={state.dnsdistVipResult} />
                  <ObservedField label="Resolver result" value={state.resolverResult} />
                  <ObservedField
                    label="Last independent verification"
                    value={
                      state.observationTimestamp ? fmtRelative(state.observationTimestamp) : ""
                    }
                  />
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

function ObservedField({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="text-muted-foreground">{label}</div>
      <div className="font-mono text-[color:var(--espresso-900)]">{value || "not reported"}</div>
    </div>
  );
}

function BackendList({
  title,
  rows,
  empty,
}: {
  title: string;
  rows: Array<{ id: string; title: string; detail: string }>;
  empty: string;
}) {
  return (
    <section className="surface p-5">
      <h2 className="text-sm font-semibold">{title}</h2>
      {rows.length === 0 ? (
        <p className="mt-3 text-xs text-muted-foreground">{empty}</p>
      ) : (
        <ul className="mt-3 divide-y">
          {rows.map((row) => (
            <li key={row.id} className="py-3 first:pt-0 last:pb-0">
              <div className="text-sm font-medium">{row.title}</div>
              <div className="text-xs text-muted-foreground">{row.detail}</div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function asObject(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function TopologyHeader({
  description,
  nodes,
  zones,
  tsigKeys,
  canCheckReplication,
  canPlanTSIG,
}: {
  description: string;
  nodes: Node[];
  zones: Zone[];
  tsigKeys: TsigKey[];
  canCheckReplication: boolean;
  canPlanTSIG: boolean;
}) {
  const [actionMessage, setActionMessage] = useState("");
  const [actionError, setActionError] = useState("");
  const [actionBusy, setActionBusy] = useState<"" | "validate" | "replication" | "tsig">("");
  const dc1 = nodes.filter((node) => node.site === "DC1");
  const dc2 = nodes.filter((node) => node.site === "DC2");
  const pick = (siteNodes: Node[], role: string, index = 0) =>
    siteNodes.filter((node) => node.role === role)[index];
  const source = pick(dc1, "hidden-primary") ?? pick(dc1, "auth-secondary");
  const target = pick(dc2, "auth-secondary") ?? pick(dc2, "resolver") ?? pick(dc2, "edge");
  const zone = zones[0];
  const keyId = tsigKeys[0]?.id;
  const replicationReady = Boolean(
    zone &&
    source &&
    target &&
    source.ip !== "unknown" &&
    target.ip !== "unknown" &&
    source.id !== target.id,
  );

  return (
    <>
      <PageHeader
        title="HA Topology"
        description={description}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              data-testid="action-topology-validate"
              size="sm"
              variant="outline"
              disabled={actionBusy === "validate"}
              onClick={async () => {
                setActionBusy("validate");
                setActionError("");
                try {
                  if (isApiMode()) {
                    await apiRequest("/api/v1/topology/validate", {
                      method: "POST",
                      idempotencyKey: true,
                      body: { mode: "production" },
                    });
                  }
                  setActionMessage("Topology validation completed");
                  toast.success("Topology validation completed");
                } catch (error) {
                  setActionError(apiErrorMessage(error));
                } finally {
                  setActionBusy("");
                }
              }}
            >
              <CheckCircle2 className="h-4 w-4" /> Validate
            </Button>
            {canCheckReplication && (
              <Button
                data-testid="action-topology-replication-check"
                size="sm"
                variant="outline"
                disabled={actionBusy === "replication" || !replicationReady}
                title={
                  replicationReady
                    ? "Run an authoritative replication check"
                    : "Requires a zone plus distinct DC1 source and DC2 target nodes"
                }
                onClick={async () => {
                  if (!zone || !source || !target || !replicationReady) return;
                  setActionBusy("replication");
                  setActionError("");
                  try {
                    if (isApiMode()) {
                      await apiRequest("/api/v1/topology/replication/check", {
                        method: "POST",
                        idempotencyKey: true,
                        body: {
                          zoneName: zone.name,
                          sourceAddress: `${source.ip}:53`,
                          targetAddress: `${target.ip}:53`,
                          sourceNodeId: source.id,
                          targetNodeId: target.id,
                          transferMode: "axfr",
                          tsigRequired: tsigKeys.length > 0,
                          tsigValidated: false,
                        },
                      });
                    }
                    setActionMessage("Replication check recorded");
                    toast.success("Replication check recorded");
                  } catch (error) {
                    setActionError(apiErrorMessage(error));
                  } finally {
                    setActionBusy("");
                  }
                }}
              >
                <RefreshCw className="h-4 w-4" /> Check replication
              </Button>
            )}
            {canPlanTSIG && (
              <Button
                data-testid="action-topology-tsig-plan"
                size="sm"
                variant="outline"
                disabled={actionBusy === "tsig" || !keyId}
                title={keyId ? "Generate a TSIG rotation plan" : "Requires TSIG key metadata"}
                onClick={async () => {
                  if (!keyId) return;
                  setActionBusy("tsig");
                  setActionError("");
                  try {
                    if (isApiMode()) {
                      await apiRequest(`/api/v1/topology/tsig-keys/${keyId}/rotation-plan`, {
                        method: "POST",
                        idempotencyKey: true,
                      });
                    }
                    setActionMessage("TSIG rotation plan generated; raw secrets remain redacted");
                    toast.success("TSIG rotation plan generated");
                  } catch (error) {
                    setActionError(apiErrorMessage(error));
                  } finally {
                    setActionBusy("");
                  }
                }}
              >
                <KeyRound className="h-4 w-4" /> TSIG plan
              </Button>
            )}
          </div>
        }
      />
      {(actionMessage || actionError) && (
        <div className="mb-4 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] px-4 py-3 text-sm">
          {actionError ? (
            <span className="text-destructive">{actionError}</span>
          ) : (
            <span className="text-[color:var(--olive-700)]">{actionMessage}</span>
          )}
        </div>
      )}
    </>
  );
}

/* ──────────────────────────────────────────────────────────────
   Page
   ────────────────────────────────────────────────────────────── */

function TopologyPage() {
  const { can } = useAuth();
  const apiMode = isApiMode();
  const canReadTopology = !apiMode || can("topology:read");
  const canReadNodes = !apiMode || can("nodes:read");
  const canReadZones = !apiMode || can("zones:read");
  const canReadTSIG = !apiMode || can("topology:tsig_read");
  const canCheckReplication = useRoleCapability("apply", "topology:observe");
  const canPlanTSIG = useRoleCapability("apply", "topology:tsig_read");
  const nodesQuery = useNodes({ enabled: canReadNodes });
  const zonesQuery = useZones({ enabled: canReadZones });
  const replicationStatusQuery = useReplicationStatus({ enabled: canReadTopology });
  const tsigCustodyQuery = useTSIGCustodyStatus({ enabled: canReadTSIG });
  const tsigKeysQuery = useTSIGKeys({ enabled: canReadTSIG });
  const topologyQuery = useTopology({ enabled: canReadTopology });
  const topologyHealthQuery = useTopologyHealth({ enabled: canReadTopology });
  const observedStatesQuery = useTopologyObservedStates({ enabled: canReadTopology });
  const nodes = nodesQuery.data;
  const zones = zonesQuery.data;
  const observedStates = observedStatesQuery.data;
  const replicationRows = Array.isArray(replicationStatusQuery.data)
    ? replicationStatusQuery.data
    : [];
  const tsigCustody = asObject(tsigCustodyQuery.data);
  const tsigKeys = tsigKeysQuery.data;

  if (apiMode) {
    return (
      <APITopologyView
        nodes={nodes}
        zones={zones}
        topology={topologyQuery.data}
        topologyHealth={topologyHealthQuery.data}
        observedStates={observedStates}
        replicationRows={replicationRows}
        tsigKeys={tsigKeys}
        tsigCustody={tsigCustody}
        canCheckReplication={canCheckReplication}
        canPlanTSIG={canPlanTSIG}
        canReadNodes={canReadNodes}
        canReadZones={canReadZones}
        canReadTSIG={canReadTSIG}
      />
    );
  }

  const driftZone = zones.find((z) => z.replication === "lagging");
  const dc1 = nodes.filter((n) => n.site === "DC1");
  const dc2 = nodes.filter((n) => n.site === "DC2");

  const lagging = Boolean(driftZone);
  const failover = nodes.some((n) => n.role === "edge" && n.status === "down");
  const failed = nodes.some((n) => n.role !== "edge" && n.status === "down");
  const degraded = nodes.some((n) => n.status === "warning") || failover || failed || lagging;
  const planned = nodes.length === 0;
  const topologyState: TopologyState = failover
    ? "failover"
    : failed
      ? "failed"
      : lagging
        ? "lagging"
        : degraded
          ? "degraded"
          : "ready";

  const pick = (site: "DC1" | "DC2", role: string, idx = 0) =>
    (site === "DC1" ? dc1 : dc2).filter((n) => n.role === role)[idx];

  const primary = pick("DC1", "hidden-primary");
  const sec1 = pick("DC1", "auth-secondary");
  const sec2 = pick("DC2", "auth-secondary");
  const rec1 = pick("DC1", "resolver");
  const rec2 = pick("DC2", "resolver");
  const edge1 = pick("DC1", "edge");
  const edge2 = pick("DC2", "edge");

  // tone derivation by state
  const dc2Tone: Tone = failed ? "danger" : lagging ? "warning" : degraded ? "warning" : "copper";
  const edge1Tone: Tone = failover || failed ? "danger" : "olive";
  const edge2Tone: Tone = failed ? "warning" : "olive";

  const lagValues = replicationRows
    .map((row) => Number(asObject(row).lagSeconds))
    .filter((value) => Number.isFinite(value));
  const maxLagSeconds = lagValues.length > 0 ? Math.max(...lagValues) : null;
  const lagMs = maxLagSeconds === null ? "Not reported" : `${maxLagSeconds}s`;
  const lagOk = maxLagSeconds !== null && !lagging && !failed && !degraded;
  const sloLabel =
    maxLagSeconds === null
      ? "No replication telemetry"
      : lagging
        ? "SLO breached"
        : failed
          ? "no telemetry"
          : "Manager replication status";

  return (
    <>
      <style>{`
        @keyframes topology-flow { to { stroke-dashoffset: -40; } }
        @keyframes node-pulse {
          0%   { box-shadow: 0 0 0 0 color-mix(in oklab, var(--copper-500) 45%, transparent); }
          70%  { box-shadow: 0 0 0 6px color-mix(in oklab, var(--copper-500) 0%, transparent); }
          100% { box-shadow: 0 0 0 0 color-mix(in oklab, var(--copper-500) 0%, transparent); }
        }
        @media (prefers-reduced-motion: reduce) {
          [style*="topology-flow"], [style*="node-pulse"] { animation: none !important; }
        }
      `}</style>

      <TopologyHeader
        description="Cross-site authority, replication, and edge fronting. All transfers TSIG-signed; air-gapped from the public internet."
        nodes={nodes}
        zones={zones}
        tsigKeys={tsigKeys}
        canCheckReplication={canCheckReplication}
        canPlanTSIG={canPlanTSIG}
      />

      {/* Liquid-glass KPI summary */}
      <div className="glass-shell liquid-border mb-4 p-5">
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
          <MetricCard
            label="SOA serial match"
            value={
              planned
                ? "standby"
                : lagging || failed
                  ? `${zones.length - 1}/${zones.length}`
                  : `${zones.length}/${zones.length}`
            }
            icon={<GitBranch className="h-4 w-4" />}
            accent={planned ? "indigo" : lagging || failed ? "warning" : "success"}
            sub={
              planned
                ? "awaiting bootstrap"
                : lagging || failed
                  ? `${driftZone?.name ?? "1 zone"} drifted`
                  : "all zones aligned"
            }
          />
          <MetricCard
            label="Replication lag p95"
            value={planned ? "—" : lagMs}
            icon={<Activity className="h-4 w-4" />}
            accent={planned ? "indigo" : lagOk ? "success" : "warning"}
            sub={planned ? "awaiting cutover" : `${sloLabel} · DC1 → DC2`}
          />
          <MetricCard
            label="TSIG custody"
            value={`${tsigKeys.length} keys`}
            icon={<KeyRound className="h-4 w-4" />}
            accent="indigo"
            sub="rotated 2d ago · quarterly · sealed in HSM"
          />
          <MetricCard
            label="IXFR proof"
            value={planned ? "pending" : failed ? "failed" : "verified"}
            icon={<ShieldCheck className="h-4 w-4" />}
            accent={planned ? "indigo" : failed ? "danger" : "success"}
            sub={
              planned
                ? "needs first AXFR"
                : failed
                  ? "last attempt errored"
                  : "last AXFR 11h ago · OK"
            }
          />
          <MetricCard
            label="Failover"
            value={
              planned
                ? "not armed"
                : failover
                  ? "active → DC2"
                  : failed
                    ? "armed · degraded"
                    : "armed"
            }
            accent={failover ? "warning" : failed ? "danger" : planned ? "indigo" : "success"}
            sub={
              failover
                ? "edge pool DC1 unreachable"
                : failed
                  ? "quorum compromised"
                  : "dnsdist pools healthy"
            }
            icon={<ArrowRightLeft className="h-4 w-4" />}
          />
          <MetricCard
            label="External recursion"
            value="blocked"
            icon={<ShieldOff className="h-4 w-4" />}
            accent="success"
            sub="egress 53/853/443 closed"
          />
        </div>
      </div>

      {/* ── Liquid Glass topology canvas ─────────────────────── */}
      <div className="glass-shell liquid-border mb-4 overflow-hidden p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold text-[color:var(--espresso-900)]">
              <Compass className="h-4 w-4 text-[color:var(--copper-600)]" />
              Replication &amp; query path
              {planned && (
                <span className="rounded-full border border-dashed border-[color:var(--olive-line)] px-2 py-0.5 text-[10px] uppercase tracking-[0.14em] text-[color:var(--olive-700)]">
                  standby topology
                </span>
              )}
            </div>
            <div className="text-xs text-muted-foreground">
              authoritative ↔ resolver ↔ edge · all transfers TSIG-signed
            </div>
          </div>
          <Legend />
        </div>

        <div className="overflow-x-auto">
          <svg
            viewBox="0 0 980 500"
            className="h-[500px] w-full min-w-[840px]"
            role="img"
            aria-label="HA topology"
          >
            <defs>
              {/* site zone wash */}
              <linearGradient id="site-wash" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--paper-2)" stopOpacity="0.85" />
                <stop offset="100%" stopColor="var(--sand-100)" stopOpacity="0.55" />
              </linearGradient>
              <linearGradient id="site-wash-warn" x1="0" y1="0" x2="0" y2="1">
                <stop
                  offset="0%"
                  stopColor="color-mix(in oklab, var(--copper-500) 8%, var(--paper-2))"
                  stopOpacity="0.95"
                />
                <stop offset="100%" stopColor="var(--sand-100)" stopOpacity="0.55" />
              </linearGradient>
            </defs>

            {/* Site columns */}
            <g>
              <rect
                x={12}
                y={24}
                width={460}
                height={460}
                rx={22}
                fill="url(#site-wash)"
                stroke="var(--ink-line)"
                strokeDasharray="4 5"
              />
              <rect
                x={508}
                y={24}
                width={460}
                height={460}
                rx={22}
                fill={degraded ? "url(#site-wash-warn)" : "url(#site-wash)"}
                stroke="var(--ink-line)"
                strokeDasharray="4 5"
              />
              <text
                x={32}
                y={48}
                fontSize={11}
                className="fill-[color:var(--espresso-900)] font-semibold tracking-[0.18em]"
                textAnchor="start"
              >
                DC1 · FRANKFURT
              </text>
              <text
                x={528}
                y={48}
                fontSize={11}
                className="fill-[color:var(--espresso-900)] font-semibold tracking-[0.18em]"
                textAnchor="start"
              >
                DC2 · AMSTERDAM
              </text>
              <SiteStateLabel x={452} state={planned ? "planned" : "healthy"} anchor="end" />
              <SiteStateLabel
                x={948}
                state={
                  planned
                    ? "planned"
                    : failed
                      ? "failed"
                      : lagging
                        ? "lagging"
                        : degraded
                          ? "degraded"
                          : "healthy"
                }
                anchor="end"
              />
            </g>

            {/* Nodes — DC1 */}
            <GlassNode
              x={32}
              y={72}
              label="Hidden primary"
              host={primary?.hostname ?? "primary"}
              sub={primary?.ip}
              tone="espresso"
              planned={planned}
              pulse={!planned && !failed}
            />
            <GlassNode
              x={32}
              y={172}
              label="Auth secondary"
              host={sec1?.hostname ?? "sec-1"}
              sub={sec1?.ip}
              tone="copper"
              planned={planned}
            />
            <GlassNode
              x={32}
              y={272}
              label="Resolver pool"
              host={rec1?.hostname ?? "rec-1"}
              sub={rec1?.ip}
              tone="olive"
              planned={planned}
            />
            <GlassNode
              x={32}
              y={372}
              label="dnsdist edge"
              host={edge1?.hostname ?? "edge-1"}
              sub={edge1?.ip}
              tone={edge1Tone}
              planned={planned}
            />

            {/* Nodes — DC2 */}
            <GlassNode
              x={290}
              y={172}
              label="Auth secondary"
              host={sec2?.hostname ?? "sec-2"}
              sub={sec2?.ip}
              tone={dc2Tone}
              planned={planned}
            />
            <GlassNode
              x={528}
              y={172}
              label="Auth secondary"
              host="dns-auth-sec-2-mirror"
              sub="10.20.0.12"
              tone={dc2Tone}
              planned={planned}
            />
            <GlassNode
              x={528}
              y={272}
              label="Resolver pool"
              host={rec2?.hostname ?? "rec-2"}
              sub={rec2?.ip}
              tone={dc2Tone === "danger" ? "danger" : "olive"}
              planned={planned}
            />
            <GlassNode
              x={528}
              y={372}
              label="dnsdist edge"
              host={edge2?.hostname ?? "edge-2"}
              sub={edge2?.ip}
              tone={edge2Tone}
              planned={planned}
            />

            {/* TSIG badge on transfer link */}
            <foreignObject x={180} y={134} width={130} height={26}>
              <div className="glass-chip flex items-center justify-center gap-1 rounded-full px-2 py-0.5 text-[9px] text-[color:var(--espresso-900)]">
                <Lock className="h-2.5 w-2.5 text-[color:var(--copper-600)]" />
                <span className="font-mono font-semibold">TSIG · hmac-sha256</span>
              </div>
            </foreignObject>

            {/* SOA serial chip on cross-site transfer */}
            <foreignObject x={380} y={108} width={150} height={24}>
              <div className="glass-chip inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[9px]">
                <GitBranch className="h-2.5 w-2.5 text-[color:var(--copper-600)]" />
                SOA {lagging ? "drift +1" : "match"} · 2026060801
              </div>
            </foreignObject>

            {/* IXFR proof chip on DC2 secondary */}
            <foreignObject x={528} y={138} width={120} height={22}>
              <div className="glass-chip inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[9px]">
                <ShieldCheck className="h-2.5 w-2.5 text-[color:var(--copper-600)]" />
                <span className="font-mono">IXFR proof OK</span>
              </div>
            </foreignObject>

            {/* Edges — AXFR/IXFR from hidden primary */}
            <FlowEdge d="M 182 105 C 230 105, 230 200, 182 202" tone="copper" planned={planned} />
            <FlowEdge d="M 182 105 C 360 105, 360 200, 290 202" tone="copper" planned={planned} />
            <FlowEdge
              d="M 182 105 C 540 105, 540 200, 528 202"
              tone="copper"
              planned={planned}
              degraded={lagging || failed}
            />

            {/* Sec → resolver feed (in-DC) */}
            <FlowEdge d="M 107 242 L 107 272" tone="olive" planned={planned} />
            <FlowEdge
              d="M 603 242 L 603 272"
              tone="olive"
              planned={planned}
              degraded={lagging || failed}
            />

            {/* Resolver → edge (in-DC) */}
            <FlowEdge d="M 107 342 L 107 372" tone="espresso" planned={planned} />
            <FlowEdge
              d="M 603 342 L 603 372"
              tone="espresso"
              planned={planned}
              degraded={failover || failed}
            />

            {/* Failover cross-site edge ↔ edge */}
            <FlowEdge
              d="M 182 405 C 350 405, 350 405, 528 405"
              tone="warning"
              dashed
              planned={planned}
              degraded={failover}
            />
            <text
              x={355}
              y={398}
              fontSize={9}
              textAnchor="middle"
              className="fill-[color:var(--warning-foreground)] font-mono"
            >
              {planned
                ? "failover (designed)"
                : failover
                  ? "failover → DC2"
                  : failed
                    ? "failover armed · degraded"
                    : "failover (standby)"}
            </text>

            {/* Internal clients endpoint */}
            <foreignObject x={400} y={436} width={180} height={32}>
              <div className="solid-card rounded-full border border-[color:var(--ink-line)] bg-[color:var(--paper)] px-3 py-1 text-center font-mono text-[10px] font-medium text-[color:var(--espresso-900)]">
                internal clients · 10.0.0.0/8
              </div>
            </foreignObject>
            <FlowEdge d="M 107 414 C 200 472, 400 472, 490 468" tone="olive" planned={planned} />
            <FlowEdge
              d="M 603 414 C 540 472, 480 472, 490 468"
              tone="olive"
              planned={planned}
              degraded={failover || failed}
            />

            {/* External recursion blocked — air-gap moat */}
            <foreignObject x={770} y={28} width={188} height={22}>
              <div className="glass-chip inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[9px] font-semibold uppercase tracking-[0.14em] text-[color:var(--espresso-900)]">
                <ShieldOff className="h-2.5 w-2.5 text-[color:var(--copper-600)]" />
                external recursion · blocked
              </div>
            </foreignObject>
          </svg>
        </div>
      </div>

      {/* ── Detail cards ─────────────────────────────────────── */}
      <div className="grid gap-4 lg:grid-cols-3">
        {/* Site health */}
        <DetailCard title="Site health">
          <ul className="space-y-2 text-xs">
            <Row
              label="DC1 — Frankfurt"
              right={
                <HealthBadge
                  status={planned ? "warning" : "healthy"}
                  label={planned ? "planned" : "healthy"}
                />
              }
            />
            <Row
              label="DC2 — Amsterdam"
              right={
                <HealthBadge
                  status={planned ? "warning" : failed ? "down" : degraded ? "warning" : "healthy"}
                  label={
                    planned
                      ? "planned"
                      : failed
                        ? "failed"
                        : failover
                          ? "edge down"
                          : lagging
                            ? "lagging"
                            : degraded
                              ? "1 degraded"
                              : "healthy"
                  }
                />
              }
            />
            <Row
              label="Cross-site RTT"
              right={
                <Mono>{planned ? "—" : failed ? "timeout" : degraded ? "11.4 ms" : "3.8 ms"}</Mono>
              }
            />
            <Row
              label="External recursion"
              right={
                <StatusBadge tone="success" dot>
                  blocked
                </StatusBadge>
              }
            />
          </ul>
        </DetailCard>

        {/* Zone replication */}
        <DetailCard
          title="Zone replication"
          right={<span className="text-xs text-muted-foreground">SOA serial · status</span>}
        >
          <ul className="space-y-2">
            {zones.map((z) => (
              <li
                key={z.id}
                className="flex items-center justify-between rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)] px-3 py-2 text-xs"
              >
                <Mono className="text-[color:var(--espresso-900)]">{z.name}</Mono>
                <div className="flex items-center gap-2">
                  <Mono className="text-muted-foreground">{z.serial}</Mono>
                  <StatusBadge
                    dot
                    tone={
                      z.replication === "in-sync"
                        ? "success"
                        : z.replication === "lagging"
                          ? "warning"
                          : z.replication === "broken"
                            ? "danger"
                            : "neutral"
                    }
                  >
                    {z.replication}
                  </StatusBadge>
                </div>
              </li>
            ))}
          </ul>
        </DetailCard>

        {/* TSIG custody */}
        <DetailCard
          title="TSIG custody"
          right={
            <span className="inline-flex items-center gap-1 text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
              <EyeOff className="h-2.5 w-2.5" /> secrets never exposed
            </span>
          }
        >
          <ul className="space-y-2">
            {tsigKeys.map((k) => (
              <li
                key={k.id}
                className="space-y-1 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)] p-3 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <TsigChip
                    name={k.name}
                    algorithm={k.algorithm}
                    fingerprint={
                      k.id === "k1" ? "9f814e22" : k.id === "k2" ? "ab12cd34" : "55ee77ff"
                    }
                  />
                  <span className="text-[10px] text-muted-foreground">
                    rotated {fmtRelative(k.createdAt)}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        </DetailCard>

        {/* Failover readiness */}
        <DetailCard title="Failover readiness">
          <ul className="space-y-2 text-xs">
            <Row
              label="dnsdist pool DC1"
              right={
                <StatusBadge tone={failover || failed ? "danger" : "success"} dot>
                  {failover || failed ? "down" : "healthy"}
                </StatusBadge>
              }
            />
            <Row
              label="dnsdist pool DC2"
              right={
                <StatusBadge tone={failed ? "warning" : "success"} dot>
                  {failed ? "degraded" : "healthy"}
                </StatusBadge>
              }
            />
            <Row
              label="Anycast withdraw test"
              right={
                <StatusBadge tone="success" dot>
                  passed 2h ago
                </StatusBadge>
              }
            />
            <Row label="Resolver fallback" right={<Mono>DC2 → DC1 within 1.2s</Mono>} />
            <Row
              label="Last drill"
              right={
                <span className="text-muted-foreground">{fmtRelative("2026-05-21T08:00:00Z")}</span>
              }
            />
          </ul>
        </DetailCard>

        {/* Replication event log (solid) */}
        <DetailCard
          title="Replication events"
          right={<Mono className="text-[10px] text-muted-foreground">live · last 10 min</Mono>}
          className="lg:col-span-2"
        >
          <ul className="font-mono text-[11px]">
            {replicationEvents(topologyState).map((e, i) => (
              <li
                key={i}
                className="grid grid-cols-[80px_18px_120px_1fr] items-center gap-3 border-b border-[color:var(--ink-line)] py-1.5 last:border-0"
              >
                <span className="text-muted-foreground tabular-nums">{e.at}</span>
                <EventDot tone={e.tone} />
                <span className="text-[color:var(--espresso-900)]">{e.kind}</span>
                <span className="truncate text-muted-foreground">{e.detail}</span>
              </li>
            ))}
          </ul>
        </DetailCard>

        {/* HA deployment plan */}
        <DetailCard title="HA deployment plan">
          <ol className="space-y-2 text-sm">
            <PlanStep n="01" text="Hidden primary in DC1; never exposed to resolvers" />
            <PlanStep
              n="02"
              text={<>Two auth secondaries per zone; 1 per site, NOTIFY-driven IXFR</>}
            />
            <PlanStep
              n="03"
              text={
                <>
                  Resolver pool per site; <Mono>0.0.0.0/0</Mono> egress denied at host firewall
                </>
              }
            />
            <PlanStep n="04" text="dnsdist edge fronts resolvers; anycast VIP per site" />
            <PlanStep
              n="05"
              text="Quarterly TSIG rotation via change request; key material sealed in HSM"
            />
          </ol>
        </DetailCard>

        {/* Topology validation */}
        <DetailCard
          title="Topology validation"
          right={
            <Mono className="text-[10px] text-muted-foreground">
              last run {fmtRelative("2026-06-07T11:50:00Z")}
            </Mono>
          }
          className="lg:col-span-3"
        >
          <ul className="grid gap-2 md:grid-cols-2">
            {[
              { label: "Every zone has ≥2 secondaries across ≥2 sites", ok: !planned },
              { label: "All transfers gated by TSIG", ok: true },
              { label: "No resolver exposed to public internet", ok: true },
              {
                label: "Cross-site link RTT under 10ms SLO",
                ok: !degraded && !planned,
                detail: degraded ? "observed 11.4ms" : planned ? "measurement pending" : undefined,
              },
              {
                label: "Edge pool quorum ≥ 1 per site",
                ok: !failover && !failed && !planned,
                detail: failover
                  ? "DC1 edge unhealthy"
                  : failed
                    ? "quorum lost"
                    : planned
                      ? "edges not deployed"
                      : undefined,
              },
              {
                label: "SOA serials aligned (drift = 0)",
                ok: !driftZone && !lagging && !planned,
                detail: lagging
                  ? `${driftZone?.name ?? "1 zone"} lagging`
                  : planned
                    ? "no zones loaded"
                    : undefined,
              },
            ].map((c, i) => (
              <li
                key={i}
                className="flex items-start gap-2 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)] p-2.5"
              >
                {c.ok ? (
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[color:var(--success)]" />
                ) : (
                  <RefreshCw className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[color:var(--warning-foreground)]" />
                )}
                <div className="min-w-0 flex-1">
                  <div className="text-xs text-[color:var(--espresso-900)]">{c.label}</div>
                  {c.detail && <div className="text-[11px] text-muted-foreground">{c.detail}</div>}
                </div>
                <StatusBadge tone={c.ok ? "success" : "warning"}>
                  {c.ok ? "pass" : "warn"}
                </StatusBadge>
              </li>
            ))}
          </ul>
        </DetailCard>
      </div>
    </>
  );
}

/* ──────────────────────────────────────────────────────────────
   Sub-components
   ────────────────────────────────────────────────────────────── */

function Legend() {
  const items = [
    { label: "AXFR / IXFR", color: "var(--copper-600)" },
    { label: "resolver feed", color: "var(--olive-500)" },
    { label: "edge path", color: "var(--espresso-700)" },
    { label: "failover", color: "var(--warning)" },
    { label: "standby", color: "var(--olive-200)", dashed: true },
  ];
  return (
    <div className="flex flex-wrap items-center gap-3 text-[10px] text-muted-foreground">
      {items.map((it) => (
        <span key={it.label} className="inline-flex items-center gap-1.5">
          <span
            className="h-[2px] w-5"
            style={{
              background: it.color,
              backgroundImage: it.dashed
                ? `repeating-linear-gradient(90deg, ${it.color} 0 4px, transparent 4px 8px)`
                : undefined,
            }}
          />
          {it.label}
        </span>
      ))}
    </div>
  );
}

function SiteStateLabel({
  x,
  state,
  anchor = "end",
}: {
  x: number;
  state: "healthy" | "degraded" | "lagging" | "failed" | "planned";
  anchor?: "start" | "end";
}) {
  const map = {
    healthy: { color: "var(--success)", text: "healthy" },
    degraded: { color: "var(--warning-foreground)", text: "degraded" },
    lagging: { color: "var(--warning-foreground)", text: "lagging" },
    failed: { color: "var(--destructive)", text: "FAILED" },
    planned: { color: "var(--olive-700)", text: "standby" },
  } as const;
  const s = map[state];
  return (
    <text
      x={x}
      y={48}
      fontSize={9}
      textAnchor={anchor}
      className="font-semibold uppercase tracking-[0.18em]"
      style={{ fill: s.color }}
    >
      {s.text}
    </text>
  );
}

function DetailCard({
  title,
  right,
  children,
  className = "",
}: {
  title: string;
  right?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={`surface p-5 ${className}`}>
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="text-sm font-semibold text-[color:var(--espresso-900)]">{title}</div>
        {right}
      </div>
      {children}
    </div>
  );
}

function Row({ label, right }: { label: React.ReactNode; right: React.ReactNode }) {
  return (
    <li className="flex items-center justify-between rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)] px-3 py-2">
      <span className="text-[color:var(--espresso-900)]">{label}</span>
      {right}
    </li>
  );
}

function PlanStep({ n, text }: { n: string; text: React.ReactNode }) {
  return (
    <li className="flex gap-3">
      <span className="font-mono text-xs text-[color:var(--copper-600)]">{n}</span>
      <span className="text-[color:var(--espresso-900)]">{text}</span>
    </li>
  );
}

function EventDot({ tone }: { tone: "ok" | "warn" | "danger" | "info" }) {
  const c =
    tone === "danger"
      ? "var(--destructive)"
      : tone === "warn"
        ? "var(--copper-500)"
        : tone === "info"
          ? "var(--olive-500)"
          : "var(--success)";
  return (
    <span
      className="h-1.5 w-1.5 rounded-full"
      style={{ background: c, boxShadow: `0 0 0 3px color-mix(in oklab, ${c} 18%, transparent)` }}
    />
  );
}

function replicationEvents(
  state: TopologyState,
): Array<{ at: string; kind: string; detail: string; tone: "ok" | "warn" | "danger" | "info" }> {
  const base: Array<{
    at: string;
    kind: string;
    detail: string;
    tone: "ok" | "warn" | "danger" | "info";
  }> = [
    { at: "12:04:18", kind: "NOTIFY", detail: "corp.internal → dns-auth-sec-1 (DC1)", tone: "ok" },
    { at: "12:04:19", kind: "IXFR start", detail: "serial 2026060800 → 2026060801", tone: "info" },
    { at: "12:04:19", kind: "TSIG verify", detail: "k1 · hmac-sha256 · OK", tone: "ok" },
    { at: "12:04:20", kind: "IXFR commit", detail: "1 RRset Δ · 42 ms", tone: "ok" },
    { at: "12:04:20", kind: "NOTIFY", detail: "corp.internal → dns-auth-sec-2 (DC2)", tone: "ok" },
  ];
  if (state === "lagging") {
    base.push(
      {
        at: "12:05:01",
        kind: "IXFR slow",
        detail: "DC2 secondary · 1.42s (SLO 500ms)",
        tone: "warn",
      },
      { at: "12:05:02", kind: "SOA drift", detail: "corp.internal · DC2 serial -1", tone: "warn" },
    );
  } else if (state === "failover") {
    base.push(
      { at: "12:05:11", kind: "health", detail: "dnsdist DC1 · 3/3 backends down", tone: "danger" },
      {
        at: "12:05:11",
        kind: "failover",
        detail: "traffic withdrawn → DC2 anycast VIP",
        tone: "warn",
      },
    );
  } else if (state === "failed") {
    base.push(
      {
        at: "12:05:30",
        kind: "IXFR error",
        detail: "DC2 · transfer aborted (TCP reset)",
        tone: "danger",
      },
      {
        at: "12:05:31",
        kind: "quorum",
        detail: "edge quorum lost · paging on-call",
        tone: "danger",
      },
    );
  }
  return base;
}

/* legend / unused icon imports kept for tree-shake clarity */
void Hourglass;
void AlertTriangle;
void XCircle;
