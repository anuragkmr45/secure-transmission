import { createFileRoute, Link } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { MetricCard } from "@/components/app/MetricCard";
import { HealthBadge } from "@/components/app/HealthBadge";
import { RiskBadge } from "@/components/app/RiskBadge";
import { Mono } from "@/components/app/Mono";
import { ChartCard, ChartLegend } from "@/components/app/ChartCard";
import { EmptyState } from "@/components/app/EmptyState";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Activity,
  Globe,
  Clock,
  AlertTriangle,
  Server,
  GitPullRequest,
  Database,
  ShieldCheck,
  ArrowUpRight,
  ShieldOff,
  Lock,
  CheckCircle2,
  Bell,
} from "lucide-react";
import {
  useActiveAlerts,
  useAuditEvents,
  useBackups,
  useChangeRequests,
  useComplianceSummary,
  useNodes,
  useOpsStatus,
  useOverviewTelemetry,
  useRecords,
  useReplicationStatus,
  useZones,
} from "@/lib/api/queries";
import type { Alert } from "@/lib/mock/types";
import { fmtRelative } from "@/lib/format";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { chartTheme, tooltipStyle, axisTick } from "@/lib/chart-theme";
import { useMemo, useState } from "react";
import { useAuth } from "@/lib/api/auth";
import { isApiMode } from "@/lib/api/config";

export const Route = createFileRoute("/_app/overview")({
  head: () => ({ meta: [{ title: "Command Center — HexDNS Airgap" }] }),
  component: Overview,
});

function Overview() {
  const { can } = useAuth();
  const apiMode = isApiMode();
  const canOps = !apiMode || can("ops:read");
  const canRequests = !apiMode || can("requests:read");
  const canBackups = !apiMode || can("backups:read");
  const canNodes = !apiMode || can("nodes:read");
  const canZones = !apiMode || can("zones:read");
  const canRecords = !apiMode || can("records:read");
  const canAudit = !apiMode || can("audit:read");
  const canTopology = !apiMode || can("topology:read");
  const canSecurity = !apiMode || can("security:read");
  const [telemetryRange, setTelemetryRange] = useState<number | "custom">(24);
  const [telemetryCustomFrom, setTelemetryCustomFrom] = useState(() =>
    localDateTimeValue(new Date(Date.now() - 24 * 60 * 60 * 1000)),
  );
  const [telemetryCustomTo, setTelemetryCustomTo] = useState(() => localDateTimeValue(new Date()));
  const [telemetrySite, setTelemetrySite] = useState("");
  const [telemetryPlane, setTelemetryPlane] = useState<"recursive" | "authoritative">("recursive");
  const opsQuery = useOpsStatus({ enabled: canOps });
  const telemetryQuery = useOverviewTelemetry({
    enabled: canOps,
    rangeHours: typeof telemetryRange === "number" ? telemetryRange : undefined,
    from: telemetryRange === "custom" ? validISODate(telemetryCustomFrom) : undefined,
    to: telemetryRange === "custom" ? validISODate(telemetryCustomTo) : undefined,
    siteId: telemetrySite,
    plane: telemetryPlane,
  });
  const alertsQuery = useActiveAlerts({ enabled: canOps });
  const changeRequestsQuery = useChangeRequests({ enabled: canRequests });
  const backupsQuery = useBackups({ enabled: canBackups });
  const nodesQuery = useNodes({ enabled: canNodes });
  const zonesQuery = useZones({ enabled: canZones });
  const recordsQuery = useRecords("", { enabled: canRecords });
  const auditQuery = useAuditEvents({ enabled: canAudit });
  const replicationQuery = useReplicationStatus({ enabled: canTopology });
  const complianceQuery = useComplianceSummary({ enabled: canSecurity });
  const alerts = alertsQuery.data;
  const changeRequests = changeRequestsQuery.data;
  const backups = backupsQuery.data;
  const nodes = nodesQuery.data;
  const telemetrySites = Array.from(new Set(nodes.map((node) => node.site).filter(Boolean))).sort();
  const zones = zonesQuery.data;
  const records = recordsQuery.data;
  const auditEvents = auditQuery.data;
  const telemetry = telemetryQuery.data;
  const dnsTelemetry = telemetry.dns;
  const queryVolume = telemetry.queryVolume;
  const responseCodes = telemetry.responseCodes;
  const opsStatus = asObject(opsQuery.data);
  const features = asObject(opsStatus.features);
  const manager = asObject(opsStatus.manager);
  const replicationRows = asArray(replicationQuery.data);
  const compliance = asObject(complianceQuery.data);
  const loading = [
    opsQuery,
    telemetryQuery,
    alertsQuery,
    changeRequestsQuery,
    backupsQuery,
    nodesQuery,
    zonesQuery,
    recordsQuery,
    auditQuery,
    replicationQuery,
    complianceQuery,
  ].some((query) => query.dataSource === "api-loading");

  const pendingApprovals = changeRequests.filter((c) => c.status === "pending");
  const failedRequests = changeRequests.filter((c) => c.status === "failed");
  const lastBackup = backups[0];
  const nodesHealthy = nodes.filter((n) => n.status === "healthy").length;
  const nodesWarn = nodes.filter((n) => n.status === "warning").length;
  const nodesDown = nodes.filter((n) => n.status === "down").length;
  const primaryZones = zones.filter((zone) => zone.type === "primary").length;
  const reverseZones = zones.filter((zone) => zone.type === "reverse").length;
  const airgapEnabled = features.airgapMode === true;
  const managerVersion = typeof manager.version === "string" ? manager.version : "unknown";
  const managerHTTPRequests = numberValue(telemetry.manager.httpRequests);
  const replicationHealthy =
    replicationRows.length > 0 &&
    replicationRows.every((row) => {
      const status = String(asObject(row).status ?? asObject(row).state ?? "").toLowerCase();
      return ["healthy", "in-sync", "verified", "ready"].includes(status);
    });
  const complianceAdvisories = countComplianceAdvisories(compliance);

  // Overall health derivation
  const overallStatus: "healthy" | "warning" | "critical" | "unknown" = useMemo(() => {
    if (!canNodes && !canOps) return "unknown";
    if ((canNodes && nodesDown > 0) || (canOps && alerts.some((a) => a.severity === "critical")))
      return "critical";
    if ((canNodes && nodesWarn > 0) || (canOps && alerts.some((a) => a.severity === "warning")))
      return "warning";
    return "healthy";
  }, [canNodes, canOps, nodesDown, nodesWarn, alerts]);

  const attention = useMemo(() => {
    const items: Array<{
      id: string;
      title: string;
      detail: string;
      severity: "critical" | "warning" | "info";
      href: string;
      cta: string;
    }> = [];
    for (const cr of pendingApprovals) {
      items.push({
        id: cr.id,
        title: `${cr.id} · ${cr.title}`,
        detail: `${cr.risk} risk · requested by ${cr.requester}`,
        severity: cr.risk === "high" || cr.risk === "critical" ? "critical" : "warning",
        href: `/requests/${cr.id}`,
        cta: "Review",
      });
    }
    for (const cr of failedRequests) {
      items.push({
        id: cr.id,
        title: `${cr.id} failed validation`,
        detail: cr.title,
        severity: "warning",
        href: `/requests/${cr.id}`,
        cta: "Inspect",
      });
    }
    for (const alert of alerts) {
      items.push({
        id: `alert-${alert.id}`,
        title: alert.title,
        detail: alert.detail,
        severity: alert.severity,
        href: "/ops",
        cta: "Inspect",
      });
    }
    return items.slice(0, 6);
  }, [pendingApprovals, failedRequests, alerts]);

  return (
    <>
      <PageHeader
        title="Command Center"
        description={
          apiMode
            ? "Overview of the Manager sources authorized for this credential."
            : "Air-gapped cluster overview · authoritative, recursive and edge DNS."
        }
        actions={
          <>
            {canRequests && (
              <Button asChild variant="outline" size="sm">
                <Link to="/requests">
                  <GitPullRequest className="h-4 w-4" /> {pendingApprovals.length} pending
                </Link>
              </Button>
            )}
            {canAudit && (
              <Button asChild size="sm" className="copper-button">
                <Link to="/audit">
                  <Activity className="h-4 w-4" /> Live activity
                </Link>
              </Button>
            )}
          </>
        }
      />

      {/* ============ GLASS HERO ============ */}
      <HeroStatus
        loading={loading}
        status={overallStatus}
        dnsTelemetry={dnsTelemetry}
        airgapEnabled={airgapEnabled}
        managerVersion={managerVersion}
        nodesHealthy={nodesHealthy}
        nodesWarn={nodesWarn}
        nodesDown={nodesDown}
        alertsCount={alerts.length}
        pending={pendingApprovals.length}
        showOps={canOps}
        showNodes={canNodes}
        showRequests={canRequests}
        showDNSOperations={canZones || canRecords}
        showBackups={canBackups}
      />

      {/* ============ KPI GRID (solid) ============ */}
      <div className="mt-6 grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-4">
        {loading ? (
          Array.from({ length: 8 }).map((_, i) => (
            <div key={i} className="surface p-5 space-y-3">
              <Skeleton className="h-3 w-24" />
              <Skeleton className="h-7 w-20" />
              <Skeleton className="h-3 w-32" />
            </div>
          ))
        ) : (
          <>
            {(canOps || canNodes) && (
              <MetricCard
                label="DNS health"
                value={
                  <HealthBadge
                    status={
                      overallStatus === "critical"
                        ? "down"
                        : overallStatus === "unknown"
                          ? "warning"
                          : overallStatus
                    }
                  />
                }
                sub="Authorized Manager alerts and registered nodes"
                icon={<ShieldCheck className="h-4 w-4" />}
                accent={
                  overallStatus === "healthy"
                    ? "success"
                    : overallStatus === "warning"
                      ? "warning"
                      : "danger"
                }
              />
            )}
            {canTopology && (
              <MetricCard
                label="HA replication"
                value={
                  replicationRows.length === 0
                    ? "Not configured"
                    : replicationHealthy
                      ? "In sync"
                      : "Attention required"
                }
                sub={
                  replicationRows.length === 0
                    ? "Manager API returned no replication rows"
                    : `${replicationRows.length} replication status row${replicationRows.length === 1 ? "" : "s"}`
                }
                icon={<Activity className="h-4 w-4" />}
                accent={replicationRows.length > 0 && replicationHealthy ? "success" : "warning"}
              />
            )}
            {canNodes && (
              <MetricCard
                label="Agent fleet"
                value={`${nodesHealthy}/${nodes.length}`}
                sub={`${nodesWarn} warning · ${nodesDown} down`}
                icon={<Server className="h-4 w-4" />}
                accent={nodesDown ? "danger" : nodesWarn ? "warning" : "success"}
              />
            )}
            {canRequests && (
              <MetricCard
                label="Pending approvals"
                value={pendingApprovals.length}
                sub={`${failedRequests.length} failed request${failedRequests.length === 1 ? "" : "s"}`}
                icon={<GitPullRequest className="h-4 w-4" />}
                accent={pendingApprovals.length ? "warning" : "success"}
              />
            )}
            {canBackups && (
              <MetricCard
                label="Backup freshness"
                value={lastBackup ? fmtRelative(lastBackup.at) : "No backups"}
                sub={
                  lastBackup
                    ? `${lastBackup.size} · ${lastBackup.status === "ok" ? "checksum verified" : lastBackup.status}`
                    : "Manager API returned no backup rows"
                }
                icon={<Database className="h-4 w-4" />}
                accent={lastBackup ? "success" : "warning"}
              />
            )}
            {canSecurity && (
              <MetricCard
                label="Security & compliance"
                value={`${complianceAdvisories} ${complianceAdvisories === 1 ? "advisory" : "advisories"}`}
                sub={complianceSummary(compliance)}
                icon={<Lock className="h-4 w-4" />}
                accent={complianceAdvisories > 0 ? "warning" : "success"}
              />
            )}
            {canOps && (
              <MetricCard
                label="Active alerts"
                value={alerts.length}
                sub={`${alerts.filter((a) => a.severity === "critical").length} critical · ${alerts.filter((a) => a.severity === "warning").length} warning`}
                icon={<Bell className="h-4 w-4" />}
                accent={alerts.some((a) => a.severity === "critical") ? "danger" : "warning"}
              />
            )}
            {canOps && (
              <MetricCard
                label="DNS Queries Received"
                value={dnsTelemetry ? formatQPS(dnsTelemetry.qps) : "Unavailable"}
                sub={
                  dnsTelemetry
                    ? `${formatCount(dnsTelemetry.estimatedTotal)} estimated total · ${dnsTelemetry.quality.status}`
                    : `${managerHTTPRequests} Manager API requests; DNS telemetry not exposed`
                }
                icon={<Activity className="h-4 w-4" />}
                accent={dnsTelemetry ? "indigo" : "warning"}
              />
            )}
            {canOps && (
              <MetricCard
                label="SERVFAIL"
                value={dnsTelemetry ? `${dnsTelemetry.servfailPct.toFixed(2)}%` : "Unavailable"}
                sub={
                  dnsTelemetry
                    ? `Cache hit ${dnsTelemetry.cacheHitPct.toFixed(1)}%`
                    : "No DNS response-code API"
                }
                icon={<AlertTriangle className="h-4 w-4" />}
                accent="warning"
              />
            )}
            {(canZones || canRecords) && (
              <MetricCard
                label={canZones && canRecords ? "Zones / records" : canZones ? "Zones" : "Records"}
                value={
                  canZones && canRecords
                    ? `${zones.length} / ${records.length}`
                    : canZones
                      ? zones.length
                      : records.length
                }
                sub={
                  canZones
                    ? `${primaryZones} primary · ${reverseZones} reverse`
                    : "Manager record search result count"
                }
                icon={<Globe className="h-4 w-4" />}
              />
            )}
            {canOps && (
              <MetricCard
                label="Airgap mode"
                value={
                  <span className="inline-flex items-center gap-1.5 text-base">
                    <ShieldOff className="h-4 w-4 text-[color:var(--indigo)]" />
                    {airgapEnabled ? "Enforced" : "Not reported"}
                  </span>
                }
                sub="Manager API airgap feature flag"
                icon={<Lock className="h-4 w-4" />}
                accent={airgapEnabled ? "indigo" : "warning"}
              />
            )}
          </>
        )}
      </div>

      {/* ============ ATTENTION + ALERTS ============ */}
      {(canRequests || canOps) && (
        <div className="mt-6 grid gap-4 lg:grid-cols-3">
          <AttentionPanel items={attention} loading={loading} />
          {canOps && <ActiveAlertsPanel alerts={alerts} loading={loading} />}
        </div>
      )}

      {/* ============ CHARTS (solid) ============ */}
      {canOps && (
        <div className="mt-6 flex flex-wrap items-center gap-3 border-y border-border py-3">
          <div className="flex items-center gap-1" aria-label="DNS telemetry time range">
            {[1, 6, 24, 168, 720].map((hours) => (
              <Button
                key={hours}
                type="button"
                size="sm"
                variant={telemetryRange === hours ? "default" : "outline"}
                onClick={() => setTelemetryRange(hours)}
              >
                {hours < 24 ? `${hours}h` : `${hours / 24}d`}
              </Button>
            ))}
            <Button
              type="button"
              size="sm"
              variant={telemetryRange === "custom" ? "default" : "outline"}
              onClick={() => setTelemetryRange("custom")}
            >
              Custom
            </Button>
          </div>
          {telemetryRange === "custom" && (
            <div className="flex flex-wrap items-center gap-2">
              <label className="text-xs text-muted-foreground">
                From
                <input
                  type="datetime-local"
                  aria-label="DNS telemetry custom start"
                  value={telemetryCustomFrom}
                  max={telemetryCustomTo}
                  onChange={(event) => setTelemetryCustomFrom(event.target.value)}
                  className="ml-2 h-9 border border-input bg-background px-2 text-sm text-foreground"
                />
              </label>
              <label className="text-xs text-muted-foreground">
                To
                <input
                  type="datetime-local"
                  aria-label="DNS telemetry custom end"
                  value={telemetryCustomTo}
                  min={telemetryCustomFrom}
                  onChange={(event) => setTelemetryCustomTo(event.target.value)}
                  className="ml-2 h-9 border border-input bg-background px-2 text-sm text-foreground"
                />
              </label>
            </div>
          )}
          <select
            aria-label="DNS telemetry site"
            value={telemetrySite}
            onChange={(event) => setTelemetrySite(event.target.value)}
            className="h-9 border border-input bg-background px-3 text-sm"
          >
            <option value="">All sites</option>
            {telemetrySites.map((site) => (
              <option key={site} value={site}>
                {site}
              </option>
            ))}
          </select>
          <div className="flex items-center gap-1" aria-label="DNS telemetry plane">
            {(["recursive", "authoritative"] as const).map((plane) => (
              <Button
                key={plane}
                type="button"
                size="sm"
                variant={telemetryPlane === plane ? "default" : "outline"}
                onClick={() => setTelemetryPlane(plane)}
              >
                {plane === "recursive" ? "Recursive" : "Authoritative"}
              </Button>
            ))}
          </div>
          {dnsTelemetry && (
            <div className="ml-auto text-xs text-muted-foreground">
              <span className="font-medium text-foreground">{dnsTelemetry.quality.status}</span>
              {` · ${dnsTelemetry.quality.reportingTargets}/${dnsTelemetry.quality.expectedTargets} targets · ${dnsTelemetry.quality.coveragePercent.toFixed(1)}% coverage`}
            </div>
          )}
        </div>
      )}

      {canOps && (
        <div className="mt-6 grid gap-4 lg:grid-cols-3">
          <ChartCard
            className="lg:col-span-2"
            title="DNS Queries Received"
            description={`${telemetryPlane === "recursive" ? "recursive client demand" : "authoritative workload"} · ${telemetryRange === "custom" ? "custom range" : telemetryRange < 24 ? `${telemetryRange}h` : `${telemetryRange / 24}d`}`}
            legend={
              dnsTelemetry ? (
                <ChartLegend items={[{ label: "Queries per second", color: chartTheme.indigo }]} />
              ) : undefined
            }
          >
            {loading ? (
              <Skeleton className="h-full w-full" />
            ) : dnsTelemetry && queryVolume.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={queryVolume} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                  <defs>
                    <linearGradient id="g-q" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor={chartTheme.indigo} stopOpacity={0.32} />
                      <stop offset="100%" stopColor={chartTheme.indigo} stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke={chartTheme.grid} vertical={false} />
                  <XAxis
                    dataKey="hour"
                    tick={axisTick}
                    stroke={chartTheme.grid}
                    interval={3}
                    tickLine={false}
                    tickFormatter={(value) =>
                      new Date(value).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
                    }
                  />
                  <YAxis
                    tick={axisTick}
                    stroke={chartTheme.grid}
                    tickLine={false}
                    axisLine={false}
                    width={56}
                    tickFormatter={(v) => (v >= 1000 ? `${(v / 1000).toFixed(1)}k` : String(v))}
                  />
                  <Tooltip
                    contentStyle={tooltipStyle}
                    cursor={{ stroke: chartTheme.steel, strokeOpacity: 0.3, strokeWidth: 1 }}
                  />
                  <Area
                    type="monotone"
                    dataKey="queries"
                    stroke={chartTheme.indigo}
                    strokeWidth={2}
                    fill="url(#g-q)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <TelemetryUnavailable
                description={
                  telemetryQuery.isError
                    ? "DNS telemetry provider is unavailable or access was denied."
                    : "No valid DNS samples cover the selected range."
                }
              />
            )}
          </ChartCard>

          <ChartCard title="Response codes" description="current response rate by code">
            {loading ? (
              <Skeleton className="h-full w-full" />
            ) : dnsTelemetry && responseCodes.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={responseCodes}
                  layout="vertical"
                  margin={{ top: 5, right: 16, left: 8, bottom: 0 }}
                >
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke={chartTheme.grid}
                    horizontal={false}
                  />
                  <XAxis
                    type="number"
                    tick={axisTick}
                    stroke={chartTheme.grid}
                    tickLine={false}
                    axisLine={false}
                    tickFormatter={(v) => (v >= 1000 ? `${(v / 1000).toFixed(0)}k` : String(v))}
                  />
                  <YAxis
                    dataKey="code"
                    type="category"
                    tick={{ ...axisTick, fontFamily: "JetBrains Mono, monospace" }}
                    width={84}
                    stroke={chartTheme.grid}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    contentStyle={tooltipStyle}
                    cursor={{ fill: chartTheme.sand, fillOpacity: 0.4 }}
                  />
                  <Bar
                    dataKey="count"
                    fill={chartTheme.indigo}
                    radius={[0, 6, 6, 0]}
                    barSize={18}
                  />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <TelemetryUnavailable
                description={
                  telemetryQuery.isError
                    ? "DNS response-code telemetry is unavailable."
                    : "No valid response-code samples cover the selected range."
                }
              />
            )}
          </ChartCard>
        </div>
      )}

      {/* ============ RECENT ACTIVITY (solid) ============ */}
      {canAudit && (
        <div className="mt-6 surface p-5">
          <div className="mb-3 flex items-center justify-between">
            <div className="text-sm font-semibold">Recent changes</div>
            <Link
              to="/audit"
              className="inline-flex items-center gap-1 text-xs text-[color:var(--copper-600)] hover:text-[color:var(--espresso-800)] hover:underline"
            >
              View audit <ArrowUpRight className="h-3 w-3" />
            </Link>
          </div>
          {loading ? (
            <div className="space-y-3">
              {Array.from({ length: 5 }).map((_, i) => (
                <Skeleton key={i} className="h-12 w-full" />
              ))}
            </div>
          ) : auditEvents.length === 0 ? (
            <EmptyState
              title="No recent activity"
              description="Audit log is empty for the last 24 hours."
            />
          ) : (
            <ul className="divide-y">
              {auditEvents.slice(0, 6).map((e) => (
                <li key={e.id} className="flex items-center justify-between gap-3 py-3">
                  <div className="min-w-0">
                    <div className="truncate text-sm font-medium">{e.action}</div>
                    <div className="truncate text-xs text-muted-foreground">
                      <Mono>{e.object}</Mono> · {e.actor}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-3">
                    <RiskBadge risk={e.risk} />
                    <span className="w-16 text-right text-xs text-muted-foreground">
                      {fmtRelative(e.at)}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </>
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

function numberValue(value: unknown) {
  const number = Number(value);
  return Number.isFinite(number) ? number : 0;
}

function formatQPS(value: number) {
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M qps`;
  if (value >= 1_000) return `${(value / 1_000).toFixed(1)}k qps`;
  return `${value.toFixed(value >= 10 ? 0 : 1)} qps`;
}

function formatCount(value: number) {
  return new Intl.NumberFormat(undefined, {
    notation: value >= 1_000_000 ? "compact" : "standard",
    maximumFractionDigits: 2,
  }).format(value);
}

function localDateTimeValue(value: Date) {
  const offset = value.getTimezoneOffset() * 60_000;
  return new Date(value.getTime() - offset).toISOString().slice(0, 16);
}

function validISODate(value: string) {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString();
}

function countComplianceAdvisories(value: Record<string, unknown>) {
  let count = 0;
  const mfa = asObject(value.mfa);
  const backupEncryption = asObject(value.backupEncryption);
  const tsigCustody = asObject(value.tsigCustody);
  if (mfa.status && mfa.status !== "enabled") count += 1;
  if (backupEncryption.status && backupEncryption.status !== "ok") count += 1;
  if (numberValue(tsigCustody.unencryptedSecrets) > 0) count += 1;
  if (Array.isArray(value.knownGaps)) count += value.knownGaps.length;
  return count;
}

function complianceSummary(value: Record<string, unknown>) {
  if (Object.keys(value).length === 0) return "Manager API compliance summary unavailable";
  const audit = asObject(value.auditIntegrity);
  const backupEncryption = asObject(value.backupEncryption);
  return `audit ${String(audit.status ?? "unknown")} · backup encryption ${String(backupEncryption.status ?? "unknown")}`;
}

function TelemetryUnavailable({ description }: { description: string }) {
  return (
    <div className="flex h-full min-h-48 flex-col items-center justify-center gap-2 px-6 text-center">
      <Activity className="h-5 w-5 text-muted-foreground" />
      <div className="text-sm font-medium">Telemetry unavailable</div>
      <div className="max-w-sm text-xs text-muted-foreground">{description}</div>
    </div>
  );
}

/* ============================================================ */
/*                       HERO STATUS PANEL                       */
/* ============================================================ */

function HeroStatus({
  loading,
  status,
  dnsTelemetry,
  airgapEnabled,
  managerVersion,
  nodesHealthy,
  nodesWarn,
  nodesDown,
  alertsCount,
  pending,
  showOps,
  showNodes,
  showRequests,
  showDNSOperations,
  showBackups,
}: {
  loading: boolean;
  status: "healthy" | "warning" | "critical" | "unknown";
  dnsTelemetry: { qps: number; servfailPct: number } | null;
  airgapEnabled: boolean;
  managerVersion: string;
  nodesHealthy: number;
  nodesWarn: number;
  nodesDown: number;
  alertsCount: number;
  pending: number;
  showOps: boolean;
  showNodes: boolean;
  showRequests: boolean;
  showDNSOperations: boolean;
  showBackups: boolean;
}) {
  const orbColor =
    status === "healthy"
      ? "oklch(0.58 0.07 120)" // muted olive
      : status === "warning"
        ? "oklch(0.62 0.13 55)" // burnished copper
        : status === "critical"
          ? "oklch(0.42 0.13 35)" // deep espresso/umber
          : "oklch(0.62 0.02 260)"; // neutral scoped view

  const statusLabel =
    status === "healthy"
      ? "All systems nominal"
      : status === "warning"
        ? "Attention required"
        : status === "critical"
          ? "Action required"
          : "Scoped Manager view";

  return (
    <section className="glass-card p-6 md:p-7">
      <div className="grid gap-6 lg:grid-cols-[auto_1fr_auto] lg:items-center">
        {/* Orb */}
        <div className="flex items-center gap-5">
          <StatusOrb color={orbColor} />
          <div className="min-w-0">
            <div className="text-[11px] font-semibold uppercase tracking-[0.18em] text-[color:var(--olive-700)]">
              {status === "unknown" ? "Authorized overview" : "Cluster status"}
            </div>
            <div className="mt-0.5 text-2xl font-semibold tracking-tight text-[color:var(--espresso-900)]">
              {loading ? <Skeleton className="h-7 w-48" /> : statusLabel}
            </div>
            {showOps && (
              <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span className="glass-chip">
                  <ShieldOff className="h-3 w-3" />
                  {airgapEnabled ? "Airgap enforced" : "Airgap not reported"}
                </span>
                <span data-testid="manager-runtime-version" className="glass-chip">
                  Manager {managerVersion}
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Stat strip */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:border-x lg:border-white/40 lg:px-6">
          {showOps && (
            <HeroStat
              label="QPS"
              value={dnsTelemetry ? formatQPS(dnsTelemetry.qps) : "N/A"}
              sub={dnsTelemetry ? "recursive client demand" : "DNS telemetry unavailable"}
              loading={loading}
            />
          )}
          {showNodes && (
            <HeroStat
              label="Nodes"
              value={`${nodesHealthy}/${nodesHealthy + nodesWarn + nodesDown}`}
              sub={`${nodesWarn} warn · ${nodesDown} down`}
              loading={loading}
              tone={nodesDown ? "danger" : nodesWarn ? "warning" : "success"}
            />
          )}
          {showOps && (
            <HeroStat
              label="Alerts"
              value={alertsCount}
              sub="active"
              loading={loading}
              tone={alertsCount ? "warning" : "success"}
            />
          )}
          {showRequests && (
            <HeroStat
              label="Pending"
              value={pending}
              sub="approvals"
              loading={loading}
              tone={pending ? "warning" : "success"}
            />
          )}
        </div>

        {/* CTAs */}
        <div className="flex flex-wrap gap-2 lg:flex-col">
          {showDNSOperations && (
            <Button asChild size="sm" className="copper-button">
              <Link to="/dns-ops">
                <Activity className="h-4 w-4" /> DNS operations
              </Link>
            </Button>
          )}
          {showBackups && (
            <Button
              asChild
              size="sm"
              variant="outline"
              className="bg-[color:var(--paper)]/70 backdrop-blur border-[color:var(--ink-line)] text-[color:var(--espresso-800)] hover:bg-[color:var(--paper)]"
            >
              <Link to="/backup-dr">
                <Database className="h-4 w-4" /> DR readiness
              </Link>
            </Button>
          )}
        </div>
      </div>
    </section>
  );
}

function HeroStat({
  label,
  value,
  sub,
  loading,
  tone = "neutral",
}: {
  label: string;
  value: React.ReactNode;
  sub?: string;
  loading?: boolean;
  tone?: "neutral" | "success" | "warning" | "danger";
}) {
  const toneCls =
    tone === "success"
      ? "text-[color:var(--success)]"
      : tone === "warning"
        ? "text-[color:var(--warning-foreground)]"
        : tone === "danger"
          ? "text-destructive"
          : "text-[color:var(--espresso-900)]";
  return (
    <div className="min-w-0">
      <div className="text-[10px] font-semibold uppercase tracking-[0.18em] text-muted-foreground">
        {label}
      </div>
      <div className={`mt-1 text-xl font-semibold tracking-tight tabular-nums ${toneCls}`}>
        {loading ? <Skeleton className="h-6 w-14" /> : value}
      </div>
      {sub && <div className="text-[11px] text-muted-foreground">{sub}</div>}
    </div>
  );
}

function StatusOrb({ color }: { color: string }) {
  return (
    <div className="relative h-20 w-20 shrink-0">
      <div
        className="absolute inset-0 rounded-full opacity-60 blur-2xl"
        style={{ background: color, animation: "pulse 3.2s ease-in-out infinite" }}
      />
      <div
        className="absolute inset-2 rounded-full"
        style={{
          background: `radial-gradient(circle at 30% 28%, oklch(1 0 0 / 0.85), ${color} 55%, oklch(0.2 0.05 280 / 0.4) 100%)`,
          boxShadow: `inset 0 6px 14px oklch(1 0 0 / 0.4), inset 0 -10px 18px ${color}, 0 18px 36px -10px ${color}`,
        }}
      />
      <div
        className="absolute left-3 top-3 h-5 w-5 rounded-full"
        style={{ background: "oklch(1 0 0 / 0.65)", filter: "blur(2px)" }}
      />
      <div
        className="absolute inset-0 rounded-full border"
        style={{ borderColor: "oklch(1 0 0 / 0.5)" }}
      />
    </div>
  );
}

/* ============================================================ */
/*                       ATTENTION PANEL                         */
/* ============================================================ */

function AttentionPanel({
  items,
  loading,
}: {
  items: Array<{
    id: string;
    title: string;
    detail: string;
    severity: "critical" | "warning" | "info";
    href: string;
    cta: string;
  }>;
  loading: boolean;
}) {
  return (
    <div className="surface min-w-0 p-5 lg:col-span-2">
      <div className="mb-3 flex items-center justify-between">
        <div>
          <div className="flex items-center gap-2 text-sm font-semibold text-[color:var(--espresso-900)]">
            <AlertTriangle className="h-4 w-4 text-[color:var(--copper-600)]" />
            Needs attention
          </div>
          <div className="text-xs text-muted-foreground">
            prioritised across DNS, security, change, and capacity
          </div>
        </div>
        <span className="text-xs text-muted-foreground tabular-nums">
          {items.length} item{items.length === 1 ? "" : "s"}
        </span>
      </div>
      {loading ? (
        <div className="space-y-2">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-14 w-full" />
          ))}
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={<CheckCircle2 className="h-5 w-5 text-[color:var(--success)]" />}
          title="Nothing needs your attention"
          description="Manager API reports no active alerts, pending approvals, or failed changes."
        />
      ) : (
        <ul className="space-y-2">
          {items.map((it) => {
            const accent =
              it.severity === "critical"
                ? "var(--destructive)"
                : it.severity === "warning"
                  ? "var(--copper-500)"
                  : "var(--olive-500)";
            return (
              <li
                key={it.id}
                className="group relative flex items-start gap-3 overflow-hidden rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)] p-3 pl-4 transition-all hover:-translate-y-px hover:border-[color:var(--ink-line-strong)] hover:shadow-[0_6px_18px_-12px_var(--copper-glow)]"
              >
                <span
                  className="absolute inset-y-0 left-0 w-[3px]"
                  style={{ background: `linear-gradient(180deg, ${accent}, transparent)` }}
                />
                <span
                  className="mt-1.5 h-2 w-2 shrink-0 rounded-full"
                  style={{
                    background: accent,
                    boxShadow: `0 0 0 3px color-mix(in oklab, ${accent} 18%, transparent)`,
                  }}
                />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm font-medium text-[color:var(--espresso-900)]">
                    {it.title}
                  </div>
                  <div className="truncate text-xs text-muted-foreground">{it.detail}</div>
                </div>
                <Button asChild size="sm" variant="outline" className="shrink-0">
                  <Link to={it.href}>
                    {it.cta} <ArrowUpRight className="h-3 w-3" />
                  </Link>
                </Button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

function ActiveAlertsPanel({ alerts, loading }: { alerts: Alert[]; loading: boolean }) {
  return (
    <div className="surface min-w-0 p-5">
      <div className="mb-3 flex items-center justify-between">
        <div className="flex items-center gap-2 text-sm font-semibold text-[color:var(--espresso-900)]">
          <Bell className="h-4 w-4 text-[color:var(--copper-600)]" />
          Active alerts
        </div>
        <Link
          to="/ops"
          className="inline-flex items-center gap-1 text-xs text-[color:var(--copper-600)] hover:text-[color:var(--espresso-800)] hover:underline"
        >
          All alerts <ArrowUpRight className="h-3 w-3" />
        </Link>
      </div>
      {loading ? (
        <div className="space-y-2">
          {Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-14 w-full" />
          ))}
        </div>
      ) : alerts.length === 0 ? (
        <EmptyState
          icon={<CheckCircle2 className="h-5 w-5 text-[color:var(--success)]" />}
          title="No active alerts"
        />
      ) : (
        <ul className="space-y-2">
          {alerts.slice(0, 4).map((a, index) => {
            const accent =
              a.severity === "critical"
                ? "var(--destructive)"
                : a.severity === "warning"
                  ? "var(--copper-500)"
                  : "var(--olive-500)";
            return (
              <li
                key={`${a.id}-${a.source}-${a.at}-${index}`}
                className="relative flex items-start gap-3 overflow-hidden rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)] p-3 pl-4"
              >
                <span
                  className="absolute inset-y-0 left-0 w-[3px]"
                  style={{ background: accent }}
                />
                <span
                  className="mt-1 h-2 w-2 shrink-0 rounded-full"
                  style={{ background: accent }}
                />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <div className="truncate text-sm font-medium text-[color:var(--espresso-900)]">
                      {a.title}
                    </div>
                    <span className="shrink-0 text-[11px] text-muted-foreground tabular-nums">
                      {fmtRelative(a.at)}
                    </span>
                  </div>
                  <div className="text-xs text-muted-foreground">{a.detail}</div>
                  <div className="mt-1 text-[11px] text-muted-foreground">
                    <Mono>{a.source}</Mono>
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
