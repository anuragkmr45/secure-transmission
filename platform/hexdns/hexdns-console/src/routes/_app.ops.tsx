import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { PageHeader } from "@/components/app/PageHeader";
import { MetricCard } from "@/components/app/MetricCard";
import { DataTable } from "@/components/app/DataTable";
import { StatusBadge } from "@/components/app/StatusBadge";
import { HealthBadge } from "@/components/app/HealthBadge";
import { Mono } from "@/components/app/Mono";
import { EmptyState } from "@/components/app/EmptyState";
import { SegmentedControl } from "@/components/app/SegmentedControl";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { toast } from "sonner";
import { useActiveAlerts, useMetricsSummary, useOpsStatus } from "@/lib/api/queries";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import { useQueryClient } from "@tanstack/react-query";
import {
  BarChart3,
  Activity,
  Bell,
  FlaskConical,
  ServerCog,
  ExternalLink,
  Database,
  AlertTriangle,
  ShieldCheck,
  EyeOff,
  Download,
  Inbox,
  Gauge,
  Copy,
  Boxes,
  Globe,
  FileCheck2,
  CheckCircle2,
} from "lucide-react";

export const Route = createFileRoute("/_app/ops")({
  head: () => ({
    meta: [
      { title: "Observability & Acceptance — HexDNS" },
      {
        name: "description",
        content:
          "On-box telemetry, acceptance probes, alerts, and redaction-verified support snapshots for the HexDNS fleet.",
      },
    ],
  }),
  component: OpsPage,
});

// ---------- Mock realistic data ----------

const alerts = [
  {
    id: "al-1",
    sev: "warning" as const,
    source: "dns-edge-2",
    rule: "TLS cert expires < 14d",
    firing: "8h",
    ack: false,
    runbook: "rb-tls-edge",
  },
  {
    id: "al-2",
    sev: "warning" as const,
    source: "dns-rec-2",
    rule: "Resolver p95 > 80ms",
    firing: "23m",
    ack: true,
    runbook: "rb-rec-latency",
  },
  {
    id: "al-3",
    sev: "info" as const,
    source: "dev.corp.internal",
    rule: "Zone serial drift between DCs",
    firing: "2h",
    ack: false,
    runbook: "rb-zone-drift",
  },
];

const acceptance = [
  {
    id: "ar-1",
    at: "12m ago",
    suite: "post-deploy",
    total: 28,
    passed: 28,
    failed: 0,
    duration: "11s",
    trigger: "deploy cfg-2026-06-07-a",
  },
  {
    id: "ar-2",
    at: "1h ago",
    suite: "smoke",
    total: 12,
    passed: 12,
    failed: 0,
    duration: "4s",
    trigger: "scheduled",
  },
  {
    id: "ar-3",
    at: "3h ago",
    suite: "regression",
    total: 64,
    passed: 63,
    failed: 1,
    duration: "47s",
    trigger: "scheduled",
  },
  {
    id: "ar-4",
    at: "1d ago",
    suite: "package validation",
    total: 142,
    passed: 142,
    failed: 0,
    duration: "3m 02s",
    trigger: "signed offline bundle",
  },
];

const validationStatus = {
  bundle: "hexdns-offline-bundle.aob",
  startedAt: "2026-06-10T18:21:00Z",
  duration: "3m 02s",
  total: 142,
  passed: 142,
  failed: 0,
  skipped: 0,
  signoff: "operations review pending",
};

const services = [
  {
    name: "powerdns-auth",
    host: "dns-auth-primary-1",
    probe: "127.0.0.1:8081 /api/v1/servers/localhost",
    status: "healthy" as const,
    rtt: "1.1ms",
  },
  {
    name: "powerdns-auth",
    host: "dns-auth-secondary-1",
    probe: "127.0.0.1:8081 /api/v1/servers/localhost",
    status: "healthy" as const,
    rtt: "1.3ms",
  },
  {
    name: "powerdns-auth",
    host: "dns-auth-secondary-2",
    probe: "127.0.0.1:8081 /api/v1/servers/localhost",
    status: "healthy" as const,
    rtt: "1.8ms",
  },
  {
    name: "unbound",
    host: "dns-rec-1",
    probe: "127.0.0.1:8953 control status",
    status: "healthy" as const,
    rtt: "12ms",
  },
  {
    name: "unbound",
    host: "dns-rec-2",
    probe: "127.0.0.1:8953 control status",
    status: "degraded" as const,
    rtt: "84ms",
  },
  {
    name: "dnsdist",
    host: "dns-edge-1",
    probe: "127.0.0.1:5199 /metrics",
    status: "healthy" as const,
    rtt: "0.6ms",
  },
  {
    name: "dnsdist",
    host: "dns-edge-2",
    probe: "127.0.0.1:5199 /metrics",
    status: "healthy" as const,
    rtt: "0.7ms",
  },
];

const nodeSummary = { healthy: 11, degraded: 1, offline: 0, total: 12 };

const metrics: { k: string; v: string; s: string; trend?: number[] }[] = [
  {
    k: "Queries/sec",
    v: "4.82k",
    s: "+3.1% wow",
    trend: [40, 42, 38, 45, 50, 48, 52, 49, 55, 60, 58, 62],
  },
  {
    k: "p95 auth",
    v: "1.4 ms",
    s: "auth tier",
    trend: [12, 14, 13, 13, 14, 14, 15, 14, 14, 13, 14, 14],
  },
  {
    k: "p95 resolver",
    v: "18 ms",
    s: "resolver",
    trend: [16, 17, 18, 19, 22, 20, 18, 18, 19, 18, 18, 18],
  },
  {
    k: "NXDOMAIN ratio",
    v: "1.18%",
    s: "stable",
    trend: [11, 12, 12, 11, 12, 13, 12, 11, 12, 12, 12, 12],
  },
  { k: "SERVFAIL ratio", v: "0.04%", s: "stable", trend: [1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1] },
  {
    k: "Cache hit ratio",
    v: "94.2%",
    s: "unbound",
    trend: [90, 91, 92, 93, 93, 94, 94, 94, 94, 95, 94, 94],
  },
  { k: "AXFR transfers", v: "12", s: "today", trend: [0, 1, 2, 2, 3, 4, 6, 7, 8, 9, 11, 12] },
  {
    k: "Edge connections",
    v: "318",
    s: "current",
    trend: [280, 290, 300, 295, 310, 305, 315, 320, 318, 315, 318, 318],
  },
];

const assets = [
  {
    kind: "Prometheus",
    label: "In-cluster scrape · 15s · 30d retention",
    url: "https://prometheus.infra.corp.internal",
  },
  {
    kind: "Grafana",
    label: "Bundled dashboards · zones, resolver, edge, fleet",
    url: "https://grafana.infra.corp.internal/d/hexdns",
  },
  {
    kind: "Loki",
    label: "Audited query logs · 14d retention",
    url: "https://loki.infra.corp.internal",
  },
  {
    kind: "Alertmanager",
    label: "On-call routing · internal SMTP only",
    url: "https://alerts.infra.corp.internal",
  },
];

const supportSnapshots = [
  {
    id: "sb-1",
    at: "2026-06-07T09:14:00Z",
    reason: "scheduled diagnostics",
    size: "184 MB",
    redact: "verified",
  },
  {
    id: "sb-2",
    at: "2026-06-04T22:01:00Z",
    reason: "incident OPS-4811",
    size: "212 MB",
    redact: "verified",
  },
];

const redactionChecks = [
  {
    id: "r1",
    label: "Zone record values stripped",
    ok: true,
    example: "A 10.30.10.21 → A •••.•••.••.••",
  },
  {
    id: "r2",
    label: "Bearer tokens length-preserved",
    ok: true,
    example: "sk_live_abcdef… → sk_•••••••",
  },
  {
    id: "r3",
    label: "TSIG keys never present",
    ok: true,
    example: "hmac-sha256:9f81…4e22 → [redacted]",
  },
  { id: "r4", label: "User emails masked", ok: true, example: "alice@corp → a•••@corp" },
  {
    id: "r5",
    label: "Source IPs aggregated to /24",
    ok: true,
    example: "10.20.4.117 → 10.20.4.0/24",
  },
];

const dnsProviders = [
  { name: "PowerDNS auth (primary)", status: "healthy" as const, detail: "DC1 · serving 5 zones" },
  {
    name: "PowerDNS auth (secondary)",
    status: "healthy" as const,
    detail: "DC1+DC2 · IXFR in-sync",
  },
  { name: "Unbound resolver", status: "degraded" as const, detail: "DC2 · p95 84ms (above SLO)" },
  { name: "dnsdist edge", status: "healthy" as const, detail: "2 nodes · 318 conn" },
];

const diagnostics = `[12:00:14] probe.auth   dns-auth-primary-1     ok (1.1ms)
[12:00:14] probe.auth   dns-auth-secondary-1   ok (1.3ms)
[12:00:14] probe.auth   dns-auth-secondary-2   ok (1.8ms)  warn=cert<30d
[12:00:14] probe.rec    dns-rec-1              ok (12ms)
[12:00:14] probe.rec    dns-rec-2              degraded (84ms)
[12:00:14] probe.edge   dns-edge-1             ok (0.6ms)
[12:00:14] probe.edge   dns-edge-2             ok (0.7ms)  warn=cert<14d`;

const fmt = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

const opsLabel = (value: string) =>
  value
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .replace(/^./, (letter) => letter.toUpperCase());

const opsValue = (value: unknown) => {
  if (value === undefined || value === null || value === "") return "Not reported";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
};

// ---------- Page ----------

function OpsPage() {
  const canReadDiagnostics = useRoleCapability("apply", "diagnostics:read");
  const canRunAcceptance = useRoleCapability("apply", "ops:write");
  const apiMode = isApiMode();
  const queryClient = useQueryClient();
  const opsStatusQuery = useOpsStatus();
  const alertsQuery = useActiveAlerts();
  const metricsSummaryQuery = useMetricsSummary();
  const apiAlerts = alertsQuery.data;
  const alerts = useMemo(
    () =>
      apiAlerts.map((alert, index) => ({
        id: `${alert.id || alert.source || alert.title || "alert"}-${index}`,
        sev:
          alert.severity === "critical"
            ? ("warning" as const)
            : alert.severity === "info"
              ? ("info" as const)
              : ("warning" as const),
        source: alert.source,
        rule: alert.title,
        firing: alert.at,
        ack: false,
        runbook: alert.detail || "manager-alert",
      })),
    [apiAlerts],
  );
  const opsStatus = opsStatusQuery.data;
  const [acceptanceRunning, setAcceptanceRunning] = useState(false);
  const [diagnosticsRunning, setDiagnosticsRunning] = useState(false);
  const [tab, setTab] = useState<"alerts" | "acceptance" | "services" | "redaction">("alerts");

  const activeAlerts = useMemo(() => alerts.filter((a) => !a.ack), [alerts]);
  const warnings = activeAlerts.filter((a) => a.sev === "warning").length;

  if (apiMode) {
    const statusEntries = Object.entries(opsStatus ?? {}).filter(
      ([key]) => key !== "activeAlerts" && key !== "metricsSummary",
    );
    const metricEntries = Object.entries(metricsSummaryQuery.data ?? {});

    return (
      <>
        <PageHeader
          title="Observability & Acceptance"
          description="Manager operational status, counters, and active alerts. No external dashboard, service-probe, or DNS-provider state is inferred."
          actions={
            <div className="flex gap-2">
              {canReadDiagnostics && (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={diagnosticsRunning}
                  onClick={async () => {
                    setDiagnosticsRunning(true);
                    try {
                      const payload =
                        await apiRequest<Record<string, unknown>>("/api/v1/ops/diagnostics");
                      const blob = new Blob([JSON.stringify(payload, null, 2)], {
                        type: "application/json",
                      });
                      const url = URL.createObjectURL(blob);
                      const anchor = document.createElement("a");
                      anchor.href = url;
                      anchor.download = `hexdns-diagnostics-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
                      document.body.appendChild(anchor);
                      anchor.click();
                      anchor.remove();
                      URL.revokeObjectURL(url);
                      toast.success("Sanitized diagnostics downloaded", {
                        description: "Generated locally from the Manager diagnostics response.",
                      });
                    } catch (error) {
                      toast.error("Diagnostics download failed", {
                        description: apiErrorMessage(error),
                      });
                    } finally {
                      setDiagnosticsRunning(false);
                    }
                  }}
                >
                  <Download className="h-4 w-4" /> Snapshot diagnostics
                </Button>
              )}
              {canRunAcceptance && (
                <Button
                  size="sm"
                  disabled={acceptanceRunning}
                  onClick={async () => {
                    setAcceptanceRunning(true);
                    try {
                      await apiRequest("/api/v1/ops/acceptance/run", {
                        method: "POST",
                        idempotencyKey: true,
                        body: { source: "admin-console", suite: "ui-acceptance" },
                      });
                      await Promise.all([
                        queryClient.invalidateQueries({ queryKey: ["ops-status"] }),
                        queryClient.invalidateQueries({ queryKey: ["metrics-summary"] }),
                        queryClient.invalidateQueries({ queryKey: ["active-alerts"] }),
                      ]);
                      toast.success("Acceptance run started", {
                        description: "Manager is writing a local acceptance artifact.",
                      });
                    } catch (error) {
                      toast.error("Acceptance run failed", {
                        description: apiErrorMessage(error),
                      });
                    } finally {
                      setAcceptanceRunning(false);
                    }
                  }}
                >
                  <FlaskConical className="h-4 w-4" /> Run acceptance
                </Button>
              )}
            </div>
          }
        />

        <section className="surface mb-4 p-5">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <ServerCog className="h-4 w-4" /> Manager operational status
          </div>
          {statusEntries.length === 0 ? (
            <EmptyState
              icon={<ServerCog className="h-5 w-5" />}
              title="No operational status returned"
              description="Manager returned no status fields for this response."
            />
          ) : (
            <dl className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {statusEntries.map(([key, value]) => (
                <div key={key} className="rounded-lg border border-border p-3">
                  <dt className="text-xs font-medium text-muted-foreground">{opsLabel(key)}</dt>
                  <dd className="mt-1 break-all font-mono text-xs">{opsValue(value)}</dd>
                </div>
              ))}
            </dl>
          )}
        </section>

        <section className="surface mb-4 p-5">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <Gauge className="h-4 w-4" /> Manager metrics summary
          </div>
          {metricEntries.length === 0 ? (
            <div className="text-sm text-muted-foreground">No metrics counters returned.</div>
          ) : (
            <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {metricEntries.map(([key, value]) => (
                <div key={key} className="rounded-lg border border-border p-3">
                  <dt className="text-xs text-muted-foreground">{opsLabel(key)}</dt>
                  <dd className="mt-1 break-all font-mono text-sm">{opsValue(value)}</dd>
                </div>
              ))}
            </dl>
          )}
        </section>

        <section className="surface p-5">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <Bell className="h-4 w-4" /> Active alerts
          </div>
          <DataTable
            rows={activeAlerts}
            getKey={(alert) => alert.id}
            empty="Manager returned no active alerts."
            columns={[
              {
                key: "severity",
                header: "Severity",
                cell: (alert) => (
                  <StatusBadge tone={alert.sev === "warning" ? "warning" : "info"}>
                    {alert.sev}
                  </StatusBadge>
                ),
              },
              { key: "source", header: "Source", cell: (alert) => <Mono>{alert.source}</Mono> },
              { key: "alert", header: "Alert", cell: (alert) => alert.rule },
              { key: "active", header: "Active at", cell: (alert) => alert.firing },
              { key: "detail", header: "Detail", cell: (alert) => alert.runbook },
            ]}
          />
        </section>
      </>
    );
  }

  const copy = (s: string) => {
    navigator.clipboard?.writeText(s);
    toast.success("Copied", { description: s });
  };

  const empty = activeAlerts.length === 0;

  return (
    <>
      <PageHeader
        title="Observability & Acceptance"
        description="On-box telemetry, acceptance probes, service health, and redaction-verified support snapshots — all retained inside the air-gap."
        actions={
          <div className="flex gap-2">
            {canReadDiagnostics && (
              <Button
                variant="outline"
                size="sm"
                className="bg-[color:var(--paper)]/70 backdrop-blur border-[color:var(--ink-line)] text-[color:var(--espresso-800)]"
              >
                <Download className="h-4 w-4" /> Snapshot diagnostics
              </Button>
            )}
            {canRunAcceptance && (
              <Button
                size="sm"
                className="copper-button"
                disabled={acceptanceRunning}
                onClick={async () => {
                  setAcceptanceRunning(true);
                  try {
                    if (isApiMode()) {
                      await apiRequest("/api/v1/ops/acceptance/run", {
                        method: "POST",
                        idempotencyKey: true,
                        body: { source: "admin-console", suite: "ui-acceptance" },
                      });
                      await Promise.all([
                        queryClient.invalidateQueries({ queryKey: ["ops-status"] }),
                        queryClient.invalidateQueries({ queryKey: ["metrics-summary"] }),
                      ]);
                    }
                    toast.success("Acceptance run started", {
                      description: isApiMode()
                        ? "Manager is writing a local acceptance artifact."
                        : "Acceptance state is unchanged in this walkthrough.",
                    });
                  } catch (error) {
                    toast.error("Acceptance run failed", {
                      description: apiErrorMessage(error),
                    });
                  } finally {
                    setAcceptanceRunning(false);
                  }
                }}
              >
                <FlaskConical className="h-4 w-4" /> Run acceptance
              </Button>
            )}
          </div>
        }
      />

      {/* Ops command panel — Liquid Glass */}
      <section className="glass-card p-6 md:p-7 mb-4">
        <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr] lg:items-stretch">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold tracking-tight text-[color:var(--espresso-900)]">
                Operations command
              </h2>
              <span className="glass-chip">
                <ServerCog className="h-3 w-3" /> Manager {opsStatus?.manager?.status ?? "healthy"}
              </span>
              <span className="glass-chip">
                <Database className="h-3 w-3" /> DB ready
              </span>
              <span className="glass-chip">
                <Globe className="h-3 w-3" /> DNS in-sync
              </span>
              <span className="glass-chip">
                <FlaskConical className="h-3 w-3" /> Acceptance 64/64
              </span>
            </div>
            <p className="mt-2 max-w-2xl text-sm text-muted-foreground">
              Control plane and edge are nominal.{" "}
              {activeAlerts.length ? (
                <>
                  One resolver is above its latency SLO and {warnings} cert is approaching expiry —
                  both are non-blocking.
                </>
              ) : (
                <>No active alerts.</>
              )}
            </p>
            <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Stat
                icon={<ServerCog className="h-3.5 w-3.5" />}
                label="Manager"
                value="healthy"
                sub="control plane"
                tone="ok"
              />
              <Stat
                icon={<Database className="h-3.5 w-3.5" />}
                label="Database"
                value="ready"
                sub="pg 16.3 · WAL ok"
                tone="ok"
              />
              <Stat
                icon={<Boxes className="h-3.5 w-3.5" />}
                label="Nodes"
                value={`${nodeSummary.healthy}/${nodeSummary.total}`}
                sub={`${nodeSummary.degraded} degraded · ${nodeSummary.offline} offline`}
                tone={nodeSummary.offline ? "fail" : nodeSummary.degraded ? "warn" : "ok"}
              />
              <Stat
                icon={<Globe className="h-3.5 w-3.5" />}
                label="DNS"
                value="3 healthy · 1 degraded"
                sub="auth · rec · edge"
                tone="warn"
              />
            </div>
          </div>

          {/* War-room alert summary — espresso glass on parchment */}
          <div className="rounded-2xl border border-[color:var(--espresso-800)]/70 bg-[color:var(--espresso-900)] p-4 text-[color:var(--parchment)] shadow-[0_8px_30px_-12px_var(--copper-glow)]">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-[color:var(--parchment)]">
                <Bell className="h-4 w-4 text-[color:var(--copper-300)]" /> Active alerts
              </div>
              <StatusBadge tone={activeAlerts.length ? "warning" : "success"} dot>
                {activeAlerts.length || "0"} firing
              </StatusBadge>
            </div>
            {activeAlerts.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-6 text-center">
                <CheckCircle2 className="h-5 w-5 text-[color:var(--olive-200)]" />
                <div className="mt-1 text-sm">All clear</div>
              </div>
            ) : (
              <ul className="space-y-2">
                {activeAlerts.map((a, index) => (
                  <li
                    key={`${a.id}-${a.source}-${a.firing}-${index}`}
                    className="rounded-xl border border-[color:var(--espresso-800)] bg-[color:var(--espresso-800)]/70 px-3 py-2"
                  >
                    <div className="flex items-center gap-2">
                      <StatusBadge tone={a.sev === "warning" ? "warning" : "info"}>
                        {a.sev}
                      </StatusBadge>
                      <Mono className="text-xs text-[color:var(--parchment)]">{a.source}</Mono>
                      <span className="ml-auto text-[11px] text-[color:var(--olive-200)]">
                        {a.firing}
                      </span>
                    </div>
                    <div className="mt-1 text-sm text-[color:var(--surface-strong)]">{a.rule}</div>
                    <div className="mt-1 flex items-center justify-between text-[11px]">
                      <Mono className="text-[color:var(--olive-200)]">{a.runbook}</Mono>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 px-2 text-[11px] text-[color:var(--parchment)] hover:bg-[color:var(--espresso-700)]/60 hover:text-[color:var(--parchment)]"
                      >
                        Ack
                      </Button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </section>

      {/* KPI metric cards */}
      <div className="mb-4 grid gap-4 md:grid-cols-2 lg:grid-cols-5">
        <MetricCard
          label="Manager health"
          value="healthy"
          icon={<ServerCog className="h-4 w-4" />}
          accent="success"
          sub="control plane + agent registry"
        />
        <MetricCard
          label="Database"
          value="ready"
          icon={<Activity className="h-4 w-4" />}
          accent="success"
          sub="postgres 16.3 · WAL streaming"
        />
        <MetricCard
          label="Active alerts"
          value={activeAlerts.length}
          icon={<Bell className="h-4 w-4" />}
          accent={activeAlerts.length ? "warning" : "success"}
          sub={`${alerts.length - activeAlerts.length} acknowledged`}
        />
        <MetricCard
          label="Acceptance"
          value="64/64"
          icon={<FlaskConical className="h-4 w-4" />}
          accent="success"
          sub="last suite 12m ago"
        />
        <MetricCard
          label="Service probes"
          value={`${services.filter((s) => s.status === "healthy").length}/${services.length}`}
          icon={<BarChart3 className="h-4 w-4" />}
          accent={services.every((s) => s.status === "healthy") ? "success" : "warning"}
          sub="every 15s · on-box agents"
        />
      </div>

      {/* Metrics + DNS provider health */}
      <div className="grid gap-4 lg:grid-cols-[1.5fr_1fr]">
        <div className="surface p-5">
          <div className="mb-3 flex items-center justify-between">
            <div className="text-sm font-semibold flex items-center gap-2">
              <Gauge className="h-4 w-4 text-[color:var(--copper-600)]" /> Metrics summary · 24h
            </div>
            <span className="text-xs text-[color:var(--olive-700)]">in-cluster Prometheus</span>
          </div>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            {metrics.map((m) => (
              <div
                key={m.k}
                className="rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)]/70 p-3"
              >
                <div className="text-[10px] uppercase tracking-[0.16em] text-[color:var(--olive-700)]">
                  {m.k}
                </div>
                <div className="mt-1 text-lg font-semibold tabular-nums text-[color:var(--espresso-900)]">
                  {m.v}
                </div>
                <div className="text-[11px] text-[color:var(--olive-700)]">{m.s}</div>
                {m.trend ? <Sparkline points={m.trend} className="mt-2 h-6 w-full" /> : null}
              </div>
            ))}
          </div>
        </div>

        <div className="surface p-5">
          <div className="mb-3 flex items-center justify-between">
            <div className="text-sm font-semibold flex items-center gap-2">
              <Globe className="h-4 w-4" /> DNS provider health
            </div>
            <StatusBadge
              tone={dnsProviders.some((p) => p.status !== "healthy") ? "warning" : "success"}
              dot
            >
              {dnsProviders.filter((p) => p.status === "healthy").length}/{dnsProviders.length}
            </StatusBadge>
          </div>
          <ul className="space-y-2">
            {dnsProviders.map((p) => (
              <li
                key={p.name}
                className="flex items-start justify-between gap-3 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 px-3 py-2.5"
              >
                <div className="min-w-0">
                  <div className="text-sm font-medium text-[color:var(--espresso-900)]">
                    {p.name}
                  </div>
                  <div className="text-xs text-[color:var(--olive-700)]">{p.detail}</div>
                </div>
                <HealthBadge status={p.status} />
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Tabs */}
      <div className="mt-4 mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
          Operational drill-down
        </div>
        <SegmentedControl
          value={tab}
          onChange={(v) => setTab(v as typeof tab)}
          options={[
            { value: "alerts", label: "Alerts" },
            { value: "acceptance", label: "Acceptance" },
            { value: "services", label: "Service probes" },
            { value: "redaction", label: "Redaction proof" },
          ]}
        />
      </div>

      {tab === "alerts" && (
        <div className="surface p-5">
          <div className="mb-3 flex items-center justify-between">
            <div className="text-sm font-semibold">Active & recent alerts</div>
            <Button size="sm" variant="ghost">
              Manage silences
            </Button>
          </div>
          {empty ? (
            <EmptyState
              icon={<CheckCircle2 className="h-5 w-5 text-[color:var(--success)]" />}
              title="No alerts in window"
            />
          ) : (
            <DataTable
              rows={alerts}
              getKey={(a, index) => `${a.id}-${a.source}-${a.firing}-${index}`}
              columns={[
                {
                  key: "sev",
                  header: "Severity",
                  cell: (a) => (
                    <StatusBadge tone={a.sev === "warning" ? "warning" : "info"}>
                      {a.sev}
                    </StatusBadge>
                  ),
                },
                {
                  key: "src",
                  header: "Source",
                  cell: (a) => <Mono className="text-xs">{a.source}</Mono>,
                },
                {
                  key: "rule",
                  header: "Rule",
                  cell: (a) => <span className="text-sm">{a.rule}</span>,
                },
                {
                  key: "fr",
                  header: "Firing",
                  cell: (a) => <span className="text-xs text-muted-foreground">{a.firing}</span>,
                },
                {
                  key: "rb",
                  header: "Runbook",
                  cell: (a) => <Mono className="text-xs text-muted-foreground">{a.runbook}</Mono>,
                },
                {
                  key: "ack",
                  header: "",
                  className: "text-right",
                  cell: (a) =>
                    a.ack ? (
                      <StatusBadge tone="neutral">ack</StatusBadge>
                    ) : (
                      <Button size="sm" variant="outline">
                        Ack
                      </Button>
                    ),
                },
              ]}
            />
          )}
        </div>
      )}

      {tab === "acceptance" && (
        <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold flex items-center gap-2">
                <FlaskConical className="h-4 w-4" /> Recent acceptance runs
              </div>
              <Button size="sm" variant="outline">
                <FlaskConical className="h-3.5 w-3.5" /> Run now
              </Button>
            </div>
            <DataTable
              rows={acceptance}
              getKey={(a) => a.id}
              columns={[
                {
                  key: "suite",
                  header: "Suite",
                  cell: (a) => <span className="text-sm capitalize">{a.suite}</span>,
                },
                {
                  key: "tr",
                  header: "Trigger",
                  cell: (a) => <span className="text-xs text-muted-foreground">{a.trigger}</span>,
                },
                {
                  key: "when",
                  header: "When",
                  cell: (a) => <span className="text-xs text-muted-foreground">{a.at}</span>,
                },
                {
                  key: "res",
                  header: "Pass",
                  cell: (a) => (
                    <span className="text-sm tabular-nums">
                      {a.passed}/{a.total}
                    </span>
                  ),
                },
                {
                  key: "fail",
                  header: "Failed",
                  cell: (a) =>
                    a.failed ? (
                      <StatusBadge tone="warning">{a.failed}</StatusBadge>
                    ) : (
                      <StatusBadge tone="success">0</StatusBadge>
                    ),
                },
                {
                  key: "dur",
                  header: "Duration",
                  cell: (a) => <Mono className="text-xs">{a.duration}</Mono>,
                },
              ]}
            />
          </div>
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold flex items-center gap-2">
                <FileCheck2 className="h-4 w-4" /> Package validation
              </div>
              <StatusBadge tone={validationStatus.failed ? "danger" : "success"} dot>
                {validationStatus.failed ? "failed" : "passed"}
              </StatusBadge>
            </div>
            <div className="space-y-2 text-xs">
              <KV k="Bundle" v={<Mono>{validationStatus.bundle}</Mono>} />
              <KV k="Started" v={<span>{fmt(validationStatus.startedAt)}</span>} />
              <KV k="Duration" v={<Mono>{validationStatus.duration}</Mono>} />
              <KV
                k="Results"
                v={
                  <span>
                    <span className="font-medium text-[color:var(--espresso-900)]">
                      {validationStatus.passed}
                    </span>
                    /{validationStatus.total} pass · {validationStatus.failed} fail ·{" "}
                    {validationStatus.skipped} skipped
                  </span>
                }
              />
              <KV
                k="Review"
                v={<StatusBadge tone="warning">{validationStatus.signoff}</StatusBadge>}
              />
            </div>
            <div className="mt-3 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] px-3 py-2 text-xs text-[color:var(--olive-700)]">
              Offline bundles require passing validation and recorded operations approval before
              promotion.
            </div>
          </div>
        </div>
      )}

      {tab === "services" && (
        <div className="surface p-5">
          <div className="mb-3 flex items-center justify-between">
            <div className="text-sm font-semibold flex items-center gap-2">
              <Activity className="h-4 w-4" /> Service health probes
            </div>
            <span className="text-xs text-muted-foreground">on-box agents · 15s interval</span>
          </div>
          <DataTable
            rows={services}
            getKey={(s) => `${s.name}-${s.host}`}
            columns={[
              { key: "svc", header: "Service", cell: (s) => <Mono>{s.name}</Mono> },
              { key: "host", header: "Host", cell: (s) => <Mono>{s.host}</Mono> },
              {
                key: "probe",
                header: "Probe",
                cell: (s) => <Mono className="text-xs text-muted-foreground">{s.probe}</Mono>,
              },
              { key: "rtt", header: "RTT", cell: (s) => <Mono className="text-xs">{s.rtt}</Mono> },
              { key: "st", header: "", cell: (s) => <HealthBadge status={s.status} /> },
            ]}
          />
          <div className="mt-3">
            <div className="mb-2 text-xs font-semibold text-[color:var(--olive-700)] uppercase tracking-[0.16em]">
              Recent diagnostics
            </div>
            <pre className="overflow-x-auto rounded-2xl border border-[color:var(--espresso-800)] bg-[color:var(--espresso-900)] p-3 font-mono text-[11px] leading-relaxed text-[color:var(--parchment)]">
              {diagnostics}
            </pre>
          </div>
        </div>
      )}

      {tab === "redaction" && (
        <div className="grid gap-4 lg:grid-cols-[1.2fr_1fr]">
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold flex items-center gap-2">
                <EyeOff className="h-4 w-4" /> Log & bundle redaction proof
              </div>
              <StatusBadge tone="success" dot>
                {redactionChecks.filter((c) => c.ok).length}/{redactionChecks.length} verified
              </StatusBadge>
            </div>
            <ul className="space-y-2 text-xs">
              {redactionChecks.map((c) => (
                <li
                  key={c.id}
                  className="rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 px-3 py-2"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-sm text-[color:var(--espresso-900)]">{c.label}</span>
                    {c.ok ? (
                      <span className="inline-flex items-center gap-1 text-[color:var(--olive-700)]">
                        <ShieldCheck className="h-3.5 w-3.5" /> verified
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-[color:var(--copper-600)]">
                        <AlertTriangle className="h-3.5 w-3.5" /> review
                      </span>
                    )}
                  </div>
                  <div className="mt-1 grid gap-1 text-[11px] sm:grid-cols-[auto_1fr]">
                    <span className="text-[color:var(--olive-700)]">Example</span>
                    <Mono className="text-[color:var(--olive-700)]">{c.example}</Mono>
                  </div>
                </li>
              ))}
            </ul>
            <div className="mt-3 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] px-3 py-2 text-xs text-[color:var(--olive-700)]">
              Redaction rules run before any bundle is written to disk. Originals are never
              persisted.
            </div>
          </div>
          <div className="surface p-5">
            <div className="mb-3 text-sm font-semibold">Support / diagnostic snapshots</div>
            {supportSnapshots.length === 0 ? (
              <EmptyState icon={<Inbox className="h-5 w-5" />} title="No snapshots in window" />
            ) : (
              <DataTable
                rows={supportSnapshots}
                getKey={(s) => s.id}
                columns={[
                  {
                    key: "at",
                    header: "Generated",
                    cell: (s) => <span className="text-xs">{fmt(s.at)}</span>,
                  },
                  {
                    key: "rs",
                    header: "Reason",
                    cell: (s) => <span className="text-xs text-muted-foreground">{s.reason}</span>,
                  },
                  {
                    key: "sz",
                    header: "Size",
                    cell: (s) => <span className="text-xs">{s.size}</span>,
                  },
                  {
                    key: "rd",
                    header: "Redaction",
                    cell: (s) => (
                      <StatusBadge tone="success" dot>
                        {s.redact}
                      </StatusBadge>
                    ),
                  },
                  {
                    key: "go",
                    header: "",
                    className: "text-right",
                    cell: () => (
                      <Button size="sm" variant="ghost">
                        <Download className="h-3.5 w-3.5" />
                      </Button>
                    ),
                  },
                ]}
              />
            )}
          </div>
        </div>
      )}

      {/* Observability assets */}
      <div className="mt-4 surface p-5">
        <div className="mb-3 flex items-center justify-between">
          <div className="text-sm font-semibold">Observability assets</div>
          <span className="text-xs text-muted-foreground">all on-prem · no external endpoints</span>
        </div>
        <div className="grid gap-3 md:grid-cols-2">
          {assets.map((a) => (
            <div
              key={a.kind}
              className="flex items-start justify-between gap-3 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 px-3 py-2.5"
            >
              <div className="min-w-0">
                <div className="text-sm font-medium text-[color:var(--espresso-900)]">{a.kind}</div>
                <div className="text-xs text-[color:var(--olive-700)]">{a.label}</div>
                <Mono className="mt-1 block truncate text-[11px] text-[color:var(--olive-700)]">
                  {a.url}
                </Mono>
              </div>
              <div className="flex shrink-0 gap-1">
                <Button size="sm" variant="ghost" onClick={() => copy(a.url)} aria-label="Copy URL">
                  <Copy className="h-3.5 w-3.5" />
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="bg-[color:var(--paper)]/70 border-[color:var(--ink-line)] text-[color:var(--espresso-800)]"
                >
                  <ExternalLink className="h-3.5 w-3.5" /> Open
                </Button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </>
  );
}

// ---------- Small parts ----------

function KV({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 px-3 py-2">
      <span className="text-[color:var(--olive-700)]">{k}</span>
      <span className="text-[color:var(--espresso-900)]">{v}</span>
    </div>
  );
}

function Stat({
  icon,
  label,
  value,
  sub,
  tone = "ok",
}: {
  icon: React.ReactNode;
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  tone?: "ok" | "warn" | "fail";
}) {
  const color =
    tone === "fail"
      ? "var(--destructive)"
      : tone === "warn"
        ? "var(--copper-500)"
        : "var(--olive-600)";
  return (
    <div className="rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)]/80 px-3 py-2.5 backdrop-blur-sm">
      <div className="flex items-center justify-between text-[10px] uppercase tracking-[0.14em] text-[color:var(--olive-700)]">
        <span className="inline-flex items-center gap-1">
          {icon}
          {label}
        </span>
        <span
          className="inline-block h-1.5 w-1.5 rounded-full"
          style={{
            background: `color-mix(in oklab, ${color} 92%, transparent)`,
            boxShadow: tone === "warn" ? "0 0 6px var(--copper-glow)" : undefined,
          }}
        />
      </div>
      <div className="mt-1 truncate text-sm font-medium text-[color:var(--espresso-900)]">
        {value}
      </div>
      {sub ? <div className="truncate text-[11px] text-[color:var(--olive-700)]">{sub}</div> : null}
    </div>
  );
}

function Sparkline({ points, className }: { points: number[]; className?: string }) {
  const w = 80,
    h = 22;
  const min = Math.min(...points),
    max = Math.max(...points);
  const range = Math.max(1, max - min);
  const step = points.length > 1 ? w / (points.length - 1) : w;
  const d = points
    .map(
      (p, i) =>
        `${i === 0 ? "M" : "L"}${(i * step).toFixed(2)},${(h - ((p - min) / range) * h).toFixed(2)}`,
    )
    .join(" ");
  return (
    <svg
      viewBox={`0 0 ${w} ${h}`}
      preserveAspectRatio="none"
      className={cn(className)}
      aria-hidden="true"
    >
      <path
        d={d}
        fill="none"
        stroke="color-mix(in oklab, var(--copper-600) 80%, transparent)"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
