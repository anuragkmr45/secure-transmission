import { createFileRoute, Link } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { MetricCard } from "@/components/app/MetricCard";
import { DataTable } from "@/components/app/DataTable";
import { HealthBadge } from "@/components/app/HealthBadge";
import { RecordTypeBadge } from "@/components/app/RecordTypeBadge";
import { Mono } from "@/components/app/Mono";
import { StatusBadge } from "@/components/app/StatusBadge";
import { SegmentedControl } from "@/components/app/SegmentedControl";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useRecords, useZones } from "@/lib/api/queries";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { useAuth } from "@/lib/api/auth";
import { isApiMode } from "@/lib/api/config";
import {
  Globe,
  Database,
  Activity,
  AlertTriangle,
  Plus,
  Upload,
  Download,
  Search,
  ShieldCheck,
  ShieldAlert,
  Lock,
  Trash2,
  RefreshCw,
  Lock as LockIcon,
  CheckCircle2,
  XCircle,
} from "lucide-react";
import { type FormEvent, useMemo, useState } from "react";
import { fmtRelative } from "@/lib/format";

export const Route = createFileRoute("/_app/dns-ops")({
  head: () => ({ meta: [{ title: "DNS Operations — HexDNS" }] }),
  component: DnsOpsPage,
});

type DNSQueryResult = {
  status: "passed" | "failed";
  protocol: string;
  server: string;
  port: number;
  queryName: string;
  queryType: string;
  rcode?: string;
  answers?: string[];
  message?: string;
  startedAt: string;
  endedAt: string;
};

const RECORD_TYPES = ["A", "AAAA", "CNAME", "TXT", "MX", "SRV", "PTR", "CAA", "NS", "SOA"] as const;

const validationWarnings = [
  {
    id: "vw-1",
    zone: "dev.corp.internal",
    severity: "warning",
    rule: "RFC2181 / TTL drift",
    detail: "12 records below recommended minimum TTL (30s)",
  },
  {
    id: "vw-2",
    zone: "prod.corp.internal",
    severity: "info",
    rule: "Round-robin imbalance",
    detail: "api A records skew 78%/12%/10% over last 24h",
  },
  {
    id: "vw-3",
    zone: "corp.internal",
    severity: "warning",
    rule: "Orphan CNAME target",
    detail: "vpn → edge-1.corp.internal (target has no A record)",
  },
  {
    id: "vw-4",
    zone: "0.10.in-addr.arpa",
    severity: "info",
    rule: "Reverse parity",
    detail: "3 forward A records without matching PTR",
  },
  {
    id: "vw-5",
    zone: "infra.corp.internal",
    severity: "warning",
    rule: "DNSSEC RRSIG expiry",
    detail: "RRSIG for backup.infra expires in 6 days (auto-resign at 3d)",
  },
];

const providerHealth = [
  {
    name: "PowerDNS authoritative",
    version: "4.9.1",
    endpoint: "127.0.0.1:8081",
    status: "healthy",
    rttMs: 2,
    qps: 1842,
  },
  {
    name: "Unbound resolver",
    version: "1.19.3",
    endpoint: "127.0.0.1:5335",
    status: "healthy",
    rttMs: 4,
    qps: 3140,
  },
  {
    name: "Knot secondary (DC2)",
    version: "3.3.5",
    endpoint: "10.0.2.14:53",
    status: "warning",
    rttMs: 38,
    qps: 1611,
  },
];

function DnsOpsPage() {
  return <DnsOpsPageInner />;
}

function DnsOpsPageInner() {
  const { can } = useAuth();
  const apiMode = isApiMode();
  const canReadZones = !apiMode || can("zones:read");
  const canReadRecords = !apiMode || can("records:read");
  const canWriteZones = !apiMode || can("zones:write");
  const canWriteRecords = !apiMode || can("records:write");
  const canVerifyDNS = !apiMode || can("dns:export");
  const canPlanDNS = !apiMode || can("dns:plan");
  const zonesQuery = useZones({ enabled: canReadZones });
  const recordsQuery = useRecords("", { enabled: canReadRecords });
  const zones = zonesQuery.data;
  const records = recordsQuery.data;
  const [q, setQ] = useState("");
  const [tab, setTab] = useState<"zones" | "records" | "warnings">("zones");
  const [typeFilter, setTypeFilter] = useState<string | "all">("all");
  const [dnsCheckName, setDnsCheckName] = useState("");
  const [dnsCheckType, setDnsCheckType] = useState<(typeof RECORD_TYPES)[number]>("A");
  const [dnsCheckExpected, setDnsCheckExpected] = useState("");
  const [dnsCheckResult, setDnsCheckResult] = useState<DNSQueryResult | null>(null);
  const [dnsCheckError, setDnsCheckError] = useState("");
  const [dnsCheckLoading, setDnsCheckLoading] = useState(false);
  const [confirm, setConfirm] = useState<
    null | { kind: "delete-zone"; name: string } | { kind: "import" } | { kind: "restore" }
  >(null);

  const activeTab =
    (tab === "zones" && canReadZones) ||
    (tab === "records" && canReadRecords) ||
    (tab === "warnings" && !apiMode)
      ? tab
      : canReadZones
        ? "zones"
        : canReadRecords
          ? "records"
          : !apiMode
            ? "warnings"
            : null;

  const totalRecords = records.length;

  const filteredRecords = useMemo(
    () =>
      records
        .filter((r) => typeFilter === "all" || r.type === typeFilter)
        .filter(
          (r) =>
            r.name.toLowerCase().includes(q.toLowerCase()) ||
            r.value.toLowerCase().includes(q.toLowerCase()),
        )
        .slice(0, 80),
    [q, records, typeFilter],
  );
  const filteredZones = useMemo(
    () => zones.filter((z) => z.name.toLowerCase().includes(q.toLowerCase())),
    [q, zones],
  );

  const dnssecSigned = 4;
  const dnssecTotal = zones.length;
  const dotDohEnabled = true;

  async function verifyDNSFromDashboard(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setDnsCheckError("");
    setDnsCheckResult(null);
    setDnsCheckLoading(true);
    if (!apiMode) {
      const now = new Date().toISOString();
      setDnsCheckResult({
        status: "passed",
        protocol: "udp",
        server: "mock-dnsdist",
        port: 53,
        queryName: dnsCheckName,
        queryType: dnsCheckType,
        rcode: "NOERROR",
        answers: dnsCheckExpected.trim() ? [dnsCheckExpected.trim()] : ["192.0.2.10"],
        message: "Mock walkthrough verification; no Manager or DNS listener was queried.",
        startedAt: now,
        endedAt: now,
      });
      setDnsCheckLoading(false);
      return;
    }
    try {
      const result = await apiRequest<DNSQueryResult>("/api/v1/dns/query", {
        method: "POST",
        body: {
          queryName: dnsCheckName,
          queryType: dnsCheckType,
          expectedValue: dnsCheckExpected.trim() || undefined,
          timeoutMs: 3000,
        },
      });
      setDnsCheckResult(result);
    } catch (error) {
      setDnsCheckError(apiErrorMessage(error));
    } finally {
      setDnsCheckLoading(false);
    }
  }

  return (
    <>
      <PageHeader
        title="DNS Operations"
        description={
          apiMode
            ? "Manager-backed DNS inventory and authorized verification controls. Serving-state freshness is not inferred."
            : "Authoritative zone & record walkthrough across the simulated cluster."
        }
      />

      {/* ── Liquid Glass page summary ─────────────────────────────────── */}
      <div className="glass-shell liquid-border mb-4 p-5">
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7">
          {canReadZones && (
            <MetricCard
              label="Zones"
              value={zones.length}
              sub={`${zones.filter((z) => z.type === "primary").length} primary · ${zones.filter((z) => z.type === "reverse").length} reverse`}
              icon={<Globe className="h-4 w-4" />}
            />
          )}
          {canReadRecords && (
            <MetricCard
              label="Records"
              value={totalRecords.toLocaleString()}
              sub="Manager record inventory"
              icon={<Database className="h-4 w-4" />}
            />
          )}
          {!apiMode && (
            <>
              <MetricCard
                label="Provider health"
                value="PowerDNS 4.9.1"
                sub={
                  <span className="inline-flex items-center gap-1 text-[color:var(--success)]">
                    <ShieldCheck className="h-3 w-3" /> 2/3 healthy
                  </span>
                }
                icon={<Activity className="h-4 w-4" />}
                accent="success"
              />
              <MetricCard
                label="DNSSEC"
                value={`${dnssecSigned}/${dnssecTotal} signed`}
                sub={
                  <span className="inline-flex items-center gap-1 text-[color:var(--warning-foreground)]">
                    <ShieldAlert className="h-3 w-3" /> 1 RRSIG expiring &lt;7d
                  </span>
                }
                icon={<LockIcon className="h-4 w-4" />}
                accent="warning"
              />
              <MetricCard
                label="Secure DNS"
                value={dotDohEnabled ? "DoT · DoH" : "off"}
                sub="853/tcp · 443/tcp · mutual TLS"
                icon={<Lock className="h-4 w-4" />}
                accent="indigo"
              />
              <MetricCard
                label="SERVFAIL"
                value={<span className="tabular-nums">0.04%</span>}
                sub="last 24h · both DCs"
                accent="success"
              />
              <MetricCard
                label="NXDOMAIN"
                value={<span className="tabular-nums">1.18%</span>}
                sub="within expected band"
                accent="steel"
              />
            </>
          )}
        </div>
      </div>

      {canVerifyDNS && (
        <div className="surface mb-4 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-sm font-semibold text-[color:var(--navy)]">DNS query check</div>
              <p className="text-xs text-muted-foreground">
                Verify published records from the dashboard. Manager queries the internal DNS
                listener, so users do not need terminal <Mono>dig</Mono>.
              </p>
            </div>
            {dnsCheckResult && (
              <StatusBadge tone={dnsCheckResult.status === "passed" ? "success" : "danger"} dot>
                {dnsCheckResult.status === "passed" ? "verified" : "not verified"}
              </StatusBadge>
            )}
          </div>
          <form
            className="grid gap-3 lg:grid-cols-[1fr_120px_1fr_auto]"
            onSubmit={verifyDNSFromDashboard}
          >
            <Input
              value={dnsCheckName}
              onChange={(event) => setDnsCheckName(event.target.value)}
              placeholder="myapp.corp.internal"
              className="font-mono"
              aria-label="DNS name to verify"
              required
            />
            <select
              value={dnsCheckType}
              onChange={(event) =>
                setDnsCheckType(event.target.value as (typeof RECORD_TYPES)[number])
              }
              className="h-10 rounded-md border border-input bg-background px-3 text-sm font-medium"
              aria-label="DNS record type"
            >
              {RECORD_TYPES.map((type) => (
                <option key={type} value={type}>
                  {type}
                </option>
              ))}
            </select>
            <Input
              value={dnsCheckExpected}
              onChange={(event) => setDnsCheckExpected(event.target.value)}
              placeholder="Expected answer, e.g. 192.168.0.6"
              className="font-mono"
              aria-label="Expected DNS answer"
            />
            <Button type="submit" disabled={dnsCheckLoading}>
              {dnsCheckLoading ? (
                <RefreshCw className="h-4 w-4 animate-spin" />
              ) : dnsCheckResult?.status === "passed" ? (
                <CheckCircle2 className="h-4 w-4" />
              ) : (
                <Search className="h-4 w-4" />
              )}
              Verify DNS
            </Button>
          </form>
          {(dnsCheckResult || dnsCheckError) && (
            <div className="mt-3 rounded-lg border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] p-3">
              {dnsCheckError ? (
                <div className="flex items-start gap-2 text-sm text-destructive">
                  <XCircle className="mt-0.5 h-4 w-4 flex-shrink-0" />
                  <span>{dnsCheckError}</span>
                </div>
              ) : dnsCheckResult ? (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    {dnsCheckResult.status === "passed" ? (
                      <CheckCircle2 className="h-4 w-4 text-[color:var(--success)]" />
                    ) : (
                      <XCircle className="h-4 w-4 text-destructive" />
                    )}
                    <Mono>{dnsCheckResult.queryName}</Mono>
                    <RecordTypeBadge type={dnsCheckResult.queryType as never} />
                    <span className="text-muted-foreground">{dnsCheckResult.message}</span>
                  </div>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
                    <span>
                      resolver{" "}
                      <Mono>
                        {dnsCheckResult.server}:{dnsCheckResult.port}
                      </Mono>
                    </span>
                    <span>
                      protocol <Mono>{dnsCheckResult.protocol}</Mono>
                    </span>
                    {dnsCheckResult.rcode && (
                      <span>
                        rcode <Mono>{dnsCheckResult.rcode}</Mono>
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {(dnsCheckResult.answers ?? []).length > 0 ? (
                      dnsCheckResult.answers?.map((answer) => (
                        <Mono
                          key={answer}
                          className="rounded-full bg-[color:var(--paper)] px-2 py-1 text-xs"
                        >
                          {answer}
                        </Mono>
                      ))
                    ) : (
                      <span className="text-xs text-muted-foreground">
                        No DNS answers returned.
                      </span>
                    )}
                  </div>
                </div>
              ) : null}
            </div>
          )}
        </div>
      )}

      {/* ── Solid action toolbar (forms stay solid) ──────────────────── */}
      {activeTab && (
        <div className="surface mb-4 flex flex-wrap items-center gap-2 p-3">
          <div className="relative min-w-[280px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder={
                activeTab === "zones"
                  ? "Filter zones…"
                  : activeTab === "records"
                    ? "Search records by name or value…"
                    : "Filter warnings…"
              }
              value={q}
              onChange={(e) => setQ(e.target.value)}
              className="pl-9 font-mono"
            />
          </div>
          {activeTab === "records" && (
            <div className="hidden flex-wrap items-center gap-1 md:flex">
              <button
                onClick={() => setTypeFilter("all")}
                className={`glass-chip rounded-full px-2.5 py-1 text-[11px] font-medium ${typeFilter === "all" ? "liquid-active" : ""}`}
              >
                All
              </button>
              {RECORD_TYPES.map((t) => (
                <button
                  key={t}
                  onClick={() => setTypeFilter(t)}
                  className={`rounded-full transition ${typeFilter === t ? "ring-2 ring-[color:var(--indigo)]/40" : "opacity-80 hover:opacity-100"}`}
                >
                  <RecordTypeBadge type={t as never} />
                </button>
              ))}
            </div>
          )}
          <div className="ml-auto flex flex-wrap gap-2">
            {!apiMode && (
              <>
                <Button variant="outline" size="sm" onClick={() => setConfirm({ kind: "import" })}>
                  <Upload className="h-4 w-4" /> Import
                </Button>
                <Button variant="outline" size="sm">
                  <Download className="h-4 w-4" /> Export
                </Button>
                <Button variant="outline" size="sm" onClick={() => setConfirm({ kind: "restore" })}>
                  <RefreshCw className="h-4 w-4" /> Restore snapshot
                </Button>
              </>
            )}
            {activeTab === "records" && canWriteRecords && canReadZones && zones.length > 0 && (
              <Button asChild variant="outline" size="sm">
                <Link to="/zones/$id" params={{ id: zones[0].id }}>
                  <Plus className="h-4 w-4" /> Add record
                </Link>
              </Button>
            )}
            {canWriteZones && (
              <Button asChild size="sm">
                <Link to="/zones">
                  <Plus className="h-4 w-4" /> Create zone
                </Link>
              </Button>
            )}
          </div>
        </div>
      )}

      {/* ── Tabs ─────────────────────────────────────────────────────── */}
      {activeTab && (
        <div className="mb-4">
          <SegmentedControl
            value={activeTab}
            onChange={(v) => setTab(v as never)}
            options={[
              ...(canReadZones ? [{ value: "zones", label: `Zones (${zones.length})` }] : []),
              ...(canReadRecords ? [{ value: "records", label: `Records (${totalRecords})` }] : []),
              ...(!apiMode
                ? [{ value: "warnings", label: `Warnings (${validationWarnings.length})` }]
                : []),
            ]}
          />
        </div>
      )}

      {apiMode && !canReadZones && !canReadRecords && (
        <div className="surface mb-4 p-5">
          <div className="text-sm font-semibold text-[color:var(--navy)]">
            No Manager-backed DNS inventory is available for this credential
          </div>
          <p className="mt-1 text-sm text-muted-foreground">
            Zone and record inventories require their own read permissions. No simulated provider,
            DNSSEC, secure-DNS, traffic, warning, import, restore, or deletion state is shown.
          </p>
          {canPlanDNS && (
            <p className="mt-2 text-xs text-muted-foreground">
              This credential can request DNS plans, but this aggregate page does not implement a
              Manager-backed plan form. Use a dedicated supported workflow.
            </p>
          )}
        </div>
      )}

      <div className={`grid gap-4 ${apiMode ? "" : "lg:grid-cols-3"}`}>
        <div className={!apiMode ? "lg:col-span-2 space-y-4" : "space-y-4"}>
          {activeTab === "zones" && (
            <div className="surface overflow-hidden">
              {zonesQuery.isError ? (
                <div className="p-10 text-center text-sm text-destructive">
                  Manager zone inventory could not be loaded.
                </div>
              ) : (
                <DataTable
                  rows={filteredZones}
                  getKey={(z) => z.id}
                  empty="No zones match"
                  columns={[
                    {
                      key: "name",
                      header: "Zone",
                      cell: (z) => (
                        <Link
                          to="/zones/$id"
                          params={{ id: z.id }}
                          className="font-medium hover:text-[color:var(--indigo)]"
                        >
                          <Mono>{z.name}</Mono>
                        </Link>
                      ),
                    },
                    {
                      key: "type",
                      header: "Type",
                      cell: (z) => <span className="text-sm capitalize">{z.type}</span>,
                    },
                    {
                      key: "status",
                      header: "Status",
                      cell: (z) => (
                        <HealthBadge
                          status={
                            z.status === "active"
                              ? "healthy"
                              : z.status === "syncing"
                                ? "warning"
                                : z.status === "error"
                                  ? "down"
                                  : "paused"
                          }
                          label={z.status}
                        />
                      ),
                    },
                    {
                      key: "records",
                      header: "Records",
                      cell: (z) => <span className="tabular-nums">{z.records}</span>,
                    },
                    { key: "serial", header: "SOA serial", cell: (z) => <Mono>{z.serial}</Mono> },
                    {
                      key: "repl",
                      header: "Replication",
                      cell: (z) => (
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
                      ),
                    },
                    {
                      key: "site",
                      header: "Origin",
                      cell: (z) => <span className="text-sm">{z.site}</span>,
                    },
                    {
                      key: "last",
                      header: "Changed",
                      cell: (z) => (
                        <span className="text-xs text-muted-foreground">
                          {fmtRelative(z.lastChanged)}
                        </span>
                      ),
                    },
                    {
                      key: "act",
                      header: "",
                      className: "text-right",
                      cell: (z) =>
                        !apiMode ? (
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-destructive hover:bg-destructive/10"
                            onClick={() => setConfirm({ kind: "delete-zone", name: z.name })}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        ) : null,
                    },
                  ]}
                />
              )}
            </div>
          )}

          {activeTab === "records" && (
            <div className="surface overflow-hidden">
              {recordsQuery.isError ? (
                <div className="p-10 text-center text-sm text-destructive">
                  Manager record inventory could not be loaded.
                </div>
              ) : filteredRecords.length === 0 ? (
                <div className="p-10 text-center text-sm text-muted-foreground">
                  No records match <Mono>{q || typeFilter}</Mono>
                </div>
              ) : (
                <DataTable
                  rows={filteredRecords}
                  getKey={(r) => r.id}
                  empty="No records match"
                  columns={[
                    {
                      key: "type",
                      header: "Type",
                      cell: (r) => <RecordTypeBadge type={r.type} />,
                    },
                    { key: "name", header: "Name", cell: (r) => <Mono>{r.name}</Mono> },
                    {
                      key: "zone",
                      header: "Zone",
                      cell: (r) => (
                        <Mono className="text-muted-foreground">
                          {zones.find((z) => z.id === r.zoneId)?.name ?? r.zoneId}
                        </Mono>
                      ),
                    },
                    {
                      key: "value",
                      header: "Value",
                      cell: (r) => <Mono className="break-all">{r.value}</Mono>,
                    },
                    { key: "ttl", header: "TTL", cell: (r) => <Mono>{r.ttl}</Mono> },
                    {
                      key: "owner",
                      header: "Owner",
                      cell: (r) => <span className="text-sm text-muted-foreground">{r.owner}</span>,
                    },
                  ]}
                />
              )}
            </div>
          )}

          {activeTab === "warnings" && !apiMode && (
            <div className="surface overflow-hidden">
              <DataTable
                rows={validationWarnings}
                getKey={(w) => w.id}
                empty="No validation warnings"
                columns={[
                  {
                    key: "sev",
                    header: "Severity",
                    cell: (w) => (
                      <StatusBadge tone={w.severity === "warning" ? "warning" : "info"}>
                        {w.severity}
                      </StatusBadge>
                    ),
                  },
                  { key: "zone", header: "Zone", cell: (w) => <Mono>{w.zone}</Mono> },
                  {
                    key: "rule",
                    header: "Rule",
                    cell: (w) => <span className="text-sm">{w.rule}</span>,
                  },
                  {
                    key: "detail",
                    header: "Detail",
                    cell: (w) => <span className="text-sm text-muted-foreground">{w.detail}</span>,
                  },
                  {
                    key: "act",
                    header: "",
                    className: "text-right",
                    cell: () => (
                      <Button size="sm" variant="ghost">
                        <AlertTriangle className="h-3.5 w-3.5" /> Review
                      </Button>
                    ),
                  },
                ]}
              />
            </div>
          )}
        </div>

        {/* ── Side rail: provider health + validation summary ────── */}
        {!apiMode && (
          <div className="space-y-4">
            <div className="surface p-5">
              <div className="mb-3 flex items-center justify-between">
                <div className="text-sm font-semibold text-[color:var(--navy)]">
                  Provider health
                </div>
                <StatusBadge tone="success" dot>
                  operational
                </StatusBadge>
              </div>
              <ul className="space-y-3">
                {providerHealth.map((p) => (
                  <li
                    key={p.name}
                    className="flex flex-col gap-1 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] p-3"
                  >
                    <div className="flex items-center justify-between">
                      <div className="text-sm font-medium">{p.name}</div>
                      <HealthBadge
                        status={
                          p.status === "healthy"
                            ? "healthy"
                            : p.status === "warning"
                              ? "warning"
                              : "down"
                        }
                        label={p.status}
                      />
                    </div>
                    <div className="flex items-center justify-between text-xs text-muted-foreground">
                      <Mono>{p.endpoint}</Mono>
                      <span className="tabular-nums">v{p.version}</span>
                    </div>
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-muted-foreground">
                        rtt <Mono>{p.rttMs}ms</Mono>
                      </span>
                      <span className="text-muted-foreground">
                        qps <Mono>{p.qps.toLocaleString()}</Mono>
                      </span>
                    </div>
                  </li>
                ))}
              </ul>
            </div>

            <div className="surface p-5">
              <div className="mb-3 flex items-center justify-between">
                <div className="text-sm font-semibold text-[color:var(--navy)]">
                  Validation warnings
                </div>
                <StatusBadge tone="warning" dot>
                  {validationWarnings.filter((w) => w.severity === "warning").length} open
                </StatusBadge>
              </div>
              <ul className="space-y-2.5">
                {validationWarnings.slice(0, 4).map((w) => (
                  <li
                    key={w.id}
                    className="flex items-start gap-2 rounded-lg border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] p-2.5"
                  >
                    <AlertTriangle
                      className={`mt-0.5 h-3.5 w-3.5 flex-shrink-0 ${w.severity === "warning" ? "text-[color:var(--warning-foreground)]" : "text-[color:var(--steel)]"}`}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-medium">{w.rule}</div>
                      <div className="truncate text-[11px] text-muted-foreground">
                        <Mono>{w.zone}</Mono> · {w.detail}
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
              <Button
                variant="ghost"
                size="sm"
                className="mt-2 w-full"
                onClick={() => setTab("warnings")}
              >
                View all warnings
              </Button>
            </div>
          </div>
        )}
      </div>

      {/* ── Dangerous confirmations ─────────────────────────────────── */}
      {!apiMode && (
        <>
          <ConfirmDangerDialog
            open={confirm?.kind === "delete-zone"}
            onOpenChange={(v) => !v && setConfirm(null)}
            title="Delete zone"
            description={`This will remove zone "${confirm && confirm.kind === "delete-zone" ? confirm.name : ""}" and all its records from authoritative servers in DC1 and DC2. Replicas will purge within ~30s. This is irreversible without a snapshot restore.`}
            confirmText="Delete zone"
            requirePhrase={confirm && confirm.kind === "delete-zone" ? confirm.name : undefined}
            onConfirm={() => setConfirm(null)}
          />
          <ConfirmDangerDialog
            open={confirm?.kind === "import"}
            onOpenChange={(v) => !v && setConfirm(null)}
            title="Import zone file"
            description="Importing will overwrite matching RRsets in the target zone and bump the SOA serial. Conflicting records will be replaced, not merged. A backup snapshot will be taken automatically before apply."
            confirmText="I understand, import"
            requirePhrase="IMPORT"
            onConfirm={() => setConfirm(null)}
          />
        </>
      )}
      <ConfirmDangerDialog
        open={confirm?.kind === "restore"}
        onOpenChange={(v) => !v && setConfirm(null)}
        title="Restore from snapshot"
        description="Restoring will replace current authoritative state with the selected snapshot. Any unrelated changes made since the snapshot will be lost. Resolvers may serve stale answers for up to TTL during propagation."
        confirmText="Restore snapshot"
        requirePhrase="RESTORE"
        onConfirm={() => setConfirm(null)}
      />
    </>
  );
}
