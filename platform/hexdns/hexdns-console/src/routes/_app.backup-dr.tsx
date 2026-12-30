import { createFileRoute } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { PageHeader } from "@/components/app/PageHeader";
import { MetricCard } from "@/components/app/MetricCard";
import { DataTable } from "@/components/app/DataTable";
import { StatusBadge } from "@/components/app/StatusBadge";
import { Mono } from "@/components/app/Mono";
import { EmptyState } from "@/components/app/EmptyState";
import { SegmentedControl } from "@/components/app/SegmentedControl";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
import { useBackups, useSupportBundles } from "@/lib/api/queries";
import { useAuth } from "@/lib/api/auth";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import { fmtAbs, fmtRelative } from "@/lib/format";
import { audit } from "@/lib/audit";
import {
  backupArtifactDownloadPath,
  restorePlanPostRestoreControls,
  restorePlanProofs,
  type RestorePlanResult,
} from "@/lib/backup-workflow";
import { toast } from "sonner";
import {
  Database,
  ShieldCheck,
  RotateCcw,
  Package,
  CheckCircle2,
  Circle,
  Play,
  Download,
  Copy,
  Lock,
  KeyRound,
  AlertTriangle,
  FileArchive,
  ServerCog,
  LifeBuoy,
  Inbox,
  Eye,
  EyeOff,
} from "lucide-react";

export const Route = createFileRoute("/_app/backup-dr")({
  head: () => ({
    meta: [
      { title: "Backup, DR & Support — HexDNS" },
      {
        name: "description",
        content:
          "Encrypted snapshots, restore plans, support diagnostics, and air-gapped DR readiness for HexDNS.",
      },
    ],
  }),
  component: BackupDrPage,
});

type BackupMutationResult = {
  id?: unknown;
  backupId?: unknown;
  backupNumber?: unknown;
  backup_number?: unknown;
};

function backupIdFromMutation(value: BackupMutationResult | null | undefined) {
  const candidate = value?.id ?? value?.backupId ?? value?.backupNumber ?? value?.backup_number;
  return candidate == null ? "" : String(candidate);
}

// ---------- Reference data ----------

const restorePlans = [
  {
    id: "rp-1",
    name: "Full cluster",
    scope: "zones + config + secrets",
    rto: "≤ 30m",
    rpo: "≤ 5m",
    lastDryRun: "1d ago",
    status: "verified",
    path: "/var/lib/hexdns/restore/full-cluster.plan",
  },
  {
    id: "rp-2",
    name: "Zones only",
    scope: "zones + records",
    rto: "≤ 10m",
    rpo: "≤ 5m",
    lastDryRun: "3d ago",
    status: "verified",
    path: "/var/lib/hexdns/restore/zones-only.plan",
  },
  {
    id: "rp-3",
    name: "Edge dnsdist only",
    scope: "dnsdist config",
    rto: "≤ 5m",
    rpo: "n/a",
    lastDryRun: "12d ago",
    status: "stale",
    path: "/var/lib/hexdns/restore/edge-dnsdist.plan",
  },
];

const mockSupportBundles = [
  {
    id: "sb-1",
    at: "2026-06-07T09:14:00Z",
    reason: "scheduled diagnostics",
    size: "184 MB",
    checksum: "sha256:91a4d2…7b02",
    path: "/var/lib/hexdns/support/sb-2026-06-07.tgz",
  },
  {
    id: "sb-2",
    at: "2026-06-04T22:01:00Z",
    reason: "incident OPS-4811",
    size: "212 MB",
    checksum: "sha256:f0e83a…1144",
    path: "/var/lib/hexdns/support/sb-2026-06-04.tgz",
  },
];

const offlineBundles = [
  {
    id: "ob-1",
    name: "hexdns-1.8.2.aob",
    kind: "release",
    size: "1.2 GB",
    verified: true,
    signedBy: "release-ca",
    sig: "sha256:7d1f…2ac9",
  },
  {
    id: "ob-2",
    name: "powerdns-4.9.1-deps.aob",
    kind: "components",
    size: "412 MB",
    verified: true,
    signedBy: "release-ca",
    sig: "sha256:a91e…44b1",
  },
  {
    id: "ob-3",
    name: "trustbundle-2026Q2.aob",
    kind: "trust anchors",
    size: "8 MB",
    verified: true,
    signedBy: "trust-root",
    sig: "sha256:0b22…ef07",
  },
  {
    id: "ob-4",
    name: "hexdns-validated-update.aob",
    kind: "pending update",
    size: "1.3 GB",
    verified: false,
    signedBy: "release-ca",
    sig: "sha256:pending",
  },
];

const drChecklist = [
  { id: "c1", item: "Latest verified backup ≤ 24h", ok: true, detail: "verified 6h ago" },
  {
    id: "c2",
    item: "Restore rehearsal completed ≤ 7d",
    ok: true,
    detail: "Full cluster: 1d ago",
  },
  { id: "c3", item: "Standby manager reachable", ok: true, detail: "mgr-dc2 · heartbeat 12s ago" },
  { id: "c4", item: "Hidden primary failover candidate set", ok: true, detail: "ns-hp-dc2" },
  {
    id: "c5",
    item: "Offline update bundle on standby",
    ok: true,
    detail: "hexdns-1.8.2.aob @ DC2",
  },
  { id: "c6", item: "Runbook acknowledged by on-call", ok: false, detail: "carol@corp — pending" },
  {
    id: "c7",
    item: "KMS quorum reachable (2-of-3)",
    ok: true,
    detail: "custodians: security-lead, sre-lead, ciso",
  },
];

const dryRunLog = `[10:14:02] phase 1/6  decrypt snapshot backup-2026-06-07.aob ............. ok
[10:14:18] phase 2/6  verify sha256 + manifest signature ................. ok
[10:14:21] phase 3/6  spin up shadow manager (read-only) .................. ok
[10:14:47] phase 4/6  load zones (5) + records (821) ...................... ok
[10:15:02] phase 5/6  load configuration (cfg-2026-06-07-a) ............... ok
[10:15:11] phase 6/6  run acceptance probes (28) .......................... ok
[10:15:13] rehearsal complete RTO=22m  RPO=2m   no state changed`;

// ---------- Page ----------

function BackupDrPage() {
  const apiMode = isApiMode();
  const queryClient = useQueryClient();
  const { can } = useAuth();
  const canReadBackups = !apiMode || can("backups:read");
  const canReadSupport = !apiMode || can("support:read");
  const canWriteBackups = useRoleCapability("restore", "backups:write");
  const canPlanRestore = useRoleCapability("restore", "backups:read");
  const canWriteSupport = useRoleCapability("restore", "support:write");
  const backupsQuery = useBackups({ enabled: canReadBackups });
  const backups = backupsQuery.data;
  const supportBundlesQuery = useSupportBundles({ enabled: canReadSupport });
  const displayedSupportBundles = apiMode ? supportBundlesQuery.data : mockSupportBundles;
  const [tab, setTab] = useState<"backups" | "restore" | "support" | "bundles">(
    apiMode && !canReadBackups && canReadSupport ? "support" : "backups",
  );
  const [restoreUnlocked, setRestoreUnlocked] = useState(false);
  const [showKey, setShowKey] = useState(false);
  const [restorePlanResult, setRestorePlanResult] = useState<RestorePlanResult | null>(null);
  const [createdBackupId, setCreatedBackupId] = useState("");

  // confirms
  const [cBackup, setCBackup] = useState(false);
  const [cVerify, setCVerify] = useState<string | null>(null);
  const [cSupport, setCSupport] = useState(false);
  const [cNewPlan, setCNewPlan] = useState(false);
  const [cDryRun, setCDryRun] = useState<string | null>(null);
  const [cRestore, setCRestore] = useState<string | null>(null);
  const [cUnlock, setCUnlock] = useState(false);

  const readyChecks = useMemo(() => drChecklist.filter((c) => c.ok).length, []);
  const drReady = readyChecks === drChecklist.length;
  const pendingBundle = offlineBundles.find((b) => b.kind === "pending update");
  const latest = backups[0];
  const restoreBackupId = latest?.id ?? createdBackupId;
  const latestAt = latest?.at ?? "";
  const latestSize = latest?.size ?? "0 B";
  const latestType = latest?.type ?? "none";

  const copyPath = (p: string) => {
    navigator.clipboard?.writeText(p);
    toast.success("Path copied", { description: p });
  };

  const copyBackupArtifactPath = (id: string) => {
    if (!apiMode) {
      copyPath(`/var/lib/hexdns/backups/${id}.aob`);
      return;
    }
    const result = backupArtifactDownloadPath("backup", id);
    if ("error" in result) {
      toast.error("Backup path unavailable", { description: result.error });
      return;
    }
    copyPath(result.path);
  };

  const copySupportArtifactPath = (id: string, fallbackPath: string) => {
    if (!apiMode) {
      copyPath(fallbackPath);
      return;
    }
    const result = backupArtifactDownloadPath("support-bundle", id);
    if ("error" in result) {
      toast.error("Support bundle path unavailable", { description: result.error });
      return;
    }
    copyPath(result.path);
  };

  const empty = backups.length === 0;

  return (
    <>
      <PageHeader
        title="Backup, DR & Support"
        description={
          apiMode
            ? "Backup and support inventory returned by the Manager API."
            : "Encrypted snapshots, rehearsed restore plans, and signed offline transport for the air-gapped fleet."
        }
        actions={
          <div className="flex gap-2">
            {(canWriteSupport || canWriteBackups) && (
              <>
                {canWriteSupport && (
                  <Button
                    variant="outline"
                    size="sm"
                    className="bg-[color:var(--paper)]/70 backdrop-blur border-[color:var(--ink-line)] text-[color:var(--espresso-800)]"
                    onClick={() => setCSupport(true)}
                  >
                    <Package className="h-4 w-4" /> Generate support bundle
                  </Button>
                )}
                {canWriteBackups && (
                  <Button size="sm" className="copper-button" onClick={() => setCBackup(true)}>
                    <Database className="h-4 w-4" /> Run backup now
                  </Button>
                )}
              </>
            )}
          </div>
        }
      />

      {!apiMode && (
        <>
          {/* DR readiness — Liquid Glass */}
          <section className="glass-card p-6 md:p-7 mb-4">
            <div className="grid gap-6 md:grid-cols-[auto_1fr_auto] md:items-center">
              <ReadinessRing total={drChecklist.length} ok={readyChecks} />
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-lg font-semibold tracking-tight text-[color:var(--espresso-900)]">
                    DR readiness
                  </h2>
                  <span className="glass-chip">
                    <Lock className="h-3 w-3" /> AES-256-GCM
                  </span>
                  <span className="glass-chip">
                    <KeyRound className="h-3 w-3" /> KMS quorum 2-of-3
                  </span>
                  <span className="glass-chip">
                    <ShieldCheck className="h-3 w-3" /> Restore mode disabled
                  </span>
                </div>
                <p className="mt-2 max-w-2xl text-sm text-muted-foreground">
                  {readyChecks} of {drChecklist.length} readiness controls passing.
                  {drReady
                    ? " Cluster meets the RTO ≤ 30m / RPO ≤ 5m SLO."
                    : " One runbook acknowledgement is pending — DR is operable but not green."}
                </p>
                <div className="mt-4 grid gap-2 text-sm sm:grid-cols-2">
                  <Stat
                    label="Last backup"
                    value={latestAt ? fmtRelative(latestAt) : "No backups"}
                    sub={latestAt ? fmtAbs(latestAt) : "Manager API returned no backup rows"}
                    ok={!!latestAt}
                    warn={!latestAt}
                  />
                  <Stat label="Backup verified" value="checksum + restore probe" sub="6h ago" ok />
                  <Stat label="Last DR drill" value="3d ago" sub="RTO 22m · RPO 2m" ok />
                  <Stat
                    label="Pending update"
                    value={pendingBundle ? pendingBundle.name : "none"}
                    sub={pendingBundle?.verified ? "verified" : "verification pending"}
                    ok={!!pendingBundle?.verified}
                    warn={!!pendingBundle && !pendingBundle.verified}
                  />
                </div>
              </div>
              <div className="hidden md:block w-px self-stretch bg-[color:var(--ink-line)]/60" />
            </div>
          </section>

          {/* KPIs */}
          <div className="mb-4 grid gap-4 md:grid-cols-2 lg:grid-cols-5">
            <MetricCard
              label="Last backup"
              value={latestAt ? fmtRelative(latestAt) : "No backups"}
              icon={<Database className="h-4 w-4" />}
              accent={latestAt ? "success" : "warning"}
              sub={`${latestSize} · ${latestType}`}
            />
            <MetricCard
              label="Encryption"
              value="AES-256-GCM"
              icon={<Lock className="h-4 w-4" />}
              accent="success"
              sub="per-backup DEK · KMS-wrapped"
            />
            <MetricCard
              label="Restore mode"
              value={restoreUnlocked ? "armed" : "disabled"}
              icon={<ShieldCheck className="h-4 w-4" />}
              accent={restoreUnlocked ? "warning" : "success"}
              sub={restoreUnlocked ? "2-of-3 quorum granted" : "enable via 2-of-3 quorum"}
            />
            <MetricCard
              label="Support bundles"
              value={mockSupportBundles.length}
              icon={<Package className="h-4 w-4" />}
              sub="last 7 days"
            />
            <MetricCard
              label="DR drill"
              value="3d ago"
              icon={<RotateCcw className="h-4 w-4" />}
              accent="success"
              sub="RTO 22m · RPO 2m"
            />
          </div>

          {/* Encryption / key custody warning */}
          <section className="surface mb-4 p-4">
            <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
              <div className="flex items-start gap-3">
                <div className="rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] p-2 text-[color:var(--copper-600)]">
                  <KeyRound className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-sm font-semibold">Key custody</div>
                  <div className="text-xs text-muted-foreground">
                    Backup data-encryption keys are wrapped by the offline HSM. The manager never
                    holds an unwrapped key on disk.
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs">
                    <span className="text-muted-foreground">Active KEK</span>
                    <Mono className="rounded bg-muted px-1.5 py-0.5">kek-2026Q2</Mono>
                    <span className="text-muted-foreground">·</span>
                    <span className="text-muted-foreground">Fingerprint</span>
                    <Mono className="rounded bg-muted px-1.5 py-0.5">
                      {showKey
                        ? "f2:91:a4:7c:1d:0b:5e:32:8f:0a:c4:11:6e:55:db:90"
                        : "•• •• •• •• •• •• •• •• •• •• •• •• •• •• •• ••"}
                    </Mono>
                    <button
                      type="button"
                      onClick={() => setShowKey((s) => !s)}
                      className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] text-muted-foreground hover:bg-muted"
                      aria-label={showKey ? "Hide fingerprint" : "Reveal fingerprint"}
                    >
                      {showKey ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                      {showKey ? "hide" : "reveal"}
                    </button>
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-3 rounded-xl border bg-card/60 p-3">
                <div className="text-right">
                  <div className="text-xs text-muted-foreground">Restore execution</div>
                  <div className="text-sm font-medium">
                    {restoreUnlocked ? "armed" : "requires arming"}
                  </div>
                </div>
                <Switch
                  checked={restoreUnlocked}
                  disabled={!canWriteBackups}
                  onCheckedChange={(v) => {
                    if (!canWriteBackups) return;
                    if (v) setCUnlock(true);
                    else {
                      setRestoreUnlocked(false);
                      audit("you", "restore.disable", "cluster", "low");
                      toast.success("Restore execution disabled");
                    }
                  }}
                  aria-label="Toggle restore execution"
                />
              </div>
            </div>
          </section>
        </>
      )}

      {apiMode && (
        <div className="mb-4 grid gap-4 md:grid-cols-2">
          {canReadBackups && (
            <MetricCard
              label="Backups returned"
              value={backups.length}
              icon={<Database className="h-4 w-4" />}
              sub="Manager control-plane inventory"
            />
          )}
          {canReadSupport && (
            <MetricCard
              label="Support bundles returned"
              value={displayedSupportBundles.length}
              icon={<Package className="h-4 w-4" />}
              sub="Manager control-plane inventory"
            />
          )}
        </div>
      )}

      {/* Tabs */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
          Operational drill-down
        </div>
        <SegmentedControl
          value={tab}
          onChange={(v) => setTab(v as typeof tab)}
          options={
            apiMode
              ? [
                  ...(canReadBackups ? [{ value: "backups", label: "Backups" }] : []),
                  ...(canReadBackups ? [{ value: "restore", label: "Restore plans" }] : []),
                  ...(canReadSupport ? [{ value: "support", label: "Support bundles" }] : []),
                ]
              : [
                  { value: "backups", label: "Backups" },
                  { value: "restore", label: "Restore plans" },
                  { value: "support", label: "Support bundles" },
                  { value: "bundles", label: "Offline bundles" },
                ]
          }
        />
      </div>

      {tab === "backups" && canReadBackups && (
        <div className={cn("grid gap-4", !apiMode && "lg:grid-cols-[1.4fr_1fr]")}>
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold">Backups</div>
              <div className="flex items-center gap-2">
                {canWriteBackups && (
                  <Button size="sm" variant="ghost" onClick={() => setCBackup(true)}>
                    <Database className="h-3.5 w-3.5" /> Run now
                  </Button>
                )}
              </div>
            </div>
            {empty ? (
              <EmptyState
                icon={<Inbox className="h-5 w-5" />}
                title="No backups recorded yet"
                description="The first scheduled snapshot will appear here within 24h."
              />
            ) : (
              <DataTable
                rows={backups}
                getKey={(b) => b.id}
                columns={[
                  {
                    key: "at",
                    header: "When",
                    cell: (b) => <span className="text-xs">{fmtAbs(b.at)}</span>,
                  },
                  {
                    key: "type",
                    header: "Type",
                    cell: (b) => <span className="text-xs capitalize">{b.type}</span>,
                  },
                  {
                    key: "size",
                    header: "Size",
                    cell: (b) => <span className="text-xs">{b.size}</span>,
                  },
                  {
                    key: "enc",
                    header: "Encryption",
                    cell: () =>
                      apiMode ? (
                        <StatusBadge tone="neutral">not reported</StatusBadge>
                      ) : (
                        <StatusBadge tone="success" dot>
                          AES-256-GCM
                        </StatusBadge>
                      ),
                  },
                  {
                    key: "sum",
                    header: "Checksum",
                    cell: (b) => (
                      <Mono className="text-xs text-muted-foreground">
                        {b.checksum.slice(0, 22)}…
                      </Mono>
                    ),
                  },
                  {
                    key: "st",
                    header: "Status",
                    cell: (b) => (
                      <StatusBadge tone={b.status === "ok" ? "success" : "danger"}>
                        {b.status}
                      </StatusBadge>
                    ),
                  },
                  {
                    key: "act",
                    header: "",
                    className: "text-right",
                    cell: (b) => (
                      <div className="flex justify-end gap-1">
                        {canWriteBackups && (
                          <Button size="sm" variant="ghost" onClick={() => setCVerify(b.id)}>
                            <ShieldCheck className="h-3.5 w-3.5" />
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => copyBackupArtifactPath(b.id)}
                        >
                          <Copy className="h-3.5 w-3.5" />
                        </Button>
                        <BackupDownloadButton backupId={b.id} apiMode={apiMode} />
                      </div>
                    ),
                  },
                ]}
              />
            )}
          </div>
          {!apiMode && <DrChecklistCard checks={drChecklist} />}
        </div>
      )}

      {tab === "restore" && apiMode && canPlanRestore && (
        <div className="surface p-5">
          <div className="mb-3 flex items-center justify-between">
            <div className="text-sm font-semibold">Restore planning</div>
            <Button
              size="sm"
              variant="outline"
              disabled={!restoreBackupId}
              onClick={() => setCNewPlan(true)}
            >
              Create plan
            </Button>
          </div>
          <EmptyState
            title="Restore-plan inventory unavailable"
            description="Manager supports creating and returning a restore plan, but it does not expose a restore-plan list endpoint. No simulated plans are shown in API mode."
          />
          {restorePlanResult && <RestorePlanEvidence plan={restorePlanResult} />}
        </div>
      )}

      {tab === "restore" && !apiMode && (
        <div className="grid gap-4 lg:grid-cols-[1.2fr_1fr]">
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold">Restore plans</div>
              {canPlanRestore && (
                <Button size="sm" variant="outline" onClick={() => setCNewPlan(true)}>
                  Create plan
                </Button>
              )}
            </div>
            <DataTable
              rows={restorePlans}
              getKey={(p) => p.id}
              columns={[
                {
                  key: "name",
                  header: "Plan",
                  cell: (p) => (
                    <div>
                      <div className="text-sm font-medium">{p.name}</div>
                      <div className="text-xs text-muted-foreground">{p.scope}</div>
                    </div>
                  ),
                },
                {
                  key: "rto",
                  header: "RTO",
                  cell: (p) => <Mono className="text-xs">{p.rto}</Mono>,
                },
                {
                  key: "rpo",
                  header: "RPO",
                  cell: (p) => <Mono className="text-xs">{p.rpo}</Mono>,
                },
                {
                  key: "dr",
                  header: "Last rehearsal",
                  cell: (p) => (
                    <span className="text-xs text-muted-foreground">{p.lastDryRun}</span>
                  ),
                },
                {
                  key: "st",
                  header: "Status",
                  cell: (p) => (
                    <StatusBadge tone={p.status === "verified" ? "success" : "warning"}>
                      {p.status}
                    </StatusBadge>
                  ),
                },
                {
                  key: "go",
                  header: "",
                  className: "text-right",
                  cell: (p) => (
                    <div className="flex justify-end gap-1">
                      {(canPlanRestore || canWriteBackups) && (
                        <>
                          {canPlanRestore && (
                            <Button size="sm" variant="outline" onClick={() => setCDryRun(p.id)}>
                              <Play className="h-3.5 w-3.5" /> Dry-run
                            </Button>
                          )}
                          {canWriteBackups && (
                            <Button
                              size="sm"
                              variant="destructive"
                              disabled={!restoreUnlocked}
                              title={
                                restoreUnlocked
                                  ? "Execute restore"
                                  : "Restore execution is disabled — arm above"
                              }
                              onClick={() => setCRestore(p.id)}
                            >
                              Restore
                            </Button>
                          )}
                        </>
                      )}
                    </div>
                  ),
                },
              ]}
            />
            {!restoreUnlocked && (
              <div className="mt-3 flex items-start gap-2 rounded-xl border border-[color:var(--warning)] bg-[color:var(--warning)]/40 px-3 py-2 text-xs">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[color:var(--warning-foreground)]" />
                <div>
                  <div className="font-medium">Restore execution requires explicit arming.</div>
                  <div className="text-muted-foreground">
                    Dry-runs are safe and produce no state changes. To execute a real restore, arm
                    restore mode above — it requires 2-of-3 KMS quorum and is fully audited.
                  </div>
                </div>
              </div>
            )}
          </div>
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold">Last rehearsal · Full cluster</div>
              <StatusBadge tone="success" dot>
                passed
              </StatusBadge>
            </div>
            <pre className="overflow-x-auto rounded-2xl border border-[color:var(--espresso-800)] bg-[color:var(--espresso-900)] p-3 font-mono text-[11px] leading-relaxed text-[color:var(--parchment)]">
              {dryRunLog}
            </pre>
          </div>
        </div>
      )}

      {tab === "support" && canReadSupport && (
        <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold">Support bundles</div>
              {canWriteSupport && (
                <Button size="sm" variant="outline" onClick={() => setCSupport(true)}>
                  <Package className="h-3.5 w-3.5" /> Generate
                </Button>
              )}
            </div>
            {displayedSupportBundles.length === 0 ? (
              <EmptyState
                icon={<Inbox className="h-5 w-5" />}
                title="No support bundles"
                description="Generate a redacted diagnostics bundle when troubleshooting with vendor support."
              />
            ) : (
              <DataTable
                rows={displayedSupportBundles}
                getKey={(s) => s.id}
                columns={[
                  {
                    key: "at",
                    header: "Generated",
                    cell: (s) => <span className="text-xs">{fmtAbs(s.at)}</span>,
                  },
                  {
                    key: "reason",
                    header: "Reason",
                    cell: (s) => <span className="text-xs text-muted-foreground">{s.reason}</span>,
                  },
                  {
                    key: "size",
                    header: "Size",
                    cell: (s) => <span className="text-xs">{s.size}</span>,
                  },
                  {
                    key: "sum",
                    header: "Checksum",
                    cell: (s) => <Mono className="text-xs">{s.checksum}</Mono>,
                  },
                  {
                    key: "go",
                    header: "",
                    className: "text-right",
                    cell: (s) => (
                      <div className="flex justify-end gap-1">
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => copySupportArtifactPath(s.id, s.path)}
                        >
                          <Copy className="h-3.5 w-3.5" />
                        </Button>
                        <SupportDownloadButton bundleId={s.id} apiMode={apiMode} />
                      </div>
                    ),
                  },
                ]}
              />
            )}
          </div>
          <div className="surface p-5">
            <div className="mb-3 text-sm font-semibold">Bundle contents (redacted)</div>
            <ul className="space-y-1.5 text-xs">
              {[
                ["agent + manager logs", "last 24h"],
                ["systemd journal", "filtered"],
                ["dnsdist / unbound metrics", "snapshots"],
                ["config snapshot", "cfg-2026-06-07-a"],
                ["zone manifest", "names + counts, no record values"],
                ["secrets", "redacted (length-preserving)"],
              ].map(([k, v]) => (
                <li
                  key={k}
                  className="flex items-center justify-between rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 px-3 py-2"
                >
                  <span className="text-[color:var(--espresso-900)]">{k}</span>
                  <span className="text-[color:var(--olive-700)]">{v}</span>
                </li>
              ))}
            </ul>
            <div className="mt-3 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] px-3 py-2 text-xs text-[color:var(--olive-700)]">
              Support bundles never include unwrapped secrets, zone data, or operator credentials.
            </div>
          </div>
        </div>
      )}

      {tab === "bundles" && !apiMode && (
        <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold flex items-center gap-2">
                <FileArchive className="h-4 w-4" /> Offline transport bundles
              </div>
              <StatusBadge tone="success">signed</StatusBadge>
            </div>
            <DataTable
              rows={offlineBundles}
              getKey={(b) => b.id}
              columns={[
                {
                  key: "name",
                  header: "Bundle",
                  cell: (b) => <Mono className="text-xs">{b.name}</Mono>,
                },
                {
                  key: "kind",
                  header: "Kind",
                  cell: (b) => (
                    <span className="text-xs capitalize">{b.kind.replace("-", " ")}</span>
                  ),
                },
                {
                  key: "size",
                  header: "Size",
                  cell: (b) => <span className="text-xs">{b.size}</span>,
                },
                {
                  key: "by",
                  header: "Signed by",
                  cell: (b) => <Mono className="text-xs text-muted-foreground">{b.signedBy}</Mono>,
                },
                {
                  key: "sig",
                  header: "Signature",
                  cell: (b) => <Mono className="text-xs text-muted-foreground">{b.sig}</Mono>,
                },
                {
                  key: "ver",
                  header: "",
                  cell: (b) =>
                    b.verified ? (
                      <StatusBadge tone="success" dot>
                        verified
                      </StatusBadge>
                    ) : (
                      <StatusBadge tone="warning" dot>
                        verify pending
                      </StatusBadge>
                    ),
                },
              ]}
            />
          </div>
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold flex items-center gap-2">
                <ServerCog className="h-4 w-4" /> Pending update status
              </div>
              <StatusBadge tone={pendingBundle?.verified ? "success" : "warning"} dot>
                {pendingBundle?.verified ? "ready" : "verify pending"}
              </StatusBadge>
            </div>
            {pendingBundle ? (
              <div className="space-y-2 text-xs">
                <KV k="Bundle" v={<Mono>{pendingBundle.name}</Mono>} />
                <KV k="Size" v={<span>{pendingBundle.size}</span>} />
                <KV k="Signed by" v={<Mono>{pendingBundle.signedBy}</Mono>} />
                <KV k="Signature" v={<Mono>{pendingBundle.sig}</Mono>} />
                <KV k="Stage" v={<StatusBadge tone="warning">verification pending</StatusBadge>} />
              </div>
            ) : (
              <EmptyState icon={<Inbox className="h-5 w-5" />} title="No pending update staged" />
            )}
            <div className="mt-3 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] px-3 py-2 text-xs text-[color:var(--olive-700)]">
              Offline bundles are physically transported in. The manager never auto-applies an
              update; promotion goes through Change Workflow.
            </div>
          </div>
        </div>
      )}

      {/* ----- Confirms ----- */}

      <ConfirmDangerDialog
        open={canWriteBackups && cBackup}
        onOpenChange={setCBackup}
        title="Run an on-demand backup?"
        description="Pauses IXFR briefly, snapshots all zones, configuration, and secrets, then encrypts and signs the bundle. Expected ~3 min."
        confirmText="Run backup"
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              const backup = await apiRequest<BackupMutationResult>("/api/v1/backups", {
                method: "POST",
                body: { kind: "full" },
                idempotencyKey: true,
              });
              const backupId = backupIdFromMutation(backup);
              if (backupId) setCreatedBackupId(backupId);
              await queryClient.invalidateQueries({ queryKey: ["backups"] });
            } else {
              audit("you", "backup.run_now", "cluster", "medium");
            }
            setCBackup(false);
            toast.success("Backup started", { description: "Tracked in audit log." });
          } catch (error) {
            toast.error("Backup failed", { description: apiErrorMessage(error) });
          }
        }}
      />

      <ConfirmDangerDialog
        open={canWriteBackups && !!cVerify}
        onOpenChange={(v) => !v && setCVerify(null)}
        title="Verify backup integrity?"
        description="Recomputes sha-256 over the encrypted bundle and replays the manifest signature. Read-only, ~30s."
        confirmText="Verify"
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              await apiRequest(`/api/v1/backups/${encodeURIComponent(cVerify ?? "")}/verify`, {
                method: "POST",
                body: {},
                idempotencyKey: true,
              });
              await queryClient.invalidateQueries({ queryKey: ["backups"] });
            } else {
              audit("you", "backup.verify", cVerify ?? "", "low");
            }
            setCVerify(null);
            toast.success("Verification queued");
          } catch (error) {
            toast.error("Verification failed", { description: apiErrorMessage(error) });
          }
        }}
      />

      <ConfirmDangerDialog
        open={canWriteSupport && cSupport}
        onOpenChange={setCSupport}
        title="Generate a support bundle?"
        description="Collects logs, metrics, and redacted configuration for vendor support. No zone data or secrets are included."
        confirmText="Generate"
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              await apiRequest("/api/v1/support-bundles", {
                method: "POST",
                body: { sanitized: true },
                idempotencyKey: true,
              });
              await queryClient.invalidateQueries({ queryKey: ["support-bundles"] });
            } else {
              audit("you", "support.bundle.create", "cluster", "low");
            }
            setCSupport(false);
            toast.success("Support bundle queued");
          } catch (error) {
            toast.error("Support bundle failed", { description: apiErrorMessage(error) });
          }
        }}
      />

      <ConfirmDangerDialog
        open={canPlanRestore && cNewPlan}
        onOpenChange={setCNewPlan}
        title="Create a new restore plan?"
        description="Drafts a restore plan from the current cluster topology. The plan remains in rehearsal mode until armed."
        confirmText="Create plan"
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              const plan = await apiRequest<RestorePlanResult>("/api/v1/restores/plan", {
                method: "POST",
                body: { backupId: restoreBackupId, dryRun: true },
                idempotencyKey: true,
              });
              setRestorePlanResult(plan);
            } else {
              audit("you", "restore.plan.create", "cluster", "low");
            }
            setCNewPlan(false);
            toast.success("Restore plan drafted");
          } catch (error) {
            toast.error("Restore plan failed", { description: apiErrorMessage(error) });
          }
        }}
      />

      <ConfirmDangerDialog
        open={canPlanRestore && !!cDryRun}
        onOpenChange={(v) => !v && setCDryRun(null)}
        title="Run restore rehearsal?"
        description="Spins up a shadow manager in read-only mode and replays the restore. No production state is changed."
        confirmText="Run rehearsal"
        onConfirm={() => {
          audit("you", "restore.plan.dryrun", cDryRun ?? "", "low");
          setCDryRun(null);
          toast.success("Dry-run started");
        }}
      />

      <ConfirmDangerDialog
        open={canWriteBackups && !!cRestore}
        onOpenChange={(v) => !v && setCRestore(null)}
        title="Execute production restore?"
        description="DANGEROUS. This rewrites zones, configuration, and secrets from the selected backup. All in-flight changes will be lost. Operator quorum 2-of-3 and a witnessed runbook are required."
        confirmText="Execute restore"
        requirePhrase="RESTORE"
        onConfirm={() => {
          audit("you", "restore.execute", cRestore ?? "", "critical");
          setCRestore(null);
          toast.success("Restore submitted for quorum approval");
        }}
      />

      <ConfirmDangerDialog
        open={canWriteBackups && cUnlock}
        onOpenChange={setCUnlock}
        title="Arm restore execution?"
        description="Enables execute-restore actions for 30 minutes. Requires 2-of-3 KMS custodian quorum. Every restore action will be audited and announced."
        confirmText="Arm restore"
        requirePhrase="ARM"
        onConfirm={() => {
          setRestoreUnlocked(true);
          setCUnlock(false);
          audit("you", "restore.arm", "cluster", "high");
          toast.success("Restore execution armed for 30 minutes");
        }}
      />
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
  label,
  value,
  sub,
  ok,
  warn,
}: {
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  ok?: boolean;
  warn?: boolean;
}) {
  const tone = warn ? "var(--copper-500)" : ok ? "var(--olive-600)" : "var(--olive-500)";
  return (
    <div className="flex items-start gap-2">
      <span
        className="mt-1.5 inline-block h-1.5 w-1.5 shrink-0 rounded-full"
        style={{
          background: `color-mix(in oklab, ${tone} 90%, transparent)`,
          boxShadow: warn ? "0 0 6px var(--copper-glow)" : undefined,
        }}
      />
      <div className="min-w-0">
        <div className="text-[11px] uppercase tracking-[0.16em] text-[color:var(--olive-700)]">
          {label}
        </div>
        <div className="truncate text-sm text-[color:var(--espresso-900)]">{value}</div>
        {sub ? (
          <div className="truncate text-[11px] text-[color:var(--olive-700)]">{sub}</div>
        ) : null}
      </div>
    </div>
  );
}

function DrChecklistCard({ checks }: { checks: typeof drChecklist }) {
  return (
    <div className="surface p-5">
      <div className="mb-3 flex items-center justify-between">
        <div className="text-sm font-semibold flex items-center gap-2">
          <LifeBuoy className="h-4 w-4 text-[color:var(--copper-600)]" /> DR readiness checklist
        </div>
        <StatusBadge tone={checks.every((c) => c.ok) ? "success" : "warning"}>
          {checks.filter((c) => c.ok).length}/{checks.length}
        </StatusBadge>
      </div>
      <ul className="space-y-2 text-xs">
        {checks.map((c) => (
          <li
            key={c.id}
            className="flex items-start justify-between gap-3 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 px-3 py-2"
          >
            <div className="min-w-0">
              <div className="text-sm text-[color:var(--espresso-900)]">{c.item}</div>
              <div className="text-[11px] text-[color:var(--olive-700)]">{c.detail}</div>
            </div>
            {c.ok ? (
              <span className="inline-flex items-center gap-1 text-[color:var(--olive-700)]">
                <CheckCircle2 className="h-3.5 w-3.5" /> ok
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-[color:var(--copper-600)]">
                <Circle className="h-3.5 w-3.5" /> pending
              </span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

function RestorePlanEvidence({ plan }: { plan: RestorePlanResult }) {
  return (
    <div className="mt-4 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 p-4 text-sm">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="font-semibold text-[color:var(--espresso-900)]">Latest restore plan</div>
        <StatusBadge tone={plan.destructiveExecutionAvailable ? "warning" : "neutral"}>
          {plan.destructiveExecutionAvailable ? "destructive available" : "destructive blocked"}
        </StatusBadge>
      </div>
      <div className="mb-3 grid gap-2 sm:grid-cols-3">
        <RestorePlanMetric label="Backup" value={plan.backupNumber ?? "not reported"} />
        <RestorePlanMetric label="Rehearsal" value={plan.latestRehearsalStatus ?? "not reported"} />
        <RestorePlanMetric label="Compatibility" value={plan.compatibility ?? "not reported"} />
      </div>
      <RestorePlanChips
        label="Satisfied proofs"
        values={restorePlanProofs(plan.satisfiedDestructiveRestoreProofs)}
        tone="success"
      />
      <RestorePlanChips
        label="Missing proofs"
        values={restorePlanProofs(plan.missingDestructiveRestoreProofs)}
        tone="warning"
      />
      <RestorePlanChips
        label="Required post-restore controls"
        values={restorePlanPostRestoreControls(plan)}
        tone="warning"
      />
      <RestorePlanChips label="Warnings" values={restorePlanProofs(plan.warnings)} tone="warning" />
      <RestorePlanChips
        label="Steps"
        values={(plan.steps ?? []).map(
          (step) => `${step.name ?? "step"}:${step.status ?? "unknown"}`,
        )}
        tone="neutral"
      />
    </div>
  );
}

function BackupDownloadButton({ backupId, apiMode }: { backupId: string; apiMode: boolean }) {
  if (!apiMode) {
    return (
      <Button size="sm" variant="ghost">
        <Download className="h-3.5 w-3.5" />
      </Button>
    );
  }
  const result = backupArtifactDownloadPath("backup", backupId);
  if ("error" in result) {
    return (
      <Button size="sm" variant="ghost" disabled title={result.error}>
        <Download className="h-3.5 w-3.5" />
      </Button>
    );
  }
  return (
    <Button size="sm" variant="ghost" asChild>
      <a href={result.path} download aria-label="Download backup artifact">
        <Download className="h-3.5 w-3.5" />
      </a>
    </Button>
  );
}

function SupportDownloadButton({ bundleId, apiMode }: { bundleId: string; apiMode: boolean }) {
  if (!apiMode) {
    return (
      <Button size="sm" variant="ghost">
        <Download className="h-3.5 w-3.5" />
      </Button>
    );
  }
  const result = backupArtifactDownloadPath("support-bundle", bundleId);
  if ("error" in result) {
    return (
      <Button size="sm" variant="ghost" disabled title={result.error}>
        <Download className="h-3.5 w-3.5" />
      </Button>
    );
  }
  return (
    <Button size="sm" variant="ghost" asChild>
      <a href={result.path} download aria-label="Download support bundle">
        <Download className="h-3.5 w-3.5" />
      </a>
    </Button>
  );
}

function RestorePlanMetric({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg bg-muted/40 px-3 py-2">
      <div className="text-[11px] uppercase tracking-[0.14em] text-[color:var(--olive-700)]">
        {label}
      </div>
      <div className="mt-1 break-words text-sm font-medium text-[color:var(--espresso-900)]">
        {formatRestorePlanValue(value)}
      </div>
    </div>
  );
}

function RestorePlanChips({
  label,
  values,
  tone,
}: {
  label: string;
  values: string[] | undefined;
  tone: "success" | "warning" | "neutral";
}) {
  const items = values?.filter((value) => value.trim().length > 0) ?? [];
  return (
    <div className="mb-3 last:mb-0">
      <div className="mb-1 text-xs font-medium text-[color:var(--olive-700)]">{label}</div>
      <div className="flex flex-wrap gap-1.5">
        {items.length > 0 ? (
          items.map((item) => (
            <span
              key={item}
              className={cn("rounded border px-2 py-1 text-xs", restorePlanChipClass(tone))}
            >
              {formatRestorePlanValue(item)}
            </span>
          ))
        ) : (
          <span className="rounded border bg-muted/40 px-2 py-1 text-xs text-muted-foreground">
            none
          </span>
        )}
      </div>
    </div>
  );
}

function restorePlanChipClass(tone: "success" | "warning" | "neutral") {
  if (tone === "success") return "border-[color:var(--success)]/30 text-[color:var(--success)]";
  if (tone === "warning") return "border-[color:var(--warning)]/30 text-[color:var(--warning)]";
  return "border-border text-[color:var(--espresso-900)]";
}

function formatRestorePlanValue(value: string) {
  return value.replace(/[-_]/g, " ");
}

function ReadinessRing({ ok, total }: { ok: number; total: number }) {
  const pct = Math.round((ok / total) * 100);
  const size = 132;
  const stroke = 12;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const tone =
    pct === 100 ? "var(--olive-600)" : pct >= 80 ? "var(--copper-500)" : "var(--destructive)";
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} className={cn("rotate-[-90deg]")}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke="rgba(98,43,20,0.12)"
          strokeWidth={stroke}
          fill="none"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={`color-mix(in oklab, ${tone} 90%, transparent)`}
          strokeWidth={stroke}
          fill="none"
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={c - (c * pct) / 100}
          style={{
            transition: "stroke-dashoffset 800ms ease",
            filter: "drop-shadow(0 0 6px var(--copper-glow))",
          }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="text-3xl font-semibold tracking-tight text-[color:var(--espresso-900)]">
          {ok}
          <span className="text-base text-[color:var(--olive-700)]">/{total}</span>
        </div>
        <div className="text-[10px] uppercase tracking-[0.18em] text-[color:var(--olive-700)]">
          ready
        </div>
      </div>
    </div>
  );
}
