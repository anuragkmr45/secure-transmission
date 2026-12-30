import { createFileRoute, Link } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { MetricCard } from "@/components/app/MetricCard";
import { DataTable } from "@/components/app/DataTable";
import { RiskBadge } from "@/components/app/RiskBadge";
import { StatusBadge, type StatusTone } from "@/components/app/StatusBadge";
import { Mono } from "@/components/app/Mono";
import { DiffViewer } from "@/components/app/DiffViewer";
import { ApprovalTimeline } from "@/components/app/ApprovalTimeline";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import { EmptyState } from "@/components/app/EmptyState";
import { SegmentedControl } from "@/components/app/SegmentedControl";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useChangeRequests, useZones } from "@/lib/api/queries";
import { useAuth } from "@/lib/api/auth";
import { apiErrorMessage, apiRequest, isMutationOutcomeUncertain } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import type { ChangeRequest, RequestStatus, Risk } from "@/lib/mock/types";
import { fmtRelative, fmtAbs } from "@/lib/format";
import {
  GitPullRequest,
  AlertTriangle,
  Clock,
  XCircle,
  RotateCcw,
  ChevronRight,
  Play,
  CalendarClock,
  ShieldCheck,
  FileSearch,
  Lock,
  Layers,
  Plus,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

export const Route = createFileRoute("/_app/workflows")({
  head: () => ({ meta: [{ title: "Change Workflow — HexDNS" }] }),
  component: WorkflowsPage,
});

const statusTone: Record<RequestStatus, StatusTone> = {
  draft: "neutral",
  pending: "warning",
  approved: "info",
  scheduled: "info",
  delivered: "info",
  executed: "success",
  failed: "danger",
  forward_recovery: "warning",
  rejected: "danger",
};

const workflowStatusLabel: Record<RequestStatus, string> = {
  draft: "Draft",
  pending: "Pending approval",
  approved: "Approved",
  scheduled: "Queued",
  delivered: "Delivered",
  executed: "Applied",
  failed: "Failed",
  forward_recovery: "Forward recovery",
  rejected: "Rejected",
};

// Risk → required approvals (quorum)
const quorumFor = (risk: Risk) => (risk === "critical" ? 3 : risk === "high" ? 2 : 1);

// Synthesise risk reasons per request
function riskReasons(r: ChangeRequest): { label: string; detail: string }[] {
  const out: { label: string; detail: string }[] = [];
  if (r.risk === "critical")
    out.push({ label: "Bulk mutation", detail: "Affects >100 records in a single commit" });
  if (r.risk === "high" || r.risk === "critical")
    out.push({ label: "Security surface", detail: "Touches ACL, TSIG, or DNSSEC material" });
  if (r.zone?.includes("prod"))
    out.push({ label: "Production zone", detail: `Targets ${r.zone} (production)` });
  if (r.title.toLowerCase().includes("remove") || r.title.toLowerCase().includes("delete"))
    out.push({ label: "Destructive op", detail: "Removes existing authoritative state" });
  if (r.title.toLowerCase().includes("rotate"))
    out.push({ label: "Key rotation", detail: "Re-distributes shared secret to all auth nodes" });
  if (out.length === 0)
    out.push({ label: "Routine change", detail: "Single-record additive operation" });
  return out;
}

// Multi-item flag — heuristic on `after`
function itemCount(r: ChangeRequest): number {
  const a = r.after as { records?: number } | null;
  if (a && typeof a === "object" && typeof a.records === "number") return a.records;
  return 1;
}

// Stale diff if request created > 6h ago and still pending
function isStaleDiff(r: ChangeRequest): boolean {
  if (r.status !== "pending") return false;
  const ageMs = Date.now() - new Date(r.createdAt).getTime();
  return ageMs > 6 * 3600 * 1000;
}

function futureLocalDateTimeValue(): string {
  const future = new Date(Date.now() + 60 * 60 * 1000);
  const local = new Date(future.getTime() - future.getTimezoneOffset() * 60 * 1000);
  return local.toISOString().slice(0, 16);
}

type ReconciledWorkflowAction = "schedule" | "unschedule" | "execute";

type ExpectedWorkflowState = {
  action: ReconciledWorkflowAction;
  status: "approved" | "scheduled" | "executed";
  scheduledAt?: string;
};

type WorkflowReconciliation = ExpectedWorkflowState & {
  phase: "submitting" | "checking" | "unverified";
  responseUncertain: boolean;
};

function expectedWorkflowState(
  action: ReconciledWorkflowAction,
  scheduledAt?: string,
): ExpectedWorkflowState {
  if (action === "schedule") return { action, status: "scheduled", scheduledAt };
  if (action === "unschedule") return { action, status: "approved" };
  return { action, status: "executed" };
}

function mappedWorkflowStatus(value: unknown): RequestStatus {
  const status = String(value ?? "pending").toLowerCase();
  if (status === "draft") return "draft";
  if (status === "approved") return "approved";
  if (["scheduled", "queued", "executing"].includes(status)) return "scheduled";
  if (status === "delivered") return "delivered";
  if (["succeeded", "executed", "applied"].includes(status)) return "executed";
  if (
    ["forward_recovery", "forward_recovery_required", "rolled_back", "rollback_ready"].includes(
      status,
    )
  )
    return "forward_recovery";
  if (status === "failed") return "failed";
  if (["rejected", "cancelled", "canceled"].includes(status)) return "rejected";
  return "pending";
}

function managerWorkflowState(
  value: unknown,
  requestId: string,
): { status: RequestStatus; scheduledAt?: string } | undefined {
  if (!Array.isArray(value)) return undefined;
  const request = value.find((candidate) => {
    if (!candidate || typeof candidate !== "object") return false;
    const fields = candidate as Record<string, unknown>;
    return String(fields.id ?? fields.requestNumber ?? fields.request_number ?? "") === requestId;
  });
  if (!request || typeof request !== "object") return undefined;
  const fields = request as Record<string, unknown>;
  const rawScheduledAt = fields.scheduledFor ?? fields.scheduled_for ?? fields.scheduledAt;
  return {
    status: mappedWorkflowStatus(fields.status),
    scheduledAt:
      typeof rawScheduledAt === "string" && rawScheduledAt.length > 0 ? rawScheduledAt : undefined,
  };
}

function workflowStateMatches(
  observed: { status: RequestStatus; scheduledAt?: string } | undefined,
  expected: ExpectedWorkflowState,
) {
  if (!observed || observed.status !== expected.status) return false;
  if (expected.action === "schedule") {
    const observedTime = Date.parse(observed.scheduledAt ?? "");
    const expectedTime = Date.parse(expected.scheduledAt ?? "");
    return (
      Number.isFinite(observedTime) &&
      Number.isFinite(expectedTime) &&
      observedTime === expectedTime
    );
  }
  if (expected.action === "unschedule") return observed.scheduledAt === undefined;
  return true;
}

function WorkflowsPage() {
  const { can } = useAuth();
  const apiMode = isApiMode();
  const canEdit = useRoleCapability("edit", "requests:write");
  const canCreate = canEdit && (!apiMode || can("zones:read"));
  const canApprove = useRoleCapability("apply", "approvals:approve");
  const canApply = useRoleCapability("apply", "dns:apply");
  const queryClient = useQueryClient();
  const changeRequestsQuery = useChangeRequests();
  const zonesQuery = useZones({ enabled: canCreate });
  const changeRequests = changeRequestsQuery.data;
  const zones = zonesQuery.data;
  const [selectedId, setSelectedId] = useState(changeRequests[0]?.id ?? "");
  const [createOpen, setCreateOpen] = useState(false);
  const [createError, setCreateError] = useState("");
  const [creating, setCreating] = useState(false);
  const [scheduledForInput, setScheduledForInput] = useState(futureLocalDateTimeValue);
  const [scheduleError, setScheduleError] = useState("");
  const [scheduling, setScheduling] = useState(false);
  const [clockNow, setClockNow] = useState(Date.now);
  const [workflowReconciliations, setWorkflowReconciliations] = useState<
    Record<string, WorkflowReconciliation>
  >({});
  const workflowMutationLocks = useRef(new Set<string>());
  const [requestForm, setRequestForm] = useState({
    title: "",
    description: "",
    reason: "",
    ticketRef: "",
    zoneId: zones[0]?.id ?? "",
    operation: "upsert_record",
    recordName: "",
    recordType: "A",
    ttl: "300",
    value: "",
    submitImmediately: true,
  });
  const selected = useMemo(
    () => changeRequests.find((r) => r.id === selectedId) ?? changeRequests[0] ?? emptyRequest(),
    [changeRequests, selectedId],
  );
  const [confirm, setConfirm] = useState<
    null | "approve" | "execute" | "rollback" | "schedule" | "unschedule" | "reject"
  >(null);

  useEffect(() => {
    if (selected.status !== "scheduled" || !selected.scheduledAt) return;
    const scheduledTime = Date.parse(selected.scheduledAt);
    if (!Number.isFinite(scheduledTime)) return;
    const remaining = scheduledTime - Date.now();
    if (remaining <= 0) {
      if (clockNow < scheduledTime) setClockNow(Date.now());
      return;
    }
    const timeout = window.setTimeout(
      () => setClockNow(Date.now()),
      Math.min(remaining + 50, 60_000),
    );
    return () => window.clearTimeout(timeout);
  }, [clockNow, selected.id, selected.scheduledAt, selected.status]);

  const pending = changeRequests.filter((r) => r.status === "pending");
  const highRisk = changeRequests.filter((r) => r.risk === "high" || r.risk === "critical");
  const scheduled = changeRequests.filter(
    (r) => r.scheduledAt && (r.status === "approved" || r.status === "scheduled"),
  );
  const failed = changeRequests.filter((r) => r.status === "failed");
  const forwardRecovery = changeRequests.filter((r) => r.status === "forward_recovery");

  if (!selected) {
    return (
      <>
        <PageHeader
          title="Change Workflow"
          description="Approval, scheduling, and explicit execution are separate Manager workflow actions."
        />
        <EmptyState title="No change requests" description="No workflow items were returned." />
      </>
    );
  }

  const approvalsCount = selected.approvals.filter((a) => a.action === "approved").length;
  const quorum = quorumFor(selected.risk);
  const quorumMet = approvalsCount >= quorum;
  const reasons = riskReasons(selected);
  const items = itemCount(selected);
  const stale = isStaleDiff(selected);
  const scheduledTime = selected.scheduledAt ? Date.parse(selected.scheduledAt) : Number.NaN;
  const scheduledExecutionDue =
    selected.status === "scheduled" && Number.isFinite(scheduledTime) && scheduledTime <= clockNow;
  const canExecuteSelected = selected.status === "approved" || scheduledExecutionDue;
  const selectedReconciliation = workflowReconciliations[selected.id];
  const selectedActionsBlocked = selectedReconciliation !== undefined;
  const selectedScheduleSubmitting =
    selectedReconciliation?.action === "schedule" && selectedReconciliation.phase === "submitting";

  const clearWorkflowMutationLock = (requestId: string) => {
    workflowMutationLocks.current.delete(requestId);
    setWorkflowReconciliations((current) => {
      if (!(requestId in current)) return current;
      const next = { ...current };
      delete next[requestId];
      return next;
    });
  };

  const reserveWorkflowMutation = (requestId: string) => {
    if (workflowMutationLocks.current.has(requestId)) return false;
    workflowMutationLocks.current.add(requestId);
    return true;
  };

  const lockWorkflowMutation = (requestId: string, expected: ExpectedWorkflowState) => {
    if (!reserveWorkflowMutation(requestId)) return false;
    setWorkflowReconciliations((current) => ({
      ...current,
      [requestId]: {
        ...expected,
        phase: "submitting",
        responseUncertain: false,
      },
    }));
    return true;
  };

  const reconcileWorkflowState = async (
    requestId: string,
    expected: ExpectedWorkflowState,
    responseUncertain: boolean,
    announceVerified = false,
  ) => {
    const reconciliation: WorkflowReconciliation = {
      ...expected,
      phase: "checking",
      responseUncertain,
    };
    setWorkflowReconciliations((current) => ({
      ...current,
      [requestId]: reconciliation,
    }));
    try {
      await queryClient.invalidateQueries(
        { queryKey: ["change-requests"] },
        { throwOnError: true },
      );
      const observed = managerWorkflowState(
        queryClient.getQueryData(["change-requests"]),
        requestId,
      );
      if (!workflowStateMatches(observed, expected)) {
        setWorkflowReconciliations((current) => ({
          ...current,
          [requestId]: { ...reconciliation, phase: "unverified" },
        }));
        toast.error("Workflow outcome not verified", {
          description:
            "Current Manager state does not yet verify the requested outcome. Actions remain disabled.",
        });
        return false;
      }
      clearWorkflowMutationLock(requestId);
      if (announceVerified) {
        toast.success("Workflow state verified", {
          description: "Current Manager state now matches the requested workflow outcome.",
        });
      }
      return true;
    } catch {
      setWorkflowReconciliations((current) => ({
        ...current,
        [requestId]: { ...reconciliation, phase: "unverified" },
      }));
      toast.error("Workflow outcome not verified", {
        description:
          "Current Manager state does not yet verify the requested outcome. Actions remain disabled.",
      });
      return false;
    }
  };

  return (
    <>
      <PageHeader
        title="Change Workflow"
        description="Approval, scheduling, and explicit execution are separate Manager workflow actions."
        actions={
          <>
            <Button asChild variant="outline">
              <Link to="/requests">Open queue</Link>
            </Button>
            {canCreate && (
              <Button onClick={() => setCreateOpen(true)}>
                <Plus className="h-4 w-4" /> New request
              </Button>
            )}
          </>
        }
      />

      {/* Liquid-glass status summary */}
      <div className="glass-shell liquid-border mb-4 p-5">
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-5">
          <MetricCard
            label="Pending approvals"
            value={pending.length}
            icon={<GitPullRequest className="h-4 w-4" />}
            accent="warning"
            sub={pending.length ? "oldest 12m ago" : "queue clear"}
          />
          <MetricCard
            label="High / critical"
            value={highRisk.length}
            icon={<AlertTriangle className="h-4 w-4" />}
            accent="danger"
            sub="needs 2+ approvers"
          />
          <MetricCard
            label="Scheduled"
            value={scheduled.length}
            icon={<CalendarClock className="h-4 w-4" />}
            accent="indigo"
            sub="requires explicit dispatch"
          />
          <MetricCard
            label="Failed (7d)"
            value={failed.length}
            icon={<XCircle className="h-4 w-4" />}
            accent="danger"
            sub="validation gate stopped"
          />
          <MetricCard
            label="Forward recovery"
            value={forwardRecovery.length}
            icon={<RotateCcw className="h-4 w-4" />}
            accent="warning"
            sub="requires newer generation"
          />
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)]">
        {/* Request list */}
        <div className="surface overflow-hidden">
          <DataTable
            rows={changeRequests}
            getKey={(r) => r.id}
            onRowClick={(r) => setSelectedId(r.id)}
            empty="No change requests"
            columns={[
              {
                key: "id",
                header: "ID",
                cell: (r) => (
                  <span
                    className={`font-mono text-xs ${r.id === selectedId ? "font-semibold text-[color:var(--copper-600)]" : "text-[color:var(--espresso-900)]"}`}
                  >
                    {r.id}
                  </span>
                ),
              },
              {
                key: "title",
                header: "Title",
                cell: (r) => (
                  <div className="flex items-center gap-2">
                    <span className="text-sm text-[color:var(--espresso-900)]">{r.title}</span>
                    {itemCount(r) > 1 && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-[color:var(--ink-line)] bg-[color:var(--paper-2)] px-1.5 py-0.5 text-[10px] font-mono text-[color:var(--olive-700)]">
                        <Layers className="h-2.5 w-2.5" /> {itemCount(r)}
                      </span>
                    )}
                    {isStaleDiff(r) && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-[color:var(--copper-500)]/40 bg-[color:var(--copper-500)]/10 px-1.5 py-0.5 text-[10px] font-mono text-[color:var(--copper-600)]">
                        <Clock className="h-2.5 w-2.5" /> stale
                      </span>
                    )}
                  </div>
                ),
              },
              { key: "risk", header: "Risk", cell: (r) => <RiskBadge risk={r.risk} /> },
              {
                key: "status",
                header: "Status",
                cell: (r) => (
                  <StatusBadge tone={statusTone[r.status]}>
                    {workflowStatusLabel[r.status]}
                  </StatusBadge>
                ),
              },
              {
                key: "req",
                header: "Requester",
                cell: (r) => <span className="text-xs text-muted-foreground">{r.requester}</span>,
              },
              {
                key: "zone",
                header: "Zone",
                cell: (r) =>
                  r.zone ? (
                    <Mono className="text-xs">{r.zone}</Mono>
                  ) : (
                    <span className="text-xs text-muted-foreground">—</span>
                  ),
              },
              {
                key: "when",
                header: "Age",
                cell: (r) => (
                  <span className="text-xs text-muted-foreground">{fmtRelative(r.createdAt)}</span>
                ),
              },
              {
                key: "go",
                header: "",
                className: "text-right",
                cell: () => (
                  <ChevronRight className="inline-block h-4 w-4 text-[color:var(--olive-600)]" />
                ),
              },
            ]}
          />
        </div>

        {/* Detail */}
        <div className="space-y-4">
          {/* Glass header card */}
          <div className="glass-shell liquid-border p-5">
            <div className="mb-3 flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-muted-foreground">
                  <span className="text-[color:var(--copper-600)]">{selected.id}</span>
                  <span>·</span>
                  <span>{selected.ticket}</span>
                  {items > 1 && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 px-1.5 py-0.5">
                      <Layers className="h-3 w-3" /> multi-item · {items} records
                    </span>
                  )}
                </div>
                <div className="mt-1 text-base font-semibold text-[color:var(--espresso-900)]">
                  {selected.title}
                </div>
                <div className="mt-1 text-sm text-muted-foreground">{selected.reason}</div>
                <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-muted-foreground">Requester</span>
                  <Mono>{selected.requester}</Mono>
                  {selected.zone && (
                    <>
                      <span className="text-muted-foreground">· Zone</span>
                      <Mono>{selected.zone}</Mono>
                    </>
                  )}
                  {selected.scheduledAt && (
                    <>
                      <span className="text-muted-foreground">· Scheduled</span>
                      <Mono>{fmtAbs(selected.scheduledAt)}</Mono>
                    </>
                  )}
                </div>
              </div>
              <div className="flex flex-col items-end gap-2">
                <RiskBadge risk={selected.risk} />
                <StatusBadge tone={statusTone[selected.status]}>
                  {workflowStatusLabel[selected.status]}
                </StatusBadge>
              </div>
            </div>

            {/* Quorum summary */}
            <div className="rounded-2xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 p-3 backdrop-blur">
              <div className="flex items-center justify-between text-xs">
                <div className="inline-flex items-center gap-1.5 font-medium text-[color:var(--espresso-900)]">
                  <ShieldCheck
                    className={`h-3.5 w-3.5 ${quorumMet ? "text-[color:var(--success)]" : "text-[color:var(--copper-600)]"}`}
                  />
                  Approval quorum
                  <span className="ml-1 text-[10px] uppercase tracking-[0.14em] text-[color:var(--olive-700)]">
                    {quorumMet ? "met" : "pending"}
                  </span>
                </div>
                <div className="font-mono tabular-nums">
                  <span
                    className={
                      quorumMet ? "text-[color:var(--success)]" : "text-[color:var(--copper-600)]"
                    }
                  >
                    {approvalsCount}
                  </span>
                  <span className="text-muted-foreground"> / {quorum} required</span>
                </div>
              </div>
              <div className="mt-2 flex gap-1">
                {Array.from({ length: quorum }).map((_, i) => (
                  <div
                    key={i}
                    className="h-1.5 flex-1 rounded-full transition-colors"
                    style={{
                      background:
                        i < approvalsCount
                          ? "linear-gradient(90deg, var(--olive-500), var(--olive-600))"
                          : "color-mix(in oklab, var(--olive-200) 60%, var(--paper))",
                    }}
                  />
                ))}
              </div>
            </div>

            {/* Stale diff banner */}
            {stale && (
              <div
                className="relative mt-3 flex items-start gap-2 overflow-hidden rounded-xl border border-[color:var(--copper-500)]/40 bg-[color:var(--paper)] p-3 text-xs"
                style={{
                  backgroundImage:
                    "linear-gradient(180deg, color-mix(in oklab, var(--copper-500) 8%, var(--paper)), var(--paper))",
                }}
              >
                <span
                  className="absolute inset-y-0 left-0 w-[3px]"
                  style={{
                    background: "linear-gradient(180deg, var(--copper-500), transparent)",
                  }}
                />
                <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0 text-[color:var(--copper-600)]" />
                <div>
                  <div className="font-semibold text-[color:var(--espresso-900)]">
                    Diff may be stale
                  </div>
                  <div className="text-muted-foreground">
                    Request opened {fmtRelative(selected.createdAt)}. Authoritative zone state has
                    had {Math.floor(Math.random() * 3) + 2} commits since. Recompute before
                    approving.
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto text-[color:var(--copper-600)] hover:text-[color:var(--espresso-800)]"
                >
                  <RotateCcw className="h-3.5 w-3.5" /> Recompute
                </Button>
              </div>
            )}

            {/* Action toolbar */}
            <div className="mt-3 flex flex-wrap gap-2 border-t border-[color:var(--ink-line)] pt-3">
              <Button asChild variant="outline" size="sm">
                <Link to="/requests/$id" params={{ id: selected.id }}>
                  Open detail
                </Link>
              </Button>
              <Button asChild variant="outline" size="sm">
                <Link to="/audit">
                  <FileSearch className="h-4 w-4" /> {apiMode ? "Audit evidence" : "Audit metadata"}
                </Link>
              </Button>
              {canApprove && !selectedActionsBlocked && selected.status === "pending" && (
                <>
                  <Button size="sm" className="copper-button" onClick={() => setConfirm("approve")}>
                    <Play className="h-4 w-4" /> Approve
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="border-[color:var(--espresso-800)]/30 text-[color:var(--espresso-800)] hover:bg-[color:var(--espresso-800)]/8 hover:text-[color:var(--espresso-900)]"
                    onClick={() => setConfirm("reject")}
                  >
                    <XCircle className="h-4 w-4" /> Reject
                  </Button>
                </>
              )}
              {canApply && !selectedActionsBlocked && selected.status === "approved" && (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setScheduleError("");
                    setScheduledForInput(futureLocalDateTimeValue());
                    setConfirm("schedule");
                  }}
                >
                  <CalendarClock className="h-4 w-4" /> Schedule
                </Button>
              )}
              {canApply && !selectedActionsBlocked && selected.status === "scheduled" && (
                <Button size="sm" variant="outline" onClick={() => setConfirm("unschedule")}>
                  <CalendarClock className="h-4 w-4" /> Unschedule
                </Button>
              )}
              {canApply && !selectedActionsBlocked && canExecuteSelected && (
                <Button size="sm" className="copper-button" onClick={() => setConfirm("execute")}>
                  <Play className="h-4 w-4" /> Execute now
                </Button>
              )}
              {canApply && !selectedActionsBlocked && selected.status === "executed" && (
                <Button
                  size="sm"
                  variant="outline"
                  className="border-[color:var(--espresso-800)]/30 text-[color:var(--espresso-800)] hover:bg-[color:var(--espresso-800)]/8"
                  onClick={() => setConfirm("rollback")}
                >
                  <RotateCcw className="h-4 w-4" /> Rollback
                </Button>
              )}
            </div>
            {selectedReconciliation && (
              <div
                role={selectedReconciliation.phase === "unverified" ? "alert" : "status"}
                className="mt-3 rounded-xl border border-[color:var(--copper-500)]/40 bg-[color:var(--copper-500)]/8 p-3 text-sm text-[color:var(--espresso-900)]"
              >
                <div className="font-semibold">
                  {selectedReconciliation.phase === "unverified"
                    ? "Workflow outcome not verified"
                    : selectedReconciliation.phase === "checking"
                      ? "Checking Manager workflow state"
                      : "Submitting workflow action"}
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  {selectedReconciliation.phase === "unverified" ? (
                    <>
                      {selectedReconciliation.responseUncertain && (
                        <>The action response was unavailable or inconclusive. </>
                      )}
                      Current Manager state does not yet verify the requested outcome. Actions are
                      disabled until state is verified.
                    </>
                  ) : selectedReconciliation.phase === "checking" ? (
                    "Mutation controls remain disabled while current Manager state is checked."
                  ) : (
                    "Mutation controls remain disabled while Manager processes this request."
                  )}
                </p>
                {selectedReconciliation.phase === "unverified" && (
                  <Button
                    size="sm"
                    variant="outline"
                    className="mt-3"
                    onClick={() =>
                      void reconcileWorkflowState(
                        selected.id,
                        selectedReconciliation,
                        selectedReconciliation.responseUncertain,
                        true,
                      )
                    }
                  >
                    Check Manager state
                  </Button>
                )}
              </div>
            )}
          </div>

          {/* Risk reasons */}
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
                Risk reasons
              </div>
              <RiskBadge risk={selected.risk} />
            </div>
            <ul className="grid gap-2 md:grid-cols-2">
              {reasons.map((r, i) => {
                const accent =
                  selected.risk === "critical"
                    ? "var(--destructive)"
                    : selected.risk === "high"
                      ? "var(--copper-600)"
                      : "var(--olive-600)";
                return (
                  <li
                    key={i}
                    className="relative flex items-start gap-2 overflow-hidden rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)] p-2.5 pl-3"
                  >
                    <span
                      className="absolute inset-y-0 left-0 w-[3px]"
                      style={{ background: accent }}
                    />
                    <AlertTriangle
                      className="mt-0.5 h-3.5 w-3.5 flex-shrink-0"
                      style={{ color: accent }}
                    />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-[color:var(--espresso-900)]">
                        {r.label}
                      </div>
                      <div className="text-[11px] text-muted-foreground">{r.detail}</div>
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>

          {/* Diff (solid) */}
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
                Proposed diff{" "}
                {items > 1 && (
                  <span className="ml-2 text-xs font-normal text-muted-foreground">
                    · {items} items
                  </span>
                )}
              </div>
              {stale && (
                <StatusBadge tone="warning" dot>
                  stale
                </StatusBadge>
              )}
            </div>
            <DiffViewer before={selected.before} after={selected.after} />
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            {/* Glass timeline shell */}
            <div className="glass-shell liquid-border p-5">
              <div className="mb-3 flex items-center justify-between">
                <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
                  Approval timeline
                </div>
                <span className="text-[10px] uppercase tracking-[0.14em] text-[color:var(--olive-700)]">
                  {selected.approvals.length} event{selected.approvals.length === 1 ? "" : "s"}
                </span>
              </div>
              {selected.approvals.length === 0 ? (
                <div className="rounded-xl border border-dashed border-[color:var(--ink-line)] bg-[color:var(--paper-2)]/60 p-4 text-center text-xs text-muted-foreground">
                  No activity yet — first approver opens the timeline.
                </div>
              ) : (
                <ApprovalTimeline items={selected.approvals} />
              )}
            </div>

            {/* Solid execution log — terminal-like espresso surface */}
            <div className="surface p-5">
              <div className="mb-3 flex items-center justify-between">
                <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
                  Execution log
                </div>
                {selected.status === "executed" && (
                  <StatusBadge tone="success" dot>
                    applied
                  </StatusBadge>
                )}
                {selected.status === "forward_recovery" && (
                  <StatusBadge tone="warning" dot>
                    forward recovery
                  </StatusBadge>
                )}
                {selected.status === "failed" && (
                  <StatusBadge tone="danger" dot>
                    aborted
                  </StatusBadge>
                )}
                {(selected.status === "pending" ||
                  selected.status === "approved" ||
                  selected.status === "scheduled" ||
                  selected.status === "delivered") && (
                  <StatusBadge tone="info" dot>
                    queued
                  </StatusBadge>
                )}
              </div>
              {selected.log.length === 0 ? (
                <div className="rounded-2xl border border-dashed border-[color:var(--ink-line)] bg-[color:var(--paper-2)] p-6 text-center text-xs text-muted-foreground">
                  Not executed yet. Logs will appear here line-by-line during apply.
                </div>
              ) : (
                <pre className="max-h-56 overflow-auto rounded-2xl border border-[color:var(--espresso-800)]/20 bg-[color:var(--espresso-900)] p-3 text-[11px] leading-relaxed shadow-[inset_0_1px_0_rgba(255,255,255,0.04)]">
                  {selected.log.map((l, i) => {
                    const body =
                      l.level === "error"
                        ? "text-[color:var(--destructive-foreground)]"
                        : l.level === "warn"
                          ? "text-[color:var(--copper-300)]"
                          : "text-[color:var(--parchment)]";
                    const tag =
                      l.level === "error"
                        ? "text-[color:var(--destructive-foreground)]"
                        : l.level === "warn"
                          ? "text-[color:var(--copper-300)]"
                          : "text-[color:var(--olive-200)]";
                    return (
                      <div key={i} className="font-mono">
                        <span className="text-[color:var(--olive-200)]/60">[{fmtAbs(l.at)}]</span>{" "}
                        <span className={tag}>{l.level.toUpperCase()}</span>{" "}
                        <span className={body}>{l.msg}</span>
                      </div>
                    );
                  })}
                </pre>
              )}
            </div>
          </div>

          {/* Rollback plan */}
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
                Rollback plan
              </div>
              <span className="text-xs text-muted-foreground">
                {apiMode ? "not reported by Manager" : "fixed training data · no recovery proof"}
              </span>
            </div>
            {apiMode ? (
              <div
                className="rounded-xl border border-dashed border-[color:var(--ink-line)] bg-[color:var(--paper-2)]/60 p-4 text-sm text-muted-foreground"
                data-testid="workflow-rollback-plan-unreported"
              >
                Manager does not report a rollback execution plan for this request. This panel is
                informational and does not describe a recovery procedure.
              </div>
            ) : (
              <ol className="space-y-2 text-sm">
                <li className="flex gap-3">
                  <span className="font-mono text-xs text-[color:var(--copper-600)]">01</span>{" "}
                  <span className="text-[color:var(--espresso-900)]">
                    Review the fixture before and after fields for the selected request.
                  </span>
                </li>
                <li className="flex gap-3">
                  <span className="font-mono text-xs text-[color:var(--copper-600)]">02</span>{" "}
                  <span className="text-[color:var(--espresso-900)]">
                    Confirm the fixture approval count and displayed risk classification.
                  </span>
                </li>
                <li className="flex gap-3">
                  <span className="font-mono text-xs text-[color:var(--copper-600)]">03</span>{" "}
                  <span className="text-[color:var(--espresso-900)]">
                    Treat the walkthrough log as static UI training data, not Manager execution.
                  </span>
                </li>
                <li className="flex gap-3">
                  <span className="font-mono text-xs text-[color:var(--copper-600)]">04</span>{" "}
                  <span className="text-[color:var(--espresso-900)]">
                    Use Manager API mode for source-backed recovery, publication, or audit status.
                  </span>
                </li>
                <li className="flex gap-3">
                  <span className="font-mono text-xs text-[color:var(--copper-600)]">05</span>{" "}
                  <span className="text-[color:var(--espresso-900)]">
                    No DNS serving state, serial, transfer, retention, or audit proof is claimed.
                  </span>
                </li>
              </ol>
            )}
          </div>

          {/* Request metadata */}
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
                {isApiMode() ? "Request metadata" : "Walkthrough metadata"}
              </div>
              <span className="inline-flex items-center gap-1 text-[10px] uppercase tracking-[0.14em] text-[color:var(--olive-700)]">
                <Lock className="h-2.5 w-2.5" />
                {isApiMode() ? "Manager response" : "fixed training data"}
              </span>
            </div>
            <ul className="grid gap-2 text-xs md:grid-cols-2">
              {(isApiMode()
                ? [
                    { k: "Request ID", v: selected.id },
                    { k: "Ticket", v: selected.ticket },
                    { k: "Requester", v: selected.requester },
                    { k: "Created", v: fmtAbs(selected.createdAt) },
                    { k: "Status", v: workflowStatusLabel[selected.status] },
                    { k: "Risk", v: selected.risk },
                    { k: "Approval events", v: String(selected.approvals.length) },
                    { k: "Workflow events", v: String(selected.log.length) },
                  ]
                : [
                    { k: "Request ID", v: selected.id },
                    { k: "Ticket", v: selected.ticket },
                    { k: "Requester", v: selected.requester },
                    { k: "Created", v: fmtAbs(selected.createdAt) },
                    { k: "Status", v: workflowStatusLabel[selected.status] },
                    { k: "Risk", v: selected.risk },
                    { k: "Approver count", v: `${approvalsCount} of ${quorum}` },
                    { k: "Walkthrough log entries", v: String(selected.log.length) },
                  ]
              ).map((e, i) => (
                <li
                  key={i}
                  className="flex items-center justify-between gap-3 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)] px-3 py-2"
                >
                  <span className="text-[color:var(--olive-700)]">{e.k}</span>
                  <Mono className="truncate text-[color:var(--espresso-900)]">{e.v}</Mono>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>

      {/* Dangerous confirmations */}
      <ConfirmDangerDialog
        open={canApprove && confirm === "approve"}
        onOpenChange={(v) => !v && setConfirm(null)}
        title={`Approve ${selected.id}`}
        description={`Records one approval only for "${selected.title}". Approval does not schedule or execute the request. Risk: ${selected.risk}. ${quorumMet ? "The recorded approvals currently meet the displayed quorum." : `The displayed quorum still needs ${quorum - approvalsCount} more approval(s).`}`}
        confirmText="Approve"
        requirePhrase={
          selected.risk === "high" || selected.risk === "critical" ? "APPROVE" : undefined
        }
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              await apiRequest(`/api/v1/change-requests/${selected.id}/approve`, {
                method: "POST",
                body: { note: "UI approval" },
                idempotencyKey: true,
              });
            }
            setConfirm(null);
            toast.success("Approval recorded", {
              description: `${selected.id} approval recorded · execution is a separate authorized action`,
            });
          } catch (error) {
            toast.error("Approval failed", { description: apiErrorMessage(error) });
          }
        }}
      />
      <ConfirmDangerDialog
        open={canApply && !selectedActionsBlocked && confirm === "execute"}
        onOpenChange={(v) => !v && setConfirm(null)}
        title={`Execute ${selected.id} now`}
        description={`Requests one execution now from Manager. ${items > 1 ? `The request contains ${items} records. ` : ""}Manager success does not prove publication; independent DNS verification is still required.`}
        confirmText="Execute now"
        requirePhrase="EXECUTE"
        onConfirm={async () => {
          const expected = expectedWorkflowState("execute");
          const apiMode = isApiMode();
          if (apiMode && !lockWorkflowMutation(selected.id, expected)) return;
          try {
            if (apiMode) {
              await apiRequest(`/api/v1/change-requests/${selected.id}/execute`, {
                method: "POST",
                idempotencyKey: true,
              });
            }
            setConfirm(null);
            if (apiMode && !(await reconcileWorkflowState(selected.id, expected, false))) {
              return;
            }
            toast.success("Execution completed", {
              description:
                "Manager returned success; DNS publication still requires independent verification.",
            });
          } catch (error) {
            if (apiMode && isMutationOutcomeUncertain(error)) {
              setConfirm(null);
              await reconcileWorkflowState(selected.id, expected, true, true);
              return;
            }
            if (apiMode) clearWorkflowMutationLock(selected.id);
            toast.error("Execute failed", { description: apiErrorMessage(error) });
          }
        }}
      />
      <ConfirmDangerDialog
        open={canApply && confirm === "rollback"}
        onOpenChange={(v) => !v && setConfirm(null)}
        title={`Rollback ${selected.id}`}
        description="Reverts authoritative state to the pre-execution snapshot. Any unrelated changes committed since may also be rolled back if they touch the same RRsets. Resolvers may serve stale answers up to TTL."
        confirmText="Rollback now"
        requirePhrase="ROLLBACK"
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              await apiRequest(`/api/v1/change-requests/${selected.id}/rollback`, {
                method: "POST",
                body: { reason: "UI rollback" },
                idempotencyKey: true,
              });
            }
            setConfirm(null);
            toast.success(`${selected.id} rollback initiated`);
          } catch (error) {
            toast.error("Rollback failed", { description: apiErrorMessage(error) });
          }
        }}
      />
      <Dialog
        open={
          canApply &&
          confirm === "schedule" &&
          (!selectedActionsBlocked || selectedScheduleSubmitting)
        }
        onOpenChange={(open) => {
          if (!open && workflowMutationLocks.current.has(selected.id)) return;
          if (!open) {
            setConfirm(null);
            setScheduleError("");
          }
        }}
      >
        <DialogContent>
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              const scheduledFor = new Date(scheduledForInput);
              if (
                !scheduledForInput ||
                Number.isNaN(scheduledFor.getTime()) ||
                scheduledFor.getTime() <= Date.now()
              ) {
                setScheduleError("Choose a valid future date and time.");
                return;
              }
              const scheduledForISO = scheduledFor.toISOString();
              const expected = expectedWorkflowState("schedule", scheduledForISO);
              const apiMode = isApiMode();
              if (apiMode && !lockWorkflowMutation(selected.id, expected)) return;
              setScheduling(true);
              setScheduleError("");
              try {
                if (apiMode) {
                  await apiRequest(`/api/v1/change-requests/${selected.id}/schedule`, {
                    method: "POST",
                    body: { scheduledFor: scheduledForISO },
                    idempotencyKey: true,
                  });
                }
                setConfirm(null);
                if (apiMode && !(await reconcileWorkflowState(selected.id, expected, false))) {
                  return;
                }
                toast.success("Schedule saved", {
                  description: `${selected.id} is queued for its saved Manager time`,
                });
              } catch (error) {
                if (apiMode && isMutationOutcomeUncertain(error)) {
                  setConfirm(null);
                  await reconcileWorkflowState(selected.id, expected, true, true);
                  return;
                }
                if (apiMode) clearWorkflowMutationLock(selected.id);
                setScheduleError(apiErrorMessage(error));
              } finally {
                setScheduling(false);
              }
            }}
          >
            <DialogHeader>
              <DialogTitle>{`Schedule ${selected.id}`}</DialogTitle>
              <DialogDescription>
                Scheduling stores a future time and durable queue job. It does not execute this
                request inline. An enabled Manager scheduler worker can claim it when due; otherwise
                an authorized operator must dispatch it.
              </DialogDescription>
            </DialogHeader>
            <div className="grid gap-2 py-4">
              <Label htmlFor="workflow-scheduled-for">Scheduled execution time</Label>
              <Input
                id="workflow-scheduled-for"
                type="datetime-local"
                value={scheduledForInput}
                onChange={(event) => setScheduledForInput(event.target.value)}
                aria-invalid={Boolean(scheduleError)}
                aria-describedby={scheduleError ? "workflow-scheduled-for-error" : undefined}
              />
              {scheduleError && (
                <p
                  id="workflow-scheduled-for-error"
                  className="text-sm text-destructive"
                  role="alert"
                >
                  {scheduleError}
                </p>
              )}
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={scheduling}
                onClick={() => setConfirm(null)}
              >
                Cancel
              </Button>
              <Button type="submit" className="copper-button" disabled={scheduling}>
                {scheduling ? "Saving…" : "Save schedule"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
      <ConfirmDangerDialog
        open={canApply && !selectedActionsBlocked && confirm === "unschedule"}
        onOpenChange={(v) => !v && setConfirm(null)}
        title={`Unschedule ${selected.id}`}
        description="Removes the saved execution time only. This does not execute or publish DNS."
        confirmText="Remove schedule"
        onConfirm={async () => {
          const expected = expectedWorkflowState("unschedule");
          const apiMode = isApiMode();
          if (apiMode && !lockWorkflowMutation(selected.id, expected)) return;
          try {
            if (apiMode) {
              await apiRequest(`/api/v1/change-requests/${selected.id}/unschedule`, {
                method: "POST",
                idempotencyKey: true,
              });
            }
            setConfirm(null);
            if (apiMode && !(await reconcileWorkflowState(selected.id, expected, false))) {
              return;
            }
            toast.success("Schedule removed", {
              description: `${selected.id} remains unexecuted`,
            });
          } catch (error) {
            if (apiMode && isMutationOutcomeUncertain(error)) {
              setConfirm(null);
              await reconcileWorkflowState(selected.id, expected, true, true);
              return;
            }
            if (apiMode) clearWorkflowMutationLock(selected.id);
            toast.error("Unschedule failed", { description: apiErrorMessage(error) });
          }
        }}
      />
      <ConfirmDangerDialog
        open={canApprove && confirm === "reject"}
        onOpenChange={(v) => !v && setConfirm(null)}
        title={`Reject ${selected.id}`}
        description="Closes this request without applying. Requester will need to open a new request to re-attempt the change."
        confirmText="Reject"
        requirePhrase="REJECT"
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              await apiRequest(`/api/v1/change-requests/${selected.id}/reject`, {
                method: "POST",
                body: { note: "UI rejection" },
                idempotencyKey: true,
              });
            }
            setConfirm(null);
            toast.success(`${selected.id} rejected`);
          } catch (error) {
            toast.error("Reject failed", { description: apiErrorMessage(error) });
          }
        }}
      />

      <Dialog open={canCreate && createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>Create change request</DialogTitle>
            <DialogDescription>
              Drafts a Manager workflow item. DNS execution remains guarded by approval quorum and
              server-side apply flags.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid gap-1.5">
              <Label htmlFor="cr-title">Title</Label>
              <Input
                id="cr-title"
                value={requestForm.title}
                onChange={(event) =>
                  setRequestForm((current) => ({ ...current, title: event.target.value }))
                }
                placeholder="Add repo A record"
              />
            </div>
            <div className="grid gap-1.5 sm:grid-cols-2">
              <div className="grid gap-1.5">
                <Label htmlFor="cr-zone">Zone</Label>
                <select
                  id="cr-zone"
                  value={requestForm.zoneId || zones[0]?.id || ""}
                  onChange={(event) =>
                    setRequestForm((current) => ({ ...current, zoneId: event.target.value }))
                  }
                  className="h-10 rounded-md border border-input bg-background px-3 text-sm"
                >
                  {zones.map((zone) => (
                    <option key={zone.id} value={zone.id}>
                      {zone.name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="cr-ticket">Ticket reference</Label>
                <Input
                  id="cr-ticket"
                  value={requestForm.ticketRef}
                  onChange={(event) =>
                    setRequestForm((current) => ({ ...current, ticketRef: event.target.value }))
                  }
                  placeholder="CHG-1234"
                />
              </div>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="cr-reason">Reason</Label>
              <Textarea
                id="cr-reason"
                value={requestForm.reason}
                onChange={(event) =>
                  setRequestForm((current) => ({ ...current, reason: event.target.value }))
                }
                placeholder="Why this DNS change is needed"
              />
            </div>
            <div className="grid gap-3 rounded-xl border border-border/70 bg-muted/20 p-3 sm:grid-cols-[1fr_120px_110px_1fr]">
              <div className="grid gap-1.5">
                <Label htmlFor="cr-record">Record</Label>
                <Input
                  id="cr-record"
                  value={requestForm.recordName}
                  onChange={(event) =>
                    setRequestForm((current) => ({ ...current, recordName: event.target.value }))
                  }
                  placeholder="repo"
                  className="font-mono"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="cr-type">Type</Label>
                <select
                  id="cr-type"
                  value={requestForm.recordType}
                  onChange={(event) =>
                    setRequestForm((current) => ({ ...current, recordType: event.target.value }))
                  }
                  className="h-10 rounded-md border border-input bg-background px-3 text-sm"
                >
                  {["A", "AAAA", "CNAME", "TXT", "MX", "SRV", "PTR", "CAA", "NS"].map((type) => (
                    <option key={type} value={type}>
                      {type}
                    </option>
                  ))}
                </select>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="cr-ttl">TTL</Label>
                <Input
                  id="cr-ttl"
                  inputMode="numeric"
                  value={requestForm.ttl}
                  onChange={(event) =>
                    setRequestForm((current) => ({ ...current, ttl: event.target.value }))
                  }
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="cr-value">Value</Label>
                <Input
                  id="cr-value"
                  value={requestForm.value}
                  onChange={(event) =>
                    setRequestForm((current) => ({ ...current, value: event.target.value }))
                  }
                  placeholder="10.20.4.11"
                  className="font-mono"
                />
              </div>
            </div>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={requestForm.submitImmediately}
                onChange={(event) =>
                  setRequestForm((current) => ({
                    ...current,
                    submitImmediately: event.target.checked,
                  }))
                }
              />
              Submit after draft creation to compute diff and risk
            </label>
            {createError && <p className="text-sm text-destructive">{createError}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              disabled={creating}
              onClick={async () => {
                const zone = zones.find((item) => item.id === requestForm.zoneId) ?? zones[0];
                const ttl = Number(requestForm.ttl);
                if (!requestForm.title.trim()) {
                  setCreateError("Title is required.");
                  return;
                }
                if (!zone) {
                  setCreateError("A target zone is required.");
                  return;
                }
                if (!requestForm.recordName.trim() || !requestForm.value.trim()) {
                  setCreateError("Record name and value are required.");
                  return;
                }
                if (!Number.isFinite(ttl) || ttl <= 0) {
                  setCreateError("TTL must be a positive number.");
                  return;
                }
                setCreating(true);
                setCreateError("");
                try {
                  if (isApiMode()) {
                    const created = await apiRequest<{ id?: string; request?: { id?: string } }>(
                      "/api/v1/change-requests",
                      {
                        method: "POST",
                        idempotencyKey: true,
                        body: {
                          title: requestForm.title.trim(),
                          description: requestForm.description.trim(),
                          reason: requestForm.reason.trim(),
                          ticketRef: requestForm.ticketRef.trim(),
                          zoneId: zone.id,
                          zoneName: zone.name,
                          items: [
                            {
                              operation: requestForm.operation,
                              zoneId: zone.id,
                              zoneName: zone.name,
                              record: {
                                name: requestForm.recordName.trim(),
                                type: requestForm.recordType,
                                ttl,
                                value: requestForm.value.trim(),
                                status: "active",
                                owner: "platform",
                              },
                            },
                          ],
                        },
                      },
                    );
                    const id = created?.id ?? created?.request?.id;
                    if (requestForm.submitImmediately && id) {
                      await apiRequest(`/api/v1/change-requests/${id}/submit`, {
                        method: "POST",
                        idempotencyKey: true,
                      });
                    }
                    await queryClient.invalidateQueries({ queryKey: ["change-requests"] });
                  }
                  toast.success(
                    requestForm.submitImmediately
                      ? "Change request submitted"
                      : "Change request drafted",
                    {
                      description: isApiMode()
                        ? "Manager will return risk, diff, and approval status on refresh."
                        : "No Manager state was changed.",
                    },
                  );
                  setCreateOpen(false);
                  setRequestForm({
                    title: "",
                    description: "",
                    reason: "",
                    ticketRef: "",
                    zoneId: zones[0]?.id ?? "",
                    operation: "upsert_record",
                    recordName: "",
                    recordType: "A",
                    ttl: "300",
                    value: "",
                    submitImmediately: true,
                  });
                } catch (error) {
                  setCreateError(apiErrorMessage(error));
                } finally {
                  setCreating(false);
                }
              }}
            >
              {creating ? "Creating…" : "Create request"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

function emptyRequest(): ChangeRequest {
  return {
    id: "no-request",
    title: "No change request selected",
    requester: "Manager API",
    reason: "Create a request or wait for the API query to return workflow data.",
    ticket: "n/a",
    risk: "low",
    status: "rejected",
    createdAt: new Date(0).toISOString(),
    before: null,
    after: null,
    approvals: [],
    log: [],
  };
}
