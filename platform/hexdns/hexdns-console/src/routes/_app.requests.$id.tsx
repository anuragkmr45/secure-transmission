import { createFileRoute, Link } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { Button } from "@/components/ui/button";
import { DiffViewer } from "@/components/app/DiffViewer";
import { ApprovalTimeline } from "@/components/app/ApprovalTimeline";
import { RiskBadge } from "@/components/app/RiskBadge";
import { Mono } from "@/components/app/Mono";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import { useApiPost, useChangeRequests } from "@/lib/api/queries";
import { apiErrorMessage } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import { fmtAbs } from "@/lib/format";
import { ArrowLeft, ChevronRight, RotateCcw, CheckCircle2, XCircle } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { audit } from "@/lib/audit";

export const Route = createFileRoute("/_app/requests/$id")({
  head: ({ params }) => ({ meta: [{ title: `${params.id} — Request` }] }),
  component: RequestDetail,
});

function RequestDetail() {
  const canApprove = useRoleCapability("apply", "approvals:approve");
  const canRollback = useRoleCapability("apply", "dns:apply");
  const { id } = Route.useParams();
  const changeRequestsQuery = useChangeRequests();
  const req = changeRequestsQuery.data.find((request) => request.id === id);
  const approveMutation = useApiPost(`/api/v1/change-requests/${id}/approve`, [
    ["change-requests"],
  ]);
  const rejectMutation = useApiPost(`/api/v1/change-requests/${id}/reject`, [["change-requests"]]);
  const rollbackMutation = useApiPost(`/api/v1/change-requests/${id}/rollback`, [
    ["change-requests"],
  ]);
  const [rollback, setRollback] = useState(false);
  const [approve, setApprove] = useState(false);
  const [reject, setReject] = useState(false);

  if (changeRequestsQuery.dataSource === "api-loading") {
    return (
      <div className="surface p-10 text-center" role="status" aria-live="polite">
        <div className="text-sm font-semibold">Loading request details…</div>
        <p className="mt-2 text-sm text-muted-foreground">
          Waiting for the Manager request collection. Change-request actions remain unavailable.
        </p>
      </div>
    );
  }

  if (changeRequestsQuery.isApiMode && changeRequestsQuery.isError) {
    return (
      <div className="surface p-10 text-center">
        <h1 className="text-lg font-semibold">Request details unavailable</h1>
        <p className="mt-2 text-sm text-muted-foreground">
          {apiErrorMessage(changeRequestsQuery.error)}
        </p>
        <p className="mt-1 text-sm text-muted-foreground">
          No change-request actions are available until Manager returns a successful response.
        </p>
        <div className="mt-5 flex justify-center gap-3">
          <Button
            type="button"
            onClick={() => void changeRequestsQuery.refetch()}
            disabled={changeRequestsQuery.isFetching}
          >
            {changeRequestsQuery.isFetching ? "Retrying…" : "Retry loading request"}
          </Button>
          <Button variant="outline" asChild>
            <Link to="/requests">Back to requests</Link>
          </Button>
        </div>
      </div>
    );
  }

  if (!req) {
    return (
      <div className="surface p-10 text-center">
        <h1 className="text-lg font-semibold">Request not found.</h1>
        <p className="mt-2 text-sm text-muted-foreground">
          {changeRequestsQuery.isApiMode
            ? "The Manager request collection loaded successfully, but it does not contain this ID."
            : "The local demo request collection does not contain this ID."}
        </p>
        <Link
          to="/requests"
          className="mt-5 inline-flex text-sm font-medium text-[color:var(--indigo)] hover:underline"
        >
          Back to requests
        </Link>
      </div>
    );
  }

  return (
    <>
      <div className="mb-3 flex items-center gap-2 text-xs text-muted-foreground">
        <Link to="/requests" className="inline-flex items-center gap-1 hover:text-foreground">
          <ArrowLeft className="h-3 w-3" /> Requests
        </Link>
        <ChevronRight className="h-3 w-3" />
        <Mono>{req.id}</Mono>
      </div>

      <PageHeader
        title={req.title}
        description={
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <span>
              <Mono>{req.id}</Mono>
            </span>
            <span className="text-muted-foreground">
              ticket <Mono>{req.ticket}</Mono>
            </span>
            <span className="text-muted-foreground">by {req.requester}</span>
            <RiskBadge risk={req.risk} />
            <span className="text-muted-foreground capitalize">· {req.status}</span>
          </div>
        }
        actions={
          canApprove && req.status === "pending" ? (
            <>
              <Button variant="outline" onClick={() => setReject(true)}>
                <XCircle className="h-4 w-4 text-destructive" /> Reject
              </Button>
              <Button onClick={() => setApprove(true)}>
                <CheckCircle2 className="h-4 w-4" /> Approve
              </Button>
            </>
          ) : canRollback && req.status === "executed" ? (
            <Button variant="outline" onClick={() => setRollback(true)}>
              <RotateCcw className="h-4 w-4" /> Rollback
            </Button>
          ) : null
        }
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <DiffViewer before={req.before} after={req.after} title="DNS state — before / after" />

          <div className="surface p-5">
            <div className="mb-2 text-sm font-semibold">Reason</div>
            <p className="text-sm text-muted-foreground">{req.reason}</p>
          </div>

          <div className="surface overflow-hidden">
            <div className="border-b bg-[color:var(--sand-soft)] px-4 py-2 text-xs uppercase tracking-wider text-muted-foreground">
              Execution log
            </div>
            {req.log.length === 0 ? (
              <div className="px-4 py-6 text-sm text-muted-foreground">No execution yet.</div>
            ) : (
              <pre className="p-0 text-xs">
                {req.log.map((l: { at: string; level: string; msg: string }, i: number) => (
                  <div
                    key={i}
                    className={`flex font-mono ${l.level === "error" ? "text-destructive bg-destructive/5" : l.level === "warn" ? "text-[color:var(--warning-foreground)] bg-[color:var(--warning)]/10" : ""}`}
                  >
                    <span className="select-none px-3 text-muted-foreground">{fmtAbs(l.at)}</span>
                    <span className="select-none pr-3 uppercase">{l.level}</span>
                    <span>{l.msg}</span>
                  </div>
                ))}
              </pre>
            )}
          </div>
        </div>

        <div className="space-y-4">
          <div className="surface p-5">
            <div className="mb-4 text-sm font-semibold">Approval timeline</div>
            <ApprovalTimeline items={req.approvals} />
          </div>
          <div className="surface p-5 text-sm">
            <div className="mb-3 text-sm font-semibold">Metadata</div>
            <dl className="grid grid-cols-3 gap-y-2 text-xs">
              <dt className="text-muted-foreground">Created</dt>
              <dd className="col-span-2">{fmtAbs(req.createdAt)}</dd>
              {req.scheduledAt && (
                <>
                  <dt className="text-muted-foreground">Scheduled</dt>
                  <dd className="col-span-2">{fmtAbs(req.scheduledAt)}</dd>
                </>
              )}
              {req.zone && (
                <>
                  <dt className="text-muted-foreground">Zone</dt>
                  <dd className="col-span-2">
                    <Mono>{req.zone}</Mono>
                  </dd>
                </>
              )}
              <dt className="text-muted-foreground">Ticket</dt>
              <dd className="col-span-2">
                <Mono>{req.ticket}</Mono>
              </dd>
            </dl>
          </div>
        </div>
      </div>

      <ConfirmDangerDialog
        open={canRollback && rollback}
        onOpenChange={setRollback}
        title="Roll back this change?"
        description="Reverts to the prior state. A new audit event will be logged and a follow-up change request created."
        confirmText="Submit rollback"
        requirePhrase={req.risk === "critical" ? "ROLLBACK" : undefined}
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              await rollbackMutation.mutateAsync({ reason: "UI rollback request" });
            } else {
              audit("carol@corp", "request.rollback", req.id, "high", req.after, req.before);
            }
            toast.success("Rollback submitted", {
              description: `Tracked in audit · linked to ${req.id}`,
            });
            setRollback(false);
          } catch (error) {
            toast.error("Rollback failed", { description: apiErrorMessage(error) });
          }
        }}
      />

      <ConfirmDangerDialog
        open={canApprove && approve}
        onOpenChange={setApprove}
        title="Approve this change request?"
        description={`Records your approval for ${req.id}. Approval does not schedule, execute, or publish this DNS change.`}
        confirmText="Approve request"
        requirePhrase={req.risk === "high" || req.risk === "critical" ? "APPROVE" : undefined}
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              await approveMutation.mutateAsync({ note: "UI approval" });
            } else {
              audit("carol@corp", "request.approve", req.id, req.risk, null, req.after);
            }
            toast.success("Approval recorded", {
              description: `${req.id} approval recorded · execution is a separate authorized action`,
            });
            setApprove(false);
          } catch (error) {
            toast.error("Approval failed", { description: apiErrorMessage(error) });
          }
        }}
      />

      <ConfirmDangerDialog
        open={canApprove && reject}
        onOpenChange={setReject}
        title="Reject this change request?"
        description="Closes this request without applying the change. The rejection is recorded in the audit log."
        confirmText="Reject request"
        onConfirm={async () => {
          try {
            if (isApiMode()) {
              await rejectMutation.mutateAsync({ note: "UI rejection" });
            } else {
              audit("carol@corp", "request.reject", req.id, "low");
            }
            toast.success("Request rejected", {
              description: `${req.id} closed · rejection recorded in audit trail`,
            });
            setReject(false);
          } catch (error) {
            toast.error("Reject failed", { description: apiErrorMessage(error) });
          }
        }}
      />
    </>
  );
}
