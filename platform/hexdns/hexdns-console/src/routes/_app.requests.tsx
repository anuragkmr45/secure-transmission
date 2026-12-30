import { createFileRoute, Link, Outlet, useRouterState } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { DataTable } from "@/components/app/DataTable";
import { RiskBadge } from "@/components/app/RiskBadge";
import { Mono } from "@/components/app/Mono";
import { SegmentedControl } from "@/components/app/SegmentedControl";
import { StatusBadge, type StatusTone } from "@/components/app/StatusBadge";
import { useChangeRequests } from "@/lib/api/queries";
import type { ChangeRequest, RequestStatus } from "@/lib/mock/types";
import { fmtRelative } from "@/lib/format";
import { useState } from "react";

export const Route = createFileRoute("/_app/requests")({
  head: () => ({ meta: [{ title: "Change requests — HexDNS" }] }),
  component: RequestsPage,
});

type TabKey = "my" | RequestStatus | "all";
const TABS: { value: TabKey; label: string }[] = [
  { value: "my", label: "My requests" },
  { value: "pending", label: "Pending" },
  { value: "scheduled", label: "Scheduled" },
  { value: "executed", label: "Executed" },
  { value: "failed", label: "Failed" },
  { value: "all", label: "All" },
];

const statusTone: Record<RequestStatus, StatusTone> = {
  pending: "warning",
  approved: "info",
  scheduled: "info",
  executed: "success",
  failed: "danger",
  rejected: "danger",
};

function RequestsPage() {
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const changeRequestsQuery = useChangeRequests();
  const changeRequests = changeRequestsQuery.data;
  const [tab, setTab] = useState<TabKey>("pending");
  const me = "carol@corp";
  const filtered = changeRequests.filter((r: ChangeRequest) => {
    if (tab === "my") return r.requester === me;
    if (tab === "all") return true;
    if (tab === "scheduled")
      return r.status === "scheduled" || (r.status === "approved" && r.scheduledAt);
    return r.status === tab;
  });

  if (pathname !== "/requests") return <Outlet />;

  return (
    <>
      <PageHeader
        title="Change requests"
        description="Mutations against DNS state. Risky changes require approval before execution."
      />

      <div className="mb-4">
        <SegmentedControl value={tab} onChange={setTab} options={TABS} />
      </div>

      <DataTable
        rows={filtered}
        getKey={(r) => r.id}
        empty="No requests match this filter"
        columns={[
          {
            key: "id",
            header: "ID",
            cell: (r) => (
              <Link
                to="/requests/$id"
                params={{ id: r.id }}
                className="font-mono text-sm text-[color:var(--indigo)] hover:underline"
              >
                {r.id}
              </Link>
            ),
          },
          {
            key: "title",
            header: "Title",
            cell: (r) => <span className="text-sm">{r.title}</span>,
          },
          {
            key: "zone",
            header: "Zone",
            cell: (r) =>
              r.zone ? (
                <Mono>{r.zone}</Mono>
              ) : (
                <span className="text-xs text-muted-foreground">—</span>
              ),
          },
          {
            key: "requester",
            header: "Requester",
            cell: (r) => <span className="text-sm">{r.requester}</span>,
          },
          { key: "ticket", header: "Ticket", cell: (r) => <Mono>{r.ticket}</Mono> },
          { key: "risk", header: "Risk", cell: (r) => <RiskBadge risk={r.risk} /> },
          {
            key: "status",
            header: "Status",
            cell: (r) => <StatusBadge tone={statusTone[r.status]}>{r.status}</StatusBadge>,
          },
          {
            key: "when",
            header: "Created",
            cell: (r) => (
              <span className="text-xs text-muted-foreground">{fmtRelative(r.createdAt)}</span>
            ),
          },
        ]}
      />
    </>
  );
}
