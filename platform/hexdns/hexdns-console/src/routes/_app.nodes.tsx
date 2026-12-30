import { createFileRoute, Outlet, useRouterState } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { NodeHealthCard } from "@/components/app/NodeHealthCard";
import { SegmentedControl } from "@/components/app/SegmentedControl";
import { LayoutGrid, Table as TableIcon } from "lucide-react";
import { useState } from "react";
import { DataTable } from "@/components/app/DataTable";
import { HealthBadge } from "@/components/app/HealthBadge";
import { Mono } from "@/components/app/Mono";
import { Link } from "@tanstack/react-router";
import { useNodes } from "@/lib/api/queries";

export const Route = createFileRoute("/_app/nodes")({
  head: () => ({ meta: [{ title: "Nodes — HexDNS" }] }),
  component: NodesPage,
});

function NodesPage() {
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  if (pathname !== "/nodes") return <Outlet />;
  return <NodeList />;
}

function NodeList() {
  const nodesQuery = useNodes();
  const nodes = nodesQuery.data;
  const [view, setView] = useState<"cards" | "table">("cards");

  if (nodesQuery.isLoading) {
    return <NodeListBoundary title="Loading Manager nodes" detail="Waiting for node inventory." />;
  }
  if (nodesQuery.isError) {
    return (
      <NodeListBoundary
        title="Manager node inventory unavailable"
        detail="No node health, uptime or certificate state is inferred while the request is unavailable."
      />
    );
  }

  return (
    <>
      <PageHeader
        title="Nodes"
        description="Cluster members across all sites and roles."
        actions={
          <SegmentedControl
            size="sm"
            value={view}
            onChange={setView}
            options={[
              { value: "cards", label: "Cards", icon: <LayoutGrid className="h-3.5 w-3.5" /> },
              { value: "table", label: "Table", icon: <TableIcon className="h-3.5 w-3.5" /> },
            ]}
          />
        }
      />

      {view === "cards" ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {nodes.map((n) => (
            <NodeHealthCard key={n.id} node={n} />
          ))}
        </div>
      ) : (
        <DataTable
          rows={nodes}
          getKey={(n) => n.id}
          columns={[
            {
              key: "host",
              header: "Hostname",
              cell: (n) => (
                <Link
                  to="/nodes/$id"
                  params={{ id: n.id }}
                  className="font-mono font-medium text-[color:var(--indigo)] hover:underline"
                >
                  {n.hostname}
                </Link>
              ),
            },
            {
              key: "role",
              header: "Role",
              cell: (n) => <span className="text-sm capitalize">{n.role.replace("-", " ")}</span>,
            },
            { key: "site", header: "Site", cell: (n) => <span className="text-sm">{n.site}</span> },
            { key: "ip", header: "IP", cell: (n) => <Mono>{n.ip}</Mono> },
            { key: "status", header: "Status", cell: (n) => <HealthBadge status={n.status} /> },
            { key: "version", header: "Version", cell: (n) => <Mono>{n.version}</Mono> },
            {
              key: "uptime",
              header: "Uptime",
              cell: (n) => <span className="text-sm">{n.uptime || "not reported"}</span>,
            },
            {
              key: "cert",
              header: "Cert expiry",
              cell: (n) => <span className="text-xs">{reportedDate(n.certExpiry)}</span>,
            },
          ]}
        />
      )}
    </>
  );
}

function NodeListBoundary({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="surface p-6">
      <div className="text-sm font-semibold">{title}</div>
      <p className="mt-2 text-sm text-muted-foreground">{detail}</p>
    </div>
  );
}

function reportedDate(value: string) {
  if (!value) return "not reported";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "not reported" : parsed.toLocaleDateString();
}
