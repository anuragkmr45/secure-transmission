import { createFileRoute, Link } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { DataTable } from "@/components/app/DataTable";
import { Mono } from "@/components/app/Mono";
import { Button } from "@/components/ui/button";
import { useOSSComponents } from "@/lib/api/queries";
import { isApiMode } from "@/lib/api/config";
import { ArrowLeft, ChevronRight, Download } from "lucide-react";
import { toast } from "sonner";

export const Route = createFileRoute("/_app/settings/notices")({
  head: () => ({ meta: [{ title: "Open Source Notices — HexDNS" }] }),
  component: NoticesPage,
});

function NoticesPage() {
  const componentsQuery = useOSSComponents();
  const ossComponents = componentsQuery.data;
  const apiMode = isApiMode();
  return (
    <>
      <div className="mb-3 flex items-center gap-2 text-xs text-muted-foreground">
        <Link to="/settings" className="inline-flex items-center gap-1 hover:text-foreground">
          <ArrowLeft className="h-3 w-3" /> Settings
        </Link>
        <ChevronRight className="h-3 w-3" /> Open Source Notices
      </div>
      <PageHeader
        title="Open Source Notices"
        description={
          apiMode
            ? "Runtime component identity returned by Manager API. A complete SBOM endpoint is not currently exposed."
            : "HexDNS Airgap is built on a curated set of open-source components."
        }
        actions={
          <Button
            disabled={apiMode}
            title={apiMode ? "Manager API does not expose SBOM generation" : undefined}
            onClick={() => toast.success("Mock SBOM workflow completed")}
          >
            <Download className="h-4 w-4" /> Download SBOM
          </Button>
        }
      />
      <DataTable
        rows={ossComponents}
        empty={
          componentsQuery.dataSource === "api-error"
            ? "Manager API version request failed."
            : "Manager API returned no runtime component information."
        }
        getKey={(c) => c.name}
        columns={[
          {
            key: "name",
            header: "Component",
            cell: (c) => <span className="font-medium">{c.name}</span>,
          },
          {
            key: "version",
            header: "Version",
            cell: (c) => <Mono data-testid="manager-api-version">{c.version}</Mono>,
          },
          {
            key: "license",
            header: "License",
            cell: (c) => <span className="font-mono text-xs">{c.license}</span>,
          },
          {
            key: "purpose",
            header: "Purpose",
            cell: (c) => <span className="text-sm text-muted-foreground">{c.purpose}</span>,
          },
        ]}
      />
      <p className="mt-6 max-w-3xl text-xs text-muted-foreground">
        Source code and modifications for GPL-licensed components are available on request from your
        HexDNS support contact and may also be staged into the offline update channel under{" "}
        <Mono>/var/hexdns/oss-src/</Mono>.
      </p>
    </>
  );
}
