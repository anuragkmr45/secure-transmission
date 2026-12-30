import { createFileRoute, Link, Outlet, useRouterState } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { DataTable } from "@/components/app/DataTable";
import { HealthBadge } from "@/components/app/HealthBadge";
import { Mono } from "@/components/app/Mono";
import { Toolbar } from "@/components/app/Toolbar";
import { SegmentedControl } from "@/components/app/SegmentedControl";
import { StatusBadge } from "@/components/app/StatusBadge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import type { Zone } from "@/lib/mock/types";
import { useZones } from "@/lib/api/queries";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import { Download, Plus, Upload, Search } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { fmtAbs } from "@/lib/format";
import { toast } from "sonner";

export const Route = createFileRoute("/_app/zones")({
  head: () => ({ meta: [{ title: "Zones — HexDNS Airgap" }] }),
  component: ZonesPage,
});

const ZONE_IMPORT_TYPES = new Set<Zone["type"]>(["primary", "secondary", "reverse", "stub"]);

type ZoneImportRequest = {
  name: string;
  type: Zone["type"];
  kind: Zone["type"];
  owner: string;
  defaultTtl: number;
};

function ZonesPage() {
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const canEdit = useRoleCapability("edit", "zones:write");
  const queryClient = useQueryClient();
  const zonesQuery = useZones();
  const zones = zonesQuery.data;
  const [q, setQ] = useState("");
  const [type, setType] = useState<"all" | Zone["type"]>("all");
  const [createOpen, setCreateOpen] = useState(false);
  const [createError, setCreateError] = useState("");
  const [saving, setSaving] = useState(false);
  const [importing, setImporting] = useState(false);
  const importInputRef = useRef<HTMLInputElement>(null);
  const [zoneForm, setZoneForm] = useState({
    name: "",
    type: "primary",
    owner: "platform",
    defaultTtl: "300",
  });
  const filtered = useMemo(
    () =>
      zones.filter(
        (z) =>
          (type === "all" || z.type === type) && z.name.toLowerCase().includes(q.toLowerCase()),
      ),
    [q, type, zones],
  );

  const handleExport = () => {
    const exportedAt = new Date().toISOString();
    downloadJSON(`hexdns-zones-${exportedAt.slice(0, 10)}.json`, {
      format: "hexdns-zone-inventory-v1",
      exportedAt,
      zones: zones.map((zone) => ({
        name: zone.name,
        type: zone.type,
        status: zone.status,
        records: zone.records,
        soaSerial: zone.serial,
        defaultTtl: zone.defaultTtl ?? 300,
        replication: zone.replication,
        owner: zone.owner,
        lastChanged: zone.lastChanged,
        site: zone.site,
      })),
    });
    toast.success("Zone inventory exported", {
      description: `${zones.length} zone${zones.length === 1 ? "" : "s"} included.`,
    });
  };

  const handleImport = async (file: File) => {
    setImporting(true);
    try {
      const parsed = JSON.parse(await file.text());
      const importZones = parseZoneImportPayload(parsed);
      const existingNames = new Set(zones.map((zone) => canonicalZoneName(zone.name)));
      const newZones = importZones.filter(
        (zone) => !existingNames.has(canonicalZoneName(zone.name)),
      );

      if (newZones.length === 0) {
        toast.success("No new zones to import", {
          description: `${importZones.length} zone${importZones.length === 1 ? "" : "s"} already exist.`,
        });
        return;
      }

      if (isApiMode()) {
        for (const zone of newZones) {
          await apiRequest("/api/v1/zones", {
            method: "POST",
            idempotencyKey: true,
            body: zone,
          });
        }
        await queryClient.invalidateQueries({ queryKey: ["zones"] });
      }

      toast.success("Zone import completed", {
        description: isApiMode()
          ? `${newZones.length} zone${newZones.length === 1 ? "" : "s"} submitted.`
          : `${newZones.length} zone${newZones.length === 1 ? "" : "s"} parsed; mock mode did not change Manager state.`,
      });
    } catch (error) {
      toast.error("Zone import failed", { description: zoneImportErrorMessage(error) });
    } finally {
      setImporting(false);
    }
  };

  if (pathname !== "/zones") return <Outlet />;

  return (
    <>
      <PageHeader
        title="Zones"
        description="Authoritative, secondary, reverse and stub zones managed by the cluster."
        actions={
          <>
            {canEdit && (
              <Button
                variant="outline"
                disabled={importing}
                onClick={() => importInputRef.current?.click()}
              >
                <Upload className="h-4 w-4" /> {importing ? "Importing…" : "Import"}
              </Button>
            )}
            <Button variant="outline" disabled={zones.length === 0} onClick={handleExport}>
              <Download className="h-4 w-4" /> Export
            </Button>
            {canEdit && (
              <Button onClick={() => setCreateOpen(true)}>
                <Plus className="h-4 w-4" /> Create zone
              </Button>
            )}
          </>
        }
      />
      {canEdit && (
        <input
          ref={importInputRef}
          type="file"
          accept="application/json,.json"
          className="hidden"
          onChange={async (event) => {
            const file = event.target.files?.[0];
            event.currentTarget.value = "";
            if (file) await handleImport(file);
          }}
        />
      )}

      <Toolbar>
        <div className="relative min-w-[260px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder="Filter by zone name…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            className="pl-9"
          />
        </div>
        <SegmentedControl
          size="sm"
          value={type}
          onChange={setType}
          options={(["all", "primary", "secondary", "reverse", "stub"] as const).map((t) => ({
            value: t,
            label: t,
          }))}
        />
      </Toolbar>

      <DataTable
        rows={filtered}
        getKey={(z) => z.id}
        empty="No zones match your filters"
        columns={[
          {
            key: "name",
            header: "Zone",
            cell: (z) => (
              <Link
                to="/zones/$id"
                params={{ id: z.id }}
                className="font-medium text-[color:var(--navy)] hover:text-[color:var(--indigo)]"
              >
                <Mono>{z.name}</Mono>
              </Link>
            ),
          },
          {
            key: "type",
            header: "Type",
            cell: (z) => <span className="capitalize text-sm">{z.type}</span>,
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
            key: "owner",
            header: "Owner",
            cell: (z) => <span className="text-sm text-muted-foreground">{z.owner}</span>,
          },
          {
            key: "last",
            header: "Last changed",
            cell: (z) => (
              <span className="text-xs text-muted-foreground" title={z.lastChanged}>
                {fmtAbs(z.lastChanged)}
              </span>
            ),
          },
        ]}
      />

      <Dialog open={canEdit && createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Create zone</DialogTitle>
            <DialogDescription>
              Creates Manager desired state only. DNS engine changes still follow configured
              workflow and apply guards.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid gap-1.5">
              <Label htmlFor="zone-name">Zone name</Label>
              <Input
                id="zone-name"
                placeholder="corp.internal."
                value={zoneForm.name}
                onChange={(event) =>
                  setZoneForm((current) => ({ ...current, name: event.target.value }))
                }
                className="font-mono"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="zone-type">Kind</Label>
              <select
                id="zone-type"
                value={zoneForm.type}
                onChange={(event) =>
                  setZoneForm((current) => ({ ...current, type: event.target.value }))
                }
                className="h-10 rounded-md border border-input bg-background px-3 text-sm"
              >
                <option value="primary">Primary</option>
                <option value="secondary">Secondary</option>
                <option value="reverse">Reverse</option>
                <option value="stub">Stub</option>
              </select>
            </div>
            <div className="grid gap-1.5 sm:grid-cols-2">
              <div className="grid gap-1.5">
                <Label htmlFor="zone-owner">Owner</Label>
                <Input
                  id="zone-owner"
                  value={zoneForm.owner}
                  onChange={(event) =>
                    setZoneForm((current) => ({ ...current, owner: event.target.value }))
                  }
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="zone-ttl">Default TTL</Label>
                <Input
                  id="zone-ttl"
                  inputMode="numeric"
                  value={zoneForm.defaultTtl}
                  onChange={(event) =>
                    setZoneForm((current) => ({ ...current, defaultTtl: event.target.value }))
                  }
                />
              </div>
            </div>
            {createError && <p className="text-sm text-destructive">{createError}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              disabled={saving}
              onClick={async () => {
                const name = zoneForm.name.trim();
                const ttl = Number(zoneForm.defaultTtl);
                if (!name) {
                  setCreateError("Zone name is required.");
                  return;
                }
                if (!Number.isFinite(ttl) || ttl <= 0) {
                  setCreateError("Default TTL must be a positive number.");
                  return;
                }
                setSaving(true);
                setCreateError("");
                try {
                  if (isApiMode()) {
                    await apiRequest("/api/v1/zones", {
                      method: "POST",
                      idempotencyKey: true,
                      body: {
                        name,
                        type: zoneForm.type,
                        kind: zoneForm.type,
                        owner: zoneForm.owner.trim() || "platform",
                        defaultTtl: ttl,
                      },
                    });
                    await queryClient.invalidateQueries({ queryKey: ["zones"] });
                  }
                  toast.success("Zone creation submitted", {
                    description: isApiMode()
                      ? "Manager accepted the zone desired-state request."
                      : "No Manager state was changed.",
                  });
                  setCreateOpen(false);
                  setZoneForm({ name: "", type: "primary", owner: "platform", defaultTtl: "300" });
                } catch (error) {
                  setCreateError(apiErrorMessage(error));
                } finally {
                  setSaving(false);
                }
              }}
            >
              {saving ? "Creating…" : "Create zone"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

function downloadJSON(filename: string, payload: unknown) {
  const blob = new Blob([`${JSON.stringify(payload, null, 2)}\n`], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function parseZoneImportPayload(value: unknown): ZoneImportRequest[] {
  const zones = Array.isArray(value)
    ? value
    : isObjectRecord(value) && Array.isArray(value.zones)
      ? value.zones
      : undefined;

  if (!zones) throw new Error("Import file must contain a zones array.");
  if (zones.length === 0) throw new Error("Import file does not contain any zones.");
  return zones.map(parseZoneImportEntry);
}

function parseZoneImportEntry(value: unknown, index: number): ZoneImportRequest {
  if (!isObjectRecord(value)) throw new Error(`Zone ${index + 1} must be an object.`);

  const name = typeof value.name === "string" ? value.name.trim() : "";
  if (!name) throw new Error(`Zone ${index + 1} is missing a name.`);

  const type = parseZoneType(value.type ?? value.kind, index);
  const owner =
    typeof value.owner === "string" && value.owner.trim() ? value.owner.trim() : "platform";
  const ttlValue = Number(value.defaultTtl ?? value.default_ttl ?? 300);
  if (!Number.isFinite(ttlValue) || ttlValue <= 0) {
    throw new Error(`Zone ${index + 1} has an invalid default TTL.`);
  }

  return {
    name,
    type,
    kind: type,
    owner,
    defaultTtl: ttlValue,
  };
}

function parseZoneType(value: unknown, index: number): Zone["type"] {
  const type = typeof value === "string" ? value.trim().toLowerCase() : "primary";
  if (!ZONE_IMPORT_TYPES.has(type as Zone["type"])) {
    throw new Error(`Zone ${index + 1} has an invalid type.`);
  }
  return type as Zone["type"];
}

function canonicalZoneName(name: string) {
  return name.trim().replace(/\.$/, "").toLowerCase();
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function zoneImportErrorMessage(error: unknown) {
  if (error instanceof Error && error.name !== "ApiError") return error.message;
  return apiErrorMessage(error);
}
