import { createFileRoute, Link } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { DataTable } from "@/components/app/DataTable";
import { RecordTypeBadge } from "@/components/app/RecordTypeBadge";
import { Mono } from "@/components/app/Mono";
import { Input } from "@/components/ui/input";
import { Toolbar } from "@/components/app/Toolbar";
import { useRecords, useZones } from "@/lib/api/queries";
import { useAuth } from "@/lib/api/auth";
import { isApiMode } from "@/lib/api/config";
import { Search } from "lucide-react";
import { useMemo, useState } from "react";

export const Route = createFileRoute("/_app/records/search")({
  head: () => ({ meta: [{ title: "Global record search — HexDNS" }] }),
  component: SearchPage,
});

function SearchPage() {
  const [q, setQ] = useState("");
  const { can } = useAuth();
  const apiMode = isApiMode();
  const canUseZoneInventory = !apiMode || can("zones:read");
  const recordsQuery = useRecords(q);
  const zonesQuery = useZones({ enabled: canUseZoneInventory });
  const records = recordsQuery.data;
  const zones = zonesQuery.data;
  const z = useMemo(() => Object.fromEntries(zones.map((zz) => [zz.id, zz.name])), [zones]);
  const results = useMemo(() => {
    if (apiMode) return records.slice(0, 30);
    const term = q.toLowerCase();
    if (!term) return records.slice(0, 30);
    return records.filter(
      (r) =>
        r.name.toLowerCase().includes(term) ||
        r.value.toLowerCase().includes(term) ||
        r.type.toLowerCase().includes(term) ||
        r.owner.toLowerCase().includes(term) ||
        (z[r.zoneId] ?? "").toLowerCase().includes(term),
    );
  }, [apiMode, q, records, z]);

  return (
    <>
      <PageHeader
        title="Record search"
        description={
          canUseZoneInventory
            ? "Search Manager-visible records with permitted zone-name enrichment."
            : "Search Manager-visible records; zone identifiers are shown because zone inventory is not permitted."
        }
      />
      <Toolbar>
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            autoFocus
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="record name, value, type, or owner — e.g. ldap or 10.20.4"
            className="pl-9 font-mono"
          />
        </div>
      </Toolbar>

      <DataTable
        rows={results}
        getKey={(r) => r.id}
        empty="No matching records"
        columns={[
          {
            key: "name",
            header: "FQDN",
            cell: (r) => {
              const zoneName = z[r.zoneId];
              const displayName = zoneName
                ? r.name === "@"
                  ? zoneName
                  : `${r.name}.${zoneName}`
                : r.name;
              return canUseZoneInventory && zoneName ? (
                <Link
                  to="/zones/$id"
                  params={{ id: r.zoneId }}
                  className="font-medium hover:text-[color:var(--indigo)]"
                >
                  <Mono>{displayName}</Mono>
                </Link>
              ) : (
                <Mono>{displayName}</Mono>
              );
            },
          },
          { key: "type", header: "Type", cell: (r) => <RecordTypeBadge type={r.type} /> },
          {
            key: "value",
            header: "Value",
            cell: (r) => <Mono className="break-all">{r.value}</Mono>,
          },
          {
            key: "zone",
            header: "Zone",
            cell: (r) => (
              <span className="text-xs text-muted-foreground">
                <Mono>{z[r.zoneId] ?? r.zoneId}</Mono>
              </span>
            ),
          },
          {
            key: "ttl",
            header: "TTL",
            cell: (r) => <span className="tabular-nums text-xs">{r.ttl}</span>,
          },
        ]}
      />
    </>
  );
}
