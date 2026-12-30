import { createFileRoute, Link } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { DataTable } from "@/components/app/DataTable";
import { RecordTypeBadge } from "@/components/app/RecordTypeBadge";
import { HealthBadge } from "@/components/app/HealthBadge";
import { StatusBadge } from "@/components/app/StatusBadge";
import { Mono } from "@/components/app/Mono";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { FormDrawer } from "@/components/app/FormDrawer";
import { RiskBadge } from "@/components/app/RiskBadge";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import { EmptyState } from "@/components/app/EmptyState";
import { validateRecord, validateLabel, riskScore } from "@/lib/mock/validators";
import type { RecordType, DnsRecord } from "@/lib/mock/types";
import {
  useAuditEvents,
  useDNSProviderHealth,
  useZoneResolverCacheInvalidations,
  useZoneObservedState,
  useZoneObservedStateHistory,
  useZoneRecords,
  useZones,
} from "@/lib/api/queries";
import type {
  ObservedStateFailure,
  ObservedStateObservation,
  ResolverCacheInvalidationEvent,
  ZoneObservedState,
} from "@/lib/api/queries";
import { useAuth } from "@/lib/api/auth";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import { fmtRelative, fmtAbs } from "@/lib/format";
import {
  Plus,
  Pencil,
  Trash2,
  ArrowLeft,
  ChevronRight,
  Network,
  FileText,
  UploadCloud,
  CheckCircle2,
  RefreshCw,
  AlertTriangle,
} from "lucide-react";
import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { audit } from "@/lib/audit";

export const Route = createFileRoute("/_app/zones/$id")({
  head: ({ params }) => ({ meta: [{ title: `${params.id} — Zone` }] }),
  component: ZoneDetail,
});

const RECORD_TYPES: RecordType[] = ["A", "AAAA", "CNAME", "TXT", "MX", "SRV", "PTR", "CAA", "NS"];

type EngineZoneExport = {
  provider: string;
  zoneName: string;
  format: string;
  content: string;
  at: string;
};

type EngineRecord = {
  name: string;
  ttl: number;
  type: string;
  value: string;
};

type DNSQueryResult = {
  status: "passed" | "failed";
  answers?: string[];
  message?: string;
};

type ProviderMutation = {
  attemptId: string;
  zoneId: string;
  zoneName: string;
  operation: string;
  scope: string;
  recordName?: string;
  recordType?: string;
  status: string;
  errorCode?: string;
  startedAt: string;
  finishedAt?: string;
};

function ZoneDetail() {
  const { can } = useAuth();
  const apiMode = isApiMode();
  const canReadRecords = !apiMode || can("records:read");
  const canReadEngine = !apiMode || can("dns:export");
  const canReadAudit = !apiMode || can("audit:read");
  const canReadTopology = !apiMode || can("topology:read");
  const canEdit = useRoleCapability("edit", "records:write");
  const canApply = useRoleCapability("apply", "dns:apply");
  const canPublish = canApply && canReadEngine;
  const { id } = Route.useParams();
  const queryClient = useQueryClient();
  const zonesQuery = useZones();
  const zone = zonesQuery.data.find((z) => z.id === id || z.name === id);
  const activeZoneId = zone?.id ?? id;
  const zoneName = zone?.name ?? "";
  const recordsQuery = useZoneRecords(activeZoneId, { enabled: canReadRecords });
  const observedStateQuery = useZoneObservedState(activeZoneId, {
    enabled: apiMode && !!zone && canReadTopology,
  });
  const observedStateHistoryQuery = useZoneObservedStateHistory(activeZoneId, {
    enabled: apiMode && !!zone && canReadTopology,
  });
  const resolverCacheInvalidationsQuery = useZoneResolverCacheInvalidations(activeZoneId, {
    enabled: apiMode && !!zone && canReadRecords,
  });
  const zoneRecords = recordsQuery.data;
  const engineZoneKey = ["engine-zone-export", activeZoneId];
  const engineZoneQuery = useQuery({
    queryKey: engineZoneKey,
    queryFn: () =>
      apiRequest<EngineZoneExport>(`/api/v1/zones/${activeZoneId}/engine/export`, {
        timeoutMs: 10_000,
      }),
    enabled: apiMode && !!zone && canReadEngine,
    retry: false,
    staleTime: 10_000,
  });
  const providerMutationsQuery = useQuery({
    queryKey: ["zone-provider-mutations", activeZoneId],
    queryFn: () =>
      apiRequest<ProviderMutation[]>(`/api/v1/zones/${activeZoneId}/provider-mutations`),
    enabled: apiMode && !!zone && canReadEngine,
    retry: false,
    staleTime: 5_000,
  });
  const dnsProviderHealth = useDNSProviderHealth({ enabled: canReadEngine });
  const auditQuery = useAuditEvents({ enabled: canReadAudit });
  const engineRecords = useMemo(
    () => parseEngineRecords(engineZoneQuery.data?.content),
    [engineZoneQuery.data?.content],
  );
  const engineNSRecords = engineRecords.filter((record) => record.type === "NS");
  const zoneAuditEvents = useMemo(() => {
    const recordIds = new Set(zoneRecords.map((record) => record.id));
    return auditQuery.data.filter((event) => {
      const object = event.object.toLowerCase();
      return (
        (zoneName !== "" && object.includes(zoneName.toLowerCase())) ||
        object.includes(activeZoneId.toLowerCase()) ||
        Array.from(recordIds).some((recordId) => object.includes(recordId.toLowerCase()))
      );
    });
  }, [activeZoneId, auditQuery.data, zoneName, zoneRecords]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editing, setEditing] = useState<DnsRecord | null>(null);
  const [confirmDel, setConfirmDel] = useState<DnsRecord | null>(null);
  const [publishingRecordId, setPublishingRecordId] = useState<string | null>(null);
  const [dnsVerifiedRecordIds, setDNSVerifiedRecordIds] = useState<Set<string>>(() => new Set());
  const [publishingZone, setPublishingZone] = useState(false);
  const [clearingMutationId, setClearingMutationId] = useState<string | null>(null);
  const defaultTab = canReadRecords
    ? "records"
    : canReadEngine
      ? "delegation"
      : canReadAudit
        ? "audit"
        : "settings";
  const refreshZoneData = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["zone-records", activeZoneId] }),
      queryClient.invalidateQueries({ queryKey: ["zones"] }),
      queryClient.invalidateQueries({ queryKey: ["records"] }),
      queryClient.invalidateQueries({ queryKey: engineZoneKey }),
      queryClient.invalidateQueries({ queryKey: ["zone-provider-mutations", activeZoneId] }),
      queryClient.invalidateQueries({
        queryKey: ["zone-resolver-cache-invalidations", activeZoneId],
      }),
    ]);
  };

  if (!zone) {
    return <div className="p-10 text-center text-sm text-muted-foreground">Zone not found.</div>;
  }

  const zonePublished =
    !!engineZoneQuery.data &&
    engineZoneQuery.data.content.trim() !== "" &&
    !engineZoneQuery.isError;
  const unresolvedProviderMutations = providerMutationsQuery.data ?? [];
  const recordsVerified = zoneRecords.filter((record) =>
    recordPublishedInEngine(record, engineRecords),
  );
  const clearProviderMutation = async (attempt: ProviderMutation) => {
    setClearingMutationId(attempt.attemptId);
    try {
      await apiRequest(
        `/api/v1/zones/${activeZoneId}/provider-mutations/${attempt.attemptId}/clear`,
        {
          method: "POST",
          idempotencyKey: true,
          body: {
            reason: `Operator cleared unresolved ${attempt.operation} after verifying DNS provider state before retry`,
          },
        },
      );
      toast.success("Provider mutation cleared", {
        description: "You can now publish the zone before publishing records.",
      });
      await refreshZoneData();
    } catch (error) {
      toast.error("Clear failed", {
        description: apiErrorMessage(error),
      });
    } finally {
      setClearingMutationId(null);
    }
  };

  return (
    <>
      <div className="mb-3 flex items-center gap-2 text-xs text-muted-foreground">
        <Link to="/zones" className="inline-flex items-center gap-1 hover:text-foreground">
          <ArrowLeft className="h-3 w-3" /> Zones
        </Link>
        <ChevronRight className="h-3 w-3" />
        <Mono>{zone.name}</Mono>
      </div>

      <PageHeader
        title={<span className="font-mono text-xl">{zone.name}</span>}
        description={
          <div className="flex flex-wrap items-center gap-3">
            <span className="capitalize">
              {zone.type} zone · {zone.site}
            </span>
            <span className="text-muted-foreground">
              SOA <Mono>{zone.serial}</Mono>
            </span>
            <HealthBadge
              status={zone.status === "active" ? "healthy" : "warning"}
              label={zone.status}
            />
            <span
              className={`text-xs capitalize ${zone.replication === "in-sync" ? "text-[color:var(--success)]" : "text-[color:var(--warning-foreground)]"}`}
            >
              · replication {zone.replication}
            </span>
          </div>
        }
        actions={
          <>
            {!apiMode && (
              <Button variant="outline">
                <FileText className="h-4 w-4" /> Export
              </Button>
            )}
            {canEdit && (
              <Button
                onClick={() => {
                  setEditing(null);
                  setDrawerOpen(true);
                }}
              >
                <Plus className="h-4 w-4" /> Add record
              </Button>
            )}
          </>
        }
      />

      <Tabs defaultValue={defaultTab}>
        <TabsList className="bg-card border">
          {canReadRecords && <TabsTrigger value="records">Records</TabsTrigger>}
          {!apiMode && <TabsTrigger value="reverse">Reverse DNS</TabsTrigger>}
          {canReadEngine && <TabsTrigger value="delegation">Delegation</TabsTrigger>}
          {canReadEngine && <TabsTrigger value="health">Health</TabsTrigger>}
          {canReadRecords && <TabsTrigger value="convergence">Convergence</TabsTrigger>}
          {canReadTopology && <TabsTrigger value="observed">Observed DNS</TabsTrigger>}
          <TabsTrigger value="settings">Settings</TabsTrigger>
          {canReadAudit && <TabsTrigger value="audit">Audit</TabsTrigger>}
        </TabsList>

        {canReadRecords && (
          <TabsContent value="records" className="mt-4">
            {canPublish && !zonePublished && (
              <div className="mb-3 flex items-start gap-2 rounded-md border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-3 text-sm">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning-foreground)]" />
                <div>
                  <div className="font-medium">Publish the zone before publishing records</div>
                  <div className="text-xs text-muted-foreground">
                    Record publication is disabled until this zone is visible in the DNS engine.
                    Use Settings &gt; DNS engine publication &gt; Publish zone.
                  </div>
                </div>
              </div>
            )}
            {unresolvedProviderMutations.length > 0 && (
              <ProviderMutationRecoveryPanel
                mutations={unresolvedProviderMutations}
                canClear={canPublish}
                clearingMutationId={clearingMutationId}
                onClear={clearProviderMutation}
              />
            )}
            <DataTable
              rows={zoneRecords}
              getKey={(r) => r.id}
              empty="No records in this zone yet"
              columns={[
                {
                  key: "name",
                  header: "Name",
                  cell: (r) => <Mono>{r.name === "@" ? zone.name : `${r.name}.${zone.name}`}</Mono>,
                },
                { key: "type", header: "Type", cell: (r) => <RecordTypeBadge type={r.type} /> },
                {
                  key: "ttl",
                  header: "TTL",
                  cell: (r) => <span className="tabular-nums text-xs">{r.ttl}</span>,
                },
                {
                  key: "value",
                  header: "Value",
                  cell: (r) => <Mono className="break-all">{r.value}</Mono>,
                },
                {
                  key: "status",
                  header: "Manager status",
                  cell: (r) => (
                    <HealthBadge
                      status={
                        r.status === "active"
                          ? "healthy"
                          : r.status === "pending"
                            ? "warning"
                            : "paused"
                      }
                      label={r.status}
                    />
                  ),
                },
                {
                  key: "engine",
                  header: "DNS engine",
                  cell: (r) => {
                    const verified = recordPublishedInEngine(r, engineRecords);
                    if (engineZoneQuery.isLoading) {
                      return <HealthBadge status="warning" label="checking" />;
                    }
                    if (engineZoneQuery.isError) {
                      return <HealthBadge status="down" label="not published" />;
                    }
                    return verified ? (
                      <HealthBadge status="healthy" label="verified" />
                    ) : (
                      <HealthBadge status="warning" label="not verified" />
                    );
                  },
                },
                {
                  key: "owner",
                  header: "Owner",
                  cell: (r) => <span className="text-sm text-muted-foreground">{r.owner}</span>,
                },
                {
                  key: "last",
                  header: "Last changed",
                  cell: (r) => (
                    <span className="text-xs text-muted-foreground">
                      {fmtRelative(r.lastChanged)}
                    </span>
                  ),
                },
                {
                  key: "actions",
                  header: "",
                  className: "text-right",
                  cell: (r) =>
                    canEdit || canPublish ? (
                      <div className="flex justify-end gap-1">
                        {canPublish && (
                          <Button
                            size="icon"
                            variant="ghost"
                            title={
                              !zonePublished
                                ? "Publish the zone before publishing records"
                                : dnsVerifiedRecordIds.has(r.id)
                                ? "Verified through DNS query; click to republish"
                                : recordPublishedInEngine(r, engineRecords)
                                  ? "Published in DNS engine; click to verify DNS query"
                                  : "Publish and verify through DNS query"
                            }
                            aria-label={
                              !zonePublished
                                ? `Publish the zone before publishing ${r.name} ${r.type} in DNS`
                                : `Publish and verify ${r.name} ${r.type} in DNS`
                            }
                            className={
                              dnsVerifiedRecordIds.has(r.id)
                                ? "text-[color:var(--success)] hover:text-[color:var(--success)]"
                                : ""
                            }
                            disabled={publishingRecordId === r.id || !zonePublished}
                            onClick={async () => {
                              setPublishingRecordId(r.id);
                              try {
                                if (isApiMode()) {
                                  await apiRequest("/api/v1/dns/apply", {
                                    method: "POST",
                                    idempotencyKey: true,
                                    body: {
                                      operation: "upsert_record_set",
                                      recordId: r.id,
                                      reason: `Publish ${r.name === "@" ? zone.name : `${r.name}.${zone.name}`} from zone detail`,
                                    },
                                  });
                                  await refreshZoneData();
                                  const verified = await waitForEngineVerification(
                                    () => engineZoneQuery.refetch(),
                                    (exportData) =>
                                      recordPublishedInEngine(
                                        r,
                                        parseEngineRecords(exportData?.content),
                                      ),
                                  );
                                  if (!verified) {
                                    toast.warning("Record published, verification pending", {
                                      description:
                                        "Manager accepted the apply, but the DNS engine export does not show this value yet.",
                                    });
                                    return;
                                  }
                                  const dnsVerified = await verifyRecordThroughDNS(r, zone.name);
                                  if (!dnsVerified) {
                                    toast.warning(
                                      "Record published, DNS query verification pending",
                                      {
                                        description:
                                          "The DNS engine has the record, but the internal DNS listener did not return the expected value yet.",
                                      },
                                    );
                                    return;
                                  }
                                  setDNSVerifiedRecordIds((current) => {
                                    const next = new Set(current);
                                    next.add(r.id);
                                    return next;
                                  });
                                }
                                toast.success("Record published and verified", {
                                  description: `${recordFQDN(r, zone.name)} is visible through the internal DNS listener.`,
                                });
                              } catch (error) {
                                toast.error("Publish failed", {
                                  description: apiErrorMessage(error),
                                });
                              } finally {
                                setPublishingRecordId(null);
                              }
                            }}
                          >
                            {publishingRecordId === r.id ? (
                              <RefreshCw className="h-4 w-4 animate-spin" />
                            ) : dnsVerifiedRecordIds.has(r.id) ? (
                              <CheckCircle2 className="h-4 w-4" />
                            ) : (
                              <UploadCloud className="h-4 w-4" />
                            )}
                          </Button>
                        )}
                        {canEdit && (
                          <>
                            <Button
                              size="icon"
                              variant="ghost"
                              aria-label={`Edit ${r.name} ${r.type} Manager record`}
                              onClick={() => {
                                setEditing(r);
                                setDrawerOpen(true);
                              }}
                            >
                              <Pencil className="h-4 w-4" />
                            </Button>
                            <Button
                              size="icon"
                              variant="ghost"
                              aria-label={`Disable ${r.name} ${r.type} Manager record`}
                              onClick={() => setConfirmDel(r)}
                            >
                              <Trash2 className="h-4 w-4 text-destructive" />
                            </Button>
                          </>
                        )}
                      </div>
                    ) : null,
                },
              ]}
            />
          </TabsContent>
        )}

        {!apiMode && (
          <TabsContent value="reverse" className="mt-4">
            <EmptyState
              icon={<Network className="h-5 w-5" />}
              title="No reverse delegation configured"
              description="Reverse DNS maps an IP address back to a name using PTR records. Configure reverse delegation through the DNS provider workflow."
            />
          </TabsContent>
        )}

        {canReadEngine && (
          <TabsContent value="delegation" className="mt-4">
            <div className="surface p-5">
              <div className="mb-3 flex items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-semibold">Delegation from DNS engine</div>
                  <div className="text-xs text-muted-foreground">
                    Read from{" "}
                    <Mono>{engineZoneQuery.data?.provider ?? "Manager DNS provider"}</Mono> export.
                    Delegation changes are managed through the DNS provider workflow.
                  </div>
                </div>
                <EngineStatusBadge
                  loading={engineZoneQuery.isLoading}
                  error={engineZoneQuery.isError}
                  published={zonePublished}
                />
              </div>
              {engineNSRecords.length > 0 ? (
                <ul className="divide-y text-sm">
                  {engineNSRecords.map((record, index) => (
                    <li
                      key={`${record.name}-${record.value}-${index}`}
                      className="flex items-center justify-between py-2"
                    >
                      <Mono>{record.value}</Mono>
                      <span className="text-xs text-muted-foreground">
                        {record.name === "@" ? zone.name : `${record.name}.${zone.name}`} · TTL{" "}
                        {record.ttl}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <EmptyState
                  title={
                    engineZoneQuery.isError
                      ? "Zone not published to DNS engine"
                      : "No NS records found"
                  }
                  description={
                    engineZoneQuery.isError
                      ? "Publish the zone first, then refresh engine state to verify delegation data."
                      : "The DNS engine export did not contain NS records for this zone."
                  }
                />
              )}
            </div>
          </TabsContent>
        )}

        {canReadEngine && (
          <TabsContent value="health" className="mt-4">
            <div className="grid gap-4 md:grid-cols-3">
              <div className="surface p-5">
                <div className="text-xs uppercase text-muted-foreground">DNS provider</div>
                <div className="mt-2 flex items-center gap-2">
                  <HealthBadge
                    status={
                      dnsProviderHealth.data?.status === "healthy"
                        ? "healthy"
                        : dnsProviderHealth.data?.status === "down"
                          ? "down"
                          : "warning"
                    }
                    label={dnsProviderHealth.data?.status ?? dnsProviderHealth.dataSource}
                  />
                </div>
                <div className="mt-2 text-xs text-muted-foreground">
                  {dnsProviderHealth.data?.message ?? "Manager DNS provider health endpoint"}
                </div>
              </div>
              <div className="surface p-5">
                <div className="text-xs uppercase text-muted-foreground">DNS engine zone</div>
                <div className="mt-2">
                  <EngineStatusBadge
                    loading={engineZoneQuery.isLoading}
                    error={engineZoneQuery.isError}
                    published={zonePublished}
                  />
                </div>
                <div className="mt-2 text-xs text-muted-foreground">
                  {engineZoneQuery.data?.zoneName ?? "Not visible in DNS engine export yet"}
                </div>
              </div>
              <div className="surface p-5">
                <div className="text-xs uppercase text-muted-foreground">Records verified</div>
                <div className="mt-2 text-2xl font-semibold">
                  {recordsVerified.length}/{zoneRecords.length}
                </div>
                <div className="text-xs text-muted-foreground">
                  Compared against Manager DNS engine export, not a terminal dig.
                </div>
              </div>
            </div>
          </TabsContent>
        )}

        {canReadRecords && (
          <TabsContent value="convergence" className="mt-4">
            <ResolverCacheConvergencePanel
              events={resolverCacheInvalidationsQuery.data}
              loading={resolverCacheInvalidationsQuery.isLoading}
              error={resolverCacheInvalidationsQuery.isError}
              authoritativeState={
                canReadEngine ? (zonePublished ? "published" : "not published") : "not available"
              }
              replicationState={zone.replication}
              observedState={observedStateQuery.data}
              observedStateAvailable={canReadTopology}
            />
          </TabsContent>
        )}

        {canReadTopology && (
          <TabsContent value="observed" className="mt-4">
            <ZoneObservedStatePanel
              state={observedStateQuery.data}
              history={observedStateHistoryQuery.data}
              loading={observedStateQuery.isLoading}
              historyLoading={observedStateHistoryQuery.isLoading}
              error={observedStateQuery.isError || observedStateHistoryQuery.isError}
            />
          </TabsContent>
        )}

        <TabsContent value="settings" className="mt-4">
          <div className="surface space-y-4 p-5 text-sm">
            {canReadEngine && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border bg-[color:var(--sand-soft)] p-3">
                <div>
                  <div className="font-medium">DNS engine publication</div>
                  <div className="text-xs text-muted-foreground">
                    Publish the zone first, then publish individual records. Verification uses
                    Manager API zone export.
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <EngineStatusBadge
                    loading={engineZoneQuery.isLoading}
                    error={engineZoneQuery.isError}
                    published={zonePublished}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!isApiMode() || engineZoneQuery.isFetching}
                    onClick={() => void engineZoneQuery.refetch()}
                  >
                    <RefreshCw
                      className={`h-4 w-4 ${engineZoneQuery.isFetching ? "animate-spin" : ""}`}
                    />{" "}
                    Refresh engine state
                  </Button>
                  {canPublish && (
                    <Button
                      size="sm"
                      disabled={publishingZone}
                      onClick={async () => {
                        setPublishingZone(true);
                        try {
                          if (isApiMode()) {
                            await apiRequest("/api/v1/dns/apply", {
                              method: "POST",
                              idempotencyKey: true,
                              body: {
                                operation: "create_zone",
                                zoneId: activeZoneId,
                                reason: `Publish ${zone.name} zone from zone settings`,
                              },
                            });
                            const verified = await waitForEngineVerification(
                              () => engineZoneQuery.refetch(),
                              (exportData) =>
                                canonicalZone(exportData?.zoneName) === canonicalZone(zone.name),
                            );
                            if (!verified) {
                              toast.warning("Zone publish accepted, verification pending", {
                                description: "The DNS engine export does not show this zone yet.",
                              });
                              return;
                            }
                          }
                          toast.success("Zone published and verified", {
                            description: `${zone.name} is visible in the DNS engine.`,
                          });
                        } catch (error) {
                          toast.error("Zone publish failed", {
                            description: apiErrorMessage(error),
                          });
                        } finally {
                          setPublishingZone(false);
                        }
                      }}
                    >
                      {publishingZone ? (
                        <RefreshCw className="h-4 w-4 animate-spin" />
                      ) : zonePublished ? (
                        <CheckCircle2 className="h-4 w-4" />
                      ) : (
                        <UploadCloud className="h-4 w-4" />
                      )}{" "}
                      {zonePublished ? "Published" : "Publish zone"}
                    </Button>
                  )}
                </div>
              </div>
            )}
            {unresolvedProviderMutations.length > 0 && (
              <ProviderMutationRecoveryPanel
                mutations={unresolvedProviderMutations}
                canClear={canPublish}
                clearingMutationId={clearingMutationId}
                onClear={clearProviderMutation}
              />
            )}
            <div className="grid grid-cols-2 gap-4">
              <Field label="Zone name">
                <Mono>{zone.name}</Mono>
              </Field>
              <Field label="Type">
                <span className="capitalize">{zone.type}</span>
              </Field>
              <Field label="Default TTL">{zone.defaultTtl ?? 3600}</Field>
              {canReadEngine && (
                <Field label="DNS engine provider">
                  {engineZoneQuery.data?.provider ?? "not verified"}
                </Field>
              )}
              {!apiMode && <Field label="DNSSEC">Policy controlled</Field>}
              {!apiMode && (
                <Field label="TSIG key">
                  <span className="text-muted-foreground">
                    Managed from HA topology / TSIG panels
                  </span>
                </Field>
              )}
            </div>
            <div className="rounded-md border border-dashed p-3 text-xs text-muted-foreground">
              Use the dedicated workflows for editable zone settings, delegation changes, and
              advanced policy controls. Record CRUD and verified publication appear only when the
              credential has their separate Manager permissions.
            </div>
          </div>
        </TabsContent>

        {canReadAudit && (
          <TabsContent value="audit" className="mt-4">
            <div className="mb-2 flex items-center justify-between text-xs text-muted-foreground">
              <span>
                Source:{" "}
                {auditQuery.dataSource === "api" ? "Manager audit API" : auditQuery.dataSource}
              </span>
              {auditQuery.isError ? (
                <span className="inline-flex items-center gap-1 text-destructive">
                  <AlertTriangle className="h-3 w-3" /> Audit API unavailable
                </span>
              ) : null}
            </div>
            <DataTable
              rows={zoneAuditEvents}
              getKey={(e) => e.id}
              empty="No audit events for this zone yet"
              columns={[
                {
                  key: "at",
                  header: "When",
                  cell: (e) => (
                    <span className="text-xs text-muted-foreground">{fmtAbs(e.at)}</span>
                  ),
                },
                {
                  key: "actor",
                  header: "Actor",
                  cell: (e) => <span className="text-sm">{e.actor}</span>,
                },
                { key: "action", header: "Action", cell: (e) => <Mono>{e.action}</Mono> },
                {
                  key: "object",
                  header: "Object",
                  cell: (e) => <Mono className="break-all">{e.object}</Mono>,
                },
                { key: "risk", header: "Risk", cell: (e) => <RiskBadge risk={e.risk} /> },
              ]}
            />
          </TabsContent>
        )}
      </Tabs>

      {canEdit && (
        <RecordDrawer
          open={drawerOpen}
          onOpenChange={setDrawerOpen}
          zoneId={zone.id}
          zoneName={zone.name}
          zoneIsProd={zone.name.startsWith("prod.")}
          initial={editing}
          records={zoneRecords}
          onSaved={refreshZoneData}
        />
      )}

      <ConfirmDangerDialog
        open={canEdit && !!confirmDel}
        onOpenChange={(v) => !v && setConfirmDel(null)}
        title={isApiMode() ? "Disable Manager record" : "Record demo disable action"}
        description={
          isApiMode()
            ? `This marks ${confirmDel?.name}.${zone.name} (${confirmDel?.type}) disabled in Manager control-plane state. It does not create a change request or remove the value from DNS.`
            : `Demo mode records a local disable action for ${confirmDel?.name}.${zone.name} (${confirmDel?.type}). It does not call Manager or DNS.`
        }
        confirmText={isApiMode() ? "Disable Manager record" : "Record demo action"}
        requirePhrase={confirmDel?.name === "@" ? "DELETE" : undefined}
        onConfirm={async () => {
          if (!confirmDel) return;
          try {
            if (isApiMode()) {
              await apiRequest(`/api/v1/records/${confirmDel.id}`, {
                method: "DELETE",
                idempotencyKey: true,
              });
              await refreshZoneData();
            } else {
              audit(
                "carol@corp",
                "record.delete.request",
                `${zone.name}/${confirmDel.name} ${confirmDel.type}`,
                "high",
                confirmDel,
                null,
              );
            }
            toast.success(isApiMode() ? "Manager record disabled" : "Demo action recorded", {
              description: isApiMode()
                ? "Stored in HexDNS control-plane state. DNS withdrawal is a separate authorized action."
                : "Local demo audit only. No Manager or DNS mutation was sent.",
            });
            setConfirmDel(null);
          } catch (error) {
            toast.error(isApiMode() ? "Manager record disable failed" : "Demo action failed", {
              description: apiErrorMessage(error),
            });
          }
        }}
      />
    </>
  );
}

function ResolverCacheConvergencePanel({
  events,
  loading,
  error,
  authoritativeState,
  replicationState,
  observedState,
  observedStateAvailable,
}: {
  events: ResolverCacheInvalidationEvent[];
  loading: boolean;
  error: boolean;
  authoritativeState: string;
  replicationState: string;
  observedState: ZoneObservedState | null;
  observedStateAvailable: boolean;
}) {
  const latest = events[0];
  const managedState =
    latest?.aggregateState || (loading ? "loading" : error ? "unavailable" : "no event");
  const observationState = observedStateAvailable
    ? observedState?.convergenceState || "no evidence"
    : "not available";

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <ConvergenceSummary
          label="Authoritative publication"
          value={authoritativeState}
          tone={authoritativeState === "published" ? "success" : "warning"}
        />
        <ConvergenceSummary
          label="Secondary convergence"
          value={replicationState}
          tone={replicationState === "in-sync" ? "success" : "warning"}
        />
        <ConvergenceSummary
          label="Managed resolvers"
          value={managedState}
          tone={resolverCacheStateTone(managedState)}
          detail={latest ? `${latest.succeededCount}/${latest.targetCount} succeeded` : undefined}
        />
        <ConvergenceSummary
          label="Independent observation"
          value={observationState}
          tone={observedState?.driftState === "NO_DRIFT" ? "success" : "warning"}
        />
        <ConvergenceSummary
          label="Client cache deadline"
          value={
            latest?.clientCacheNotAfter ? fmtAbs(latest.clientCacheNotAfter) : "not applicable"
          }
          tone="neutral"
        />
      </div>

      <section className="surface p-5">
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold">Managed resolver invalidation</h2>
          </div>
          {latest && (
            <StatusBadge tone={resolverCacheStateTone(latest.aggregateState)}>
              {readableState(latest.aggregateState)}
            </StatusBadge>
          )}
        </div>

        {loading ? (
          <div className="text-sm text-muted-foreground">Loading resolver convergence.</div>
        ) : error ? (
          <div className="text-sm text-destructive">
            Resolver convergence inventory is temporarily unavailable.
          </div>
        ) : !latest ? (
          <EmptyState
            title="No resolver invalidation events"
            description="No managed resolver invalidation is recorded for this zone."
          />
        ) : (
          <>
            <div className="grid gap-3 text-sm md:grid-cols-3">
              <ObservedDetail
                label="Invalidation scope"
                value={`${readableState(latest.action)} · ${latest.ownerName || latest.zoneName}${latest.recordType ? ` ${latest.recordType}` : ""}`}
              />
              <ObservedDetail
                label="Expected SOA serial"
                value={String(latest.expectedSoaSerial)}
              />
              <ObservedDetail
                label="Expected state hash"
                value={shortDigest(latest.expectedStateHash)}
              />
            </div>
            <div className="mt-5 overflow-x-auto">
              <table className="w-full min-w-[680px] text-left text-sm">
                <thead className="border-b text-xs uppercase text-muted-foreground">
                  <tr>
                    <th className="pb-2 font-medium">Resolver node</th>
                    <th className="pb-2 font-medium">State</th>
                    <th className="pb-2 font-medium">Attempts</th>
                    <th className="pb-2 font-medium">Observed</th>
                    <th className="pb-2 font-medium">Last update</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {latest.tasks.map((task) => (
                    <tr key={task.id}>
                      <td className="py-3 font-mono text-xs">{task.nodeHostname || task.nodeId}</td>
                      <td className="py-3">
                        <StatusBadge tone={resolverCacheTaskTone(task.status)}>
                          {readableState(task.status)}
                        </StatusBadge>
                        {task.lastErrorCode && (
                          <div className="mt-1 font-mono text-xs text-destructive">
                            {task.lastErrorCode}
                          </div>
                        )}
                      </td>
                      <td className="py-3 tabular-nums">
                        {task.attemptCount}/{task.maxAttempts}
                      </td>
                      <td className="py-3 font-mono text-xs">
                        {task.observedStateHash
                          ? `${shortDigest(task.observedStateHash)} · SOA ${task.observedSoaSerial || "unknown"}`
                          : "not reported"}
                      </td>
                      <td className="py-3 text-xs text-muted-foreground">
                        {task.updatedAt ? fmtAbs(task.updatedAt) : "not reported"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </div>
  );
}

function ConvergenceSummary({
  label,
  value,
  tone,
  detail,
}: {
  label: string;
  value: string;
  tone: "success" | "warning" | "danger" | "info" | "neutral" | "pending";
  detail?: string;
}) {
  return (
    <div className="surface min-w-0 p-4">
      <div className="text-xs uppercase text-muted-foreground">{label}</div>
      <div className="mt-2">
        <StatusBadge tone={tone}>{readableState(value)}</StatusBadge>
      </div>
      {detail && <div className="mt-2 text-xs text-muted-foreground">{detail}</div>}
    </div>
  );
}

function resolverCacheStateTone(
  state: string,
): "success" | "warning" | "danger" | "info" | "neutral" | "pending" {
  if (state === "converged") return "success";
  if (state === "published_degraded") return "danger";
  if (state === "pending" || state === "loading") return "pending";
  if (state === "unsupported" || state === "unmanaged") return "warning";
  return "neutral";
}

function resolverCacheTaskTone(
  state: string,
): "success" | "warning" | "danger" | "info" | "neutral" | "pending" {
  if (state === "succeeded") return "success";
  if (state === "dead_letter") return "danger";
  if (state === "unsupported") return "warning";
  return "pending";
}

function readableState(value: string): string {
  return value.replaceAll("_", " ");
}

function ZoneObservedStatePanel({
  state,
  history,
  loading,
  historyLoading,
  error,
}: {
  state: ZoneObservedState | null;
  history: ZoneObservedState[];
  loading: boolean;
  historyLoading: boolean;
  error: boolean;
}) {
  if (loading) {
    return (
      <div className="surface p-5 text-sm text-muted-foreground">
        Loading independent observed-state evidence.
      </div>
    );
  }
  if (error || !state) {
    return (
      <EmptyState
        icon={<AlertTriangle className="h-5 w-5" />}
        title="No observed DNS evidence"
        description="Manager has no persisted independent observed-state artifact for this zone."
      />
    );
  }
  const primary = firstObservation(state.observations, "hidden");
  const secondary = firstObservation(state.observations, "secondary");
  const gateway = firstObservation(state.observations, "vip");
  const resolver = firstObservation(state.observations, "resolver");
  const rrset = state.expectedRRset.length > 0 ? state.expectedRRset.join(", ") : "not declared";
  const ttlValues = Object.values(state.observedTTL).filter((ttl) => ttl > 0);
  const ttl =
    ttlValues.length > 0
      ? `${Math.min(...ttlValues)}-${Math.max(...ttlValues)}`
      : primary?.ttl
        ? String(primary.ttl)
        : "not reported";

  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(320px,0.7fr)]">
      <section className="surface p-5">
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold">Observed DNS evidence</h2>
            <p className="mt-1 text-xs text-muted-foreground">
              Source: Manager persisted independent DNS observations.
            </p>
          </div>
          <StatusBadge tone={state.driftState === "NO_DRIFT" ? "success" : "warning"}>
            {state.driftState || "not reported"}
          </StatusBadge>
        </div>
        <div className="grid gap-3 md:grid-cols-2">
          <ObservedDetail label="Desired DNS" value={`${state.recordType || "record"} ${rrset}`} />
          <ObservedDetail
            label="Primary serving state"
            value={observationSummary(primary, state.convergenceState)}
          />
          <ObservedDetail
            label="Secondary 1 state"
            value={observationSummary(secondary, state.secondaryTransferState)}
          />
          <ObservedDetail label="Gateway/VIP answer" value={state.dnsdistVipResult} />
          <ObservedDetail label="Resolver result" value={state.resolverResult} />
          <ObservedDetail label="DNSSEC result" value={state.dnssecState} />
          <ObservedDetail label="Drift" value={state.driftState} />
          <ObservedDetail
            label="Last independent verification"
            value={state.observationTimestamp ? fmtRelative(state.observationTimestamp) : ""}
          />
          <ObservedDetail label="Observed TTL" value={ttl} />
          <ObservedDetail label="SOA serial" value={state.soaSerial} />
          <ObservedDetail label="RRset digest" value={shortDigest(state.rrsetDigest)} />
          <ObservedDetail label="Zone digest" value={shortDigest(state.zoneDigest)} />
        </div>
      </section>
      <section className="surface p-5">
        <h2 className="text-sm font-semibold">Next safe action</h2>
        <p className="mt-2 text-sm text-muted-foreground">{observedNextAction(state)}</p>
        <div className="mt-4 text-xs uppercase tracking-wider text-muted-foreground">
          Observation sources
        </div>
        <ul className="mt-2 divide-y text-xs">
          {state.observations.map((observation) => (
            <li key={`${observation.source}-${observation.role}`} className="py-2">
              <div className="font-mono text-[color:var(--espresso-900)]">{observation.source}</div>
              <div className="text-muted-foreground">
                {observation.role} · {observation.rrsetState || "state not reported"} · SOA{" "}
                {observation.soaSerial || "unknown"}
              </div>
            </li>
          ))}
          {state.failedObservations.map((failure) => (
            <li key={`${failure.source}-${failure.role}-failed`} className="py-2">
              <div className="font-mono text-[color:var(--espresso-900)]">{failure.source}</div>
              <div className="text-muted-foreground">
                {failure.role} · failed · {failureTarget(failure)}
              </div>
            </li>
          ))}
        </ul>
        <div className="mt-5 text-xs uppercase tracking-wider text-muted-foreground">
          Verification history
        </div>
        {historyLoading ? (
          <div className="mt-2 text-xs text-muted-foreground">Loading recent observations.</div>
        ) : history.length === 0 ? (
          <div className="mt-2 text-xs text-muted-foreground">
            No prior observed-state artifacts returned by Manager.
          </div>
        ) : (
          <ul className="mt-2 divide-y text-xs">
            {history.slice(0, 5).map((entry) => (
              <li key={entry.id} className="py-2">
                <div className="flex items-center justify-between gap-3">
                  <span className="font-mono text-[color:var(--espresso-900)]">
                    {entry.observationTimestamp
                      ? fmtAbs(entry.observationTimestamp)
                      : "time not reported"}
                  </span>
                  <StatusBadge tone={entry.driftState === "NO_DRIFT" ? "success" : "warning"}>
                    {entry.driftState || "not reported"}
                  </StatusBadge>
                </div>
                <div className="mt-1 text-muted-foreground">
                  {entry.convergenceState || "state not reported"} · SOA{" "}
                  {entry.soaSerial || "unknown"} ·{" "}
                  {entry.observations.length + entry.failedObservations.length} sources
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function ObservedDetail({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border bg-[color:var(--paper-2)] p-3">
      <div className="text-xs uppercase tracking-wider text-muted-foreground">{label}</div>
      <div className="mt-1 break-words font-mono text-sm text-[color:var(--espresso-900)]">
        {value || "not reported"}
      </div>
    </div>
  );
}

function firstObservation(
  observations: ObservedStateObservation[],
  roleNeedle: string,
): ObservedStateObservation | undefined {
  return observations.find((observation) =>
    observation.role.toLowerCase().includes(roleNeedle.toLowerCase()),
  );
}

function observationSummary(
  observation: ObservedStateObservation | undefined,
  fallback: string,
): string {
  if (!observation) return fallback || "not reported";
  const answer = observation.rrset.length > 0 ? observation.rrset.join(", ") : "no RRset";
  return `${observation.rrsetState || fallback || "observed"} · ${answer}`;
}

function failureTarget(failure: ObservedStateFailure): string {
  const target =
    failure.server && failure.port > 0
      ? `${failure.protocol || "dns"} ${failure.server}:${failure.port}`
      : "target not reported";
  return `${target} · ${failure.message}`;
}

function observedNextAction(state: ZoneObservedState): string {
  if (state.convergenceState === "RRSET_CONVERGED" && state.driftState === "NO_DRIFT") {
    return "Continue guarded DNS changes; retain this artifact as the latest independent evidence.";
  }
  if (state.convergenceState.includes("DIVERGED") || state.driftState.includes("DRIFT")) {
    return "Inspect drift and use a new governed generation or recovery workflow before declaring serving truth.";
  }
  return "Keep changes gated until a fresh observation confirms the expected RRset and drift state.";
}

function shortDigest(value: string): string {
  if (value.length <= 16) return value;
  return `${value.slice(0, 8)}...${value.slice(-8)}`;
}

function ProviderMutationRecoveryPanel({
  mutations,
  canClear,
  clearingMutationId,
  onClear,
}: {
  mutations: ProviderMutation[];
  canClear: boolean;
  clearingMutationId: string | null;
  onClear: (attempt: ProviderMutation) => Promise<void>;
}) {
  return (
    <div className="mb-3 rounded-md border border-destructive/30 bg-destructive/5 p-3 text-sm">
      <div className="flex items-start gap-2">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
        <div>
          <div className="font-medium">Provider mutation needs operator recovery</div>
          <div className="text-xs text-muted-foreground">
            HexDNS blocks new DNS writes until the previous uncertain provider action is cleared or
            reconciled.
          </div>
        </div>
      </div>
      <div className="mt-3 space-y-2">
        {mutations.map((attempt) => (
          <div
            key={attempt.attemptId}
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-card px-3 py-2"
          >
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <Mono>{attempt.operation}</Mono>
                <StatusBadge tone={attempt.status === "failed" ? "danger" : "warning"}>
                  {attempt.status}
                </StatusBadge>
                {attempt.errorCode && <Mono>{attempt.errorCode}</Mono>}
              </div>
              <div className="mt-1 text-xs text-muted-foreground">
                {attempt.scope === "rrset" && attempt.recordName
                  ? `${attempt.recordName} ${attempt.recordType ?? ""}`
                  : attempt.zoneName}
                {" · "}
                attempt <Mono>{attempt.attemptId}</Mono>
              </div>
            </div>
            <Button
              size="sm"
              variant="outline"
              disabled={!canClear || clearingMutationId === attempt.attemptId}
              title={
                canClear
                  ? "Clear after verifying the DNS provider state"
                  : "dns:apply permission is required to clear provider mutations"
              }
              onClick={() => void onClear(attempt)}
            >
              {clearingMutationId === attempt.attemptId ? (
                <RefreshCw className="h-4 w-4 animate-spin" />
              ) : (
                <CheckCircle2 className="h-4 w-4" />
              )}
              Clear
            </Button>
          </div>
        ))}
      </div>
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="text-xs uppercase tracking-wider text-muted-foreground">{label}</div>
      <div className="mt-1">{children}</div>
    </div>
  );
}

function RecordDrawer({
  open,
  onOpenChange,
  zoneId,
  zoneName,
  zoneIsProd,
  initial,
  records,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  zoneId: string;
  zoneName: string;
  zoneIsProd: boolean;
  initial: DnsRecord | null;
  records: DnsRecord[];
  onSaved: () => Promise<void>;
}) {
  const [name, setName] = useState(initial?.name ?? "");
  const [type, setType] = useState<RecordType>(initial?.type ?? "A");
  const [value, setValue] = useState(initial?.value ?? "");
  const [ttl, setTtl] = useState(initial?.ttl ?? 300);
  const apiMode = isApiMode();

  useMemo(() => {
    setName(initial?.name ?? "");
    setType(initial?.type ?? "A");
    setValue(initial?.value ?? "");
    setTtl(initial?.ttl ?? 300);
  }, [initial]);

  const nameErr = validateLabel(name);
  const valueErr = validateRecord(type, value);
  const valid = !nameErr && !valueErr;
  const risk = riskScore({ type, isDelete: false, isApex: name === "@", zoneIsProd });
  const conflict =
    name &&
    records.some((r) => r.zoneId !== "" && r.name === name && r.type === type && r.value !== value);

  return (
    <FormDrawer
      open={open}
      onOpenChange={onOpenChange}
      title={initial ? "Edit record" : "Add record"}
      description={
        <span className="space-y-1">
          <span className="block">
            Zone <span className="font-mono">{zoneName}</span>
          </span>
          <span className="block text-xs text-muted-foreground">
            {apiMode
              ? "Stores Manager control-plane state only. DNS publication is a separate authorized action."
              : "Demo mode records a local action only. It does not call Manager or DNS."}
          </span>
        </span>
      }
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <RiskBadge risk={risk.risk} score={risk.score} />
          <div className="flex gap-2">
            <Button variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button
              disabled={!valid}
              onClick={async () => {
                try {
                  const body = {
                    name: name.trim(),
                    type,
                    ttl,
                    value: value.trim(),
                  };
                  if (apiMode) {
                    await apiRequest(
                      initial ? `/api/v1/records/${initial.id}` : `/api/v1/zones/${zoneId}/records`,
                      {
                        method: initial ? "PATCH" : "POST",
                        body,
                        idempotencyKey: true,
                      },
                    );
                    await onSaved();
                  } else {
                    audit(
                      "carol@corp",
                      initial ? "record.update.request" : "record.create.request",
                      `${zoneName}/${name} ${type}`,
                      risk.risk,
                      initial ?? null,
                      { name, type, value, ttl },
                    );
                  }
                  toast.success(
                    apiMode
                      ? initial
                        ? "Manager record updated"
                        : "Manager record created"
                      : "Demo action recorded",
                    {
                      description: apiMode
                        ? "Stored in HexDNS control-plane state. DNS publication is a separate authorized action."
                        : "Local demo audit only. No Manager or DNS mutation was sent.",
                    },
                  );
                  onOpenChange(false);
                } catch (error) {
                  toast.error(apiMode ? "Manager record save failed" : "Demo action failed", {
                    description: apiErrorMessage(error),
                  });
                }
              }}
            >
              {apiMode
                ? initial
                  ? "Save Manager record"
                  : "Create Manager record"
                : "Record demo action"}
            </Button>
          </div>
        </div>
      }
    >
      <div className="space-y-5">
        <div className="grid grid-cols-3 gap-3">
          <div className="col-span-2 space-y-1.5">
            <label className="text-xs font-medium text-muted-foreground">Name</label>
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="api  or  @  or  *.dev"
              className="font-mono"
            />
            <div className="text-[11px] text-muted-foreground">
              FQDN preview:{" "}
              <span className="font-mono text-foreground">
                {name === "@" ? zoneName : name ? `${name}.${zoneName}` : `…${zoneName}`}
              </span>
            </div>
            {nameErr && <div className="text-xs text-destructive">{nameErr}</div>}
          </div>
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-muted-foreground">Type</label>
            <Select value={type} onValueChange={(v) => setType(v as RecordType)}>
              <SelectTrigger className="font-mono">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {RECORD_TYPES.map((t) => (
                  <SelectItem key={t} value={t} className="font-mono">
                    {t}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="space-y-1.5">
          <label className="text-xs font-medium text-muted-foreground">Value</label>
          {type === "TXT" ? (
            <Textarea
              value={value}
              onChange={(e) => setValue(e.target.value)}
              rows={3}
              className="font-mono"
              placeholder="v=spf1 -all"
            />
          ) : (
            <Input
              value={value}
              onChange={(e) => setValue(e.target.value)}
              className="font-mono"
              placeholder={placeholderFor(type)}
            />
          )}
          <div className="text-[11px] text-muted-foreground">{hintFor(type)}</div>
          {valueErr && <div className="text-xs text-destructive">{valueErr}</div>}
        </div>

        <div className="grid grid-cols-1 gap-3">
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-muted-foreground">TTL (seconds)</label>
            <Input
              type="number"
              value={ttl}
              onChange={(e) => setTtl(Number(e.target.value))}
              className="font-mono"
            />
          </div>
        </div>

        {conflict ? (
          <div className="rounded-md border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/10 p-3 text-xs text-[color:var(--warning-foreground)]">
            ⚠ A record with the same name and type already exists with a different value. Adding
            this will create a round-robin set.
          </div>
        ) : null}

        <div className="rounded-md border bg-[color:var(--sand-soft)] p-3 text-xs">
          <div className="mb-1 font-medium">Risk assessment</div>
          <div className="text-muted-foreground">
            Score <span className="font-mono">{risk.score}</span> · Browser estimate only. This CRUD
            action stores Manager state and does not select or create a publication workflow.
          </div>
        </div>
      </div>
    </FormDrawer>
  );
}

function placeholderFor(t: RecordType): string {
  switch (t) {
    case "A":
      return "10.20.4.11";
    case "AAAA":
      return "fd00::1";
    case "CNAME":
      return "host.corp.internal";
    case "MX":
      return "10 mail.corp.internal";
    case "SRV":
      return "0 100 88 kdc1.corp.internal";
    case "TXT":
      return "v=spf1 -all";
    case "PTR":
      return "host.corp.internal";
    case "CAA":
      return '0 issue "internal-ca.corp.internal"';
    case "NS":
      return "ns1.corp.internal";
    default:
      return "";
  }
}
function hintFor(t: RecordType): string {
  switch (t) {
    case "A":
      return "IPv4 dotted-quad.";
    case "AAAA":
      return "IPv6 address.";
    case "MX":
      return "<preference> <mailserver-fqdn>";
    case "SRV":
      return "<priority> <weight> <port> <target-fqdn>";
    case "CAA":
      return "<flags> <tag: issue|issuewild|iodef> <value>";
    case "PTR":
      return "Fully-qualified domain name.";
    case "TXT":
      return "Quoted strings, max 512 bytes per record.";
    default:
      return "";
  }
}

function parseEngineRecords(content?: string): EngineRecord[] {
  if (!content) return [];
  return content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("$") && !line.startsWith(";"))
    .map((line) => {
      const parts = line.split(/\s+/);
      if (parts.length < 5) return null;
      return {
        name: normalizeRelativeName(parts[0]),
        ttl: Number(parts[1]),
        type: parts[3].toUpperCase(),
        value: normalizeRecordValue(parts[3], parts.slice(4).join(" ")),
      };
    })
    .filter((record): record is EngineRecord => !!record);
}

function recordPublishedInEngine(record: DnsRecord, engineRecords: EngineRecord[]) {
  const expectedName = normalizeRelativeName(record.name);
  const expectedType = record.type.toUpperCase();
  const expectedValue = normalizeRecordValue(record.type, record.value);
  return engineRecords.some(
    (candidate) =>
      candidate.name === expectedName &&
      candidate.type === expectedType &&
      candidate.value === expectedValue,
  );
}

async function waitForEngineVerification(
  refetch: () => Promise<{ data?: EngineZoneExport }>,
  predicate: (exportData?: EngineZoneExport) => boolean,
) {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const result = await refetch();
    if (predicate(result.data)) return true;
    await new Promise((resolve) => globalThis.setTimeout(resolve, 500));
  }
  return false;
}

async function verifyRecordThroughDNS(record: DnsRecord, zoneName: string) {
  const result = await apiRequest<DNSQueryResult>("/api/v1/dns/query", {
    method: "POST",
    body: {
      queryName: recordFQDN(record, zoneName),
      queryType: record.type,
      expectedValue: normalizeRecordValue(record.type, record.value),
      timeoutMs: 3000,
    },
  });
  return result.status === "passed";
}

function recordFQDN(record: DnsRecord, zoneName: string) {
  const zone = canonicalZone(zoneName);
  const relative = normalizeRelativeName(record.name);
  if (relative === "@") return zone;
  if (relative.endsWith(zone.replace(/\.$/, ""))) {
    return canonicalZone(relative);
  }
  return canonicalZone(`${relative}.${zone}`);
}

function canonicalZone(value?: string) {
  const trimmed = String(value ?? "")
    .trim()
    .toLowerCase();
  if (!trimmed) return "";
  return trimmed.endsWith(".") ? trimmed : `${trimmed}.`;
}

function normalizeRelativeName(value: string) {
  const trimmed = value.trim().toLowerCase().replace(/\.+$/, "");
  return trimmed === "" ? "@" : trimmed;
}

function normalizeRecordValue(type: string, value: string) {
  const trimmed = value.trim().replace(/^"|"$/g, "");
  switch (type.toUpperCase()) {
    case "CNAME":
    case "NS":
    case "PTR":
      return trimmed.toLowerCase().replace(/\.+$/, "");
    case "MX": {
      const [preference, host] = trimmed.split(/\s+/, 2);
      if (!host) return trimmed.toLowerCase();
      return `${preference} ${host.toLowerCase().replace(/\.+$/, "")}`;
    }
    case "SRV": {
      const parts = trimmed.split(/\s+/);
      if (parts.length < 4) return trimmed.toLowerCase();
      return `${parts[0]} ${parts[1]} ${parts[2]} ${parts.slice(3).join(" ").toLowerCase().replace(/\.+$/, "")}`;
    }
    default:
      return trimmed.toLowerCase();
  }
}

function EngineStatusBadge({
  loading,
  error,
  published,
}: {
  loading: boolean;
  error: boolean;
  published: boolean;
}) {
  if (loading) return <HealthBadge status="warning" label="checking" />;
  if (error || !published) return <HealthBadge status="down" label="not published" />;
  return <HealthBadge status="healthy" label="published" />;
}
