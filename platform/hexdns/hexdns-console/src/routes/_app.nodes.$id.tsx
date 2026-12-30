import { createFileRoute, Link } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { HealthBadge } from "@/components/app/HealthBadge";
import { Mono } from "@/components/app/Mono";
import { Button } from "@/components/ui/button";
import { DiffViewer } from "@/components/app/DiffViewer";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  ArrowLeft,
  ChevronRight,
  Download,
  Power,
  RotateCcw,
  ShieldX,
  SkipForward,
} from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  type ManagerNodeCertificateOverlap,
  type ManagerNodeDeliveryStatus,
  type ManagerNodeDeliveryTask,
  useNode,
  useNodeCertificateOverlaps,
  useNodeConfigApplies,
  useNodeDesiredState,
  useNodeDesiredStateDeliveries,
  useNodeHealth,
  useNodes,
} from "@/lib/api/queries";
import { fmtAbs, fmtRelative } from "@/lib/format";
import { isApiMode } from "@/lib/api/config";
import { useAuth } from "@/lib/api/auth";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import {
  type NodeDeliveryDispositionAction,
  nodeDeliveryDispositionFormToPayload,
} from "@/lib/node-deliveries";
import { nodeCertificateOverlapRevokePayload } from "@/lib/node-certificates";

export const Route = createFileRoute("/_app/nodes/$id")({
  head: ({ params }) => ({ meta: [{ title: `Node ${params.id}` }] }),
  component: NodeDetail,
});

const metrics = Array.from({ length: 24 }, (_, i) => ({
  hour: `${String(i).padStart(2, "0")}:00`,
  qps: 35 + Math.sin(i / 4) * 12 + (i > 8 && i < 19 ? 15 : 0),
  cpu: 10 + Math.sin(i / 3) * 5 + Math.random() * 3,
}));

const logs = [
  { at: "12:00:02", level: "info", msg: "AXFR from dns-auth-primary-1 ok, serial 2026060710" },
  { at: "11:58:30", level: "warn", msg: "Cache hit ratio dropped to 71% (window 5m)" },
  { at: "11:55:11", level: "info", msg: "Local zone corp.internal reloaded" },
  { at: "11:52:00", level: "info", msg: "DNSSEC validation: insecure (air-gapped policy)" },
  { at: "11:47:21", level: "info", msg: "Heartbeat to manager ok" },
];

function NodeDetail() {
  const { id } = Route.useParams();
  return isApiMode() ? <ManagerNodeDetail id={id} /> : <MockNodeDetail id={id} />;
}

function MockNodeDetail({ id }: { id: string }) {
  const nodesQuery = useNodes();
  const node = nodesQuery.data.find((n) => n.id === id || n.hostname === id);
  if (!node) {
    return <div className="p-10 text-center text-sm text-muted-foreground">Node not found.</div>;
  }
  return (
    <>
      <div className="mb-3 flex items-center gap-2 text-xs text-muted-foreground">
        <Link to="/nodes" className="inline-flex items-center gap-1 hover:text-foreground">
          <ArrowLeft className="h-3 w-3" /> Nodes
        </Link>
        <ChevronRight className="h-3 w-3" />
        <Mono>{node.hostname}</Mono>
      </div>

      <PageHeader
        title={<span className="font-mono text-xl">{node.hostname}</span>}
        description={
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <span className="capitalize">
              {node.role.replace("-", " ")} · {node.site}
            </span>
            <Mono>{node.ip}</Mono>
            <HealthBadge status={node.status} />
            <span className="text-muted-foreground">heartbeat {fmtRelative(node.heartbeat)}</span>
          </div>
        }
        actions={
          <>
            <Button variant="outline">
              <Download className="h-4 w-4" /> Download diagnostics
            </Button>
            <Button variant="outline">
              <Power className="h-4 w-4" /> Drain
            </Button>
          </>
        }
      />

      <Tabs defaultValue="overview">
        <TabsList className="bg-card border">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="services">Services</TabsTrigger>
          <TabsTrigger value="logs">Logs</TabsTrigger>
          <TabsTrigger value="metrics">Metrics</TabsTrigger>
          <TabsTrigger value="config">Config</TabsTrigger>
          <TabsTrigger value="certs">Certificates</TabsTrigger>
          <TabsTrigger value="upgrade">Upgrade</TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="mt-4 grid gap-4 md:grid-cols-3">
          <Stat label="Uptime" value={node.uptime} />
          <Stat label="Config version" value={<Mono>{node.configVersion}</Mono>} />
          <Stat label="Agent version" value={<Mono>{node.version}</Mono>} />
          <Stat
            label="CPU"
            value={
              <div>
                <div className="text-2xl font-semibold">{node.cpu}%</div>
                <Bar v={node.cpu} color="var(--indigo)" />
              </div>
            }
          />
          <Stat
            label="Memory"
            value={
              <div>
                <div className="text-2xl font-semibold">{node.mem}%</div>
                <Bar v={node.mem} color="var(--steel)" />
              </div>
            }
          />
          <Stat
            label="Cert expiry"
            value={
              <span>
                {new Date(node.certExpiry).toLocaleDateString()}
                <div className="text-xs text-muted-foreground">in 25 days</div>
              </span>
            }
          />
        </TabsContent>

        <TabsContent value="services" className="mt-4">
          <div className="surface overflow-hidden">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b bg-[color:var(--sand-soft)] text-xs uppercase tracking-wider text-muted-foreground">
                  <th className="px-4 py-3 text-left font-medium">Service</th>
                  <th className="px-4 py-3 text-left font-medium">Version</th>
                  <th className="px-4 py-3 text-left font-medium">Status</th>
                </tr>
              </thead>
              <tbody>
                {node.services.map((s: (typeof node.services)[number]) => (
                  <tr key={s.name} className="border-b last:border-0">
                    <td className="px-4 py-3 font-medium">{s.name}</td>
                    <td className="px-4 py-3">
                      <Mono>{s.version}</Mono>
                    </td>
                    <td className="px-4 py-3">
                      <HealthBadge status={s.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </TabsContent>

        <TabsContent value="logs" className="mt-4">
          <div className="surface overflow-hidden">
            <div className="border-b bg-[color:var(--sand-soft)] px-4 py-2 text-xs uppercase tracking-wider text-muted-foreground">
              /var/log/hexdns/agent.log
            </div>
            <pre className="overflow-x-auto p-0 text-xs">
              {logs.map((l, i) => (
                <div
                  key={i}
                  className={`flex font-mono ${l.level === "warn" ? "bg-[color:var(--warning)]/10 text-[color:var(--warning-foreground)]" : ""}`}
                >
                  <span className="select-none px-3 text-muted-foreground">{l.at}</span>
                  <span className="select-none pr-3 uppercase">{l.level}</span>
                  <span>{l.msg}</span>
                </div>
              ))}
            </pre>
          </div>
        </TabsContent>

        <TabsContent value="metrics" className="mt-4">
          <div className="surface p-5">
            <div className="mb-2 text-sm font-semibold">QPS — last 24h</div>
            <div className="h-[260px]">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={metrics} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <defs>
                    <linearGradient id="gn" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#4B5694" stopOpacity={0.32} />
                      <stop offset="100%" stopColor="#4B5694" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2D9C5" vertical={false} />
                  <XAxis
                    dataKey="hour"
                    tick={{ fontSize: 11, fill: "#6F7AA0" }}
                    tickLine={false}
                    stroke="#E2D9C5"
                    interval={3}
                  />
                  <YAxis
                    tick={{ fontSize: 11, fill: "#6F7AA0" }}
                    tickLine={false}
                    axisLine={false}
                    width={42}
                  />
                  <Tooltip
                    contentStyle={{
                      borderRadius: 10,
                      border: "1px solid #D9D0BC",
                      fontSize: 12,
                      background: "#FFFFFF",
                      padding: "8px 10px",
                    }}
                  />
                  <Area dataKey="qps" stroke="#4B5694" fill="url(#gn)" strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="config" className="mt-4">
          <DiffViewer
            title={
              <>
                Config diff vs <Mono>cfg-2026-06-06-c</Mono>
              </>
            }
            before={{
              cache_size: "256m",
              access_control: ["10.0.0.0/8"],
              local_zone: ["corp.internal"],
            }}
            after={{
              cache_size: "512m",
              access_control: ["10.0.0.0/8", "172.16.0.0/12"],
              local_zone: ["corp.internal", "infra.corp.internal"],
            }}
          />
        </TabsContent>

        <TabsContent value="certs" className="mt-4">
          <div className="surface p-5 text-sm">
            <div className="grid grid-cols-2 gap-4">
              <div>
                <div className="text-xs uppercase text-muted-foreground">Subject</div>
                <Mono>{`CN=${node.hostname}.corp.internal`}</Mono>
              </div>
              <div>
                <div className="text-xs uppercase text-muted-foreground">Issuer</div>
                <Mono>CN=corp-internal-ca</Mono>
              </div>
              <div>
                <div className="text-xs uppercase text-muted-foreground">Serial</div>
                <Mono>0x1f9a:c4d2</Mono>
              </div>
              <div>
                <div className="text-xs uppercase text-muted-foreground">Expires</div>
                {fmtAbs(node.certExpiry)}{" "}
                <span className="text-xs text-muted-foreground">(25 days)</span>
              </div>
            </div>
            <div className="mt-4 flex gap-2">
              <Button variant="outline">Rotate now</Button>
              <Button variant="ghost">Download cert</Button>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="upgrade" className="mt-4">
          <div className="surface p-5">
            <div className="text-sm font-semibold">Available offline bundles</div>
            <ul className="mt-3 divide-y text-sm">
              <li className="flex items-center justify-between py-3">
                <div>
                  <div className="font-medium">hexdns-agent 1.8.3</div>
                  <div className="text-xs text-muted-foreground">
                    sha256:7c2a…f10e · 84 MB · verified
                  </div>
                </div>
                <Button variant="outline">Stage upgrade</Button>
              </li>
              <li className="flex items-center justify-between py-3">
                <div>
                  <div className="font-medium">Unbound 1.20.1 (security)</div>
                  <div className="text-xs text-muted-foreground">
                    sha256:11ab…2cd0 · 12 MB · verified
                  </div>
                </div>
                <Button>Stage upgrade</Button>
              </li>
            </ul>
          </div>
        </TabsContent>
      </Tabs>
    </>
  );
}

function ManagerNodeDetail({ id }: { id: string }) {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const canReadHealth = can("nodes:health_read");
  const canDisable = can("nodes:disable");
  const canManageDeliveries = can("nodes:desired_state");
  const canManageCertificates = can("nodes:write");
  const [confirmDisable, setConfirmDisable] = useState(false);
  const [certificateOverlapRevoke, setCertificateOverlapRevoke] =
    useState<ManagerNodeCertificateOverlap | null>(null);
  const [deliveryFilter, setDeliveryFilter] = useState<ManagerNodeDeliveryStatus | "all">("all");
  const [deliveryDisposition, setDeliveryDisposition] = useState<{
    task: ManagerNodeDeliveryTask;
    action: NodeDeliveryDispositionAction;
    reason: string;
  } | null>(null);
  const nodeQuery = useNode(id);
  const desiredQuery = useNodeDesiredState(id);
  const certificateOverlapsQuery = useNodeCertificateOverlaps(id, {
    enabled: canManageCertificates,
  });
  const deliveriesQuery = useNodeDesiredStateDeliveries(id, deliveryFilter, {
    enabled: canManageDeliveries,
  });
  const healthQuery = useNodeHealth(id, { enabled: canReadHealth });
  const appliesQuery = useNodeConfigApplies(id, { enabled: canReadHealth });
  const node = nodeQuery.data;

  if (nodeQuery.isLoading) {
    return (
      <ManagerBoundary
        title="Loading Manager node"
        detail="Waiting for the authoritative per-node inventory response."
      />
    );
  }
  if (nodeQuery.isError) {
    return (
      <ManagerBoundary
        title="Manager node unavailable"
        detail="No desired state, health, certificate or apply result is inferred while the node request is unavailable."
      />
    );
  }
  if (!node) {
    return (
      <ManagerBoundary
        title="Node not found"
        detail="The Manager returned no node for this identifier."
      />
    );
  }

  const heartbeat = node.heartbeat ? fmtRelative(node.heartbeat) : "not reported";
  const desired = desiredQuery.data;
  const health = healthQuery.data;
  const heartbeatState = health?.heartbeat;
  const serviceHealth = health?.serviceHealth ?? [];
  const applies = appliesQuery.data;
  const deliveries = deliveriesQuery.data;
  const certificateOverlaps = certificateOverlapsQuery.data;

  return (
    <>
      <div className="mb-3 flex items-center gap-2 text-xs text-muted-foreground">
        <Link to="/nodes" className="inline-flex items-center gap-1 hover:text-foreground">
          <ArrowLeft className="h-3 w-3" /> Nodes
        </Link>
        <ChevronRight className="h-3 w-3" />
        <Mono>{node.hostname}</Mono>
      </div>

      <PageHeader
        title={<span className="font-mono text-xl">{node.hostname}</span>}
        description={
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <span className="capitalize">
              {node.role.replace("-", " ")} · {reported(node.site)}
            </span>
            <Mono>{reported(node.ip)}</Mono>
            <HealthBadge status={node.status} />
            <span className="text-muted-foreground">heartbeat {heartbeat}</span>
          </div>
        }
        actions={
          canDisable && node.status !== "disabled" ? (
            <Button variant="outline" onClick={() => setConfirmDisable(true)}>
              <Power className="h-4 w-4" /> Disable node
            </Button>
          ) : undefined
        }
      />

      <div className="mb-4 rounded-lg border border-[color:var(--steel)]/30 bg-[color:var(--steel)]/5 p-4 text-sm">
        <div className="font-medium">Manager node evidence</div>
        <p className="mt-1 text-xs text-muted-foreground">
          Inventory and desired state require <Mono>nodes:read</Mono>. Health and apply history use
          the separately protected <Mono>nodes:health_read</Mono> endpoints. Desired-state delivery
          tasks are sanitized operator projections; claim tokens and token hashes are never shown.
          Certificate overlap inventory is public fingerprint metadata only, and retirement is
          limited to previously retained Agent identities. Logs, time-series metrics, drain,
          diagnostics, offline upgrades, active certificate rotation and workload certificate
          operations are not exposed because this Manager contract has no matching per-node
          operation or source. Node disable is available to operators with{" "}
          <Mono>nodes:disable</Mono>.
        </p>
      </div>

      <Tabs defaultValue="overview">
        <TabsList className="bg-card border">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="desired">Desired state</TabsTrigger>
          <TabsTrigger value="deliveries">Deliveries</TabsTrigger>
          {canReadHealth ? <TabsTrigger value="health">Health</TabsTrigger> : null}
          {canReadHealth ? <TabsTrigger value="applies">Apply history</TabsTrigger> : null}
          <TabsTrigger value="certificates">Certificates</TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="mt-4">
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            <ManagerField label="Node ID" value={<Mono>{node.id}</Mono>} />
            <ManagerField label="Role" value={node.role.replace("-", " ")} />
            <ManagerField label="Site" value={reported(node.site)} />
            <ManagerField label="Management IP" value={<Mono>{reported(node.ip)}</Mono>} />
            <ManagerField
              label="Active config"
              value={<Mono>{reported(node.configVersion)}</Mono>}
            />
            <ManagerField
              label="Last-known-good"
              value={<Mono>{reported(node.lastKnownGoodVersion)}</Mono>}
            />
            <ManagerField label="Agent version" value={<Mono>{reported(node.version)}</Mono>} />
            <ManagerField
              label="Last heartbeat"
              value={node.heartbeat ? fmtAbs(node.heartbeat) : "not reported"}
            />
            <ManagerField label="Inventory status" value={<HealthBadge status={node.status} />} />
          </div>
        </TabsContent>

        <TabsContent value="desired" className="mt-4">
          {desiredQuery.isLoading ? (
            <ManagerBoundary
              title="Loading desired state"
              detail="Waiting for the Manager desired-state response."
            />
          ) : desiredQuery.isError || !desired ? (
            <ManagerBoundary
              title="Desired state unavailable"
              detail="No desired generation, signature or rendered configuration is inferred."
            />
          ) : (
            <div className="space-y-4">
              <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                <ManagerField
                  label="Desired config"
                  value={<Mono>{reported(desired.configVersion)}</Mono>}
                />
                <ManagerField label="Site" value={reported(desired.site)} />
                <ManagerField label="Roles" value={reportedList(desired.roles)} />
                <ManagerField
                  label="Strict air-gap"
                  value={desired.strictAirgap ? "enabled" : "disabled"}
                />
                <ManagerField label="Internal zones" value={reportedList(desired.internalZones)} />
                <ManagerField label="Trusted CIDRs" value={reportedList(desired.trustedCidrs)} />
                <ManagerField
                  label="Payload hash"
                  value={<Mono>{reported(desired.payloadHash)}</Mono>}
                />
                <ManagerField
                  label="Signature algorithm"
                  value={<Mono>{reported(desired.signature?.algorithm)}</Mono>}
                />
                <ManagerField
                  label="Signing key"
                  value={<Mono>{reported(desired.signature?.keyId)}</Mono>}
                />
              </div>
              <p className="text-xs text-muted-foreground">
                This is stored desired state. It does not prove that the Agent fetched, verified,
                activated or health-checked this generation.
              </p>
            </div>
          )}
        </TabsContent>

        <TabsContent value="deliveries" className="mt-4">
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-sm font-semibold">Desired-state delivery queue</div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Manager returns bounded task metadata only. Retry and supersede are limited to
                  dead-lettered tasks and require an audited operator reason.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {deliveryFilters.map((filter) => (
                  <Button
                    key={filter.value}
                    type="button"
                    size="sm"
                    variant={deliveryFilter === filter.value ? "default" : "outline"}
                    onClick={() => setDeliveryFilter(filter.value)}
                  >
                    {filter.label}
                  </Button>
                ))}
              </div>
            </div>

            {deliveriesQuery.isLoading ? (
              <ManagerBoundary
                title="Loading delivery tasks"
                detail="Waiting for Manager desired-state delivery inventory."
              />
            ) : deliveriesQuery.isError ? (
              <ManagerBoundary
                title="Delivery tasks unavailable"
                detail="No delivery queue, dead-letter or disposition state is inferred."
              />
            ) : deliveries.length === 0 ? (
              <ManagerBoundary
                title="No delivery tasks"
                detail="The Manager returned no desired-state delivery tasks for this filter."
              />
            ) : (
              <div className="surface overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b bg-[color:var(--sand-soft)] text-xs uppercase tracking-wider text-muted-foreground">
                      <th className="px-4 py-3 text-left font-medium">Task</th>
                      <th className="px-4 py-3 text-left font-medium">Delivery</th>
                      <th className="px-4 py-3 text-left font-medium">Status</th>
                      <th className="px-4 py-3 text-left font-medium">Attempts</th>
                      <th className="px-4 py-3 text-left font-medium">Available</th>
                      <th className="px-4 py-3 text-left font-medium">Last error</th>
                      <th className="px-4 py-3 text-right font-medium">Disposition</th>
                    </tr>
                  </thead>
                  <tbody>
                    {deliveries.map((task, index) => {
                      const taskId = task.id || `delivery-${index}`;
                      const deadLettered = task.status === "dead_letter";
                      const canDisposition = canManageDeliveries && deadLettered;
                      return (
                        <tr key={taskId} className="border-b">
                          <td className="px-4 py-3">
                            <Mono>{reported(task.id)}</Mono>
                            <div className="mt-1 text-xs text-muted-foreground">
                              gen {task.generation ?? "not reported"}
                            </div>
                          </td>
                          <td className="px-4 py-3">
                            <Mono>{reported(task.deliveryId)}</Mono>
                          </td>
                          <td className="px-4 py-3">{task.status.replace("_", " ")}</td>
                          <td className="px-4 py-3">
                            {task.attemptCount ?? 0} / {task.maxAttempts ?? "?"}
                          </td>
                          <td className="px-4 py-3">
                            {task.availableAt ? fmtAbs(task.availableAt) : "not reported"}
                          </td>
                          <td className="px-4 py-3">
                            {task.lastErrorCode ? <Mono>{task.lastErrorCode}</Mono> : "none"}
                          </td>
                          <td className="px-4 py-3">
                            <div className="flex justify-end gap-2">
                              <Button
                                type="button"
                                size="sm"
                                variant="outline"
                                disabled={!canDisposition}
                                onClick={() =>
                                  setDeliveryDisposition({ task, action: "retry", reason: "" })
                                }
                              >
                                <RotateCcw className="h-4 w-4" />
                                Retry
                              </Button>
                              <Button
                                type="button"
                                size="sm"
                                variant="ghost"
                                disabled={!canDisposition}
                                onClick={() =>
                                  setDeliveryDisposition({
                                    task,
                                    action: "supersede",
                                    reason: "",
                                  })
                                }
                              >
                                <SkipForward className="h-4 w-4" />
                                Supersede
                              </Button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {!canManageDeliveries ? (
              <p className="text-xs text-muted-foreground">
                The current role can inspect delivery tasks but cannot retry or supersede them.
              </p>
            ) : null}
          </div>
        </TabsContent>

        {canReadHealth ? (
          <TabsContent value="health" className="mt-4">
            {healthQuery.isLoading ? (
              <ManagerBoundary
                title="Loading node health"
                detail="Waiting for the Manager health projection."
              />
            ) : healthQuery.isError || !health ? (
              <ManagerBoundary
                title="Node health unavailable"
                detail="No service, reload, rollback or health-gate state is inferred."
              />
            ) : (
              <div className="space-y-4">
                <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
                  <ManagerField
                    label="Active config"
                    value={<Mono>{reported(heartbeatState?.activeConfigVersion)}</Mono>}
                  />
                  <ManagerField
                    label="Last-known-good"
                    value={<Mono>{reported(heartbeatState?.lastKnownGoodVersion)}</Mono>}
                  />
                  <ManagerField
                    label="Signature"
                    value={reported(heartbeatState?.signatureStatus)}
                  />
                  <ManagerField
                    label="Health gate"
                    value={reported(heartbeatState?.healthGateStatus)}
                  />
                  <ManagerField
                    label="Service reload"
                    value={reported(heartbeatState?.serviceReloadStatus)}
                  />
                  <ManagerField label="Rollback" value={reported(heartbeatState?.rollbackStatus)} />
                </div>

                <div className="surface overflow-hidden">
                  <div className="border-b px-4 py-3 text-sm font-semibold">Service health</div>
                  {serviceHealth.length === 0 ? (
                    <p className="p-4 text-sm text-muted-foreground">
                      No service health was reported.
                    </p>
                  ) : (
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="border-b bg-[color:var(--sand-soft)] text-xs uppercase tracking-wider text-muted-foreground">
                          <th className="px-4 py-3 text-left font-medium">Service</th>
                          <th className="px-4 py-3 text-left font-medium">Status</th>
                          <th className="px-4 py-3 text-left font-medium">Detail</th>
                        </tr>
                      </thead>
                      <tbody>
                        {serviceHealth.map((service, index) => (
                          <tr key={`${service.service ?? "service"}-${index}`} className="border-b">
                            <td className="px-4 py-3 font-medium">{reported(service.service)}</td>
                            <td className="px-4 py-3">{reported(service.status)}</td>
                            <td className="px-4 py-3">{reported(service.detail)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>

                {[...(heartbeatState?.warnings ?? []), ...(heartbeatState?.errors ?? [])].length >
                0 ? (
                  <div className="surface p-4">
                    <div className="text-sm font-semibold">Reported warnings and errors</div>
                    <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
                      {[...(heartbeatState?.warnings ?? []), ...(heartbeatState?.errors ?? [])].map(
                        (message) => (
                          <li key={message}>{message}</li>
                        ),
                      )}
                    </ul>
                  </div>
                ) : null}
              </div>
            )}
          </TabsContent>
        ) : null}

        {canReadHealth ? (
          <TabsContent value="applies" className="mt-4">
            {appliesQuery.isLoading ? (
              <ManagerBoundary
                title="Loading apply history"
                detail="Waiting for Manager config-apply results."
              />
            ) : appliesQuery.isError ? (
              <ManagerBoundary
                title="Apply history unavailable"
                detail="No validation, reload, probe or rollback result is inferred."
              />
            ) : applies.length === 0 ? (
              <ManagerBoundary
                title="No apply results"
                detail="The Manager returned no config-apply history for this node."
              />
            ) : (
              <div className="surface overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b bg-[color:var(--sand-soft)] text-xs uppercase tracking-wider text-muted-foreground">
                      <th className="px-4 py-3 text-left font-medium">Config</th>
                      <th className="px-4 py-3 text-left font-medium">Result</th>
                      <th className="px-4 py-3 text-left font-medium">Validation</th>
                      <th className="px-4 py-3 text-left font-medium">DNS probe</th>
                      <th className="px-4 py-3 text-left font-medium">Reload</th>
                      <th className="px-4 py-3 text-left font-medium">Rollback</th>
                    </tr>
                  </thead>
                  <tbody>
                    {applies.map((apply, index) => (
                      <tr
                        key={apply.id ?? `${apply.configVersion ?? "apply"}-${index}`}
                        className="border-b"
                      >
                        <td className="px-4 py-3">
                          <Mono>{reported(apply.configVersion)}</Mono>
                        </td>
                        <td className="px-4 py-3">{reported(apply.status)}</td>
                        <td className="px-4 py-3">{reported(apply.validationStatus)}</td>
                        <td className="px-4 py-3">{reported(apply.dnsProbeStatus)}</td>
                        <td className="px-4 py-3">{reported(apply.serviceReloadStatus)}</td>
                        <td className="px-4 py-3">{reported(apply.rollbackStatus)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </TabsContent>
        ) : null}

        <TabsContent value="certificates" className="mt-4">
          <div className="space-y-4">
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              <ManagerField label="Subject" value={<Mono>{reported(node.certSubject)}</Mono>} />
              <ManagerField
                label="Fingerprint"
                value={<Mono className="break-all">{reported(node.certFingerprint)}</Mono>}
              />
              <ManagerField
                label="Expires"
                value={node.certExpiry ? fmtAbs(node.certExpiry) : "not reported"}
              />
            </div>
            <p className="text-xs text-muted-foreground">
              Public certificate metadata only. Agent renewal owns active identity rotation; this
              view can only retire retained previous fingerprints after the Agent has reported a
              newer active identity.
            </p>

            <div className="surface overflow-x-auto">
              <div className="border-b px-4 py-3">
                <div className="text-sm font-semibold">Retained previous identities</div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Manager returns live, non-revoked overlap fingerprints only. Revoking one does not
                  revoke the active Agent identity, issue a certificate or rotate a CA.
                </p>
              </div>
              {certificateOverlapsQuery.isLoading ? (
                <ManagerBoundary
                  title="Loading certificate overlaps"
                  detail="Waiting for Manager certificate-overlap inventory."
                />
              ) : certificateOverlapsQuery.isError ? (
                <ManagerBoundary
                  title="Certificate overlaps unavailable"
                  detail="No retained previous identity state is inferred."
                />
              ) : certificateOverlaps.length === 0 ? (
                <p className="p-4 text-sm text-muted-foreground">
                  No live retained certificate overlaps were returned by Manager.
                </p>
              ) : (
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b bg-[color:var(--sand-soft)] text-xs uppercase tracking-wider text-muted-foreground">
                      <th className="px-4 py-3 text-left font-medium">Fingerprint</th>
                      <th className="px-4 py-3 text-left font-medium">Valid until</th>
                      <th className="px-4 py-3 text-right font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {certificateOverlaps.map((overlap) => (
                      <tr key={overlap.fingerprint} className="border-b">
                        <td className="px-4 py-3">
                          <Mono className="break-all">{overlap.fingerprint}</Mono>
                        </td>
                        <td className="px-4 py-3">
                          {overlap.validUntil ? fmtAbs(overlap.validUntil) : "not reported"}
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex justify-end">
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              disabled={!canManageCertificates}
                              onClick={() => setCertificateOverlapRevoke(overlap)}
                            >
                              <ShieldX className="h-4 w-4" />
                              Revoke overlap
                            </Button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            {!canManageCertificates ? (
              <p className="text-xs text-muted-foreground">
                The current role can inspect retained certificate overlaps but cannot revoke them.
              </p>
            ) : null}
          </div>
        </TabsContent>
      </Tabs>

      <ConfirmDangerDialog
        open={confirmDisable}
        onOpenChange={setConfirmDisable}
        title={`Disable ${node.hostname}?`}
        description={`Disables ${node.hostname} in Manager inventory. The node will stop receiving desired state while local disk state is preserved.`}
        confirmText="Disable node"
        requirePhrase={node.hostname}
        onConfirm={async () => {
          try {
            await apiRequest(`/api/v1/nodes/${encodeURIComponent(node.id)}/disable`, {
              method: "POST",
              idempotencyKey: true,
            });
            await Promise.all([
              queryClient.invalidateQueries({ queryKey: ["nodes"] }),
              queryClient.invalidateQueries({ queryKey: ["node", node.id] }),
            ]);
            toast.success(`${node.hostname} disabled`);
            setConfirmDisable(false);
          } catch (error) {
            toast.error("Disable node failed", { description: apiErrorMessage(error) });
          }
        }}
      />

      <ConfirmDangerDialog
        open={certificateOverlapRevoke !== null}
        onOpenChange={(open) => {
          if (!open) setCertificateOverlapRevoke(null);
        }}
        title="Revoke retained certificate overlap?"
        description={`Retires only the selected previous Agent identity for ${node.hostname}. The active fingerprint remains unchanged and no certificate is issued or rotated.`}
        confirmText="Revoke overlap"
        requirePhrase={certificateOverlapRevoke?.fingerprint.slice(0, 12)}
        onConfirm={async () => {
          if (!certificateOverlapRevoke) return;
          const result = nodeCertificateOverlapRevokePayload(certificateOverlapRevoke.fingerprint);
          if ("error" in result) {
            toast.error(result.error);
            return;
          }
          try {
            await apiRequest(`/api/v1/nodes/${encodeURIComponent(node.id)}/certificates/revoke`, {
              method: "POST",
              body: result.payload,
              idempotencyKey: true,
            });
            await Promise.all([
              queryClient.invalidateQueries({ queryKey: ["node", node.id] }),
              queryClient.invalidateQueries({ queryKey: ["node-certificate-overlaps", id] }),
            ]);
            toast.success("Certificate overlap revoked");
            setCertificateOverlapRevoke(null);
          } catch (error) {
            toast.error("Certificate overlap revoke failed", {
              description: apiErrorMessage(error),
            });
          }
        }}
      />

      <Dialog
        open={deliveryDisposition !== null}
        onOpenChange={(open) => {
          if (!open) setDeliveryDisposition(null);
        }}
      >
        <DialogContent>
          {deliveryDisposition ? (
            <form
              className="space-y-4"
              onSubmit={async (event) => {
                event.preventDefault();
                const result = nodeDeliveryDispositionFormToPayload({
                  action: deliveryDisposition.action,
                  reason: deliveryDisposition.reason,
                });
                if ("error" in result) {
                  toast.error(result.error);
                  return;
                }
                try {
                  await apiRequest(
                    `/api/v1/nodes/${encodeURIComponent(node.id)}/desired-state-deliveries/${encodeURIComponent(deliveryDisposition.task.id)}/disposition`,
                    {
                      method: "POST",
                      body: result.payload,
                      idempotencyKey: true,
                    },
                  );
                  await Promise.all([
                    queryClient.invalidateQueries({
                      queryKey: ["node-desired-state-deliveries", id],
                    }),
                    queryClient.invalidateQueries({ queryKey: ["node-health", id] }),
                    queryClient.invalidateQueries({ queryKey: ["node-config-applies", id] }),
                  ]);
                  toast.success(`Delivery ${deliveryDisposition.action} recorded`);
                  setDeliveryDisposition(null);
                } catch (error) {
                  toast.error("Delivery disposition failed", {
                    description: apiErrorMessage(error),
                  });
                }
              }}
            >
              <DialogHeader>
                <DialogTitle>
                  {deliveryDisposition.action === "retry" ? "Retry" : "Supersede"} delivery task
                </DialogTitle>
                <DialogDescription>
                  This writes an audited Manager disposition for the selected dead-lettered task.
                </DialogDescription>
              </DialogHeader>
              <div className="rounded border bg-muted/30 p-3 text-xs">
                <div className="text-muted-foreground">Task</div>
                <Mono>{deliveryDisposition.task.id}</Mono>
                <div className="mt-2 text-muted-foreground">Delivery</div>
                <Mono>{reported(deliveryDisposition.task.deliveryId)}</Mono>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="delivery-disposition-reason">Reason</Label>
                <Textarea
                  id="delivery-disposition-reason"
                  value={deliveryDisposition.reason}
                  onChange={(event) =>
                    setDeliveryDisposition((current) =>
                      current ? { ...current, reason: event.target.value } : current,
                    )
                  }
                  maxLength={512}
                  autoComplete="off"
                />
                <p className="text-xs text-muted-foreground">
                  Enter 10 to 512 characters. The reason is retained in operational and audit
                  evidence.
                </p>
              </div>
              <DialogFooter>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setDeliveryDisposition(null)}
                >
                  Cancel
                </Button>
                <Button type="submit">
                  {deliveryDisposition.action === "retry" ? (
                    <RotateCcw className="h-4 w-4" />
                  ) : (
                    <SkipForward className="h-4 w-4" />
                  )}
                  {deliveryDisposition.action === "retry" ? "Retry task" : "Supersede task"}
                </Button>
              </DialogFooter>
            </form>
          ) : null}
        </DialogContent>
      </Dialog>
    </>
  );
}

const deliveryFilters: Array<{ value: ManagerNodeDeliveryStatus | "all"; label: string }> = [
  { value: "all", label: "All" },
  { value: "pending", label: "Pending" },
  { value: "retry_wait", label: "Retry wait" },
  { value: "dead_letter", label: "Dead letter" },
  { value: "delivered", label: "Delivered" },
  { value: "superseded", label: "Superseded" },
];

function ManagerField({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="surface p-4">
      <div className="text-xs uppercase tracking-wider text-muted-foreground">{label}</div>
      <div className="mt-2 text-sm font-medium">{value}</div>
    </div>
  );
}

function ManagerBoundary({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="surface p-6">
      <div className="text-sm font-semibold">{title}</div>
      <p className="mt-2 text-sm text-muted-foreground">{detail}</p>
    </div>
  );
}

function reported(value: string | undefined) {
  const normalized = value?.trim();
  return normalized || "not reported";
}

function reportedList(values: string[] | undefined) {
  return values && values.length > 0 ? values.join(", ") : "not reported";
}

function Stat({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="surface p-5">
      <div className="text-xs uppercase tracking-wider text-muted-foreground">{label}</div>
      <div className="mt-2 text-2xl font-semibold">{value}</div>
    </div>
  );
}

function Bar({ v, color }: { v: number; color: string }) {
  const fill = color === "var(--indigo)" ? "#4B5694" : "#7288AE";
  return (
    <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-muted">
      <div
        className="h-full rounded-full transition-all"
        style={{ width: `${v}%`, background: fill }}
      />
    </div>
  );
}
