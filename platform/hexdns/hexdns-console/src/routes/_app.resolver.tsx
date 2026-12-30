import { createFileRoute } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Mono } from "@/components/app/Mono";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import { EmptyState } from "@/components/app/EmptyState";
import {
  ShieldOff,
  Lock,
  Plus,
  X,
  Network as NetIcon,
  Trash2,
  AlertTriangle,
  RefreshCw,
  Server,
  ShieldCheck,
} from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { audit } from "@/lib/audit";
import { isApiMode } from "@/lib/api/config";
import { apiErrorMessage } from "@/lib/api/client";
import { useCreateResolverPool, useResolverPools } from "@/lib/api/queries";
import { resolverPoolFormToPayload, type ResolverPoolFormState } from "@/lib/resolver-pools";

export const Route = createFileRoute("/_app/resolver")({
  head: () => ({ meta: [{ title: "Resolver — HexDNS" }] }),
  component: ResolverPage,
});

function ResolverPage() {
  const apiMode = isApiMode();
  const [strict, setStrict] = useState(true);
  const [confirmDisableStrict, setConfirmDisableStrict] = useState(false);
  const [networks, setNetworks] = useState(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
  const [confirmRemoveNet, setConfirmRemoveNet] = useState<string | null>(null);
  const [newNet, setNewNet] = useState("");
  const [localZones] = useState([
    "corp.internal",
    "prod.corp.internal",
    "dev.corp.internal",
    "infra.corp.internal",
    "0.10.in-addr.arpa",
  ]);
  const [stubs] = useState([
    { zone: "partner-a.internal", target: "10.99.1.5" },
    { zone: "partner-b.internal", target: "10.99.2.5" },
  ]);
  const [cacheMb, setCacheMb] = useState(512);
  const resolverPoolsQuery = useResolverPools({ enabled: apiMode });
  const createResolverPool = useCreateResolverPool();
  const [resolverForm, setResolverForm] = useState<ResolverPoolFormState>({
    name: "",
    site: "",
    authServers: "",
    trustedCidrs: "",
    strictAirgap: true,
    status: "active",
  });

  const cidrValid = /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(newNet);

  if (apiMode) {
    const pools = resolverPoolsQuery.data ?? [];
    const authServerCount = pools.reduce((sum, pool) => sum + pool.authServers.length, 0);
    const trustedCidrCount = pools.reduce((sum, pool) => sum + pool.trustedCidrs.length, 0);
    const memberCount = pools.reduce((sum, pool) => sum + pool.members.length, 0);
    const strictCount = pools.filter((pool) => pool.strictAirgap).length;
    const unhealthyCount = pools.filter(
      (pool) => !["active", "healthy"].includes(pool.status),
    ).length;

    return (
      <>
        <PageHeader
          title="Resolver"
          description="Unbound recursive resolver policy and network exposure."
        />

        <section className="mb-4 rounded-xl border border-dashed border-border bg-muted/30 p-4 text-sm text-muted-foreground">
          Manager resolver read/write endpoints are not exposed unless the current principal has
          resolver topology permissions. This API view only renders Manager-backed resolver pool
          inventory and create controls returned by the active session.
        </section>

        {resolverPoolsQuery.isError && (
          <section className="mb-4 rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4">
            <div className="flex items-start gap-3">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning)]" />
              <div>
                <div className="text-sm font-semibold">Resolver pools unavailable</div>
                <p className="mt-1 text-xs text-muted-foreground">
                  {apiErrorMessage(resolverPoolsQuery.error)}
                </p>
              </div>
            </div>
          </section>
        )}

        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-5">
          <ResolverMetric
            label="Pools"
            value={pools.length}
            icon={<Server className="h-4 w-4" />}
          />
          <ResolverMetric
            label="Auth servers"
            value={authServerCount}
            icon={<Lock className="h-4 w-4" />}
          />
          <ResolverMetric
            label="Members"
            value={memberCount}
            icon={<NetIcon className="h-4 w-4" />}
          />
          <ResolverMetric
            label="Trusted CIDRs"
            value={trustedCidrCount}
            icon={<ShieldCheck className="h-4 w-4" />}
          />
          <ResolverMetric
            label="Strict pools"
            value={strictCount}
            tone={unhealthyCount > 0 ? "warning" : "default"}
            icon={<ShieldOff className="h-4 w-4" />}
          />
        </div>

        <div className="mt-6 grid gap-4 xl:grid-cols-[1fr_360px]">
          <div className="surface p-5">
            <div className="mb-4 flex items-center justify-between gap-3">
              <div>
                <div className="text-sm font-semibold">Resolver pools</div>
                <div className="text-xs text-muted-foreground">Manager topology inventory</div>
              </div>
              <Button
                size="sm"
                variant="outline"
                disabled={resolverPoolsQuery.isFetching}
                onClick={() => void resolverPoolsQuery.refetch()}
              >
                <RefreshCw
                  className={`h-4 w-4 ${resolverPoolsQuery.isFetching ? "animate-spin" : ""}`}
                />
                Refresh
              </Button>
            </div>
            {pools.length === 0 && !resolverPoolsQuery.isLoading ? (
              <EmptyState
                icon={<ShieldOff className="h-5 w-5" />}
                title="No resolver pools"
                description="Create a Manager resolver pool to populate recursive resolver topology."
              />
            ) : (
              <div className="space-y-3">
                {(resolverPoolsQuery.isLoading ? [] : pools).map((pool) => (
                  <div
                    key={pool.id || `${pool.site}-${pool.name}`}
                    className="rounded-lg border p-4"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="flex items-center gap-2">
                          <div className="text-sm font-semibold">{pool.name}</div>
                          <span className={statusPillClass(pool.status)}>{pool.status}</span>
                          {pool.strictAirgap && (
                            <span className="rounded-full border border-[color:var(--navy)]/20 bg-[color:var(--navy)]/5 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[color:var(--navy)]">
                              strict
                            </span>
                          )}
                        </div>
                        <div className="mt-1 text-xs text-muted-foreground">
                          Site <Mono>{pool.site || "unset"}</Mono>
                        </div>
                      </div>
                      {pool.updatedAt && (
                        <div className="text-right text-xs text-muted-foreground">
                          Updated
                          <div className="font-mono">
                            {new Date(pool.updatedAt).toLocaleString()}
                          </div>
                        </div>
                      )}
                    </div>
                    <div className="mt-4 grid gap-4 md:grid-cols-3">
                      <ResolverList label="Auth servers" values={pool.authServers} />
                      <ResolverList label="Trusted CIDRs" values={pool.trustedCidrs} />
                      <div>
                        <div className="mb-2 text-xs font-medium text-muted-foreground">
                          Members
                        </div>
                        {pool.members.length > 0 ? (
                          <div className="space-y-1.5">
                            {pool.members.map((member) => (
                              <div
                                key={`${pool.id}-${member.nodeId}-${member.address ?? ""}`}
                                className="rounded-md border bg-muted/30 px-2 py-1.5 text-xs"
                              >
                                <div className="flex items-center justify-between gap-2">
                                  <Mono>{member.nodeId || "unknown"}</Mono>
                                  {member.status && (
                                    <span className={statusTextClass(member.status)}>
                                      {member.status}
                                    </span>
                                  )}
                                </div>
                                {member.address && (
                                  <div className="mt-1 text-muted-foreground">
                                    <Mono>{member.address}</Mono>
                                  </div>
                                )}
                              </div>
                            ))}
                          </div>
                        ) : (
                          <div className="text-xs text-muted-foreground">No members</div>
                        )}
                      </div>
                    </div>
                  </div>
                ))}
                {resolverPoolsQuery.isLoading && (
                  <div className="rounded-lg border p-4 text-sm text-muted-foreground">
                    Loading resolver pools...
                  </div>
                )}
              </div>
            )}
          </div>

          <form
            className="surface p-5"
            onSubmit={async (event) => {
              event.preventDefault();
              const result = resolverPoolFormToPayload(resolverForm);
              if (result.error) {
                toast.error(result.error);
                return;
              }
              try {
                const pool = await createResolverPool.mutateAsync(result.payload);
                toast.success("Resolver pool created", {
                  description: `${pool.name} is available in Manager topology.`,
                });
                setResolverForm({
                  name: "",
                  site: "",
                  authServers: "",
                  trustedCidrs: "",
                  strictAirgap: true,
                  status: "active",
                });
              } catch (error) {
                toast.error("Resolver pool creation failed", {
                  description: apiErrorMessage(error),
                });
              }
            }}
          >
            <div className="mb-4">
              <div className="text-sm font-semibold">Create pool</div>
              <div className="text-xs text-muted-foreground">Manager topology write</div>
            </div>
            <div className="space-y-3">
              <ResolverField label="Name">
                <Input
                  value={resolverForm.name}
                  onChange={(event) =>
                    setResolverForm((current) => ({ ...current, name: event.target.value }))
                  }
                  placeholder="core-resolvers"
                />
              </ResolverField>
              <ResolverField label="Site">
                <Input
                  value={resolverForm.site}
                  onChange={(event) =>
                    setResolverForm((current) => ({ ...current, site: event.target.value }))
                  }
                  placeholder="iad-1"
                />
              </ResolverField>
              <ResolverField label="Auth servers">
                <textarea
                  value={resolverForm.authServers}
                  onChange={(event) =>
                    setResolverForm((current) => ({
                      ...current,
                      authServers: event.target.value,
                    }))
                  }
                  placeholder="10.20.0.10, 10.20.0.11"
                  className="min-h-20 w-full rounded-md border bg-background px-3 py-2 font-mono text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
              </ResolverField>
              <ResolverField label="Trusted CIDRs">
                <textarea
                  value={resolverForm.trustedCidrs}
                  onChange={(event) =>
                    setResolverForm((current) => ({
                      ...current,
                      trustedCidrs: event.target.value,
                    }))
                  }
                  placeholder="10.0.0.0/8"
                  className="min-h-20 w-full rounded-md border bg-background px-3 py-2 font-mono text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
              </ResolverField>
              <div className="flex items-center justify-between gap-3 rounded-md border bg-muted/30 px-3 py-2.5">
                <div>
                  <div className="text-sm font-medium">Strict airgap</div>
                  <div className="text-xs text-muted-foreground">Unknown zones return REFUSED</div>
                </div>
                <Switch
                  checked={resolverForm.strictAirgap}
                  onCheckedChange={(value) =>
                    setResolverForm((current) => ({ ...current, strictAirgap: value }))
                  }
                />
              </div>
              <ResolverField label="Status">
                <select
                  value={resolverForm.status}
                  onChange={(event) =>
                    setResolverForm((current) => ({ ...current, status: event.target.value }))
                  }
                  className="h-10 w-full rounded-md border bg-background px-3 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <option value="active">active</option>
                  <option value="degraded">degraded</option>
                  <option value="disabled">disabled</option>
                </select>
              </ResolverField>
              <Button className="w-full" disabled={createResolverPool.isPending}>
                <Plus className="h-4 w-4" />
                {createResolverPool.isPending ? "Creating..." : "Create resolver pool"}
              </Button>
            </div>
          </form>
        </div>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Resolver"
        description="Unbound recursive resolver policy and network exposure."
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="surface p-5 lg:col-span-2">
          <div className="flex items-start gap-3">
            <div className="rounded-lg bg-[color:var(--navy)]/5 p-2 text-[color:var(--navy)]">
              <ShieldOff className="h-5 w-5" />
            </div>
            <div className="flex-1">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-semibold">Strict air-gapped mode</div>
                  <div className="text-xs text-muted-foreground">
                    Recommended for isolated environments
                  </div>
                </div>
                <Switch
                  checked={strict}
                  onCheckedChange={(v) => {
                    if (!v) {
                      setConfirmDisableStrict(true);
                      return;
                    }
                    setStrict(true);
                    audit("carol@corp", "resolver.strict.enable", "resolver", "low");
                    toast.success("Strict mode enabled", {
                      description: "External forwarding disabled · unknown zones return REFUSED",
                    });
                  }}
                />
              </div>
              {strict && (
                <div className="mt-3 rounded-md border border-[color:var(--steel)]/30 bg-[color:var(--sand-soft)] p-3 text-xs text-muted-foreground">
                  <div className="mb-1 font-medium text-foreground">When strict mode is on</div>
                  <ul className="list-disc space-y-0.5 pl-5">
                    <li>
                      External DNS forwarding is <b>disabled</b>.
                    </li>
                    <li>
                      Unknown zones return <Mono>REFUSED</Mono> (not <Mono>SERVFAIL</Mono>).
                    </li>
                    <li>
                      Root hints are not loaded; resolution is limited to local zones and configured
                      stubs.
                    </li>
                    <li>DoT / DoH / DoQ outbound is hard-blocked at dnsdist edges.</li>
                  </ul>
                </div>
              )}
            </div>
          </div>
        </div>

        <div className="surface p-5">
          <div className="text-sm font-semibold">Cache</div>
          <div className="mt-3 space-y-3 text-sm">
            <Row label="Cache size">
              <div className="flex items-center gap-2">
                <Input
                  type="number"
                  value={cacheMb}
                  onChange={(e) => setCacheMb(Number(e.target.value))}
                  className="h-8 w-24 font-mono"
                />
                <span className="text-xs text-muted-foreground">MB</span>
              </div>
            </Row>
            <Row label="Negative TTL">
              <Mono>30s</Mono>
            </Row>
            <Row label="Prefetching">
              <Switch defaultChecked />
            </Row>
            <Row label="Query logging">
              <Switch />
            </Row>
          </div>
        </div>
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-2">
        <div className="surface p-5">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <div className="text-sm font-semibold">Trusted client networks</div>
              <div className="text-xs text-muted-foreground">
                Only these CIDRs can query the resolver.
              </div>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {networks.map((n) => (
              <span
                key={n}
                className="inline-flex items-center gap-1.5 rounded-md border bg-[color:var(--sand-soft)] px-2 py-1 font-mono text-xs"
              >
                {n}
                <button
                  aria-label={`Remove ${n}`}
                  onClick={() => setConfirmRemoveNet(n)}
                  className="text-muted-foreground hover:text-destructive"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
            {networks.length === 0 && (
              <span className="text-xs text-muted-foreground">
                No trusted networks — resolver is unreachable.
              </span>
            )}
          </div>
          <div className="mt-3 flex gap-2">
            <Input
              value={newNet}
              onChange={(e) => setNewNet(e.target.value)}
              placeholder="10.10.0.0/24"
              className="font-mono"
              aria-invalid={newNet.length > 0 && !cidrValid}
            />
            <Button
              disabled={!cidrValid}
              onClick={() => {
                setNetworks([...networks, newNet]);
                audit("carol@corp", "resolver.acl.add", newNet, "medium", null, { cidr: newNet });
                setNewNet("");
                toast.success("Network added", {
                  description: "Audit event recorded · effective immediately",
                });
              }}
            >
              <Plus className="h-4 w-4" /> Add
            </Button>
          </div>
          {newNet.length > 0 && !cidrValid && (
            <div className="mt-1.5 text-xs text-destructive">
              Enter a valid IPv4 CIDR (e.g. <span className="font-mono">10.10.0.0/24</span>).
            </div>
          )}
        </div>

        <div className="surface p-5">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <div className="text-sm font-semibold">Local zones</div>
              <div className="text-xs text-muted-foreground">
                Served authoritatively to clients.
              </div>
            </div>
          </div>
          <ul className="divide-y text-sm">
            {localZones.map((z) => (
              <li key={z} className="flex items-center justify-between py-2.5">
                <Mono>{z}</Mono>
                <span className="text-xs text-[color:var(--success)]">active</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="surface p-5">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <div className="text-sm font-semibold">Stub / forward zones</div>
              <div className="text-xs text-muted-foreground">
                Delegated to upstream internal servers.
              </div>
            </div>
            <Button size="sm" variant="outline">
              <Plus className="h-4 w-4" /> Add stub
            </Button>
          </div>
          <ul className="divide-y text-sm">
            {stubs.map((s) => (
              <li key={s.zone} className="flex items-center justify-between py-2.5">
                <div className="flex items-center gap-2">
                  <NetIcon className="h-3.5 w-3.5 text-muted-foreground" />
                  <Mono>{s.zone}</Mono>
                </div>
                <div className="flex items-center gap-3 text-xs">
                  <Mono>{s.target}</Mono>
                  <button className="text-muted-foreground hover:text-destructive">
                    <Trash2 className="h-3 w-3" />
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </div>

        <div className="surface p-5">
          <div className="mb-3 text-sm font-semibold">Secure DNS</div>
          <div className="space-y-2">
            {[
              { p: "DoT (DNS over TLS)" },
              { p: "DoH (DNS over HTTPS)" },
              { p: "DoQ (DNS over QUIC)" },
            ].map((x) => (
              <div
                key={x.p}
                className="flex items-center justify-between rounded-md border bg-muted/30 px-3 py-2.5 text-sm"
              >
                <div className="flex items-center gap-2">
                  <Lock className="h-3.5 w-3.5 text-muted-foreground" />
                  {x.p}
                </div>
                <span className="rounded-full border bg-card px-2 py-0.5 text-[10px] uppercase tracking-wide text-muted-foreground">
                  Coming soon
                </span>
              </div>
            ))}
            <p className="text-xs text-muted-foreground">
              Encrypted client transports require certificate distribution to clients and are
              scheduled for the 1.9 release.
            </p>
          </div>
        </div>
      </div>

      <ConfirmDangerDialog
        open={confirmDisableStrict}
        onOpenChange={setConfirmDisableStrict}
        title="Disable strict air-gapped mode?"
        description="The resolver will start forwarding to upstream nameservers and will return SERVFAIL for unknown zones instead of REFUSED. This is a high-risk change and is logged to the audit trail."
        confirmText="Disable strict mode"
        requirePhrase="DISABLE STRICT"
        onConfirm={() => {
          setStrict(false);
          audit(
            "carol@corp",
            "resolver.strict.disable",
            "resolver",
            "high",
            { strict: true },
            { strict: false },
          );
          toast.success("Strict mode disabled", {
            description: "Change recorded in audit · review in /audit",
          });
          setConfirmDisableStrict(false);
        }}
      />

      <ConfirmDangerDialog
        open={!!confirmRemoveNet}
        onOpenChange={(v) => !v && setConfirmRemoveNet(null)}
        title="Remove trusted network?"
        description={`Clients in ${confirmRemoveNet ?? ""} will no longer be able to query the resolver. This change applies immediately to all edge nodes.`}
        confirmText="Remove network"
        onConfirm={() => {
          if (!confirmRemoveNet) return;
          setNetworks(networks.filter((x) => x !== confirmRemoveNet));
          audit(
            "carol@corp",
            "resolver.acl.remove",
            confirmRemoveNet,
            "medium",
            { cidr: confirmRemoveNet },
            null,
          );
          toast.success("Network removed", { description: "Audit event recorded" });
          setConfirmRemoveNet(null);
        }}
      />
    </>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-muted-foreground">{label}</span>
      {children}
    </div>
  );
}

function ResolverMetric({
  label,
  value,
  icon,
  tone = "default",
}: {
  label: string;
  value: number;
  icon: React.ReactNode;
  tone?: "default" | "warning";
}) {
  return (
    <div
      className={`surface p-4 ${
        tone === "warning" ? "border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5" : ""
      }`}
    >
      <div className="flex items-center justify-between gap-3">
        <div>
          <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
            {label}
          </div>
          <div className="mt-1 text-2xl font-semibold">{value}</div>
        </div>
        <div className="rounded-lg bg-muted p-2 text-muted-foreground">{icon}</div>
      </div>
    </div>
  );
}

function ResolverList({ label, values }: { label: string; values: string[] }) {
  return (
    <div>
      <div className="mb-2 text-xs font-medium text-muted-foreground">{label}</div>
      {values.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {values.map((value) => (
            <Mono key={value} className="rounded-md border bg-muted/30 px-2 py-1 text-xs">
              {value}
            </Mono>
          ))}
        </div>
      ) : (
        <div className="text-xs text-muted-foreground">None</div>
      )}
    </div>
  );
}

function ResolverField({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="grid gap-1.5 text-sm">
      <span className="text-xs font-medium text-muted-foreground">{label}</span>
      {children}
    </label>
  );
}

function statusPillClass(status: string) {
  const normalized = status.toLowerCase();
  if (normalized === "active" || normalized === "healthy") {
    return "rounded-full border border-[color:var(--success)]/20 bg-[color:var(--success)]/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[color:var(--success)]";
  }
  if (normalized === "disabled") {
    return "rounded-full border bg-muted px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-muted-foreground";
  }
  return "rounded-full border border-[color:var(--warning)]/20 bg-[color:var(--warning)]/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[color:var(--warning)]";
}

function statusTextClass(status: string) {
  const normalized = status.toLowerCase();
  if (normalized === "active" || normalized === "healthy") return "text-[color:var(--success)]";
  if (normalized === "disabled") return "text-muted-foreground";
  return "text-[color:var(--warning)]";
}
