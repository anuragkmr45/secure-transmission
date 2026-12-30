import { createFileRoute } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { Mono } from "@/components/app/Mono";
import { EmptyState } from "@/components/app/EmptyState";
import { StatusBadge, type StatusTone } from "@/components/app/StatusBadge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import {
  type OIDCIdentityBinding,
  useHexShieldCapabilities,
  useIdentityProviders,
  useOIDCIdentityBindings,
  type HexShieldCapabilities,
  type IdentityProvider,
} from "@/lib/api/queries";
import { isApiMode } from "@/lib/api/config";
import { useAuth } from "@/lib/api/auth";
import { useRoleCapability } from "@/lib/role";
import { oidcBindingFormToPayload } from "@/lib/oidc-bindings";
import { cn } from "@/lib/utils";
import { toast } from "sonner";
import { useState } from "react";
import {
  UserCheck,
  Server,
  KeyRound,
  ShieldCheck,
  Network,
  FileLock2,
  BookOpen,
  Hourglass,
  Ban,
  Copy,
  ExternalLink,
  AlertTriangle,
  Plug,
  GitPullRequestArrow,
  ClipboardCheck,
  Send,
  Plus,
  DatabaseZap,
  RadioTower,
  SearchCheck,
  ShieldAlert,
  Trash2,
  CircleX,
} from "lucide-react";

export const Route = createFileRoute("/_app/integrations")({
  head: () => ({
    meta: [
      { title: "Enterprise integrations — HexDNS" },
      {
        name: "description",
        content:
          "Identity, MFA, IPAM/DHCP and SIEM integration status for HexDNS. Shows only configured deployment status.",
      },
    ],
  }),
  component: IntegrationsPage,
});

type State = "active" | "configurable" | "disabled" | "unavailable";

const integrations: {
  id: string;
  name: string;
  category: string;
  icon: typeof UserCheck;
  state: State;
  summary: string;
  facts: { label: string; value: string }[];
}[] = [
  {
    id: "local-auth",
    name: "Local accounts",
    category: "Identity",
    icon: UserCheck,
    state: "active",
    summary: "Argon2id-hashed local operators with role assignment. Primary auth path today.",
    facts: [
      { label: "Hash", value: "argon2id (m=64MiB, t=3, p=2)" },
      { label: "Operators", value: "7 active · 1 break-glass" },
      { label: "Session", value: "device-bound · idle 15m / max 8h" },
    ],
  },
  {
    id: "ldap",
    name: "LDAP / Active Directory",
    category: "Identity federation",
    icon: Server,
    state: "configurable",
    summary: "Bind and group-search settings are available. No directory is configured.",
    facts: [
      { label: "Bind URI", value: "ldaps://(unset)" },
      { label: "User base", value: "(unset)" },
      { label: "Group base", value: "(unset)" },
      { label: "TLS verify", value: "required (when enabled)" },
    ],
  },
  {
    id: "oidc",
    name: "OIDC",
    category: "Identity federation",
    icon: KeyRound,
    state: "configurable",
    summary: "Issuer and JWKS settings are available. No provider is configured.",
    facts: [
      { label: "Issuer", value: "(unset)" },
      { label: "Client ID", value: "(unset)" },
      { label: "Redirect URI", value: "(unset)" },
      { label: "Scopes", value: "openid profile email groups" },
    ],
  },
  {
    id: "mfa",
    name: "MFA policy",
    category: "Authentication policy",
    icon: ShieldCheck,
    state: "configurable",
    summary: "TOTP enrollment and privileged-action step-up are Manager controlled.",
    facts: [
      { label: "TOTP", value: "encrypted seed enrollment" },
      { label: "Session", value: "server-verified MFA timestamp" },
      { label: "Enforcement", value: "admin privileged actions" },
      { label: "WebAuthn", value: "upstream OIDC/browser-bound assurance" },
    ],
  },
  {
    id: "ipam-dhcp",
    name: "IPAM / DHCP",
    category: "Network sources of truth",
    icon: Network,
    state: "unavailable",
    summary: "Two-way sync with IPAM and DHCP reservations is unconfigured for this deployment.",
    facts: [
      { label: "Direction", value: "bi-directional" },
      { label: "Adapters", value: "phpIPAM, NetBox, Infoblox, ISC Kea" },
      { label: "Status", value: "no endpoint configured" },
    ],
  },
  {
    id: "siem",
    name: "SIEM / audit export",
    category: "Observability",
    icon: FileLock2,
    state: "configurable",
    summary: "Local hash-chained audit log with signed offline export bundle. No live SIEM stream.",
    facts: [
      { label: "Local audit", value: "active · hash-chained, notary-anchored" },
      { label: "Export bundle", value: "operator-initiated, signed" },
      { label: "Syslog/CEF", value: "format defined, transport off" },
      { label: "Splunk/Elastic", value: "no forwarder configured" },
    ],
  },
];

const docs = [
  {
    id: "d1",
    title: "Identity integration overview",
    path: "/docs/integrations/identity.md",
    icon: BookOpen,
  },
  {
    id: "d2",
    title: "LDAP/AD setup (when enabling)",
    path: "/docs/integrations/ldap.md",
    icon: Server,
  },
  {
    id: "d3",
    title: "OIDC setup (when enabling)",
    path: "/docs/integrations/oidc.md",
    icon: KeyRound,
  },
  { id: "d4", title: "MFA policy reference", path: "/docs/integrations/mfa.md", icon: ShieldCheck },
  {
    id: "d5",
    title: "Audit export & SIEM formats",
    path: "/docs/integrations/siem.md",
    icon: FileLock2,
  },
  {
    id: "d6",
    title: "IPAM/DHCP integration",
    path: "/docs/integrations/ipam-dhcp.md",
    icon: Network,
  },
];

function IntegrationsPage() {
  const apiMode = isApiMode();
  const providersQuery = useIdentityProviders();
  const { actor, can } = useAuth();
  const canReadSecurity = !apiMode || can("security:read") || can("*");
  const canReadHexShield = !apiMode || can("hexshield:read") || can("*");
  const hexShieldQuery = useHexShieldCapabilities({ enabled: canReadHexShield });
  const bindingsQuery = useOIDCIdentityBindings({ enabled: apiMode && canReadSecurity });
  const canManageSecurity = useRoleCapability("policy", "security:write");
  const [testingProvider, setTestingProvider] = useState<string | null>(null);
  const [bindingForm, setBindingForm] = useState({ subject: "" });
  const [revokingBinding, setRevokingBinding] = useState<OIDCIdentityBinding | null>(null);

  if (apiMode) {
    const currentUserId = actor?.type === "user" ? actor.id : "";
    return (
      <div className="space-y-6">
        <PageHeader
          title="Enterprise integrations"
          description="Identity-provider foundations reported by Manager API"
        />

        <section className="rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning)]" />
            <div className="space-y-1">
              <div className="text-sm font-semibold text-[color:var(--navy)]">
                Identity-provider foundation only
              </div>
              <p className="text-xs text-muted-foreground">
                Manager reports configuration shape and validation status here. LDAP/OIDC runtime
                login is not proven by a configured or validated result.
              </p>
            </div>
          </div>
        </section>

        <HexShieldLifecyclePanel
          capabilities={hexShieldQuery.data ?? null}
          dataSource={hexShieldQuery.dataSource}
          canRead={canReadHexShield}
        />

        {providersQuery.dataSource === "api-loading" ? (
          <EmptyState title="Loading identity providers" />
        ) : providersQuery.dataSource === "api-error" ? (
          <EmptyState
            title="Identity-provider status unavailable"
            description="Manager API did not return the identity-provider inventory."
          />
        ) : providersQuery.data.length === 0 ? (
          <EmptyState
            title="No identity providers returned"
            description="Manager API returned an empty identity-provider inventory."
          />
        ) : (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {providersQuery.data.map((provider) => (
              <ManagerIntegrationCard
                key={provider.id}
                provider={provider}
                canTest={canManageSecurity}
                testing={testingProvider === provider.id}
                onTest={async () => {
                  setTestingProvider(provider.id);
                  try {
                    const result = await apiRequest<{ status?: string; message?: string }>(
                      `/api/v1/security/identity/providers/${encodeURIComponent(provider.id)}/test`,
                      { method: "POST", idempotencyKey: true },
                    );
                    const status = String(result.status ?? "completed");
                    const message = String(
                      result.message ?? "Manager completed the provider test.",
                    );
                    if (status === "failed") {
                      toast.error(`${provider.name}: ${message}`);
                    } else {
                      toast.success(`${provider.name}: ${status}`, { description: message });
                    }
                  } catch (error) {
                    toast.error(
                      error instanceof Error ? error.message : "Identity-provider test failed",
                    );
                  } finally {
                    setTestingProvider(null);
                  }
                }}
              />
            ))}
          </div>
        )}

        <OIDCBindingsPanel
          bindings={bindingsQuery.data}
          dataSource={bindingsQuery.dataSource}
          canRead={canReadSecurity}
          canManage={canManageSecurity && actor?.type === "user"}
          currentUserId={currentUserId}
          subject={bindingForm.subject}
          onSubjectChange={(subject) => setBindingForm({ subject })}
          onCreate={async () => {
            const result = oidcBindingFormToPayload({
              subject: bindingForm.subject,
              userId: currentUserId,
            });
            if ("error" in result) {
              toast.error(result.error);
              return;
            }
            try {
              await apiRequest("/api/v1/security/identity/oidc-bindings", {
                method: "POST",
                body: result.payload,
                idempotencyKey: true,
              });
              setBindingForm({ subject: "" });
              await bindingsQuery.refetch();
              toast.success("OIDC binding created");
            } catch (error) {
              toast.error("OIDC binding create failed", { description: apiErrorMessage(error) });
            }
          }}
          onRevoke={setRevokingBinding}
        />

        <ConfirmDangerDialog
          open={revokingBinding !== null}
          onOpenChange={(open) => {
            if (!open) setRevokingBinding(null);
          }}
          title="Revoke OIDC binding?"
          description="Revokes this durable subject binding. The immutable issuer and subject history remain retained by Manager."
          confirmText="Revoke binding"
          requirePhrase={revokingBinding?.id.slice(0, 8)}
          onConfirm={async () => {
            if (!revokingBinding) return;
            try {
              await apiRequest(
                `/api/v1/security/identity/oidc-bindings/${encodeURIComponent(revokingBinding.id)}/revoke`,
                { method: "POST", idempotencyKey: true },
              );
              await bindingsQuery.refetch();
              toast.success("OIDC binding revoked");
              setRevokingBinding(null);
            } catch (error) {
              toast.error("OIDC binding revoke failed", { description: apiErrorMessage(error) });
            }
          }}
        />
      </div>
    );
  }

  const counts = integrations.reduce<Record<State, number>>(
    (acc, i) => ({ ...acc, [i.state]: (acc[i.state] ?? 0) + 1 }),
    { active: 0, configurable: 0, disabled: 0, unavailable: 0 },
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Enterprise integrations"
        description="Identity, MFA, IPAM/DHCP and audit export deployment status"
      />

      <HexShieldLifecyclePanel
        capabilities={hexShieldQuery.data ?? null}
        dataSource={hexShieldQuery.dataSource}
        canRead={canReadHexShield}
      />

      {/* Liquid Glass summary */}
      <section className="glass-shell relative overflow-hidden rounded-2xl border border-white/20 p-6 shadow-[0_30px_80px_-40px_rgba(15,23,42,0.45)]">
        <div className="pointer-events-none absolute inset-0 -z-10 bg-gradient-to-br from-[color:var(--indigo)]/12 via-transparent to-[color:var(--teal)]/10" />
        <div className="flex flex-wrap items-center gap-2">
          <StatePill state="active" count={counts.active} />
          <StatePill state="configurable" count={counts.configurable} />
          <StatePill state="disabled" count={counts.disabled} />
          <StatePill state="unavailable" count={counts.unavailable} />
        </div>
        <h2 className="mt-3 text-2xl font-semibold tracking-tight text-[color:var(--navy)]">
          Local auth is the active identity path
        </h2>
        <p className="mt-1 max-w-[70ch] text-sm text-muted-foreground">
          Other integrations show their deployment status plainly. Configurable entries need
          endpoint settings before they can be tested; unavailable entries have no endpoint in this
          deployment.
        </p>
      </section>

      {/* Integration cards */}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {integrations.map((i) => (
          <IntegrationCard key={i.id} i={i} />
        ))}
      </div>

      {/* Honest notice */}
      <section className="rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4">
        <div className="flex items-start gap-3">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning)]" />
          <div className="space-y-1">
            <div className="text-sm font-semibold text-[color:var(--navy)]">
              Connections require configured endpoints
            </div>
            <p className="text-xs text-muted-foreground">
              Test connection actions are enabled only after endpoint settings are configured.
              Enabling LDAP, OIDC, MFA enforcement, or SIEM forwarding requires owner approval and
              custody review.
            </p>
          </div>
        </div>
      </section>

      {/* Docs */}
      <section>
        <h3 className="mb-2 text-sm font-semibold tracking-tight text-[color:var(--navy)]">
          Integration docs
        </h3>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {docs.map((d) => {
            const Icon = d.icon;
            return (
              <div
                key={d.id}
                className="group flex items-start gap-3 rounded-xl border border-border bg-card p-4 transition hover:border-[color:var(--indigo)]/40 hover:shadow-sm"
              >
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[color:var(--indigo)]/10 text-[color:var(--indigo)]">
                  <Icon className="h-4 w-4" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-semibold text-[color:var(--navy)]">{d.title}</div>
                  <Mono className="mt-0.5 block truncate text-[11px] text-muted-foreground">
                    {d.path}
                  </Mono>
                  <div className="mt-3 flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        navigator.clipboard.writeText(d.path);
                        toast.success("Path copied");
                      }}
                    >
                      <Copy className="mr-1.5 h-3 w-3" /> Copy
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => toast.info(`Opening ${d.title}`)}
                    >
                      <ExternalLink className="mr-1.5 h-3 w-3" /> Open
                    </Button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}

const hexShieldLifecycle: {
  label: string;
  status: string;
  tone: StatusTone;
  Icon: typeof GitPullRequestArrow;
  detail: string;
}[] = [
  {
    label: "HexShield request received",
    status: "desired_state_recorded",
    tone: "info",
    Icon: GitPullRequestArrow,
    detail: "Manager accepted a scoped application-record or DNS-01 request.",
  },
  {
    label: "Waiting for approval",
    status: "approval_required",
    tone: "pending",
    Icon: ClipboardCheck,
    detail: "Policy approval is still required before desired DNS may be generated.",
  },
  {
    label: "Waiting for Agent",
    status: "pending_agent_delivery",
    tone: "pending",
    Icon: Send,
    detail: "Desired state exists; this is not proof of live DNS.",
  },
  {
    label: "Applied to primary",
    status: "primary_readback_matched",
    tone: "info",
    Icon: DatabaseZap,
    detail: "The fenced writer applied the complete RRset and primary readback matched.",
  },
  {
    label: "Waiting for secondaries",
    status: "secondary_convergence_pending",
    tone: "pending",
    Icon: RadioTower,
    detail: "Authoritative secondary and gateway answers are still being verified.",
  },
  {
    label: "Authoritative verification passed",
    status: "independently_observed",
    tone: "success",
    Icon: SearchCheck,
    detail: "Independent observer evidence matched the requested complete RRset.",
  },
  {
    label: "Drift detected",
    status: "drift_detected",
    tone: "danger",
    Icon: ShieldAlert,
    detail: "Observed DNS does not match the desired RRset or required transfer state.",
  },
  {
    label: "Cleanup completed",
    status: "cleanup_observed",
    tone: "success",
    Icon: Trash2,
    detail: "DNS-01 cleanup removed the exact challenge value while preserving siblings.",
  },
  {
    label: "Failed with safe reason",
    status: "safe_failure_reported",
    tone: "danger",
    Icon: CircleX,
    detail: "The API returns a bounded failure code and retryable flag.",
  },
];

function HexShieldLifecyclePanel({
  capabilities,
  dataSource,
  canRead,
}: {
  capabilities: HexShieldCapabilities | null;
  dataSource: string;
  canRead: boolean;
}) {
  const unavailable = dataSource === "api-error" || dataSource === "api-disabled" || !canRead;
  const operations = capabilities?.operations ?? [];
  const hasApplicationRecords = operations.includes("RequestApplicationRecord");
  const hasDNS01 =
    operations.includes("RequestDNS01Present") && operations.includes("RequestDNS01Cleanup");
  const contractVersion = capabilities?.contractVersion || "not reported";
  const requestAccepted = capabilities?.requestAccepted || "not reported";

  return (
    <section className="rounded-xl border border-border bg-card p-4 shadow-sm">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold tracking-tight text-[color:var(--navy)]">
              HexShield lifecycle
            </h2>
            <StatusBadge tone={unavailable ? "warning" : "info"} dot>
              {unavailable ? "capabilities unavailable" : "capabilities reported"}
            </StatusBadge>
          </div>
          <p className="mt-1 max-w-[78ch] text-xs text-muted-foreground">
            Application-record and DNS-01 integration states are separated from authoritative DNS
            observation.
          </p>
        </div>
        <div className="grid grid-cols-2 gap-2 text-xs sm:min-w-[280px]">
          <CapabilityFact label="Contract" value={contractVersion} />
          <CapabilityFact label="Accepted" value={requestAccepted} />
          <CapabilityFact
            label="App records"
            value={hasApplicationRecords ? "available" : "not reported"}
          />
          <CapabilityFact label="DNS-01" value={hasDNS01 ? "available" : "not reported"} />
        </div>
      </header>

      {unavailable ? (
        <div className="mt-4 rounded-lg border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-3 text-xs text-muted-foreground">
          Manager HexShield capabilities were not returned for this actor. No live integration
          capability is inferred.
        </div>
      ) : null}

      <div className="mt-4 grid gap-3 md:grid-cols-3">
        {hexShieldLifecycle.map((stage) => {
          const Icon = stage.Icon;
          return (
            <div key={stage.label} className="rounded-lg border border-border bg-background p-3">
              <div className="flex items-start gap-2">
                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[color:var(--indigo)]/10 text-[color:var(--indigo)]">
                  <Icon className="h-4 w-4" />
                </span>
                <div className="min-w-0">
                  <div className="text-sm font-medium text-[color:var(--navy)]">{stage.label}</div>
                  <StatusBadge tone={stage.tone} className="mt-1 normal-case">
                    {stage.status}
                  </StatusBadge>
                </div>
              </div>
              <p className="mt-3 text-xs leading-5 text-muted-foreground">{stage.detail}</p>
            </div>
          );
        })}
      </div>

      <div className="mt-4 grid gap-3 md:grid-cols-2">
        <TruthList
          title="Accepted request does not mean"
          values={
            capabilities?.requestAcceptedDoesNotMean ?? [
              "agent_applied",
              "authoritative_dns_live",
              "converged",
            ]
          }
        />
        <TruthList
          title="Authoritative success requires"
          values={
            capabilities?.authoritativeSuccessRequires ?? [
              "agent_delivery",
              "PowerDNS_readback",
              "secondary_convergence",
              "dnsdist_vip_answer",
              "independent_observer_evidence",
            ]
          }
        />
      </div>
    </section>
  );
}

function CapabilityFact({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border border-border bg-background px-3 py-2">
      <div className="text-[11px] uppercase tracking-[0.12em] text-muted-foreground">{label}</div>
      <Mono className="mt-1 block truncate text-[11px] text-[color:var(--navy)]">{value}</Mono>
    </div>
  );
}

function TruthList({ title, values }: { title: string; values: string[] }) {
  return (
    <div className="rounded-lg border border-border bg-background p-3">
      <h3 className="text-xs font-semibold uppercase tracking-[0.12em] text-muted-foreground">
        {title}
      </h3>
      <div className="mt-2 flex flex-wrap gap-1.5">
        {values.length === 0 ? (
          <StatusBadge tone="warning" className="normal-case">
            not reported
          </StatusBadge>
        ) : (
          values.map((value) => (
            <StatusBadge key={value} tone="neutral" className="normal-case">
              {value}
            </StatusBadge>
          ))
        )}
      </div>
    </div>
  );
}

function OIDCBindingsPanel({
  bindings,
  dataSource,
  canRead,
  canManage,
  currentUserId,
  subject,
  onSubjectChange,
  onCreate,
  onRevoke,
}: {
  bindings: OIDCIdentityBinding[];
  dataSource: string;
  canRead: boolean;
  canManage: boolean;
  currentUserId: string;
  subject: string;
  onSubjectChange: (subject: string) => void;
  onCreate: () => Promise<void>;
  onRevoke: (binding: OIDCIdentityBinding) => void;
}) {
  return (
    <section className="rounded-xl border border-border bg-card p-4 shadow-sm">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-[color:var(--navy)]">OIDC subject bindings</h2>
          <p className="mt-1 max-w-3xl text-xs text-muted-foreground">
            Manager binds a configured issuer subject to an existing HexDNS user. This inventory
            never stores or returns OAuth access, refresh or ID tokens.
          </p>
        </div>
        <StatusBadge tone={canRead ? "neutral" : "warning"} className="normal-case">
          {canRead ? "security:read" : "read denied"}
        </StatusBadge>
      </div>

      <div className="mt-4 grid gap-3 md:grid-cols-[minmax(0,1fr)_minmax(220px,320px)_auto]">
        <div className="grid gap-1.5">
          <Label htmlFor="oidc-binding-subject">OIDC subject</Label>
          <Input
            id="oidc-binding-subject"
            value={subject}
            onChange={(event) => onSubjectChange(event.target.value)}
            disabled={!canManage}
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        <div className="grid gap-1.5">
          <Label>HexDNS user</Label>
          <div className="flex min-h-10 items-center rounded-md border bg-background px-3 text-sm">
            <Mono className="block truncate text-[11px]">{currentUserId || "not available"}</Mono>
          </div>
        </div>
        <div className="flex items-end">
          <Button
            type="button"
            disabled={!canManage || !currentUserId}
            onClick={() => void onCreate()}
          >
            <Plus className="h-4 w-4" />
            Bind subject
          </Button>
        </div>
      </div>

      {!canManage ? (
        <p className="mt-2 text-xs text-muted-foreground">
          Creating or revoking bindings requires a freshly authenticated human user with
          security:write.
        </p>
      ) : null}

      <div className="mt-4 overflow-x-auto rounded-lg border">
        {dataSource === "api-loading" ? (
          <EmptyState title="Loading OIDC bindings" />
        ) : dataSource === "api-error" || !canRead ? (
          <EmptyState
            title="OIDC bindings unavailable"
            description="Manager API did not return the OIDC binding inventory."
          />
        ) : bindings.length === 0 ? (
          <EmptyState
            title="No OIDC bindings returned"
            description="Manager returned an empty durable subject-binding inventory."
          />
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b bg-[color:var(--sand-soft)] text-xs uppercase tracking-wider text-muted-foreground">
                <th className="px-4 py-3 text-left font-medium">Subject</th>
                <th className="px-4 py-3 text-left font-medium">Issuer</th>
                <th className="px-4 py-3 text-left font-medium">User</th>
                <th className="px-4 py-3 text-left font-medium">Status</th>
                <th className="px-4 py-3 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody>
              {bindings.map((binding) => {
                const revoked = binding.status === "revoked" || Boolean(binding.revokedAt);
                const userLabel = binding.displayName || binding.username || binding.userId;
                return (
                  <tr key={binding.id} className="border-b">
                    <td className="px-4 py-3">
                      <Mono className="block max-w-[360px] truncate">{binding.subject}</Mono>
                    </td>
                    <td className="px-4 py-3">
                      <Mono className="block max-w-[360px] truncate">{binding.issuer}</Mono>
                    </td>
                    <td className="px-4 py-3">
                      <div className="min-w-[180px]">
                        <div className="truncate text-sm text-[color:var(--navy)]">{userLabel}</div>
                        <Mono className="block truncate text-[11px]">{binding.userId}</Mono>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge tone={revoked ? "warning" : "success"} className="normal-case">
                        {revoked ? "revoked" : "active"}
                      </StatusBadge>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex justify-end">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={!canManage || revoked}
                          onClick={() => onRevoke(binding)}
                        >
                          <Trash2 className="h-4 w-4" />
                          Revoke
                        </Button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

function ManagerIntegrationCard({
  provider,
  canTest,
  testing,
  onTest,
}: {
  provider: IdentityProvider;
  canTest: boolean;
  testing: boolean;
  onTest: () => Promise<void>;
}) {
  const Icon = provider.type === "ldap" ? Server : provider.type === "oidc" ? KeyRound : UserCheck;
  const state: State = provider.enabled
    ? "active"
    : provider.status === "disabled"
      ? "disabled"
      : "configurable";
  const facts = [
    ["Type", provider.type],
    ["Status", provider.status],
    ["Enabled", provider.enabled ? "yes" : "no"],
    ["Profile", provider.profile],
    ["LDAP URL", provider.ldapUrl],
    ["Issuer URL", provider.issuerUrl],
    ["Base DN", provider.baseDn],
    ["Bind DN", provider.bindDn],
    ["Group mappings", String(provider.groupMappingCount)],
    ["Created", provider.createdAt],
  ].filter(([, value]) => value !== "");

  return (
    <section className="flex h-full flex-col rounded-xl border border-border bg-card p-4 shadow-sm">
      <header className="mb-3 flex items-start justify-between gap-2">
        <div className="flex items-start gap-3">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[color:var(--indigo)]/10 text-[color:var(--indigo)]">
            <Icon className="h-4 w-4" />
          </span>
          <div>
            <h3 className="text-sm font-semibold text-[color:var(--navy)]">{provider.name}</h3>
            <div className="mt-0.5 text-[11px] uppercase tracking-[0.14em] text-muted-foreground">
              Manager identity provider
            </div>
          </div>
        </div>
        <StateBadge state={state} />
      </header>

      {provider.warning && <p className="text-xs text-muted-foreground">{provider.warning}</p>}
      <dl className="mt-3 grid grid-cols-[110px_1fr] gap-y-1.5 text-xs">
        {facts.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="min-w-0 text-[color:var(--navy)]">
              <Mono className="block truncate text-[11px]">{value}</Mono>
            </dd>
          </div>
        ))}
      </dl>

      {canTest && (
        <div className="mt-auto pt-4">
          <Button size="sm" variant="outline" disabled={testing} onClick={() => void onTest()}>
            <Plug className="mr-1.5 h-3 w-3" />
            {testing ? "Testing…" : "Test connection"}
          </Button>
        </div>
      )}
    </section>
  );
}

function IntegrationCard({ i }: { i: (typeof integrations)[number] }) {
  const Icon = i.icon;
  const canTest = i.state === "active";
  return (
    <section className="flex h-full flex-col rounded-xl border border-border bg-card p-4 shadow-sm">
      <header className="mb-3 flex items-start justify-between gap-2">
        <div className="flex items-start gap-3">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[color:var(--indigo)]/10 text-[color:var(--indigo)]">
            <Icon className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <h3 className="text-sm font-semibold tracking-tight text-[color:var(--navy)]">
              {i.name}
            </h3>
            <div className="mt-0.5 text-[11px] uppercase tracking-[0.14em] text-muted-foreground">
              {i.category}
            </div>
          </div>
        </div>
        <StateBadge state={i.state} />
      </header>

      <p className="text-xs text-muted-foreground">{i.summary}</p>

      <dl className="mt-3 grid grid-cols-[110px_1fr] gap-y-1.5 text-xs">
        {i.facts.map((f) => (
          <div key={f.label} className="contents">
            <dt className="text-muted-foreground">{f.label}</dt>
            <dd className="text-[color:var(--navy)]">
              <Mono className="text-[11px]">{f.value}</Mono>
            </dd>
          </div>
        ))}
      </dl>

      <div className="mt-auto flex items-center gap-2 pt-4">
        <Button
          size="sm"
          variant="outline"
          disabled={!canTest}
          title={canTest ? undefined : "Endpoint is unconfigured"}
        >
          <Plug className="mr-1.5 h-3 w-3" /> Test connection
        </Button>
        <Button size="sm" variant="ghost" disabled={i.state === "unavailable"}>
          Configure
        </Button>
      </div>
    </section>
  );
}

function StateBadge({ state }: { state: State }) {
  const map = {
    active: {
      cls: "border-[color:var(--success)]/30 bg-[color:var(--success)]/10 text-[color:var(--success)]",
      Icon: ShieldCheck,
      label: "active",
    },
    configurable: {
      cls: "border-[color:var(--warning)]/30 bg-[color:var(--warning)]/10 text-[color:var(--warning)]",
      Icon: Hourglass,
      label: "configurable",
    },
    disabled: { cls: "border-border bg-muted text-muted-foreground", Icon: Ban, label: "disabled" },
    unavailable: {
      cls: "border-[color:var(--indigo)]/30 bg-[color:var(--indigo)]/10 text-[color:var(--indigo)]",
      Icon: Hourglass,
      label: "unavailable",
    },
  }[state];
  const Icon = map.Icon;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium",
        map.cls,
      )}
    >
      <Icon className="h-3 w-3" /> {map.label}
    </span>
  );
}

function StatePill({ state, count }: { state: State; count: number }) {
  return (
    <span className="glass-chip text-[11px]">
      <StateBadge state={state} />
      <span className="ml-1 tabular-nums opacity-80">{count}</span>
    </span>
  );
}
