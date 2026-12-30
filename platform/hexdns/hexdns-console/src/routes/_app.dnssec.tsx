import { createFileRoute } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { PageHeader } from "@/components/app/PageHeader";
import { StatusBadge } from "@/components/app/StatusBadge";
import { Mono } from "@/components/app/Mono";
import { ConfirmDangerDialog } from "@/components/app/ConfirmDangerDialog";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { toast } from "sonner";
import { useDNSSECStatus, useZones } from "@/lib/api/queries";
import { useAuth } from "@/lib/api/auth";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import {
  dnssecActionPhrase,
  dnssecProviderActionRequest,
  type DNSSECProviderAction,
} from "@/lib/dnssec-workflow";
import { useRoleCapability } from "@/lib/role";
import {
  KeyRound,
  ShieldCheck,
  Download,
  Copy,
  AlertTriangle,
  RefreshCw,
  FileLock2,
  Hourglass,
} from "lucide-react";

export const Route = createFileRoute("/_app/dnssec")({
  head: () => ({
    meta: [
      { title: "DNSSEC — HexDNS" },
      {
        name: "description",
        content:
          "DNSSEC policy, trust anchor export, and resolver validation for HexDNS. Authoritative signing is policy-gated.",
      },
    ],
  }),
  component: DnssecPage,
});

const trustAnchor = {
  zone: ".",
  keyTag: 20326,
  algorithm: "RSASHA256 (8)",
  digestType: "SHA-256 (2)",
  digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
  ttl: 172800,
  source: "IANA root-anchors.xml (2024-07-18)",
};

const validation = [
  {
    id: "v1",
    label: "Root trust anchor loaded",
    ok: true,
    detail: "IANA root-anchors.xml · ed25519 sig verified",
  },
  {
    id: "v2",
    label: "Validator chain reachable",
    ok: true,
    detail: "Unbound · DNSSEC validation mode = on (per-resolver)",
  },
  {
    id: "v3",
    label: "Probe: dnssec-failed.org → SERVFAIL",
    ok: true,
    detail: "expected failure, 412 ms",
  },
  {
    id: "v4",
    label: "Probe: internetsociety.org A + RRSIG",
    ok: true,
    detail: "AD bit set, 188 ms",
  },
  {
    id: "v5",
    label: "Zone signing keys present",
    ok: false,
    detail: "no KSK/ZSK generated for managed zones",
  },
  {
    id: "v6",
    label: "NSEC3 parameters configured",
    ok: false,
    detail: "awaiting signing policy",
  },
];

function DnssecPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const apiMode = isApiMode();
  const canReadZones = !apiMode || can("zones:read");
  const canPlan = useRoleCapability("apply", "dns:plan");
  const canExport = useRoleCapability("apply", "dns:export");
  const canApply = useRoleCapability("apply", "dns:apply");
  const zonesQuery = useZones({ enabled: canReadZones });
  const zones = zonesQuery.data;
  const [selectedZoneId, setSelectedZoneId] = useState(zones[0]?.id ?? "");
  const activeZoneId = selectedZoneId || zones[0]?.id || "";
  const activeZonePath = encodeURIComponent(activeZoneId);
  const dnssecQuery = useDNSSECStatus(activeZoneId);
  const dnssecStatus = dnssecQuery.data;
  const dnssecBundle = objectValue(dnssecStatus);
  const zoneDnssecStatus = objectValue(dnssecBundle.status ?? dnssecStatus);
  const dnssecPolicy = objectValue(dnssecBundle.policy);
  const activeZoneName = textValue(
    zoneDnssecStatus.zoneName ?? dnssecPolicy.zoneName,
    zones.find((zone) => zone.id === activeZoneId)?.name ?? activeZoneId,
  );
  const validationStatusLabel = textValue(
    zoneDnssecStatus.validationStatus ??
      zoneDnssecStatus.validation_status ??
      zoneDnssecStatus.providerStatus ??
      zoneDnssecStatus.provider_status,
    "enabled (resolvers)",
  );
  const [busy, setBusy] = useState<"" | "plan" | "validate" | "trust" | DNSSECProviderAction>("");
  const [confirmAction, setConfirmAction] = useState<DNSSECProviderAction | null>(null);
  const [actionError, setActionError] = useState("");
  const [actionResult, setActionResult] = useState<{
    title: string;
    data: unknown;
  } | null>(null);
  const handleProviderAction = async (action: DNSSECProviderAction) => {
    const result = dnssecProviderActionRequest(activeZoneId, action);
    if ("error" in result) {
      setActionError(result.error);
      toast.error(result.error);
      return;
    }
    setBusy(action);
    setActionError("");
    try {
      const response = await apiRequest(result.request.path, {
        method: result.request.method,
        idempotencyKey: result.request.idempotencyKey,
      });
      setActionResult({
        title: action === "enable" ? "DNSSEC enable result" : "DNSSEC disable result",
        data: response,
      });
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["dnssec", activeZoneId] }),
        queryClient.invalidateQueries({ queryKey: ["ops-status"] }),
      ]);
      setConfirmAction(null);
      toast.success(
        action === "enable" ? "DNSSEC enablement requested" : "DNSSEC disable requested",
      );
    } catch (error) {
      setActionError(apiErrorMessage(error));
      setConfirmAction(null);
      toast.error(action === "enable" ? "DNSSEC enable failed" : "DNSSEC disable failed", {
        description: apiErrorMessage(error),
      });
    } finally {
      setBusy("");
    }
  };
  return (
    <div className="space-y-6">
      <PageHeader
        title="DNSSEC"
        description="Resolver validation, trust anchor custody, and signing policy"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {canReadZones ? (
              <select
                aria-label="DNSSEC zone"
                value={activeZoneId}
                onChange={(event) => setSelectedZoneId(event.target.value)}
                className="h-9 rounded-md border border-input bg-background px-3 text-sm"
              >
                {zones.map((zone) => (
                  <option key={zone.id} value={zone.id}>
                    {zone.name}
                  </option>
                ))}
              </select>
            ) : (
              <input
                aria-label="DNSSEC zone ID"
                value={selectedZoneId}
                onChange={(event) => setSelectedZoneId(event.target.value.trim())}
                placeholder="Manager zone ID"
                className="h-9 w-48 rounded-md border border-input bg-background px-3 font-mono text-sm"
              />
            )}
            {canPlan && (
              <>
                <Button
                  data-testid="action-dnssec-plan"
                  variant="outline"
                  size="sm"
                  disabled={busy === "plan" || !activeZoneId}
                  onClick={async () => {
                    setBusy("plan");
                    setActionError("");
                    try {
                      if (apiMode) {
                        const plan = await apiRequest(
                          `/api/v1/zones/${activeZonePath}/dnssec/plan`,
                          {
                            method: "POST",
                            idempotencyKey: true,
                            body: { algorithm: "ecdsa256", nsecMode: "nsec" },
                          },
                        );
                        setActionResult({ title: "DNSSEC plan", data: plan });
                      }
                      toast.success("DNSSEC plan generated");
                    } catch (error) {
                      setActionError(apiErrorMessage(error));
                    } finally {
                      setBusy("");
                    }
                  }}
                >
                  <FileLock2 className="mr-1.5 h-3.5 w-3.5" /> Plan
                </Button>
                <Button
                  data-testid="action-dnssec-validate"
                  variant="outline"
                  size="sm"
                  disabled={busy === "validate" || !activeZoneId}
                  onClick={async () => {
                    setBusy("validate");
                    setActionError("");
                    try {
                      if (apiMode) {
                        const validation = await apiRequest(
                          `/api/v1/zones/${activeZonePath}/dnssec/validate`,
                          {
                            method: "POST",
                            idempotencyKey: true,
                          },
                        );
                        setActionResult({ title: "DNSSEC validation result", data: validation });
                        await queryClient.invalidateQueries({ queryKey: ["dnssec", activeZoneId] });
                      }
                      toast.success("DNSSEC validation completed");
                    } catch (error) {
                      setActionError(apiErrorMessage(error));
                    } finally {
                      setBusy("");
                    }
                  }}
                >
                  <ShieldCheck className="mr-1.5 h-3.5 w-3.5" /> Validate
                </Button>
              </>
            )}
            {canExport && (
              <Button
                variant="outline"
                size="sm"
                disabled={busy === "trust" || !activeZoneId}
                onClick={async () => {
                  setBusy("trust");
                  setActionError("");
                  try {
                    if (apiMode) {
                      const trustAnchor = await apiRequest(
                        `/api/v1/zones/${activeZonePath}/dnssec/trust-anchor`,
                      );
                      setActionResult({ title: "DNSSEC trust anchor", data: trustAnchor });
                    }
                    toast.success("Trust anchor export requested");
                  } catch (error) {
                    setActionError(apiErrorMessage(error));
                  } finally {
                    setBusy("");
                  }
                }}
              >
                <Download className="mr-1.5 h-3.5 w-3.5" /> Export trust anchor
              </Button>
            )}
            {canApply &&
              (apiMode ? (
                <>
                  <Button
                    data-testid="action-dnssec-enable"
                    size="sm"
                    disabled={busy === "enable" || !activeZoneId}
                    onClick={() => setConfirmAction("enable")}
                  >
                    <ShieldCheck className="mr-1.5 h-3.5 w-3.5" /> Enable
                  </Button>
                  <Button
                    data-testid="action-dnssec-disable"
                    variant="outline"
                    size="sm"
                    disabled={busy === "disable" || !activeZoneId}
                    onClick={() => setConfirmAction("disable")}
                  >
                    <RefreshCw className="mr-1.5 h-3.5 w-3.5" /> Disable
                  </Button>
                </>
              ) : (
                <Button size="sm" disabled title="Signing requires key custody policy">
                  <RefreshCw className="mr-1.5 h-3.5 w-3.5" /> Rotate keys
                </Button>
              ))}
          </div>
        }
      />
      {actionError && (
        <div className="rounded-xl border border-destructive/30 bg-destructive/5 px-4 py-3 text-sm text-destructive">
          {actionError}
        </div>
      )}
      {actionResult && (
        <DNSSECActionResultCard
          title={actionResult.title}
          data={actionResult.data}
          onClear={() => setActionResult(null)}
        />
      )}

      {apiMode ? (
        <ManagerDNSSECStatus
          zoneId={activeZoneId}
          data={dnssecStatus}
          isLoading={dnssecQuery.isLoading}
          isError={dnssecQuery.isError}
          error={dnssecQuery.error}
        />
      ) : (
        <>
          {/* Liquid Glass hero */}
          <section className="glass-shell relative overflow-hidden rounded-2xl border border-white/20 p-6 shadow-[0_30px_80px_-40px_rgba(15,23,42,0.45)]">
            <div className="pointer-events-none absolute inset-0 -z-10 bg-gradient-to-br from-[color:var(--indigo)]/12 via-transparent to-[color:var(--teal)]/10" />
            <div className="flex flex-wrap items-center gap-2">
              <span className="glass-chip text-[11px]">
                <ShieldCheck className="h-3 w-3" /> Validation: {validationStatusLabel}
              </span>
              <span className="glass-chip text-[11px]">
                <KeyRound className="h-3 w-3" /> Authoritative signing: disabled
              </span>
              <SigningBadge />
            </div>
            <h2 className="mt-3 text-2xl font-semibold tracking-tight text-[color:var(--navy)]">
              Authoritative signing is policy-gated
            </h2>
            <p className="mt-1 max-w-[68ch] text-sm text-muted-foreground">
              Resolvers validate the DNSSEC chain using the IANA root trust anchor. HexDNS does
              <strong> not</strong> sign managed zones unless signing policy is enabled. Enable per
              zone only after KSK/ZSK custody, NSEC3 parameters, and rollover controls are approved.
            </p>
          </section>

          <div className="grid gap-4 xl:grid-cols-2">
            {/* Policy / status */}
            <SolidCard title="Policy & status" icon={FileLock2}>
              <dl className="grid grid-cols-[160px_1fr] gap-y-2 text-sm">
                <dt className="text-muted-foreground">Default state</dt>
                <dd>
                  <StatusBadge tone="neutral">disabled</StatusBadge>
                </dd>
                <dt className="text-muted-foreground">Validation (resolvers)</dt>
                <dd>
                  <StatusBadge tone="success">enabled</StatusBadge>
                </dd>
                <dt className="text-muted-foreground">Authoritative signing</dt>
                <dd>
                  <StatusBadge tone="neutral">policy gated</StatusBadge>
                </dd>
                <dt className="text-muted-foreground">Algorithm policy</dt>
                <dd className="text-xs">ECDSAP256SHA256 (13) preferred · RSASHA256 (8) accepted</dd>
                <dt className="text-muted-foreground">NSEC mode</dt>
                <dd className="text-xs">
                  NSEC3 (opt-out off) — planned default when signing enabled
                </dd>
                <dt className="text-muted-foreground">Key custody</dt>
                <dd className="text-xs">
                  2-of-3 quorum (security-lead, sre-lead, ciso) · offline KSK
                </dd>
                <dt className="text-muted-foreground">Rollover policy</dt>
                <dd className="text-xs">
                  ZSK 90d (pre-publish) · KSK 12mo (double-KSK) — automation pending
                </dd>
              </dl>
            </SolidCard>

            {/* Trust anchor */}
            <SolidCard
              title="Root trust anchor"
              icon={ShieldCheck}
              right={<StatusBadge tone="success">loaded</StatusBadge>}
            >
              <dl className="grid grid-cols-[120px_1fr] gap-y-2 text-sm">
                <dt className="text-muted-foreground">Zone</dt>
                <dd>
                  <Mono className="text-xs">{trustAnchor.zone}</Mono>
                </dd>
                <dt className="text-muted-foreground">Key tag</dt>
                <dd className="tabular-nums">{trustAnchor.keyTag}</dd>
                <dt className="text-muted-foreground">Algorithm</dt>
                <dd className="text-xs">{trustAnchor.algorithm}</dd>
                <dt className="text-muted-foreground">Digest type</dt>
                <dd className="text-xs">{trustAnchor.digestType}</dd>
                <dt className="text-muted-foreground">Digest</dt>
                <dd className="flex items-start gap-2">
                  <Mono className="break-all text-[11px]">{trustAnchor.digest}</Mono>
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText(trustAnchor.digest);
                      toast.success("Digest copied");
                    }}
                    className="shrink-0 text-muted-foreground hover:text-foreground"
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </button>
                </dd>
                <dt className="text-muted-foreground">TTL</dt>
                <dd className="text-xs tabular-nums">{trustAnchor.ttl}s</dd>
                <dt className="text-muted-foreground">Source</dt>
                <dd className="text-xs text-muted-foreground">{trustAnchor.source}</dd>
              </dl>
            </SolidCard>

            {/* Validation results */}
            <SolidCard title="Validation result" icon={ShieldCheck}>
              <ul className="divide-y divide-border">
                {validation.map((v) => (
                  <li key={v.id} className="flex items-start gap-3 py-2 text-sm">
                    <span
                      className={cn(
                        "mt-1 h-2 w-2 shrink-0 rounded-full",
                        v.ok ? "bg-[color:var(--success)]" : "bg-muted-foreground/40",
                      )}
                    />
                    <div className="flex-1">
                      <div className="font-medium text-[color:var(--navy)]">{v.label}</div>
                      <div className="text-xs text-muted-foreground">{v.detail}</div>
                    </div>
                  </li>
                ))}
              </ul>
            </SolidCard>

            {/* Key rollover placeholder */}
            <SolidCard
              title="Key rollover"
              icon={RefreshCw}
              right={<StatusBadge tone="neutral">not scheduled</StatusBadge>}
            >
              <div className="rounded-md border border-dashed border-border bg-muted/30 p-4 text-sm">
                <div className="flex items-start gap-3">
                  <Hourglass className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
                  <div className="space-y-1">
                    <div className="font-medium text-[color:var(--navy)]">
                      No rollover in progress
                    </div>
                    <p className="text-xs text-muted-foreground">
                      KSK/ZSK lifecycle automation is scaffolded but disabled. Enable per-zone
                      signing first; rollover UI will surface here with stage (pre-publish → active
                      → revoke), countdowns, and operator quorum.
                    </p>
                    <div className="flex items-center gap-2 pt-2">
                      <Button size="sm" variant="outline" disabled>
                        Schedule rollover
                      </Button>
                      <Button size="sm" variant="ghost" disabled>
                        Emergency revoke
                      </Button>
                    </div>
                  </div>
                </div>
              </div>
            </SolidCard>

            {/* Signing readiness notice */}
            <section className="xl:col-span-2 rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4">
              <div className="flex items-start gap-3">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning)]" />
                <div className="space-y-1">
                  <div className="text-sm font-semibold text-[color:var(--navy)]">
                    Authoritative signing requires policy enablement
                  </div>
                  <p className="text-xs text-muted-foreground">
                    HexDNS validates DNSSEC on resolvers and maintains trust anchor custody.
                    Authoritative zone signing, NSEC3 parameter management, CDS/CDNSKEY publication
                    to parents, and automated KSK/ZSK rollover remain guarded until signing custody
                    policy is approved.
                  </p>
                </div>
              </div>
            </section>
          </div>
        </>
      )}
      <ConfirmDangerDialog
        open={confirmAction !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmAction(null);
        }}
        title={
          confirmAction === "disable"
            ? `Disable DNSSEC for ${activeZoneName}?`
            : `Enable DNSSEC for ${activeZoneName}?`
        }
        description={
          confirmAction === "disable"
            ? "Requests the Manager DNSSEC disable path for this zone. Provider read-back and Manager mutation fences still determine whether the action is retained."
            : "Requests the Manager DNSSEC enable path for this zone. Provider support, read-back and Manager mutation fences still determine whether the action is retained."
        }
        confirmText={confirmAction === "disable" ? "Disable DNSSEC" : "Enable DNSSEC"}
        requirePhrase={dnssecActionPhrase(confirmAction ?? "enable", activeZoneName)}
        onConfirm={async () => {
          if (confirmAction) await handleProviderAction(confirmAction);
        }}
      />
    </div>
  );
}

function ManagerDNSSECStatus({
  zoneId,
  data,
  isLoading,
  isError,
  error,
}: {
  zoneId: string;
  data: unknown;
  isLoading: boolean;
  isError: boolean;
  error: unknown;
}) {
  if (!zoneId) {
    return (
      <section className="rounded-xl border border-border bg-card p-5 shadow-sm">
        <h2 className="text-sm font-semibold text-[color:var(--navy)]">Zone selection required</h2>
        <p className="mt-2 text-sm text-muted-foreground">
          Enter a Manager zone ID to read its DNSSEC policy and provider status. This credential
          does not have permission to list the separate zone inventory.
        </p>
      </section>
    );
  }

  if (isLoading) {
    return (
      <section className="rounded-xl border border-border bg-card p-5 text-sm text-muted-foreground shadow-sm">
        Loading Manager DNSSEC status for <Mono>{zoneId}</Mono>…
      </section>
    );
  }

  if (isError) {
    return (
      <section className="rounded-xl border border-destructive/30 bg-destructive/5 p-5 text-sm text-destructive">
        {apiErrorMessage(error)}
      </section>
    );
  }

  const bundle = objectValue(data);
  const policy = objectValue(bundle.policy);
  const status = objectValue(bundle.status);
  const keys = Array.isArray(bundle.keys) ? bundle.keys : [];
  const warnings = [...stringValues(policy.warnings), ...stringValues(status.warnings)];

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <section className="rounded-xl border border-border bg-card p-5 shadow-sm xl:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-xs font-medium uppercase tracking-[0.14em] text-muted-foreground">
              Manager API
            </div>
            <h2 className="mt-1 text-lg font-semibold text-[color:var(--navy)]">
              DNSSEC status for <Mono>{textValue(status.zoneName, zoneId)}</Mono>
            </h2>
          </div>
          <StatusBadge tone="info">{textValue(status.validationStatus)}</StatusBadge>
        </div>
        <p className="mt-2 text-sm text-muted-foreground">
          Only fields returned by the Manager DNSSEC status endpoint are shown. Resolver probes,
          root-anchor custody and rollover execution are not inferred here.
        </p>
      </section>

      <SolidCard title="Manager policy" icon={FileLock2}>
        <dl className="grid grid-cols-[150px_1fr] gap-y-2 text-sm">
          <dt className="text-muted-foreground">Zone ID</dt>
          <dd>
            <Mono>{textValue(policy.zoneId, zoneId)}</Mono>
          </dd>
          <dt className="text-muted-foreground">Configuration enabled</dt>
          <dd>{booleanValue(bundle.configEnabled)}</dd>
          <dt className="text-muted-foreground">Policy enabled</dt>
          <dd>{booleanValue(policy.enabled)}</dd>
          <dt className="text-muted-foreground">Policy status</dt>
          <dd>{textValue(policy.status)}</dd>
          <dt className="text-muted-foreground">Mode</dt>
          <dd>{textValue(policy.mode)}</dd>
          <dt className="text-muted-foreground">Algorithm</dt>
          <dd>{textValue(policy.algorithm)}</dd>
          <dt className="text-muted-foreground">NSEC mode</dt>
          <dd>{textValue(policy.nsecMode)}</dd>
        </dl>
      </SolidCard>

      <SolidCard title="Manager provider status" icon={ShieldCheck}>
        <dl className="grid grid-cols-[150px_1fr] gap-y-2 text-sm">
          <dt className="text-muted-foreground">Provider status</dt>
          <dd>{textValue(status.providerStatus)}</dd>
          <dt className="text-muted-foreground">Provider supported</dt>
          <dd>{booleanValue(status.providerSupported)}</dd>
          <dt className="text-muted-foreground">Enabled</dt>
          <dd>{booleanValue(status.enabled)}</dd>
          <dt className="text-muted-foreground">Signed</dt>
          <dd>{booleanValue(status.signed)}</dd>
          <dt className="text-muted-foreground">Trust anchor published</dt>
          <dd>{booleanValue(status.trustAnchorPublished)}</dd>
          <dt className="text-muted-foreground">Public key metadata rows</dt>
          <dd>{keys.length}</dd>
        </dl>
      </SolidCard>

      {warnings.length > 0 && (
        <section className="rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4 xl:col-span-2">
          <h3 className="text-sm font-semibold text-[color:var(--navy)]">Manager warnings</h3>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-muted-foreground">
            {warnings.map((warning, index) => (
              <li key={`${warning}-${index}`}>{warning}</li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function DNSSECActionResultCard({
  title,
  data,
  onClear,
}: {
  title: string;
  data: unknown;
  onClear: () => void;
}) {
  return (
    <section className="rounded-xl border border-border bg-card p-5 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="text-xs font-medium uppercase tracking-[0.14em] text-muted-foreground">
            Last action response
          </div>
          <h2 className="mt-1 text-base font-semibold text-[color:var(--navy)]">{title}</h2>
        </div>
        <Button size="sm" variant="ghost" onClick={onClear}>
          Clear
        </Button>
      </div>
      <pre className="mt-3 max-h-80 overflow-auto rounded-md border bg-muted/40 p-3 text-xs">
        {formatDNSSECActionResult(data)}
      </pre>
    </section>
  );
}

function formatDNSSECActionResult(data: unknown): string {
  try {
    return JSON.stringify(data, null, 2);
  } catch {
    return String(data);
  }
}

function objectValue(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function textValue(value: unknown, fallback = "Not returned"): string {
  return typeof value === "string" && value.trim() !== "" ? value : fallback;
}

function booleanValue(value: unknown): string {
  return typeof value === "boolean" ? (value ? "yes" : "no") : "Not returned";
}

function stringValues(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

function SigningBadge() {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/10 px-2 py-0.5 text-[11px] font-medium text-[color:var(--warning)]">
      <Hourglass className="h-3 w-3" /> policy gated
    </span>
  );
}

function SolidCard({
  title,
  icon: Icon,
  right,
  children,
  className,
}: {
  title: string;
  icon: typeof KeyRound;
  right?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={cn("rounded-xl border border-border bg-card p-4 shadow-sm", className)}>
      <header className="mb-3 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <span className="flex h-7 w-7 items-center justify-center rounded-md bg-[color:var(--indigo)]/10 text-[color:var(--indigo)]">
            <Icon className="h-3.5 w-3.5" />
          </span>
          <h3 className="text-sm font-semibold tracking-tight text-[color:var(--navy)]">{title}</h3>
        </div>
        {right}
      </header>
      {children}
    </section>
  );
}
