import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { PageHeader } from "@/components/app/PageHeader";
import { StatusBadge } from "@/components/app/StatusBadge";
import { Mono } from "@/components/app/Mono";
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
import { cn } from "@/lib/utils";
import { toast } from "sonner";
import { useSecureDNSStatus } from "@/lib/api/queries";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import { useQueryClient } from "@tanstack/react-query";
import { Lock, Globe, Radio, ShieldCheck, AlertTriangle, Hourglass, Ban, Copy } from "lucide-react";

export const Route = createFileRoute("/_app/secure-dns")({
  head: () => ({
    meta: [
      { title: "Secure DNS (DoT/DoH/DoQ) — HexDNS" },
      {
        name: "description",
        content:
          "Encrypted DNS transports (DoT, DoH, DoQ) status. Policy-gated listeners require explicit operator enablement; classic DNS on port 53 remains primary.",
      },
    ],
  }),
  component: SecureDnsPage,
});

type Tone = "neutral" | "success" | "warning" | "danger" | "info";

type SecureDNSPolicy = {
  id?: string;
  name?: string;
  enabled?: boolean;
  mode?: string;
  site?: string;
  protocols?: string[];
  status?: string;
  warnings?: string[];
};

type SecureDNSListener = {
  id?: string;
  name?: string;
  site?: string;
  service?: string;
  protocol?: string;
  address?: string;
  port?: number;
  path?: string;
  enabled?: boolean;
  supported?: boolean;
  status?: string;
  warnings?: string[];
};

type SecureDNSCertificate = {
  id?: string;
  name?: string;
  commonName?: string;
  sans?: string[];
  issuer?: string;
  fingerprint?: string;
  notAfter?: string;
  status?: string;
};

type SecureDNSProbeResult = {
  id?: string;
  listenerId?: string;
  protocol?: string;
  status?: string;
  supported?: boolean;
  message?: string;
  latencyMs?: number;
  checkedAt?: string;
};

type SecureDNSCertificateLifecycle = {
  owner?: string;
  hexDnsRole?: string;
  supportsIssue?: boolean;
  supportsRenewal?: boolean;
  supportsRevocation?: boolean;
  acmeDns01TxtOnly?: boolean;
};

type SecureDNSStatus = {
  enabled?: boolean;
  policies?: SecureDNSPolicy[];
  listeners?: SecureDNSListener[];
  certificates?: SecureDNSCertificate[];
  certificateLifecycle?: SecureDNSCertificateLifecycle;
  recentProbeResults?: SecureDNSProbeResult[];
  supportedProtocols?: string[];
  unsupportedProtocols?: string[];
  warnings?: string[];
};

const transports: {
  id: string;
  name: string;
  spec: string;
  port: string;
  state: "planned" | "rendered" | "unsupported";
  listener: { ok: boolean; addr: string };
  notes: string;
}[] = [
  {
    id: "dot",
    name: "DNS-over-TLS (DoT)",
    spec: "RFC 7858",
    port: "tcp/853",
    state: "rendered",
    listener: { ok: false, addr: "0.0.0.0:853 (config rendered, not bound)" },
    notes: "dnsdist listener block generated; pending operator enable + cert binding.",
  },
  {
    id: "doh",
    name: "DNS-over-HTTPS (DoH)",
    spec: "RFC 8484",
    port: "tcp/443 /dns-query",
    state: "rendered",
    listener: { ok: false, addr: "0.0.0.0:443 /dns-query (config rendered, not bound)" },
    notes: "HTTP/2 path /dns-query reserved; HTTP/3 ALPN not advertised.",
  },
  {
    id: "doq",
    name: "DNS-over-QUIC (DoQ)",
    spec: "RFC 9250",
    port: "udp/853",
    state: "unsupported",
    listener: { ok: false, addr: "—" },
    notes: "Unavailable in this deployment: the dnsdist build lacks QUIC listener support.",
  },
];

const certificate = {
  subject: "CN=dns.internal.hexdns.local",
  san: [
    "dns.internal.hexdns.local",
    "dns-dc1.internal.hexdns.local",
    "dns-dc2.internal.hexdns.local",
  ],
  issuer: "Site PKI fixture (unverified)",
  notAfter: "2026-12-04T00:00:00Z",
  fingerprint: "sha256:7d1f8e2c4b9a3f6d0e5c8b7a6f5e4d3c2b1a09887766554433221100ffeedd11",
  state: "fixture, not bound",
};

function SecureDnsPage() {
  const canPlanListener = useRoleCapability("apply", "dns:apply");
  const canValidateListener = useRoleCapability("apply", "dns:plan");
  const apiMode = isApiMode();
  const queryClient = useQueryClient();
  const secureDnsQuery = useSecureDNSStatus();
  const secureDnsStatus = secureDnsQuery.data as SecureDNSStatus;
  const [listenerOpen, setListenerOpen] = useState(false);
  const [listenerError, setListenerError] = useState("");
  const [busy, setBusy] = useState<"" | "create" | "validate">("");
  const [listenerForm, setListenerForm] = useState({
    name: "edge-dot",
    protocol: "dot",
    site: "DC1",
    service: "dnsdist",
    address: "0.0.0.0",
    port: "853",
    certFile: "/etc/hexdns/tls/dns.crt",
    keyFile: "/etc/hexdns/tls/dns.key",
    caFile: "/etc/hexdns/tls/ca.crt",
    path: "/dns-query",
  });
  return (
    <div className="space-y-6">
      <PageHeader
        title="Secure DNS"
        description="Encrypted transports (DoT / DoH / DoQ) are policy controlled; classic DNS remains primary"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {(canPlanListener || canValidateListener) && (
              <>
                {canPlanListener && (
                  <Button size="sm" variant="outline" onClick={() => setListenerOpen(true)}>
                    <Lock className="mr-1.5 h-3.5 w-3.5" /> Plan listener
                  </Button>
                )}
                {canValidateListener && (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy === "validate" || !secureDnsStatus?.listeners?.[0]?.id}
                    onClick={async () => {
                      const listenerId = secureDnsStatus?.listeners?.[0]?.id;
                      if (!listenerId) return;
                      setBusy("validate");
                      try {
                        if (isApiMode()) {
                          await apiRequest(`/api/v1/secure-dns/listeners/${listenerId}/validate`, {
                            method: "POST",
                            idempotencyKey: true,
                          });
                          await queryClient.invalidateQueries({ queryKey: ["secure-dns-status"] });
                        }
                        toast.success("Secure DNS listener validation completed");
                      } catch (error) {
                        toast.error("Secure DNS validation failed", {
                          description: apiErrorMessage(error),
                        });
                      } finally {
                        setBusy("");
                      }
                    }}
                  >
                    <ShieldCheck className="mr-1.5 h-3.5 w-3.5" /> Validate listener
                  </Button>
                )}
              </>
            )}
          </div>
        }
      />

      {!apiMode && (
        <section className="glass-shell relative overflow-hidden rounded-2xl border border-white/20 p-6 shadow-[0_30px_80px_-40px_rgba(15,23,42,0.45)]">
          <div className="pointer-events-none absolute inset-0 -z-10 bg-gradient-to-br from-[color:var(--indigo)]/12 via-transparent to-[color:var(--teal)]/10" />
          <div className="flex flex-wrap items-center gap-2">
            <span className="glass-chip text-[11px]">
              <ShieldCheck className="h-3 w-3" /> Classic DNS on udp/tcp 53: primary
            </span>
            <span className="glass-chip text-[11px]">
              <Lock className="h-3 w-3" /> Walkthrough status: disabled
            </span>
            <PolicyBadge />
            <TransportBadge label="DoT / DoH listeners" />
          </div>
          <h2 className="mt-3 text-2xl font-semibold tracking-tight text-[color:var(--navy)]">
            Encrypted DNS requires operator enablement
          </h2>
          <p className="mt-1 max-w-[68ch] text-sm text-muted-foreground">
            Classic DNS over port 53 remains the primary transport for HexDNS. DoT and DoH
            configuration is <em>rendered</em> into dnsdist but not bound; DoQ is not supported in
            this walkthrough. No encrypted listener is accepting traffic until an operator
            explicitly enables it with a bound certificate.
          </p>
        </section>
      )}

      <Dialog open={canPlanListener && listenerOpen} onOpenChange={setListenerOpen}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>Plan secure DNS listener</DialogTitle>
            <DialogDescription>
              Creates gated listener metadata. Certificate inputs are file paths only; never paste
              private key material into this form.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="grid gap-1.5">
                <Label htmlFor="secure-name">Name</Label>
                <Input
                  id="secure-name"
                  value={listenerForm.name}
                  onChange={(event) =>
                    setListenerForm((current) => ({ ...current, name: event.target.value }))
                  }
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="secure-protocol">Protocol</Label>
                <select
                  id="secure-protocol"
                  value={listenerForm.protocol}
                  onChange={(event) =>
                    setListenerForm((current) => ({
                      ...current,
                      protocol: event.target.value,
                      port:
                        event.target.value === "doh"
                          ? "443"
                          : event.target.value === "doq"
                            ? "853"
                            : "853",
                    }))
                  }
                  className="h-10 rounded-md border border-input bg-background px-3 text-sm"
                >
                  <option value="dot">DoT</option>
                  <option value="doh">DoH</option>
                  <option value="doq">DoQ</option>
                </select>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="secure-site">Site</Label>
                <Input
                  id="secure-site"
                  value={listenerForm.site}
                  onChange={(event) =>
                    setListenerForm((current) => ({ ...current, site: event.target.value }))
                  }
                />
              </div>
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="grid gap-1.5">
                <Label htmlFor="secure-address">Address</Label>
                <Input
                  id="secure-address"
                  value={listenerForm.address}
                  onChange={(event) =>
                    setListenerForm((current) => ({ ...current, address: event.target.value }))
                  }
                  className="font-mono"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="secure-port">Port</Label>
                <Input
                  id="secure-port"
                  inputMode="numeric"
                  value={listenerForm.port}
                  onChange={(event) =>
                    setListenerForm((current) => ({ ...current, port: event.target.value }))
                  }
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="secure-path">DoH path</Label>
                <Input
                  id="secure-path"
                  value={listenerForm.path}
                  onChange={(event) =>
                    setListenerForm((current) => ({ ...current, path: event.target.value }))
                  }
                  disabled={listenerForm.protocol !== "doh"}
                />
              </div>
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              {(["certFile", "keyFile", "caFile"] as const).map((field) => (
                <div key={field} className="grid gap-1.5">
                  <Label htmlFor={`secure-${field}`}>{field}</Label>
                  <Input
                    id={`secure-${field}`}
                    value={listenerForm[field]}
                    onChange={(event) =>
                      setListenerForm((current) => ({ ...current, [field]: event.target.value }))
                    }
                    className="font-mono text-xs"
                  />
                </div>
              ))}
            </div>
            {listenerError && <p className="text-sm text-destructive">{listenerError}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setListenerOpen(false)}>
              Cancel
            </Button>
            <Button
              disabled={busy === "create"}
              onClick={async () => {
                const port = Number(listenerForm.port);
                const fileInputs = [
                  listenerForm.certFile,
                  listenerForm.keyFile,
                  listenerForm.caFile,
                ];
                if (!listenerForm.name.trim()) {
                  setListenerError("Listener name is required.");
                  return;
                }
                if (!Number.isFinite(port) || port <= 0 || port > 65535) {
                  setListenerError("Port must be between 1 and 65535.");
                  return;
                }
                if (fileInputs.some((value) => /-----BEGIN/i.test(value))) {
                  setListenerError("Certificate fields accept file paths only, not PEM material.");
                  return;
                }
                setBusy("create");
                setListenerError("");
                try {
                  if (isApiMode()) {
                    await apiRequest("/api/v1/secure-dns/listeners", {
                      method: "POST",
                      idempotencyKey: true,
                      body: {
                        name: listenerForm.name.trim(),
                        protocol: listenerForm.protocol,
                        site: listenerForm.site.trim(),
                        service: listenerForm.service,
                        address: listenerForm.address.trim(),
                        port,
                        certFile: listenerForm.certFile.trim(),
                        keyFile: listenerForm.keyFile.trim(),
                        caFile: listenerForm.caFile.trim(),
                        path: listenerForm.path.trim() || "/dns-query",
                        enabled: false,
                      },
                    });
                    await queryClient.invalidateQueries({ queryKey: ["secure-dns-status"] });
                  }
                  toast.success("Secure DNS listener planned", {
                    description: "Listener remains inactive until explicit operator enablement.",
                  });
                  setListenerOpen(false);
                } catch (error) {
                  setListenerError(apiErrorMessage(error));
                } finally {
                  setBusy("");
                }
              }}
            >
              {busy === "create" ? "Planning…" : "Plan listener"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {apiMode ? (
        <ManagerSecureDNSState
          status={secureDnsStatus}
          loading={secureDnsQuery.isLoading}
          failed={secureDnsQuery.isError}
        />
      ) : (
        <>
          <section
            data-testid="secure-dns-walkthrough-notice"
            className="rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4"
          >
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone="warning">Walkthrough · Unverified</StatusBadge>
              <span className="text-xs font-medium text-[color:var(--navy)]">
                Certificate data is a fixed training fixture
              </span>
            </div>
            <p className="mt-2 max-w-[90ch] text-xs text-muted-foreground">
              This mock view is not proof of a bound listener, certificate issuance, or rotation.
              Application and secure-DNS certificates are issued, installed, renewed, and revoked by
              the approved site PKI, SecureCommKit, or HexShield trust plane. HexDNS only publishes
              a temporary <code>_acme-challenge</code> TXT proof when an authorized DNS-01
              automation flow requests it.
            </p>
          </section>

          {/* Transport cards */}
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {transports.map((t) => (
              <TransportCard key={t.id} t={t} />
            ))}
          </div>

          {/* Certificate + listener detail */}
          <div className="grid gap-4 xl:grid-cols-2">
            <SolidCard
              title="Certificate status · walkthrough fixture"
              icon={ShieldCheck}
              right={<StatusBadge tone="warning">{certificate.state}</StatusBadge>}
            >
              <dl className="grid grid-cols-[110px_1fr] gap-y-2 text-sm">
                <dt className="text-muted-foreground">Subject</dt>
                <dd>
                  <Mono className="text-xs">{certificate.subject}</Mono>
                </dd>
                <dt className="text-muted-foreground">SAN</dt>
                <dd className="space-y-1">
                  {certificate.san.map((s) => (
                    <Mono key={s} className="block text-[11px]">
                      {s}
                    </Mono>
                  ))}
                </dd>
                <dt className="text-muted-foreground">Issuer</dt>
                <dd className="text-xs">{certificate.issuer}</dd>
                <dt className="text-muted-foreground">Not after</dt>
                <dd className="text-xs tabular-nums">{certificate.notAfter}</dd>
                <dt className="text-muted-foreground">SHA-256</dt>
                <dd className="flex items-start gap-2">
                  <Mono className="break-all text-[11px]">{certificate.fingerprint}</Mono>
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText(certificate.fingerprint);
                      toast.success("Fingerprint copied");
                    }}
                    className="shrink-0 text-muted-foreground hover:text-foreground"
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </button>
                </dd>
              </dl>
            </SolidCard>

            <SolidCard title="Listener status" icon={Radio}>
              <ul className="divide-y divide-border text-sm">
                <li className="flex items-center justify-between py-2">
                  <div className="flex items-center gap-2">
                    <Globe className="h-3.5 w-3.5 text-muted-foreground" />
                    <span>Classic DNS · udp/tcp 53</span>
                  </div>
                  <StatusBadge tone="success" dot>
                    bound · primary
                  </StatusBadge>
                </li>
                <li className="flex items-center justify-between py-2">
                  <div className="flex items-center gap-2">
                    <Lock className="h-3.5 w-3.5 text-muted-foreground" />
                    <span>DoT · tcp 853</span>
                  </div>
                  <StatusBadge tone="neutral">rendered · not bound</StatusBadge>
                </li>
                <li className="flex items-center justify-between py-2">
                  <div className="flex items-center gap-2">
                    <Lock className="h-3.5 w-3.5 text-muted-foreground" />
                    <span>DoH · tcp 443 /dns-query</span>
                  </div>
                  <StatusBadge tone="neutral">rendered · not bound</StatusBadge>
                </li>
                <li className="flex items-center justify-between py-2">
                  <div className="flex items-center gap-2">
                    <Ban className="h-3.5 w-3.5 text-muted-foreground" />
                    <span>DoQ · udp 853</span>
                  </div>
                  <StatusBadge tone="neutral">not available</StatusBadge>
                </li>
              </ul>
            </SolidCard>
          </div>

          {/* Honest primary-transport notice */}
          <section className="rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4">
            <div className="flex items-start gap-3">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning)]" />
              <div className="space-y-1">
                <div className="text-sm font-semibold text-[color:var(--navy)]">
                  Classic DNS is still the primary transport
                </div>
                <p className="text-xs text-muted-foreground">
                  HexDNS treats encrypted DNS as a defense-in-depth overlay, not a replacement.
                  Operators must bind a listener with a verified internal CA certificate before
                  clients are steered to DoT/DoH endpoints. DoQ is marked unsupported for this
                  walkthrough.
                </p>
              </div>
            </div>
          </section>
        </>
      )}
    </div>
  );
}

function ManagerSecureDNSState({
  status,
  loading,
  failed,
}: {
  status: SecureDNSStatus;
  loading: boolean;
  failed: boolean;
}) {
  if (loading) {
    return <SecureDNSBoundary title="Loading Manager secure DNS status…" />;
  }
  if (failed) {
    return (
      <SecureDNSBoundary
        title="Manager secure DNS status unavailable"
        detail="No listener, certificate, protocol or probe state is inferred while the Manager response is unavailable."
      />
    );
  }

  const policies = status.policies ?? [];
  const listeners = status.listeners ?? [];
  const certificates = status.certificates ?? [];
  const probes = status.recentProbeResults ?? [];
  const supported = status.supportedProtocols ?? [];
  const unsupported = status.unsupportedProtocols ?? [];
  const warnings = status.warnings ?? [];
  const lifecycle = status.certificateLifecycle;

  return (
    <div className="space-y-4">
      <section className="glass-shell relative overflow-hidden rounded-2xl border border-white/20 p-6 shadow-[0_30px_80px_-40px_rgba(15,23,42,0.45)]">
        <div className="pointer-events-none absolute inset-0 -z-10 bg-gradient-to-br from-[color:var(--indigo)]/12 via-transparent to-[color:var(--teal)]/10" />
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge tone={status.enabled ? "success" : "neutral"}>
            Manager configuration: {status.enabled ? "enabled" : "disabled"}
          </StatusBadge>
          <span className="glass-chip text-[11px]">
            Supported: {supported.length > 0 ? supported.join(", ") : "not reported"}
          </span>
          <span className="glass-chip text-[11px]">
            Unsupported: {unsupported.length > 0 ? unsupported.join(", ") : "not reported"}
          </span>
        </div>
        <h2 className="mt-3 text-2xl font-semibold tracking-tight text-[color:var(--navy)]">
          Manager transport configuration foundation
        </h2>
        <p className="mt-1 max-w-[74ch] text-sm text-muted-foreground">
          This view contains Manager-stored policy, listener, public certificate metadata and
          recorded local planning probes. It does not infer live listener binding, encrypted client
          reachability, certificate rotation or production readiness.
        </p>
        {warnings.length > 0 && (
          <ul className="mt-4 space-y-1 text-xs text-[color:var(--warning)]">
            {warnings.map((warning) => (
              <li key={warning}>• {warning}</li>
            ))}
          </ul>
        )}
      </section>

      {lifecycle ? (
        <section
          data-testid="secure-dns-certificate-lifecycle"
          className="rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning)]" />
            <div className="space-y-1">
              <div className="text-sm font-semibold text-[color:var(--navy)]">
                Certificate lifecycle is external to HexDNS
              </div>
              <p className="text-xs text-muted-foreground">
                Owner: {lifecycle.owner || "not reported"}. HexDNS role:{" "}
                {lifecycle.hexDnsRole || "not reported"}.
                {lifecycle.acmeDns01TxtOnly
                  ? " ACME DNS-01 is limited to temporary _acme-challenge TXT proof; the trust plane issues, installs, renews and revokes the certificate."
                  : " Certificate lifecycle capability was not confirmed by Manager."}
              </p>
            </div>
          </div>
        </section>
      ) : (
        <SecureDNSBoundary
          title="Certificate lifecycle ownership unavailable"
          detail="Manager did not return an ownership contract, so the console will not infer who can issue, renew or revoke a certificate."
        />
      )}

      <div className="grid gap-4 xl:grid-cols-2">
        <SolidCard title="Manager policies" icon={ShieldCheck}>
          <SecureDNSRows empty="No secure DNS policies returned by Manager.">
            {policies.map((policy, index) => (
              <li
                key={policy.id ?? `${policy.name ?? "policy"}-${index}`}
                className="space-y-1 py-3"
              >
                <div className="flex items-center justify-between gap-3">
                  <span className="font-medium">{policy.name || "Unnamed policy"}</span>
                  <StatusBadge tone={secureDNSStatusTone(policy.status)}>
                    {policy.status || "not reported"}
                  </StatusBadge>
                </div>
                <p className="text-xs text-muted-foreground">
                  Protocols: {policy.protocols?.join(", ") || "not reported"}
                  {policy.site ? ` · ${policy.site}` : ""}
                </p>
                <SecureDNSWarnings warnings={policy.warnings} />
              </li>
            ))}
          </SecureDNSRows>
        </SolidCard>

        <SolidCard title="Manager listeners" icon={Radio}>
          <SecureDNSRows empty="No secure DNS listeners returned by Manager.">
            {listeners.map((listener, index) => (
              <li
                key={listener.id ?? `${listener.name ?? "listener"}-${index}`}
                className="space-y-1 py-3"
              >
                <div className="flex items-center justify-between gap-3">
                  <span className="font-medium">{listener.name || "Unnamed listener"}</span>
                  <StatusBadge tone={secureDNSStatusTone(listener.status)}>
                    {listener.status || "not reported"}
                  </StatusBadge>
                </div>
                <Mono className="block text-[11px]">
                  {(listener.protocol || "protocol not reported").toUpperCase()} ·{" "}
                  {listener.address || "address not reported"}
                  {listener.port ? `:${listener.port}` : ""}
                  {listener.path ? ` ${listener.path}` : ""}
                </Mono>
                <p className="text-xs text-muted-foreground">
                  {[listener.site, listener.service].filter(Boolean).join(" · ") ||
                    "Site and service not reported"}
                </p>
                <SecureDNSWarnings warnings={listener.warnings} />
              </li>
            ))}
          </SecureDNSRows>
        </SolidCard>

        <SolidCard title="Manager certificate metadata" icon={ShieldCheck}>
          <SecureDNSRows empty="No secure DNS certificate metadata returned by Manager.">
            {certificates.map((item, index) => (
              <li
                key={item.id ?? `${item.name ?? "certificate"}-${index}`}
                className="space-y-1 py-3"
              >
                <div className="flex items-center justify-between gap-3">
                  <span className="font-medium">{item.name || "Unnamed certificate"}</span>
                  <StatusBadge tone={secureDNSStatusTone(item.status)}>
                    {item.status || "not reported"}
                  </StatusBadge>
                </div>
                <Mono className="block text-[11px]">{item.commonName || "CN not reported"}</Mono>
                {item.sans?.map((san) => (
                  <Mono key={san} className="block text-[11px] text-muted-foreground">
                    {san}
                  </Mono>
                ))}
                <p className="text-xs text-muted-foreground">
                  Issuer: {item.issuer || "not reported"} · Not after:{" "}
                  {item.notAfter || "not reported"}
                </p>
                {item.fingerprint && (
                  <Mono className="block break-all text-[11px]">{item.fingerprint}</Mono>
                )}
              </li>
            ))}
          </SecureDNSRows>
        </SolidCard>

        <SolidCard title="Manager-recorded local probes" icon={Globe}>
          <SecureDNSRows empty="No secure DNS probe results returned by Manager.">
            {probes.map((probe, index) => (
              <li
                key={probe.id ?? `${probe.listenerId ?? "probe"}-${index}`}
                className="space-y-1 py-3"
              >
                <div className="flex items-center justify-between gap-3">
                  <span className="font-medium">
                    {(probe.protocol || "Protocol not reported").toUpperCase()}
                  </span>
                  <StatusBadge tone={secureDNSStatusTone(probe.status)}>
                    {probe.status || "not reported"}
                  </StatusBadge>
                </div>
                <p className="text-xs">{probe.message || "No probe message returned."}</p>
                <p className="text-xs text-muted-foreground">
                  {probe.checkedAt || "Check time not reported"}
                  {probe.latencyMs ? ` · ${probe.latencyMs} ms` : ""}
                </p>
              </li>
            ))}
          </SecureDNSRows>
        </SolidCard>
      </div>

      <SecureDNSBoundary
        title="Configuration and recorded-probe boundary"
        detail="A stored listener or local planning probe is not proof that dnsdist is bound, that a client completed DoT/DoH, or that a certificate was rotated. Those outcomes require separate runtime evidence."
      />
    </div>
  );
}

function SecureDNSRows({ children, empty }: { children: React.ReactNode; empty: string }) {
  const hasRows = Array.isArray(children) ? children.length > 0 : Boolean(children);
  return hasRows ? (
    <ul className="divide-y divide-border text-sm">{children}</ul>
  ) : (
    <p className="text-sm text-muted-foreground">{empty}</p>
  );
}

function SecureDNSWarnings({ warnings = [] }: { warnings?: string[] }) {
  if (warnings.length === 0) return null;
  return (
    <ul className="space-y-1 text-xs text-[color:var(--warning)]">
      {warnings.map((warning) => (
        <li key={warning}>• {warning}</li>
      ))}
    </ul>
  );
}

function SecureDNSBoundary({ title, detail }: { title: string; detail?: string }) {
  return (
    <section className="rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4">
      <div className="flex items-start gap-3">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning)]" />
        <div className="space-y-1">
          <div className="text-sm font-semibold text-[color:var(--navy)]">{title}</div>
          {detail && <p className="text-xs text-muted-foreground">{detail}</p>}
        </div>
      </div>
    </section>
  );
}

function secureDNSStatusTone(status?: string): Tone {
  switch (status?.toLowerCase()) {
    case "passed":
    case "enabled":
    case "active":
      return "success";
    case "failed":
    case "error":
      return "danger";
    case "planned":
    case "warning":
      return "warning";
    default:
      return "neutral";
  }
}

function TransportCard({ t }: { t: (typeof transports)[number] }) {
  const tone: Tone = t.state === "unsupported" ? "danger" : "neutral";
  return (
    <section className="rounded-xl border border-border bg-card p-4 shadow-sm">
      <header className="mb-3 flex items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold tracking-tight text-[color:var(--navy)]">
            {t.name}
          </h3>
          <div className="mt-0.5 text-[11px] text-muted-foreground">
            {t.spec} · <Mono className="text-[11px]">{t.port}</Mono>
          </div>
        </div>
        {t.state === "rendered" && <TransportBadge />}
        {t.state === "planned" && <PolicyBadge />}
        {t.state === "unsupported" && <UnsupportedBadge />}
      </header>
      <div className="space-y-2 text-sm">
        <div className="flex items-center justify-between text-xs">
          <span className="text-muted-foreground">Listener</span>
          <StatusBadge tone={tone}>
            {t.listener.ok ? "bound" : t.state === "unsupported" ? "n/a" : "not bound"}
          </StatusBadge>
        </div>
        <Mono className="block break-all text-[11px] text-muted-foreground">{t.listener.addr}</Mono>
        <p className="text-xs text-muted-foreground">{t.notes}</p>
      </div>
    </section>
  );
}

function PolicyBadge() {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/10 px-2 py-0.5 text-[11px] font-medium text-[color:var(--warning)]">
      <Hourglass className="h-3 w-3" /> policy gated
    </span>
  );
}

function TransportBadge({ label = "config rendered" }: { label?: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-[color:var(--indigo)]/30 bg-[color:var(--indigo)]/10 px-2 py-0.5 text-[11px] font-medium text-[color:var(--indigo)]">
      <Hourglass className="h-3 w-3" /> {label}
    </span>
  );
}

function UnsupportedBadge() {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground">
      <Ban className="h-3 w-3" /> unsupported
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
  icon: typeof Lock;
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
