import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { PageHeader } from "@/components/app/PageHeader";
import { MetricCard } from "@/components/app/MetricCard";
import { DataTable } from "@/components/app/DataTable";
import { StatusBadge } from "@/components/app/StatusBadge";
import { Mono } from "@/components/app/Mono";
import { EmptyState } from "@/components/app/EmptyState";
import { SegmentedControl } from "@/components/app/SegmentedControl";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { useAuditIntegrity, useComplianceSummary } from "@/lib/api/queries";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import {
  ShieldCheck,
  KeyRound,
  UserX,
  FileLock2,
  Siren,
  CheckCircle2,
  AlertTriangle,
  Link2,
  Lock,
  ServerCog,
  EyeOff,
  Download,
  Anchor,
  Inbox,
  Fingerprint,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/lib/api/auth";

export const Route = createFileRoute("/_app/security-compliance")({
  head: () => ({
    meta: [
      { title: "Security & Compliance — HexDNS" },
      {
        name: "description",
        content:
          "Compliance score, policy posture, audit chain integrity, identity, secrets, and offline evidence for HexDNS.",
      },
    ],
  }),
  component: SecurityCompliancePage,
});

// ---------- Mock realistic data ----------

const compliance = [
  {
    id: "airgap",
    label: "Air-gapped operation enforced",
    status: "pass",
    evidence: "no egress, dnsdist ACL deny-all external",
  },
  {
    id: "mfa",
    label: "MFA placeholder",
    status: "pass",
    evidence: "fixture only; Manager verifies runtime state",
  },
  {
    id: "audit",
    label: "Audit trail tamper-evident",
    status: "pass",
    evidence: "fixture hash-chain sample; not Manager verification",
  },
  {
    id: "tsig",
    label: "TSIG rotation ≤ 90 days",
    status: "pass",
    evidence: "max age 62d (api/admin-root)",
  },
  {
    id: "x509",
    label: "x509 rotation ≤ 365 days",
    status: "warn",
    evidence: "tls/edge-1 last rotated 184d ago",
  },
  {
    id: "dr",
    label: "DR drill walkthrough fixture",
    status: "pass",
    evidence: "fixture only; no Manager drill evidence",
  },
  {
    id: "bg",
    label: "Break-glass sealed (2-of-3)",
    status: "pass",
    evidence: "envelope hash sha256:2c1a…ef41",
  },
  {
    id: "backup",
    label: "Backups encrypted & verified ≤ 24h",
    status: "pass",
    evidence: "fixture only; restore evidence not Manager-reported",
  },
];

const policy = {
  password: {
    min: 14,
    complexity: "upper+lower+digit+symbol",
    history: 12,
    maxAgeDays: 180,
    breachedCheck: true,
  },
  session: { idleMin: 15, absoluteHrs: 8, mfaReprompt: "on admin actions", deviceBinding: true },
  token: {
    defaultTtlDays: 30,
    maxTtlDays: 90,
    scopeMin: true,
    rotateOnUse: false,
    ipAllowlist: true,
  },
};

const failedLogins = [
  {
    ts: "2026-06-11T08:42:11Z",
    user: "eve@corp",
    ip: "10.20.4.117",
    reason: "bad password",
    outcome: "rate-limited",
  },
  {
    ts: "2026-06-11T08:39:02Z",
    user: "eve@corp",
    ip: "10.20.4.117",
    reason: "bad password",
    outcome: "rate-limited",
  },
  {
    ts: "2026-06-11T03:21:55Z",
    user: "svc-rollout",
    ip: "10.30.10.21",
    reason: "expired token",
    outcome: "denied",
  },
];

const lockedAccounts: { user: string; reason: string; since: string }[] = [];

const tokens = [
  {
    name: "terraform-prod",
    owner: "sre",
    scopes: ["zones:read", "records:write"],
    lastUsed: "8m ago",
    daysLeft: 47,
  },
  {
    name: "ci-readonly",
    owner: "platform",
    scopes: ["zones:read"],
    lastUsed: "2h ago",
    daysLeft: 12,
  },
  { name: "rollout-bot", owner: "sre", scopes: ["records:write"], lastUsed: "1d ago", daysLeft: 4 },
  {
    name: "audit-export",
    owner: "security",
    scopes: ["audit:read"],
    lastUsed: "12d ago",
    daysLeft: 90,
  },
];

const breakGlass = {
  state: "sealed" as "sealed" | "broken" | "in-use",
  quorum: "2-of-3",
  custodians: ["security-lead", "sre-lead", "ciso"],
  envelopeHash: "sha256:2c1a8d…ef4197",
  lastDrill: "2026-05-31",
  lastUse: "never",
};

const chain = [
  {
    seq: 14283,
    ts: "2026-06-11T09:11:02Z",
    action: "record.update",
    actor: "alice@corp",
    hash: "sha256:7a91b3…b240",
  },
  {
    seq: 14282,
    ts: "2026-06-11T09:04:47Z",
    action: "zone.serial.inc",
    actor: "system",
    hash: "sha256:5d22aa…91fc",
  },
  {
    seq: 14281,
    ts: "2026-06-11T08:58:13Z",
    action: "token.issue",
    actor: "carol@corp",
    hash: "sha256:c0ff31…ab02",
  },
  {
    seq: 14280,
    ts: "2026-06-11T08:41:01Z",
    action: "login.success",
    actor: "bob@corp",
    hash: "sha256:1b8e44…77a1",
  },
];

const secretScan = [
  {
    id: "s1",
    name: "tsig/dc1-xfer",
    kind: "TSIG hmac-sha256",
    source: "vault://tsig/dc1",
    lastRotated: 2,
    value: "•••• •••• •••• 4e22",
  },
  {
    id: "s2",
    name: "tsig/dc2-xfer",
    kind: "TSIG hmac-sha256",
    source: "vault://tsig/dc2",
    lastRotated: 31,
    value: "•••• •••• •••• 11de",
  },
  {
    id: "s3",
    name: "api/admin-root",
    kind: "Bearer token",
    source: "vault://api/root",
    lastRotated: 62,
    value: "sk_•••••••••••• redacted",
  },
  {
    id: "s4",
    name: "tls/edge-1",
    kind: "x509 certificate",
    source: "pki://edge/1",
    lastRotated: 184,
    value: "CN=edge-1.corp.internal",
  },
];

const tsigCustody = [
  {
    key: "tsig/dc1-xfer",
    peers: ["ns1.dc1", "ns2.dc1", "ns1.dc2"],
    algo: "hmac-sha256",
    rotated: "2d ago",
    custody: "split-knowledge (2-of-3)",
  },
  {
    key: "tsig/dc2-xfer",
    peers: ["ns1.dc2", "ns2.dc2", "ns1.dc1"],
    algo: "hmac-sha256",
    rotated: "31d ago",
    custody: "split-knowledge (2-of-3)",
  },
];

const idp = [
  {
    id: "local",
    label: "Local",
    state: "active",
    detail: "argon2id · 14-char policy · TOTP MFA",
  },
  {
    id: "mfa",
    label: "MFA policy",
    state: "configurable",
    detail: "TOTP enforced for admin · step-up on privileged actions",
  },
  {
    id: "ldap",
    label: "LDAP",
    state: "configurable",
    detail: "settings available, bind disabled (no egress in airgap)",
  },
  { id: "oidc", label: "OIDC", state: "disabled", detail: "provider URL unreachable — airgap" },
  { id: "scim", label: "SCIM", state: "disabled", detail: "unconfigured" },
];

const exportHistory = [
  {
    id: "exp-2026-06-10",
    at: "2026-06-10T22:00:00Z",
    scope: "audit:30d",
    bytes: "12.4 MB",
    anchor: "anchor-2026-06-10.txt",
    verified: true,
  },
  {
    id: "exp-2026-06-03",
    at: "2026-06-03T22:00:00Z",
    scope: "audit:30d",
    bytes: "11.9 MB",
    anchor: "anchor-2026-06-03.txt",
    verified: true,
  },
  {
    id: "exp-2026-05-27",
    at: "2026-05-27T22:00:00Z",
    scope: "audit:30d",
    bytes: "12.1 MB",
    anchor: "anchor-2026-05-27.txt",
    verified: true,
  },
];

// ---------- Helpers ----------

const fmt = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

function score(items: typeof compliance) {
  const total = items.length;
  const pass = items.filter((i) => i.status === "pass").length;
  return Math.round((pass / total) * 100);
}

type UnknownRecord = Record<string, unknown>;

function asRecord(value: unknown): UnknownRecord {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as UnknownRecord)
    : {};
}

function reportedString(value: unknown, fallback = "Not reported") {
  return typeof value === "string" && value.trim() ? value.trim() : fallback;
}

const SUPPORTED_STATUS_LABELS = new Set([
  "active",
  "broken",
  "configured",
  "disabled",
  "enabled",
  "enrollment_required",
  "failed",
  "non_compliant",
  "unverifiable",
  "verified",
  "warning",
]);

function reportedStatus(value: unknown, fallback = "Not reported") {
  const status = reportedString(value, "");
  if (!status) return fallback;
  return SUPPORTED_STATUS_LABELS.has(status.toLowerCase()) ? status : "Unsupported status";
}

function reportedOfflineVerificationStatus(value: unknown) {
  const status = reportedString(value, "");
  if (status.toLowerCase() === "operator-run") return "Operator-run only";
  return reportedStatus(status);
}

function reportedNumber(value: unknown) {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function reportedBoolean(value: unknown) {
  return typeof value === "boolean" ? (value ? "yes" : "no") : "Not reported";
}

function reportedStrings(value: unknown) {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string" && item.trim() !== "")
    : [];
}

function countLabel(value: unknown, singular: string, plural = `${singular}s`) {
  const count = reportedNumber(value);
  if (count === undefined) return `Not reported ${plural}`;
  return `${count} ${count === 1 ? singular : plural}`;
}

function statusTone(status: string): "success" | "warning" | "danger" | "neutral" {
  switch (status.toLowerCase()) {
    case "verified":
    case "configured":
    case "active":
    case "enabled":
      return "success";
    case "broken":
    case "failed":
    case "non_compliant":
      return "danger";
    case "unverifiable":
    case "warning":
    case "disabled":
      return "warning";
    default:
      return "neutral";
  }
}

function ApiCompliancePage({
  summaryValue,
  auditValue,
  dataSource,
  queryError,
  canGenerateReport,
  canAnchorAudit,
  actionBusy,
  setActionBusy,
}: {
  summaryValue: unknown;
  auditValue: unknown;
  dataSource: string;
  queryError: unknown;
  canGenerateReport: boolean;
  canAnchorAudit: boolean;
  actionBusy: "" | "report" | "anchor";
  setActionBusy: (value: "" | "report" | "anchor") => void;
}) {
  const summary = asRecord(summaryValue);
  const summaryAudit = asRecord(summary.auditIntegrity);
  const endpointAudit = asRecord(auditValue);
  const audit = Object.keys(endpointAudit).length > 0 ? endpointAudit : summaryAudit;
  const password = asRecord(summary.passwordPolicy);
  const lockout = asRecord(summary.lockoutPolicy);
  const session = asRecord(summary.sessionPolicy);
  const tokenPolicy = asRecord(summary.apiTokenPolicy);
  const identity = asRecord(summary.identity);
  const mfa = asRecord(summary.mfa);
  const backup = asRecord(summary.backupEncryption);
  const breakGlassStatus = asRecord(summary.breakGlass);
  const signing = asRecord(summary.desiredStateSigning);
  const tsig = asRecord(summary.tsigCustody);
  const certificates = asRecord(summary.nodeCertificates);
  const redaction = asRecord(summary.supportBundleRedaction);
  const offlineVerification = asRecord(summary.offlineBundleVerification);
  const knownGaps = reportedStrings(summary.knownGaps);
  const openDecisions = reportedStrings(summary.openDecisions);
  const auditStatus = reportedStatus(audit.status);
  const backupStatus = reportedStatus(backup.status);
  const mfaStatus = reportedStatus(mfa.status);
  const mfaExternalMethods = reportedStrings(mfa.externalMethods);
  const generatedAt = reportedString(summary.generatedAt);

  const actions =
    canGenerateReport || canAnchorAudit ? (
      <div className="flex gap-2">
        {canGenerateReport && (
          <Button
            size="sm"
            className="copper-button"
            disabled={actionBusy === "report"}
            onClick={async () => {
              setActionBusy("report");
              try {
                await apiRequest("/api/v1/security/compliance/report", {
                  method: "POST",
                  idempotencyKey: true,
                  body: { format: "summary", redacted: true },
                });
                toast.success("Compliance report snapshot generated", {
                  description: "The Manager recorded a redacted summary and audit event.",
                });
              } catch (error) {
                toast.error("Compliance report failed", { description: apiErrorMessage(error) });
              } finally {
                setActionBusy("");
              }
            }}
          >
            <Download className="h-4 w-4" /> Generate report snapshot
          </Button>
        )}
        {canAnchorAudit && (
          <Button
            variant="outline"
            size="sm"
            disabled={actionBusy === "anchor"}
            onClick={async () => {
              setActionBusy("anchor");
              try {
                await apiRequest("/api/v1/audit/anchor", {
                  method: "POST",
                  idempotencyKey: true,
                  body: { anchorType: "local-file", label: "compliance-evidence" },
                });
                toast.success("Local audit anchor created", {
                  description: "No external notarization or co-signing is implied.",
                });
              } catch (error) {
                toast.error("Compliance anchor failed", { description: apiErrorMessage(error) });
              } finally {
                setActionBusy("");
              }
            }}
            className="bg-[color:var(--paper)]/70 backdrop-blur border-[color:var(--ink-line)] text-[color:var(--espresso-800)]"
          >
            <Anchor className="h-4 w-4" /> Anchor now
          </Button>
        )}
      </div>
    ) : undefined;

  if (dataSource !== "api") {
    return (
      <>
        <PageHeader
          title="Security & Compliance"
          description="Manager-sourced security policy, integrity, and custody status."
        />
        <section className="surface p-5">
          <EmptyState
            icon={<AlertTriangle className="h-5 w-5" />}
            title={
              dataSource === "api-error"
                ? "Compliance summary unavailable"
                : "Loading compliance summary"
            }
            description={
              dataSource === "api-error"
                ? apiErrorMessage(queryError)
                : "Waiting for the Manager API; walkthrough evidence is not substituted in API mode."
            }
          />
        </section>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Security & Compliance"
        description="Manager-sourced security policy, integrity, and custody status."
        actions={actions}
      />

      <section className="glass-card p-6 mb-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-[color:var(--espresso-900)]">
              Manager compliance summary
            </h2>
            <p className="mt-1 max-w-3xl text-sm text-muted-foreground">
              This view displays only fields returned by the Manager. It does not infer retention,
              WORM storage, Merkle proofs, DNS propagation, external notarization, or drill results.
            </p>
          </div>
          <StatusBadge tone="info">generated {generatedAt}</StatusBadge>
        </div>
      </section>

      <div className="mb-4 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        <MetricCard
          label="Audit integrity"
          value={auditStatus}
          icon={<ShieldCheck className="h-4 w-4" />}
          accent={
            auditStatus === "verified" ? "success" : auditStatus === "broken" ? "danger" : "warning"
          }
          sub={`${countLabel(audit.verifiedEvents, "verified event")} · ${countLabel(audit.legacyEvents, "legacy event")}`}
        />
        <MetricCard
          label="MFA policy"
          value={mfaStatus}
          icon={<Fingerprint className="h-4 w-4" />}
          accent={mfaStatus === "configured" ? "success" : "warning"}
          sub={`required for admins: ${reportedBoolean(mfa.requiredForAdmins)} · external: ${
            mfaExternalMethods.length > 0 ? mfaExternalMethods.join(", ") : "none"
          }`}
        />
        <MetricCard
          label="Backup encryption"
          value={backupStatus}
          icon={<Lock className="h-4 w-4" />}
          accent={backupStatus === "configured" ? "success" : "danger"}
          sub={`mode: ${reportedString(backup.mode)}`}
        />
        <MetricCard
          label="Node certificates"
          value={countLabel(certificates.nodes, "node")}
          icon={<Fingerprint className="h-4 w-4" />}
          accent={reportedNumber(certificates.expiringSoon) === 0 ? "success" : "warning"}
          sub={`${countLabel(certificates.expiringSoon, "expiring soon", "expiring soon")}`}
        />
        <MetricCard
          label="TSIG custody"
          value={countLabel(tsig.totalKeys, "key")}
          icon={<KeyRound className="h-4 w-4" />}
          accent={reportedNumber(tsig.unencryptedSecrets) === 0 ? "success" : "warning"}
          sub={`${countLabel(tsig.unencryptedSecrets, "unencrypted", "unencrypted")}`}
        />
        <MetricCard
          label="Break-glass"
          value={
            breakGlassStatus.active === true
              ? "active"
              : breakGlassStatus.enabled === true
                ? "enabled, inactive"
                : "disabled"
          }
          icon={<Siren className="h-4 w-4" />}
          accent={breakGlassStatus.active === true ? "danger" : "olive"}
          sub={`local presence required: ${reportedBoolean(breakGlassStatus.localRequired)}`}
        />
      </div>

      <section className="glass-card p-5 mb-4">
        <div className="mb-3 flex items-center gap-2">
          <FileLock2 className="h-4 w-4 text-[color:var(--copper-600)]" />
          <h2 className="text-sm font-semibold">Configured policy</h2>
        </div>
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          <PolicyCard
            title="Password"
            rows={[
              [
                "Min length",
                reportedNumber(password.minLength) === undefined
                  ? "Not reported"
                  : `${reportedNumber(password.minLength)} chars`,
              ],
              ["Mode", reportedString(password.mode)],
              ["Effective enforcement", reportedBoolean(password.effectiveEnforce)],
              ["History", countLabel(password.historyCount, "password")],
              [
                "Max age",
                reportedNumber(password.maxAgeDays) === undefined
                  ? "Not reported"
                  : `${reportedNumber(password.maxAgeDays)} days`,
              ],
            ]}
          />
          <PolicyCard
            title="Session"
            rows={[
              [
                "TTL",
                reportedNumber(session.ttlMinutes) === undefined
                  ? "Not reported"
                  : `${reportedNumber(session.ttlMinutes)} min`,
              ],
              [
                "Idle timeout",
                reportedNumber(session.idleTimeoutMinutes) === undefined
                  ? "Not reported"
                  : `${reportedNumber(session.idleTimeoutMinutes)} min`,
              ],
              [
                "Absolute timeout",
                reportedNumber(session.absoluteTimeoutHours) === undefined
                  ? "Not reported"
                  : `${reportedNumber(session.absoluteTimeoutHours)} h`,
              ],
              [
                "Lockout failures",
                reportedNumber(lockout.maxFailedAttempts) === undefined
                  ? "Not reported"
                  : String(reportedNumber(lockout.maxFailedAttempts)),
              ],
              [
                "Lockout duration",
                reportedNumber(lockout.lockoutMinutes) === undefined
                  ? "Not reported"
                  : `${reportedNumber(lockout.lockoutMinutes)} min`,
              ],
            ]}
          />
          <PolicyCard
            title="API tokens"
            rows={[
              [
                "Default TTL",
                reportedNumber(tokenPolicy.defaultTtlDays) === undefined
                  ? "Not reported"
                  : `${reportedNumber(tokenPolicy.defaultTtlDays)} days`,
              ],
              [
                "Max TTL",
                reportedNumber(tokenPolicy.maxTtlDays) === undefined
                  ? "Not reported"
                  : `${reportedNumber(tokenPolicy.maxTtlDays)} days`,
              ],
              [
                "Inactivity",
                reportedNumber(tokenPolicy.inactivityDays) === undefined
                  ? "Not reported"
                  : `${reportedNumber(tokenPolicy.inactivityDays)} days`,
              ],
              [
                "Rotation warning",
                reportedNumber(tokenPolicy.rotationWarningDays) === undefined
                  ? "Not reported"
                  : `${reportedNumber(tokenPolicy.rotationWarningDays)} days`,
              ],
            ]}
          />
          <PolicyCard
            title="Identity"
            rows={[
              ["Active provider", reportedString(identity.activeProvider)],
              ["LDAP enabled", reportedBoolean(identity.ldapEnabled)],
              ["OIDC enabled", reportedBoolean(identity.oidcEnabled)],
              ["Local password login", reportedBoolean(identity.localFallback)],
            ]}
          />
        </div>
      </section>

      <div className="mb-4 grid gap-4 lg:grid-cols-2">
        <section className="surface p-5">
          <div className="mb-3 flex items-center justify-between gap-3">
            <h2 className="text-sm font-semibold">Audit integrity detail</h2>
            <StatusBadge tone={statusTone(auditStatus)} dot>
              {auditStatus}
            </StatusBadge>
          </div>
          <div className="space-y-2 text-xs">
            <KV k="Message" v={<span>{reportedString(audit.message)}</span>} />
            <KV
              k="Verified"
              v={<span>{countLabel(audit.verifiedEvents, "verified event")}</span>}
            />
            <KV k="Legacy" v={<span>{countLabel(audit.legacyEvents, "legacy event")}</span>} />
            <KV k="Algorithm" v={<Mono>{reportedString(audit.hashAlgorithm)}</Mono>} />
            <KV
              k="Last verifiable hash"
              v={<Mono>{reportedString(audit.lastVerifiableHash)}</Mono>}
            />
          </div>
        </section>
        <section className="surface p-5">
          <h2 className="mb-3 text-sm font-semibold">Configuration-backed controls</h2>
          <div className="space-y-2 text-xs">
            <KV
              k="Desired-state signing"
              v={
                <StatusBadge tone={signing.enabled === true ? "success" : "warning"}>
                  {signing.enabled === true ? "enabled" : "disabled"}
                </StatusBadge>
              }
            />
            <KV
              k="TSIG encryption required"
              v={<span>{reportedBoolean(tsig.encryptionRequired)}</span>}
            />
            <KV k="Support-bundle redaction" v={<span>{reportedString(redaction.mode)}</span>} />
            <KV
              k="Offline verification"
              v={<span>{reportedOfflineVerificationStatus(offlineVerification.status)}</span>}
            />
          </div>
          {typeof offlineVerification.note === "string" && offlineVerification.note && (
            <p className="mt-3 text-xs text-muted-foreground">{offlineVerification.note}</p>
          )}
          {typeof mfa.warning === "string" && mfa.warning && (
            <p className="mt-2 text-xs text-[color:var(--warning-foreground)]">{mfa.warning}</p>
          )}
          {typeof mfa.externalMethodsNote === "string" && mfa.externalMethodsNote && (
            <p className="mt-2 text-xs text-muted-foreground">{mfa.externalMethodsNote}</p>
          )}
          {typeof backup.warning === "string" && backup.warning && (
            <p className="mt-2 text-xs text-destructive">{backup.warning}</p>
          )}
        </section>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="surface p-5">
          <h2 className="mb-3 text-sm font-semibold">Manager-reported gaps and decisions</h2>
          {knownGaps.length === 0 && openDecisions.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No known-gap or open-decision entries were returned by the Manager.
            </p>
          ) : (
            <ul className="space-y-2 text-sm">
              {[...knownGaps, ...openDecisions].map((item) => (
                <li key={item} className="rounded-xl border px-3 py-2">
                  {item}
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="surface p-5">
          <h2 className="mb-3 text-sm font-semibold">Evidence boundaries</h2>
          <ul className="space-y-2 text-sm">
            {[
              "Retention enforcement",
              "WORM storage",
              "Merkle proof",
              "DNS propagation evidence",
              "External notarization",
              "DR drill result",
            ].map((label) => (
              <li
                key={label}
                className="flex items-center justify-between gap-3 rounded-xl border px-3 py-2"
              >
                <span>{label}</span>
                <StatusBadge tone="neutral">Not reported by Manager</StatusBadge>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </>
  );
}

function ApiAuditIntegrityPage({
  auditValue,
  dataSource,
  queryError,
  canAnchorAudit,
  actionBusy,
  setActionBusy,
}: {
  auditValue: unknown;
  dataSource: string;
  queryError: unknown;
  canAnchorAudit: boolean;
  actionBusy: "" | "report" | "anchor";
  setActionBusy: (value: "" | "report" | "anchor") => void;
}) {
  if (dataSource !== "api") {
    return (
      <>
        <PageHeader
          title="Security & Compliance"
          description="Manager-sourced audit-integrity status authorized for this credential."
        />
        <section className="surface p-5">
          <EmptyState
            icon={<AlertTriangle className="h-5 w-5" />}
            title={
              dataSource === "api-error" ? "Audit integrity unavailable" : "Loading audit integrity"
            }
            description={
              dataSource === "api-error"
                ? apiErrorMessage(queryError)
                : "Waiting for the Manager API; security-policy or walkthrough evidence is not substituted."
            }
          />
        </section>
      </>
    );
  }

  const audit = asRecord(auditValue);
  const status = reportedStatus(audit.status);
  return (
    <>
      <PageHeader
        title="Security & Compliance"
        description="Manager-sourced audit-integrity status authorized for this credential."
        actions={
          canAnchorAudit ? (
            <Button
              variant="outline"
              size="sm"
              disabled={actionBusy === "anchor"}
              onClick={async () => {
                setActionBusy("anchor");
                try {
                  await apiRequest("/api/v1/audit/anchor", {
                    method: "POST",
                    idempotencyKey: true,
                    body: { anchorType: "local-file", label: "compliance-evidence" },
                  });
                  toast.success("Local audit anchor created", {
                    description: "No external notarization or co-signing is implied.",
                  });
                } catch (error) {
                  toast.error("Compliance anchor failed", { description: apiErrorMessage(error) });
                } finally {
                  setActionBusy("");
                }
              }}
            >
              <Anchor className="h-4 w-4" /> Anchor now
            </Button>
          ) : undefined
        }
      />

      <section className="glass-card p-6 mb-4">
        <h2 className="text-lg font-semibold text-[color:var(--espresso-900)]">
          Manager audit integrity
        </h2>
        <p className="mt-1 max-w-3xl text-sm text-muted-foreground">
          This credential can read audit integrity only. Security policy, identity, backup custody,
          certificate, MFA, and compliance-summary state are not requested or inferred.
        </p>
      </section>

      <div className="mb-4 grid gap-4 md:grid-cols-3">
        <MetricCard
          label="Integrity status"
          value={status}
          icon={<ShieldCheck className="h-4 w-4" />}
          accent={status === "verified" ? "success" : status === "broken" ? "danger" : "warning"}
        />
        <MetricCard
          label="Verified events"
          value={countLabel(audit.verifiedEvents, "event")}
          icon={<CheckCircle2 className="h-4 w-4" />}
        />
        <MetricCard
          label="Legacy events"
          value={countLabel(audit.legacyEvents, "event")}
          icon={<FileLock2 className="h-4 w-4" />}
        />
      </div>

      <section className="surface p-5">
        <h2 className="mb-3 text-sm font-semibold">Audit integrity detail</h2>
        <div className="space-y-2 text-xs">
          <KV k="Message" v={<span>{reportedString(audit.message)}</span>} />
          <KV k="Algorithm" v={<Mono>{reportedString(audit.hashAlgorithm)}</Mono>} />
          <KV
            k="Last verifiable hash"
            v={<Mono>{reportedString(audit.lastVerifiableHash)}</Mono>}
          />
        </div>
      </section>
    </>
  );
}

// ---------- Page ----------

function SecurityCompliancePage() {
  const { can } = useAuth();
  const apiMode = isApiMode();
  const canReadSecurity = !apiMode || can("security:read");
  const canReadAudit = !apiMode || can("audit:read");
  const canManageSecurityRole = useRoleCapability("policy", "security:write");
  const canAnchorAuditRole = useRoleCapability("policy", "audit:read");
  const canManageSecurity = apiMode && canManageSecurityRole;
  const canAnchorAudit = apiMode && canAnchorAuditRole;
  const complianceQuery = useComplianceSummary({ enabled: canReadSecurity });
  const auditIntegrityQuery = useAuditIntegrity({ enabled: canReadAudit });
  const complianceSummary = complianceQuery.data;
  const auditIntegrity = auditIntegrityQuery.data;
  const [drill, setDrill] = useState<"chain" | "tokens" | "breakglass" | "tsig" | "export">(
    "chain",
  );
  const [actionBusy, setActionBusy] = useState<"" | "report" | "anchor">("");

  if (complianceQuery.isApiMode) {
    if (!canReadSecurity && canReadAudit) {
      return (
        <ApiAuditIntegrityPage
          auditValue={auditIntegrity}
          dataSource={auditIntegrityQuery.dataSource}
          queryError={auditIntegrityQuery.error}
          canAnchorAudit={canAnchorAudit}
          actionBusy={actionBusy}
          setActionBusy={setActionBusy}
        />
      );
    }
    return (
      <ApiCompliancePage
        summaryValue={complianceSummary}
        auditValue={auditIntegrity}
        dataSource={complianceQuery.dataSource}
        queryError={complianceQuery.error}
        canGenerateReport={canManageSecurity}
        canAnchorAudit={canAnchorAudit}
        actionBusy={actionBusy}
        setActionBusy={setActionBusy}
      />
    );
  }

  const cscore = Number(
    complianceSummary?.score ?? complianceSummary?.compliance_score ?? score(compliance),
  );
  const tokensExpiring = tokens.filter((t) => t.daysLeft <= 14);
  const x509Warn = compliance.find((c) => c.id === "x509");

  const empty = compliance.length === 0;

  return (
    <>
      <PageHeader
        title="Security & Compliance"
        description="Walkthrough fixtures for identity posture, audit metadata, secrets custody, and offline evidence boundaries."
        actions={
          canManageSecurity || canAnchorAudit ? (
            <div className="flex gap-2">
              {canManageSecurity && (
                <Button
                  size="sm"
                  className="copper-button"
                  disabled={actionBusy === "report"}
                  onClick={async () => {
                    setActionBusy("report");
                    try {
                      if (isApiMode()) {
                        await apiRequest("/api/v1/security/compliance/report", {
                          method: "POST",
                          idempotencyKey: true,
                          body: { format: "summary", redacted: true },
                        });
                      }
                      toast.success("Compliance report requested", {
                        description: "Evidence output remains redacted by default.",
                      });
                    } catch (error) {
                      toast.error("Compliance report failed", {
                        description: apiErrorMessage(error),
                      });
                    } finally {
                      setActionBusy("");
                    }
                  }}
                >
                  <Download className="h-4 w-4" /> Export evidence bundle
                </Button>
              )}
              {canAnchorAudit && (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={actionBusy === "anchor"}
                  onClick={async () => {
                    setActionBusy("anchor");
                    try {
                      if (isApiMode()) {
                        await apiRequest("/api/v1/audit/anchor", {
                          method: "POST",
                          idempotencyKey: true,
                          body: { anchorType: "local-file", label: "compliance-evidence" },
                        });
                      }
                      toast.success("Compliance anchor created", {
                        description:
                          "Local/offline anchor only; no external service was contacted.",
                      });
                    } catch (error) {
                      toast.error("Compliance anchor failed", {
                        description: apiErrorMessage(error),
                      });
                    } finally {
                      setActionBusy("");
                    }
                  }}
                  className="bg-[color:var(--paper)]/70 backdrop-blur border-[color:var(--ink-line)] text-[color:var(--espresso-800)]"
                >
                  <Anchor className="h-4 w-4" /> Anchor now
                </Button>
              )}
            </div>
          ) : undefined
        }
      />

      {!apiMode && (
        <section
          className="mb-4 rounded-xl border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/5 p-4"
          data-testid="compliance-walkthrough-notice"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning)]" />
            <div>
              <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                Walkthrough fixture — not compliance evidence
                <StatusBadge tone="warning">Walkthrough · Unverified</StatusBadge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                This mock view uses fixed training data. It does not attest to Manager state,
                serving state, air-gap controls, MFA enrollment, certificate rotation, backup
                recovery, retention, WORM storage, Merkle proofs, DNS propagation, or a DR drill.
                Report and anchor actions are available only after switching to Manager API mode.
              </p>
            </div>
          </div>
        </section>
      )}

      {/* Hero: compliance score (glass) */}
      <section className="glass-card p-6 md:p-7 mb-4">
        <div className="grid gap-6 md:grid-cols-[auto_1fr_auto] md:items-center">
          <ScoreRing value={cscore} />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold tracking-tight text-[color:var(--espresso-900)]">
                Walkthrough posture
              </h2>
              <span className="glass-chip">
                <Lock className="h-3 w-3" /> Airgap fixture
              </span>
              <span className="glass-chip">
                <ShieldCheck className="h-3 w-3" /> Hash-chain fixture
              </span>
              <span className="glass-chip">
                <Fingerprint className="h-3 w-3" /> MFA placeholder
              </span>
            </div>
            <p className="mt-2 max-w-2xl text-sm text-muted-foreground">
              {compliance.length} walkthrough checks shown. This mock view is not a Manager
              compliance verdict.
              {x509Warn ? " The x509 fixture is marked for review." : ""}
            </p>
            <ul className="mt-4 grid gap-2 text-sm sm:grid-cols-2">
              {compliance.slice(0, 4).map((c) => (
                <li key={c.id} className="flex items-start gap-2">
                  {c.status === "pass" ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--success)]" />
                  ) : (
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[color:var(--warning-foreground)]" />
                  )}
                  <span className="text-[13px]">{c.label}</span>
                </li>
              ))}
            </ul>
          </div>
          <div className="hidden md:block w-px self-stretch bg-[color:var(--ink-line)]/60" />
        </div>
      </section>

      {/* KPIs */}
      <div className="mb-4 grid gap-4 md:grid-cols-2 lg:grid-cols-5">
        <MetricCard
          label="Audit chain"
          value={auditIntegrity?.status ?? "verified"}
          icon={<ShieldCheck className="h-4 w-4" />}
          accent="success"
          sub={
            auditIntegrityQuery.isApiMode
              ? "Manager API integrity"
              : "last check 8m ago · len 14,283"
          }
        />
        <MetricCard
          label="Failed logins (24h)"
          value={failedLogins.length}
          icon={<UserX className="h-4 w-4" />}
          accent={failedLogins.length > 5 ? "warning" : "success"}
          sub="rate-limited, no lockouts"
        />
        <MetricCard
          label="Locked accounts"
          value={lockedAccounts.length}
          icon={<UserX className="h-4 w-4" />}
          accent={lockedAccounts.length ? "danger" : "success"}
          sub={lockedAccounts.length ? "review now" : "none"}
        />
        <MetricCard
          label="Tokens expiring ≤14d"
          value={tokensExpiring.length}
          icon={<KeyRound className="h-4 w-4" />}
          accent={tokensExpiring.length ? "warning" : "success"}
          sub={
            tokensExpiring[0]
              ? `${tokensExpiring[0].name} in ${tokensExpiring[0].daysLeft}d`
              : "all healthy"
          }
        />
        <MetricCard
          label="Break-glass"
          value={breakGlass.state}
          icon={<Siren className="h-4 w-4" />}
          accent={breakGlass.state === "sealed" ? "success" : "danger"}
          sub={`${breakGlass.quorum} quorum required`}
        />
      </div>

      {/* Policy summary (glass) */}
      <section className="glass-card p-5 mb-4">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <FileLock2 className="h-4 w-4 text-[color:var(--copper-600)]" />
            <div className="text-sm font-semibold">Policy summary</div>
          </div>
          <Button size="sm" variant="ghost">
            Edit policies
          </Button>
        </div>
        <div className="grid gap-4 md:grid-cols-3">
          <PolicyCard
            title="Password"
            rows={[
              ["Min length", `${policy.password.min} chars`],
              ["Complexity", policy.password.complexity],
              ["History", `last ${policy.password.history} reused: deny`],
              ["Max age", `${policy.password.maxAgeDays} days`],
              [
                "Breached-password check",
                policy.password.breachedCheck ? "offline corpus, on" : "off",
              ],
            ]}
          />
          <PolicyCard
            title="Session"
            rows={[
              ["Idle timeout", `${policy.session.idleMin} min`],
              ["Absolute lifetime", `${policy.session.absoluteHrs} h`],
              ["MFA re-prompt", policy.session.mfaReprompt],
              ["Device binding", policy.session.deviceBinding ? "required" : "off"],
            ]}
          />
          <PolicyCard
            title="API tokens"
            rows={[
              ["Default TTL", `${policy.token.defaultTtlDays} days`],
              ["Max TTL", `${policy.token.maxTtlDays} days`],
              ["Least-scope enforced", policy.token.scopeMin ? "yes" : "no"],
              ["Rotate on use", policy.token.rotateOnUse ? "yes" : "no"],
              ["IP allowlist", policy.token.ipAllowlist ? "required" : "optional"],
            ]}
          />
        </div>
      </section>

      {/* Drilldown segmented */}
      <div className="mb-3 flex items-center justify-between">
        <div className="text-sm font-semibold text-[color:var(--espresso-900)]">
          Operational drill-down
        </div>
        <SegmentedControl
          value={drill}
          onChange={(v) => setDrill(v as typeof drill)}
          options={[
            { value: "chain", label: "Audit chain" },
            { value: "tokens", label: "Tokens & logins" },
            { value: "breakglass", label: "Break-glass" },
            { value: "tsig", label: "TSIG & backups" },
            { value: "export", label: "Export & anchor" },
          ]}
        />
      </div>

      {/* Drilldown content */}
      {drill === "chain" && (
        <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold">Walkthrough audit events</div>
              <StatusBadge tone="warning" dot>
                fixture · unverified
              </StatusBadge>
            </div>
            {empty ? (
              <EmptyState
                icon={<Inbox className="h-5 w-5" />}
                title="No audit events yet"
                description="Manager audit integrity is not inferred from this walkthrough fixture."
              />
            ) : (
              <DataTable
                rows={chain}
                getKey={(r) => String(r.seq)}
                columns={[
                  {
                    key: "seq",
                    header: "#",
                    cell: (r) => <Mono className="text-xs">{r.seq}</Mono>,
                  },
                  {
                    key: "ts",
                    header: "When",
                    cell: (r) => <span className="text-xs text-muted-foreground">{fmt(r.ts)}</span>,
                  },
                  {
                    key: "ac",
                    header: "Action",
                    cell: (r) => <span className="text-xs">{r.action}</span>,
                  },
                  {
                    key: "ar",
                    header: "Actor",
                    cell: (r) => <Mono className="text-xs">{r.actor}</Mono>,
                  },
                  {
                    key: "h",
                    header: "Hash",
                    cell: (r) => <Mono className="text-xs text-muted-foreground">{r.hash}</Mono>,
                  },
                ]}
              />
            )}
          </div>
          <div className="surface p-5">
            <div className="mb-3 text-sm font-semibold">Audit fixture boundaries</div>
            <div className="space-y-2 text-xs">
              <KV k="Fixture event digest" v={<Mono>sha256:7a91b3…b240</Mono>} />
              <KV k="Fixture event count" v={<Mono>14,283</Mono>} />
              <KV
                k="Manager verification"
                v={
                  <StatusBadge tone="warning" dot>
                    not reported
                  </StatusBadge>
                }
              />
              <KV k="External notarization" v={<span>Not reported by Manager</span>} />
              <KV k="Co-signing evidence" v={<span>Not reported by Manager</span>} />
            </div>
          </div>
        </div>
      )}

      {drill === "tokens" && (
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold">API tokens</div>
              <Button size="sm" variant="ghost">
                Issue token
              </Button>
            </div>
            <DataTable
              rows={tokens}
              getKey={(t) => t.name}
              columns={[
                { key: "name", header: "Name", cell: (t) => <Mono>{t.name}</Mono> },
                {
                  key: "own",
                  header: "Owner",
                  cell: (t) => <span className="text-xs">{t.owner}</span>,
                },
                {
                  key: "sc",
                  header: "Scopes",
                  cell: (t) => (
                    <div className="flex flex-wrap gap-1">
                      {t.scopes.map((s) => (
                        <Mono key={s} className="rounded bg-muted px-1.5 py-0.5 text-[10px]">
                          {s}
                        </Mono>
                      ))}
                    </div>
                  ),
                },
                {
                  key: "lu",
                  header: "Last used",
                  cell: (t) => <span className="text-xs text-muted-foreground">{t.lastUsed}</span>,
                },
                {
                  key: "exp",
                  header: "Expires",
                  cell: (t) => (
                    <StatusBadge
                      tone={t.daysLeft <= 7 ? "danger" : t.daysLeft <= 14 ? "warning" : "neutral"}
                    >
                      in {t.daysLeft}d
                    </StatusBadge>
                  ),
                },
              ]}
            />
          </div>
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold">Failed logins & locked accounts</div>
              <StatusBadge tone={lockedAccounts.length ? "danger" : "success"}>
                {lockedAccounts.length} locked
              </StatusBadge>
            </div>
            {failedLogins.length === 0 ? (
              <EmptyState
                icon={<CheckCircle2 className="h-5 w-5 text-[color:var(--success)]" />}
                title="No failed logins in window"
              />
            ) : (
              <DataTable
                rows={failedLogins}
                getKey={(r) => r.ts + r.user}
                columns={[
                  {
                    key: "ts",
                    header: "When",
                    cell: (r) => <span className="text-xs text-muted-foreground">{fmt(r.ts)}</span>,
                  },
                  {
                    key: "u",
                    header: "User",
                    cell: (r) => <Mono className="text-xs">{r.user}</Mono>,
                  },
                  {
                    key: "ip",
                    header: "Source",
                    cell: (r) => <Mono className="text-xs">{r.ip}</Mono>,
                  },
                  {
                    key: "r",
                    header: "Reason",
                    cell: (r) => <span className="text-xs">{r.reason}</span>,
                  },
                  {
                    key: "o",
                    header: "Outcome",
                    cell: (r) => (
                      <StatusBadge tone={r.outcome === "denied" ? "danger" : "warning"}>
                        {r.outcome}
                      </StatusBadge>
                    ),
                  },
                ]}
              />
            )}
            <div className="mt-3 rounded-xl border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
              Lockout policy: 10 failures in 5 min → 15 min lock; 3 lockouts in 24h → security
              review.
            </div>
          </div>
        </div>
      )}

      {drill === "breakglass" && (
        <div className="grid gap-4 lg:grid-cols-[1fr_1.2fr]">
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold flex items-center gap-2">
                <Siren className="h-4 w-4 text-[color:var(--copper-600)]" /> Break-glass envelope
              </div>
              <StatusBadge tone={breakGlass.state === "sealed" ? "success" : "danger"} dot>
                {breakGlass.state}
              </StatusBadge>
            </div>
            <div className="space-y-2 text-xs">
              <KV k="Quorum" v={<span>{breakGlass.quorum}</span>} />
              <KV k="Custodians" v={<span>{breakGlass.custodians.join(" · ")}</span>} />
              <KV k="Envelope hash" v={<Mono>{breakGlass.envelopeHash}</Mono>} />
              <KV k="Last drill" v={<span>{breakGlass.lastDrill}</span>} />
              <KV
                k="Last use"
                v={<span className="text-muted-foreground">{breakGlass.lastUse}</span>}
              />
            </div>
            {canManageSecurity && (
              <div className="mt-3 flex gap-2">
                <Button size="sm" variant="outline">
                  Schedule drill
                </Button>
                <Button size="sm" variant="destructive" disabled={breakGlass.state !== "sealed"}>
                  Initiate break-glass
                </Button>
              </div>
            )}
          </div>
          <div className="surface p-5">
            <div className="mb-3 text-sm font-semibold">Identity providers</div>
            <ul className="space-y-2">
              {idp.map((p) => (
                <li
                  key={p.id}
                  className="flex items-start justify-between gap-3 rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 px-3 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-[color:var(--espresso-900)]">
                      {p.label}
                    </div>
                    <div className="text-xs text-[color:var(--olive-700)]">{p.detail}</div>
                  </div>
                  <StatusBadge
                    tone={
                      p.state === "active"
                        ? "success"
                        : p.state === "configurable"
                          ? "warning"
                          : "neutral"
                    }
                  >
                    {p.state}
                  </StatusBadge>
                </li>
              ))}
            </ul>
            <div className="mt-3 rounded-xl border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
              LDAP/OIDC are scaffolded but disabled by airgap policy. Enable per-site once an
              internal IdP is reachable.
            </div>
          </div>
        </div>
      )}

      {drill === "tsig" && (
        <div className="grid gap-4 lg:grid-cols-[1.2fr_1fr]">
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold flex items-center gap-2">
                <EyeOff className="h-4 w-4" /> Secret scan (redacted)
              </div>
              <StatusBadge tone="warning">fixture only</StatusBadge>
            </div>
            <DataTable
              rows={secretScan}
              getKey={(s) => s.id}
              columns={[
                { key: "n", header: "Name", cell: (s) => <Mono>{s.name}</Mono> },
                {
                  key: "k",
                  header: "Kind",
                  cell: (s) => <span className="text-xs">{s.kind}</span>,
                },
                {
                  key: "src",
                  header: "Source",
                  cell: (s) => <Mono className="text-xs text-muted-foreground">{s.source}</Mono>,
                },
                {
                  key: "v",
                  header: "Value (redacted)",
                  cell: (s) => <Mono className="text-xs text-muted-foreground">{s.value}</Mono>,
                },
                {
                  key: "r",
                  header: "Rotated",
                  cell: (s) => (
                    <StatusBadge
                      tone={
                        s.lastRotated > 180 ? "warning" : s.lastRotated > 90 ? "warning" : "success"
                      }
                    >
                      {s.lastRotated}d ago
                    </StatusBadge>
                  ),
                },
              ]}
            />
            <div className="mt-3 rounded-xl border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
              Values are never rendered. This mock panel displays fixed masked fixture metadata, not
              Manager scan evidence.
            </div>
          </div>
          <div className="space-y-4">
            <div className="surface p-5">
              <div className="mb-3 flex items-center justify-between">
                <div className="text-sm font-semibold flex items-center gap-2">
                  <ServerCog className="h-4 w-4" /> TSIG custody
                </div>
                <StatusBadge tone="warning" dot>
                  fixture
                </StatusBadge>
              </div>
              <ul className="space-y-2 text-xs">
                {tsigCustody.map((k) => (
                  <li key={k.key} className="rounded-xl border px-3 py-2">
                    <div className="flex items-center justify-between">
                      <Mono>{k.key}</Mono>
                      <StatusBadge tone="neutral">{k.algo}</StatusBadge>
                    </div>
                    <div className="mt-1 text-muted-foreground">
                      Peers:{" "}
                      {k.peers.map((p) => (
                        <Mono key={p} className="mr-1">
                          {p}
                        </Mono>
                      ))}
                    </div>
                    <div className="mt-1 flex items-center justify-between">
                      <span className="text-muted-foreground">{k.custody}</span>
                      <span>rotated {k.rotated}</span>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
            <div className="surface p-5">
              <div className="mb-3 flex items-center justify-between">
                <div className="text-sm font-semibold flex items-center gap-2">
                  <Lock className="h-4 w-4" /> Backup encryption
                </div>
                <StatusBadge tone="neutral" dot>
                  Not reported by Manager
                </StatusBadge>
              </div>
              <div className="space-y-2 text-xs">
                <KV k="KMS" v={<span>Not reported by Manager</span>} />
                <KV k="Per-backup DEK" v={<span>Not reported by Manager</span>} />
                <KV
                  k="Last restore test"
                  v={
                    <StatusBadge tone="neutral" dot>
                      Not reported by Manager
                    </StatusBadge>
                  }
                />
                <KV k="Off-site copy" v={<span>Not reported by Manager</span>} />
              </div>
            </div>
          </div>
        </div>
      )}

      {drill === "export" && (
        <div className="grid gap-4 lg:grid-cols-[1.3fr_1fr]">
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold flex items-center gap-2">
                <Download className="h-4 w-4" /> Evidence exports
              </div>
              {canManageSecurity && (
                <Button size="sm" variant="outline">
                  <Download className="h-4 w-4" /> Export now
                </Button>
              )}
            </div>
            <DataTable
              rows={exportHistory}
              getKey={(r) => r.id}
              columns={[
                {
                  key: "id",
                  header: "Bundle",
                  cell: (r) => <Mono className="text-xs">{r.id}</Mono>,
                },
                {
                  key: "at",
                  header: "At",
                  cell: (r) => <span className="text-xs text-muted-foreground">{fmt(r.at)}</span>,
                },
                {
                  key: "sc",
                  header: "Scope",
                  cell: (r) => <span className="text-xs">{r.scope}</span>,
                },
                {
                  key: "b",
                  header: "Size",
                  cell: (r) => <span className="text-xs">{r.bytes}</span>,
                },
                {
                  key: "a",
                  header: "Anchor",
                  cell: (r) => <Mono className="text-xs">{r.anchor}</Mono>,
                },
                {
                  key: "v",
                  header: "Fixture status",
                  cell: (r) =>
                    r.verified ? (
                      <StatusBadge tone="warning" dot>
                        fixture
                      </StatusBadge>
                    ) : (
                      <StatusBadge tone="danger" dot>
                        failed
                      </StatusBadge>
                    ),
                },
              ]}
            />
          </div>
          <div className="surface p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="text-sm font-semibold flex items-center gap-2">
                <Anchor className="h-4 w-4" /> Offline anchoring
              </div>
              <StatusBadge tone="success" dot>
                fixture
              </StatusBadge>
            </div>
            <div className="space-y-2 text-xs">
              <KV k="Cadence" v={<span>weekly + on-demand</span>} />
              <KV k="Notary" v={<span>Not reported by Manager</span>} />
              <KV k="Latest local anchor fixture" v={<Mono>anchor-2026-06-10.txt</Mono>} />
              <KV k="Next due" v={<span>Not reported by Manager</span>} />
              <KV k="Manager incident count" v={<span>Not reported by Manager</span>} />
            </div>
            <div className="mt-3 rounded-xl border bg-muted/30 px-3 py-2 text-xs text-muted-foreground flex items-start gap-2">
              <Link2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>
                This walkthrough lists fixed fixture anchors only; it is not proof of printed,
                co-signed, notarized, or externally retained evidence.
              </span>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

// ---------- Small parts ----------

function KV({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between rounded-xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/70 px-3 py-2">
      <span className="text-[color:var(--olive-700)]">{k}</span>
      <span className="text-[color:var(--espresso-900)]">{v}</span>
    </div>
  );
}

function PolicyCard({ title, rows }: { title: string; rows: [string, string][] }) {
  return (
    <div className="rounded-2xl border border-[color:var(--ink-line)] bg-[color:var(--paper)]/85 backdrop-blur-sm p-4 shadow-[0_1px_0_0_var(--copper-glow)_inset]">
      <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-[color:var(--olive-700)]">
        {title}
      </div>
      <ul className="space-y-1.5">
        {rows.map(([k, v]) => (
          <li key={k} className="flex items-center justify-between gap-3 text-xs">
            <span className="text-[color:var(--olive-700)]">{k}</span>
            <span className="text-right text-[color:var(--espresso-900)] font-medium">{v}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function ScoreRing({ value }: { value: number }) {
  const size = 132;
  const stroke = 12;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const tone =
    value >= 90 ? "var(--olive-600)" : value >= 75 ? "var(--copper-500)" : "var(--destructive)";
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} className={cn("rotate-[-90deg]")}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke="rgba(98,43,20,0.12)"
          strokeWidth={stroke}
          fill="none"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={`color-mix(in oklab, ${tone} 90%, transparent)`}
          strokeWidth={stroke}
          fill="none"
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={c - (c * value) / 100}
          style={{
            transition: "stroke-dashoffset 800ms ease",
            filter: "drop-shadow(0 0 6px var(--copper-glow))",
          }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="text-3xl font-semibold tracking-tight text-[color:var(--espresso-900)]">
          {value}
        </div>
        <div className="text-[10px] uppercase tracking-[0.18em] text-[color:var(--olive-700)]">
          score
        </div>
      </div>
    </div>
  );
}
