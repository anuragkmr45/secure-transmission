import { createFileRoute } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { Button } from "@/components/ui/button";
import { MetricCard } from "@/components/app/MetricCard";
import { Mono } from "@/components/app/Mono";
import { useBackups } from "@/lib/api/queries";
import { DataTable } from "@/components/app/DataTable";
import { fmtAbs, fmtRelative } from "@/lib/format";
import { Database, Download, Play, RotateCcw, CheckCircle2 } from "lucide-react";
import { useState } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { toast } from "sonner";
import { useApiPost } from "@/lib/api/queries";
import { apiErrorMessage } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import {
  backupArtifactDownloadPath,
  restorePlanPostRestoreControls,
  restorePlanProofs,
  type RestorePlanResult,
} from "@/lib/backup-workflow";

export const Route = createFileRoute("/_app/backups")({
  head: () => ({ meta: [{ title: "Backups — HexDNS" }] }),
  component: BackupsPage,
});

function BackupsPage() {
  const apiMode = isApiMode();
  const canWriteBackups = useRoleCapability("restore", "backups:write");
  const canPlanRestore = useRoleCapability("restore", "backups:read");
  const backupsQuery = useBackups();
  const backups = backupsQuery.data;
  const latestBackup = backups[0];
  const createBackup = useApiPost("/api/v1/backups", [["backups"]]);
  const restorePlan = useApiPost<{ backupId: string; dryRun: boolean }, RestorePlanResult>(
    "/api/v1/restores/plan",
    [["backups"]],
  );
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreBackupId, setRestoreBackupId] = useState("");
  const [restorePlanResult, setRestorePlanResult] = useState<RestorePlanResult | null>(null);
  const [step, setStep] = useState(0);
  const latestStatus = latestBackup?.rawStatus ?? latestBackup?.status;
  const latestSucceeded = isSuccessfulBackup(latestStatus);

  return (
    <>
      <PageHeader
        title="Backups"
        description={
          apiMode
            ? "Manager backup inventory and dry-run restore planning. Inventory does not prove recovery readiness."
            : "Encrypted snapshots of zones, records, configuration, secrets, and audit log."
        }
        actions={
          <>
            {canWriteBackups && (
              <>
                {!apiMode && (
                  <Button
                    variant="outline"
                    onClick={() => {
                      toast.success("DR drill scheduled");
                    }}
                  >
                    <Play className="h-4 w-4" /> Run DR drill
                  </Button>
                )}
                <Button
                  onClick={async () => {
                    try {
                      if (apiMode) {
                        await createBackup.mutateAsync({ kind: "full" });
                      }
                      toast.success(apiMode ? "Backup request accepted" : "Manual backup started");
                    } catch (error) {
                      toast.error("Backup failed", { description: apiErrorMessage(error) });
                    }
                  }}
                >
                  <Database className="h-4 w-4" /> Manual backup
                </Button>
              </>
            )}
          </>
        }
      />

      <div className="mb-4 grid gap-4 md:grid-cols-4">
        <MetricCard
          label="Last backup"
          value={latestBackup ? fmtRelative(latestBackup.at) : "No backups"}
          sub={
            <span
              className={`inline-flex items-center gap-1 ${
                latestSucceeded
                  ? "text-[color:var(--success)]"
                  : latestBackup
                    ? "text-[color:var(--warning)]"
                    : "text-muted-foreground"
              }`}
            >
              {latestSucceeded && <CheckCircle2 className="h-3 w-3" />}
              {latestBackup
                ? apiMode
                  ? (latestBackup.rawStatus ?? "status not reported")
                  : "verified"
                : "empty"}
            </span>
          }
          icon={<Database className="h-4 w-4" />}
          accent={latestSucceeded ? "success" : "warning"}
        />
        {apiMode ? (
          <>
            <MetricCard label="Inventory" value={String(backups.length)} sub="Manager rows" />
            <MetricCard
              label="Encryption status"
              value={latestBackup?.encryptionStatus ?? "Not reported"}
              sub="Latest Manager row"
            />
            <MetricCard
              label="Verification"
              value={latestBackup?.verificationStatus ?? "Not reported"}
              sub="No verification is inferred"
            />
          </>
        ) : (
          <>
            <MetricCard label="Schedule" value="Daily 02:00" sub="Retention 30 days" />
            <MetricCard label="Storage" value="2.4 GB" sub="30 snapshots" />
            <MetricCard label="Encryption" value="AES-256-GCM" sub="key in local HSM" />
          </>
        )}
      </div>

      <DataTable
        rows={backups}
        getKey={(b) => b.id}
        columns={[
          {
            key: "at",
            header: "When",
            cell: (b) => <span className="text-sm">{fmtAbs(b.at)}</span>,
          },
          {
            key: "type",
            header: "Type",
            cell: (b) => (
              <span className="capitalize text-sm">
                {apiMode ? (b.kind ?? "not reported") : b.type}
              </span>
            ),
          },
          { key: "size", header: "Size", cell: (b) => <span className="text-sm">{b.size}</span> },
          {
            key: "status",
            header: "Status",
            cell: (b) => {
              const status = apiMode ? (b.rawStatus ?? "not reported") : b.status;
              return (
                <span className="inline-flex items-center gap-1 text-xs">
                  {isSuccessfulBackup(status) && <CheckCircle2 className="h-3 w-3" />}
                  {status}
                </span>
              );
            },
          },
          {
            key: "checksum",
            header: "Checksum",
            cell: (b) => <Mono className="break-all text-xs">{b.checksum}</Mono>,
          },
          {
            key: "actions",
            header: "",
            className: "text-right",
            cell: (backup) => (
              <div className="flex justify-end gap-1">
                <BackupDownloadButton backupId={backup.id} apiMode={apiMode} />
                {canPlanRestore && (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      setRestoreBackupId(backup.id);
                      setRestorePlanResult(null);
                      setRestoreOpen(true);
                      setStep(0);
                    }}
                  >
                    <RotateCcw className="h-3.5 w-3.5" /> {apiMode ? "Plan restore" : "Restore"}
                  </Button>
                )}
              </div>
            ),
          },
        ]}
      />

      <Dialog
        open={canPlanRestore && restoreOpen}
        onOpenChange={(open) => {
          setRestoreOpen(open);
          if (!open) setRestorePlanResult(null);
        }}
      >
        <DialogContent>
          {apiMode ? (
            <>
              <DialogHeader>
                <DialogTitle>Create dry-run restore plan</DialogTitle>
                <DialogDescription>
                  Manager will validate the selected backup and return compatibility, warnings and
                  proposed steps. No restore will be executed.
                </DialogDescription>
              </DialogHeader>
              <div className="rounded-md border bg-muted/30 p-3 text-sm">
                Backup ID: <Mono>{restoreBackupId || "not selected"}</Mono>
              </div>
              {restorePlanResult && (
                <div className="space-y-3 rounded-md border p-3 text-sm">
                  <div className="grid gap-2 sm:grid-cols-3">
                    <RestorePlanField
                      label="Rehearsal"
                      value={restorePlanResult.latestRehearsalStatus ?? "not_reported"}
                    />
                    <RestorePlanField
                      label="Compatibility"
                      value={restorePlanResult.compatibility ?? "not_reported"}
                    />
                    <RestorePlanField
                      label="Destructive"
                      value={
                        restorePlanResult.destructiveExecutionAvailable ? "available" : "blocked"
                      }
                    />
                  </div>
                  <RestoreProofList
                    label="Satisfied proofs"
                    values={restorePlanProofs(restorePlanResult.satisfiedDestructiveRestoreProofs)}
                    empty="none"
                    tone="success"
                  />
                  <RestoreProofList
                    label="Missing proofs"
                    values={restorePlanProofs(restorePlanResult.missingDestructiveRestoreProofs)}
                    empty="none"
                    tone="warning"
                  />
                  <RestoreProofList
                    label="Required post-restore controls"
                    values={restorePlanPostRestoreControls(restorePlanResult)}
                    empty="none"
                    tone="warning"
                  />
                  <RestoreProofList
                    label="Warnings"
                    values={restorePlanProofs(restorePlanResult.warnings)}
                    empty="none"
                    tone="warning"
                  />
                  <RestoreProofList
                    label="Steps"
                    values={(restorePlanResult.steps ?? []).map(
                      (item) => `${item.name ?? "step"}:${item.status ?? "unknown"}`,
                    )}
                    empty="none"
                    tone="neutral"
                  />
                </div>
              )}
              <DialogFooter>
                <Button variant="outline" onClick={() => setRestoreOpen(false)}>
                  {restorePlanResult ? "Close" : "Cancel"}
                </Button>
                <Button
                  disabled={!restoreBackupId || restorePlan.isPending}
                  onClick={async () => {
                    try {
                      const plan = await restorePlan.mutateAsync({
                        backupId: restoreBackupId,
                        dryRun: true,
                      });
                      setRestorePlanResult(plan ?? null);
                      toast.success("Dry-run restore plan ready", {
                        description: "No restore was executed.",
                      });
                    } catch (error) {
                      toast.error("Restore plan failed", { description: apiErrorMessage(error) });
                    }
                  }}
                >
                  {restorePlan.isPending ? "Creating…" : "Create dry-run plan"}
                </Button>
              </DialogFooter>
            </>
          ) : (
            <>
              <DialogHeader>
                <DialogTitle>Restore wizard</DialogTitle>
                <DialogDescription>
                  This mock walkthrough does not execute a Manager restore or overwrite state.
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-3 text-sm">
                <ol className="space-y-2">
                  {[
                    "Select snapshot",
                    "Verify checksum",
                    "Choose scope (full / zones / config)",
                    "Schedule maintenance window",
                    "Confirm and execute",
                  ].map((s, i) => (
                    <li
                      key={i}
                      className={`flex items-center gap-3 rounded-md border px-3 py-2 ${i === step ? "border-[color:var(--indigo)] bg-[color:var(--indigo)]/5" : ""}`}
                    >
                      <span
                        className={`flex h-6 w-6 items-center justify-center rounded-full text-xs font-medium ${i < step ? "bg-[color:var(--success)] text-white" : i === step ? "bg-[color:var(--indigo)] text-white" : "bg-muted text-muted-foreground"}`}
                      >
                        {i + 1}
                      </span>
                      <span>{s}</span>
                    </li>
                  ))}
                </ol>
              </div>
              <DialogFooter>
                <Button
                  variant="outline"
                  onClick={() => setStep(Math.max(0, step - 1))}
                  disabled={step === 0}
                >
                  Back
                </Button>
                {step < 4 ? (
                  <Button onClick={() => setStep(step + 1)}>Next</Button>
                ) : (
                  <Button
                    onClick={() => {
                      toast.success("Mock restore walkthrough completed", {
                        description: "No Manager state was changed.",
                      });
                      setRestoreOpen(false);
                    }}
                  >
                    Complete walkthrough
                  </Button>
                )}
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>
    </>
  );
}

function isSuccessfulBackup(status: string | undefined) {
  return status === "ok" || status === "succeeded" || status === "verified";
}

function BackupDownloadButton({ backupId, apiMode }: { backupId: string; apiMode: boolean }) {
  if (!apiMode) {
    return (
      <Button size="sm" variant="ghost">
        <Download className="h-3.5 w-3.5" />
      </Button>
    );
  }
  const result = backupArtifactDownloadPath("backup", backupId);
  if ("error" in result) {
    return (
      <Button size="sm" variant="ghost" disabled title={result.error}>
        <Download className="h-3.5 w-3.5" />
      </Button>
    );
  }
  return (
    <Button size="sm" variant="ghost" asChild>
      <a href={result.path} download aria-label="Download backup artifact">
        <Download className="h-3.5 w-3.5" />
      </a>
    </Button>
  );
}

function RestorePlanField({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md bg-muted/40 px-3 py-2">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="mt-1 break-words font-medium">{formatRestoreProof(value)}</div>
    </div>
  );
}

function RestoreProofList({
  label,
  values,
  empty,
  tone,
}: {
  label: string;
  values: string[] | undefined;
  empty: string;
  tone: "success" | "warning" | "neutral";
}) {
  const items = values?.filter((value) => value.trim().length > 0) ?? [];
  return (
    <div>
      <div className="mb-1 text-xs font-medium text-muted-foreground">{label}</div>
      <div className="flex flex-wrap gap-1.5">
        {items.length > 0 ? (
          items.map((item) => (
            <span
              key={item}
              className={`rounded border px-2 py-1 text-xs ${restoreProofToneClass(tone)}`}
            >
              {formatRestoreProof(item)}
            </span>
          ))
        ) : (
          <span className="rounded border bg-muted/40 px-2 py-1 text-xs text-muted-foreground">
            {empty}
          </span>
        )}
      </div>
    </div>
  );
}

function restoreProofToneClass(tone: "success" | "warning" | "neutral") {
  if (tone === "success") return "border-[color:var(--success)]/30 text-[color:var(--success)]";
  if (tone === "warning") return "border-[color:var(--warning)]/30 text-[color:var(--warning)]";
  return "border-border text-foreground";
}

function formatRestoreProof(value: string) {
  return value.replace(/[-_]/g, " ");
}
