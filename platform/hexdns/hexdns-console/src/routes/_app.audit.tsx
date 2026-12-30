import { createFileRoute } from "@tanstack/react-router";
import { PageHeader } from "@/components/app/PageHeader";
import { DataTable } from "@/components/app/DataTable";
import { RiskBadge } from "@/components/app/RiskBadge";
import { Mono } from "@/components/app/Mono";
import { DiffViewer } from "@/components/app/DiffViewer";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useAuditEvents } from "@/lib/api/queries";
import { apiErrorMessage, apiRequest } from "@/lib/api/client";
import { isApiMode } from "@/lib/api/config";
import { useRoleCapability } from "@/lib/role";
import { fmtAbs } from "@/lib/format";
import { useMemo, useState } from "react";
import { Anchor, ChevronDown, ChevronRight, Download } from "lucide-react";
import { toast } from "sonner";

export const Route = createFileRoute("/_app/audit")({
  head: () => ({ meta: [{ title: "Audit — HexDNS" }] }),
  component: AuditPage,
});

function AuditPage() {
  const canReadAudit = useRoleCapability("policy", "audit:read");
  const auditQuery = useAuditEvents();
  const auditEvents = auditQuery.data;
  const [actor, setActor] = useState("");
  const [action, setAction] = useState("");
  const [risk, setRisk] = useState("all");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [busy, setBusy] = useState<"" | "export" | "anchor">("");

  const filtered = useMemo(
    () =>
      auditEvents.filter(
        (e) =>
          (!actor || e.actor.toLowerCase().includes(actor.toLowerCase())) &&
          (!action || e.action.toLowerCase().includes(action.toLowerCase())) &&
          (risk === "all" || e.risk === risk),
      ),
    [actor, action, auditEvents, risk],
  );

  return (
    <>
      <PageHeader
        title="Audit"
        description="Every mutation, approval, and system event is captured here. Immutable and shipped to SIEM."
        actions={
          canReadAudit ? (
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={busy === "export"}
                onClick={async () => {
                  setBusy("export");
                  try {
                    if (isApiMode()) {
                      await apiRequest("/api/v1/audit/export", {
                        method: "POST",
                        idempotencyKey: true,
                        body: { format: "jsonl", redacted: true },
                      });
                    }
                    toast.success("Audit export requested", {
                      description: "Redacted JSONL with hash proof.",
                    });
                  } catch (error) {
                    toast.error("Audit export failed", { description: apiErrorMessage(error) });
                  } finally {
                    setBusy("");
                  }
                }}
              >
                <Download className="h-4 w-4" /> Export JSONL
              </Button>
              <Button
                size="sm"
                disabled={busy === "anchor"}
                onClick={async () => {
                  setBusy("anchor");
                  try {
                    if (isApiMode()) {
                      await apiRequest("/api/v1/audit/anchor", {
                        method: "POST",
                        idempotencyKey: true,
                        body: { anchorType: "local-file", label: "admin-console" },
                      });
                    }
                    toast.success("Audit anchor created", {
                      description: "Local/offline anchor only; no external service was contacted.",
                    });
                  } catch (error) {
                    toast.error("Audit anchor failed", { description: apiErrorMessage(error) });
                  } finally {
                    setBusy("");
                  }
                }}
              >
                <Anchor className="h-4 w-4" /> Anchor
              </Button>
            </div>
          ) : undefined
        }
      />

      <div className="surface mb-4 grid grid-cols-1 gap-3 p-3 md:grid-cols-4">
        <Input
          placeholder="Actor (e.g. alice@corp)"
          value={actor}
          onChange={(e) => setActor(e.target.value)}
          className="font-mono"
        />
        <Input
          placeholder="Action (e.g. record.create)"
          value={action}
          onChange={(e) => setAction(e.target.value)}
          className="font-mono"
        />
        <Select value={risk} onValueChange={setRisk}>
          <SelectTrigger>
            <SelectValue placeholder="Risk" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All risk levels</SelectItem>
            <SelectItem value="low">Low</SelectItem>
            <SelectItem value="medium">Medium</SelectItem>
            <SelectItem value="high">High</SelectItem>
            <SelectItem value="critical">Critical</SelectItem>
          </SelectContent>
        </Select>
        <Input type="date" defaultValue="2026-06-01" />
      </div>

      <DataTable
        rows={filtered}
        getKey={(e) => e.id}
        empty="No events match these filters."
        onRowClick={(e) => setExpanded(expanded === e.id ? null : e.id)}
        columns={[
          {
            key: "exp",
            header: "",
            width: "28px",
            cell: (e) =>
              expanded === e.id ? (
                <ChevronDown className="h-3.5 w-3.5" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
              ),
          },
          {
            key: "at",
            header: "When",
            cell: (e) => <span className="text-xs text-muted-foreground">{fmtAbs(e.at)}</span>,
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

      {expanded &&
        (() => {
          const e = filtered.find((x) => x.id === expanded);
          if (!e) return null;
          return (
            <div className="mt-3">
              <DiffViewer
                title={
                  <>
                    Diff for <Mono>{e.id}</Mono> — {e.action}
                  </>
                }
                before={e.before}
                after={e.after}
              />
            </div>
          );
        })()}
    </>
  );
}
