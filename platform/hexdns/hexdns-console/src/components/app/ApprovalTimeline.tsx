import { CheckCircle2, MessageSquare, XCircle, UserCircle2 } from "lucide-react";
import { fmtAbs } from "@/lib/format";

export function ApprovalTimeline({
  items,
}: {
  items: {
    actor: string;
    action: "approved" | "rejected" | "commented";
    at: string;
    note?: string;
  }[];
}) {
  return (
    <ol
      className="relative ml-3 space-y-5 pl-6"
      style={{ borderLeft: "1px solid var(--olive-line)" }}
    >
      {items.map((it, i) => {
        const Icon =
          it.action === "approved"
            ? CheckCircle2
            : it.action === "rejected"
              ? XCircle
              : MessageSquare;
        const tone =
          it.action === "approved"
            ? "text-[color:var(--copper-600)] bg-[color:var(--copper-600)]/12"
            : it.action === "rejected"
              ? "text-destructive bg-destructive/12"
              : "text-[color:var(--olive-700)] bg-[color:var(--olive-500)]/18";
        return (
          <li key={i} className="relative">
            <span
              className={`absolute -left-[34px] flex h-6 w-6 items-center justify-center rounded-full ring-4 ring-background ${tone}`}
            >
              <Icon className="h-3.5 w-3.5" />
            </span>
            <div className="flex flex-wrap items-baseline gap-x-2">
              <span className="inline-flex items-center gap-1.5 text-sm font-medium text-[color:var(--espresso-900)]">
                <UserCircle2 className="h-4 w-4 text-[color:var(--olive-700)]" />
                {it.actor}
              </span>
              <span className="text-sm capitalize text-[color:var(--olive-700)]" data-status-label>
                {it.action}
              </span>
              <span className="font-mono text-[11px] text-[color:var(--olive-700)]">
                {fmtAbs(it.at)}
              </span>
            </div>
            {it.note ? (
              <div className="mt-1 text-sm text-[color:var(--espresso-800)]">{it.note}</div>
            ) : null}
          </li>
        );
      })}
    </ol>
  );
}
