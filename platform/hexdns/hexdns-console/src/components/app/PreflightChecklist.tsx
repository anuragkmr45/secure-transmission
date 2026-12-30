import { CheckCircle2, Circle, AlertTriangle } from "lucide-react";

export function PreflightChecklist({
  items,
}: {
  items: { label: string; status: "ok" | "warn" | "pending"; detail?: string }[];
}) {
  return (
    <ul className="surface divide-y" style={{ borderColor: "var(--border-warm)" }}>
      {items.map((it, i) => {
        const Icon =
          it.status === "ok" ? CheckCircle2 : it.status === "warn" ? AlertTriangle : Circle;
        const tone =
          it.status === "ok"
            ? "text-[color:var(--success)]"
            : it.status === "warn"
              ? "text-[color:var(--copper-600)]"
              : "text-[color:var(--olive-700)]";
        const label =
          it.status === "ok" ? "Ready" : it.status === "warn" ? "Needs attention" : "Pending";
        return (
          <li
            key={i}
            className="flex items-start gap-3 px-4 py-3"
            style={{ borderColor: "var(--border-warm)" }}
          >
            <Icon className={`mt-0.5 h-5 w-5 ${tone}`} />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <span className="text-sm font-medium text-[color:var(--espresso-900)]">
                  {it.label}
                </span>
                <span
                  className={`text-[10px] font-semibold uppercase tracking-wide ${tone}`}
                  data-status-label
                >
                  · {label}
                </span>
              </div>
              {it.detail ? (
                <div className="text-xs text-[color:var(--olive-700)]">{it.detail}</div>
              ) : null}
            </div>
          </li>
        );
      })}
    </ul>
  );
}
