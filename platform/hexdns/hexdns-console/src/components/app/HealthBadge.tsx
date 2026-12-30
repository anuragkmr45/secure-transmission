import { cn } from "@/lib/utils";
import { CheckCircle2, AlertTriangle, XCircle, Pause } from "lucide-react";
import type { Health } from "@/lib/mock/types";

const map: Record<Health | "paused", { label: string; cls: string; Icon: typeof CheckCircle2 }> = {
  healthy: {
    label: "Healthy",
    cls: "bg-[color:var(--success)]/10 text-[color:var(--success)] border-[color:var(--success)]/20",
    Icon: CheckCircle2,
  },
  degraded: {
    label: "Degraded",
    cls: "bg-[color:var(--warning)]/15 text-[color:var(--warning-foreground)] border-[color:var(--warning)]/30",
    Icon: AlertTriangle,
  },
  warning: {
    label: "Warning",
    cls: "bg-[color:var(--warning)]/15 text-[color:var(--warning-foreground)] border-[color:var(--warning)]/30",
    Icon: AlertTriangle,
  },
  down: {
    label: "Down",
    cls: "bg-destructive/10 text-destructive border-destructive/20",
    Icon: XCircle,
  },
  paused: { label: "Paused", cls: "bg-muted text-muted-foreground border-border", Icon: Pause },
};

export function HealthBadge({
  status,
  label,
  className,
}: {
  status: Health | "paused";
  label?: string;
  className?: string;
}) {
  const e = map[status];
  const Icon = e.Icon;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium",
        e.cls,
        className,
      )}
    >
      <Icon className="h-3 w-3" />
      {label ?? e.label}
    </span>
  );
}
