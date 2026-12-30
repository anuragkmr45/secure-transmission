import { cn } from "@/lib/utils";
import type { Risk } from "@/lib/mock/types";

// high → copper (brand-aligned warning ramp), critical → oxide red.
const map: Record<Risk, string> = {
  low: "bg-[color:var(--success)]/12 text-[color:var(--success)] border-[color:var(--success)]/30",
  medium:
    "bg-[color:var(--warning)]/15 text-[color:var(--warning-foreground)] border-[color:var(--warning)]/35",
  high: "bg-[color:var(--copper-600)]/14 text-[color:var(--copper-600)] border-[color:var(--copper-600)]/35",
  critical: "bg-destructive/12 text-destructive border-destructive/30",
};

export function RiskBadge({
  risk,
  score,
  className,
}: {
  risk: Risk;
  score?: number;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-semibold capitalize tracking-wide",
        map[risk],
        className,
      )}
      data-risk={risk}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      <span data-status-label>{risk}</span>
      {typeof score === "number" ? (
        <span className="font-mono text-[10px] opacity-80">· {score}</span>
      ) : null}
    </span>
  );
}
