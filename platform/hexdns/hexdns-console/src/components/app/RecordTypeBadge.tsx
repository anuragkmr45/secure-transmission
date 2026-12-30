import { cn } from "@/lib/utils";
import type { RecordType } from "@/lib/mock/types";

// Warm palette family: copper for address/data, olive for canonical/text,
// espresso for authority (NS/SOA), warning copper-amber for CAA.
const colorByType: Record<string, string> = {
  A: "bg-[color:var(--copper-600)]/12 text-[color:var(--copper-600)] border-[color:var(--copper-600)]/30",
  AAAA: "bg-[color:var(--copper-600)]/12 text-[color:var(--copper-600)] border-[color:var(--copper-600)]/30",
  CNAME:
    "bg-[color:var(--olive-500)]/15 text-[color:var(--olive-700)] border-[color:var(--olive-line)]",
  MX: "bg-[color:var(--copper-300)]/22 text-[color:var(--espresso-800)] border-[color:var(--copper-300)]/45",
  TXT: "bg-[color:var(--sand-200)]/55 text-[color:var(--espresso-800)] border-[color:var(--border-warm)]",
  SRV: "bg-[color:var(--success)]/12 text-[color:var(--success)] border-[color:var(--success)]/30",
  PTR: "bg-[color:var(--olive-200)]/45 text-[color:var(--espresso-800)] border-[color:var(--olive-line)]",
  CAA: "bg-[color:var(--warning)]/15 text-[color:var(--warning-foreground)] border-[color:var(--warning)]/35",
  NS: "bg-[color:var(--espresso-700)]/12 text-[color:var(--espresso-700)] border-[color:var(--espresso-700)]/25",
  SOA: "bg-[color:var(--espresso-900)]/12 text-[color:var(--espresso-900)] border-[color:var(--espresso-900)]/25",
};

export function RecordTypeBadge({ type, className }: { type: RecordType; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex h-5 min-w-[42px] items-center justify-center rounded border px-1.5 font-mono text-[10px] font-semibold uppercase tracking-wide",
        colorByType[type] ?? colorByType.TXT,
        className,
      )}
    >
      {type}
    </span>
  );
}
