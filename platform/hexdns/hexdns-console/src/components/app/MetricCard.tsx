import { cn } from "@/lib/utils";
import type { ReactNode } from "react";

export function MetricCard({
  label,
  value,
  sub,
  icon,
  className,
  accent,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  icon?: ReactNode;
  className?: string;
  accent?:
    | "copper"
    | "olive"
    | "espresso"
    | "success"
    | "warning"
    | "danger"
    | "indigo"
    | "steel"
    | "navy";
}) {
  const accentMap = {
    copper: { fg: "var(--copper-600)", bg: "rgba(153,95,47,0.12)", bd: "rgba(153,95,47,0.28)" },
    olive: { fg: "var(--olive-700)", bg: "rgba(151,143,102,0.16)", bd: "var(--olive-line)" },
    espresso: { fg: "var(--espresso-900)", bg: "rgba(98,43,20,0.10)", bd: "rgba(98,43,20,0.22)" },
    success: { fg: "var(--success)", bg: "rgba(79,122,74,0.12)", bd: "rgba(79,122,74,0.30)" },
    warning: {
      fg: "var(--warning-foreground)",
      bg: "rgba(200,134,31,0.14)",
      bd: "rgba(200,134,31,0.32)",
    },
    danger: { fg: "var(--destructive)", bg: "rgba(178,58,46,0.10)", bd: "rgba(178,58,46,0.28)" },
  } as const;
  const legacy: Record<string, keyof typeof accentMap> = {
    indigo: "copper",
    steel: "olive",
    navy: "espresso",
  };
  const key = (accent ? (legacy[accent] ?? accent) : "copper") as keyof typeof accentMap;
  const a = accentMap[key];

  return (
    <div className={cn("glass-card liquid-hover kpi-specular flex flex-col gap-2 p-5", className)}>
      <div className="flex items-center justify-between text-[10px] font-semibold uppercase tracking-[0.14em] text-[color:var(--olive-700)]">
        <span>{label}</span>
        {icon ? (
          <span
            className="flex h-7 w-7 items-center justify-center rounded-md"
            style={{ color: a.fg, background: a.bg, border: `1px solid ${a.bd}` }}
          >
            {icon}
          </span>
        ) : null}
      </div>
      <div className="text-2xl font-semibold tracking-tight text-[color:var(--espresso-900)] tabular-nums">
        {value}
      </div>
      {sub ? <div className="text-xs text-[color:var(--olive-700)]">{sub}</div> : null}
    </div>
  );
}
