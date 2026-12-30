import { cn } from "@/lib/utils";
import type { ReactNode } from "react";

export function ChartCard({
  title,
  description,
  legend,
  height = 260,
  children,
  className,
  actions,
}: {
  title: ReactNode;
  description?: ReactNode;
  legend?: ReactNode;
  actions?: ReactNode;
  height?: number;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("surface p-5", className)}>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-0.5">
          <div className="text-sm font-semibold">{title}</div>
          {description ? <div className="text-xs text-muted-foreground">{description}</div> : null}
        </div>
        <div className="flex items-center gap-3 text-xs text-muted-foreground">
          {legend}
          {actions}
        </div>
      </div>
      <div style={{ height }}>{children}</div>
    </div>
  );
}

export function ChartLegend({ items }: { items: { label: string; color: string }[] }) {
  return (
    <div className="flex flex-wrap items-center gap-3">
      {items.map((i) => (
        <span key={i.label} className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full" style={{ background: i.color }} />
          {i.label}
        </span>
      ))}
    </div>
  );
}
