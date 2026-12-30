import { cn } from "@/lib/utils";
import type { ReactNode } from "react";

export function EmptyState({
  title,
  description,
  icon,
  action,
  className,
}: {
  title: string;
  description?: string;
  icon?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "surface flex flex-col items-center justify-center gap-3 py-12 text-center",
        className,
      )}
    >
      {icon ? (
        <div
          className="rounded-full p-3"
          style={{
            background: "var(--paper-2)",
            color: "var(--olive-700)",
            border: "1px solid var(--olive-line)",
            boxShadow: "inset 0 1px 0 rgba(255,248,232,0.7)",
          }}
        >
          {icon}
        </div>
      ) : null}
      <div className="text-base font-semibold text-[color:var(--espresso-900)]">{title}</div>
      {description ? (
        <p className="max-w-md text-sm text-[color:var(--olive-700)]">{description}</p>
      ) : null}
      {action}
    </div>
  );
}
