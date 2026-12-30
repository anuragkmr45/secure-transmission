import { cn } from "@/lib/utils";

export type StatusTone = "success" | "warning" | "danger" | "info" | "neutral" | "pending";

const toneClass: Record<StatusTone, string> = {
  success:
    "bg-[color:var(--success)]/10 text-[color:var(--success)] border-[color:var(--success)]/25",
  warning:
    "bg-[color:var(--warning)]/15 text-[color:var(--warning-foreground)] border-[color:var(--warning)]/30",
  danger: "bg-destructive/10 text-destructive border-destructive/25",
  info: "bg-[color:var(--indigo)]/10 text-[color:var(--indigo)] border-[color:var(--indigo)]/20",
  neutral: "bg-muted text-muted-foreground border-border",
  pending:
    "bg-[color:var(--warning)]/15 text-[color:var(--warning-foreground)] border-[color:var(--warning)]/30",
};

export function StatusBadge({
  tone,
  children,
  dot = false,
  className,
}: {
  tone: StatusTone;
  children: React.ReactNode;
  dot?: boolean;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium capitalize",
        toneClass[tone],
        className,
      )}
    >
      {dot && <span className="h-1.5 w-1.5 rounded-full bg-current" />}
      {children}
    </span>
  );
}
