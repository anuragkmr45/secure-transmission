import { cn } from "@/lib/utils";
import { ShieldOff } from "lucide-react";

export function AirgapBadge({ className }: { className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium",
        "border-[color:var(--olive-line)] bg-[color:var(--sand-200)]/50 text-[color:var(--espresso-900)]",
        className,
      )}
    >
      <ShieldOff className="h-3.5 w-3.5 text-[color:var(--copper-600)]" />
      Air-gapped mode
    </span>
  );
}
