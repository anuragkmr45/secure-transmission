import { cn } from "@/lib/utils";
import type { ReactNode } from "react";

/**
 * Standard filter / action bar above tables.
 * Sits on a surface, consistent padding, wraps responsively.
 */
export function Toolbar({
  children,
  className,
  dense = false,
}: {
  children: ReactNode;
  className?: string;
  dense?: boolean;
}) {
  return (
    <div
      className={cn(
        "surface mb-4 flex flex-wrap items-center gap-2",
        dense ? "p-2" : "p-3",
        className,
      )}
    >
      {children}
    </div>
  );
}
