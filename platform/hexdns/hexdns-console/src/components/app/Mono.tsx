import { cn } from "@/lib/utils";
import type { ReactNode, HTMLAttributes } from "react";

export function Mono({
  children,
  className,
  ...props
}: HTMLAttributes<HTMLSpanElement> & { children: ReactNode }) {
  return (
    <span
      className={cn("font-mono text-[0.85em] tracking-tight text-foreground/90", className)}
      {...props}
    >
      {children}
    </span>
  );
}
