import { cn } from "@/lib/utils";
import type { ReactNode } from "react";

type Row = { type: "+" | "-" | " "; text: string };

function diffLines(before: unknown, after: unknown): Row[] {
  const a = (before == null ? "" : JSON.stringify(before, null, 2)).split("\n");
  const b = (after == null ? "" : JSON.stringify(after, null, 2)).split("\n");
  const rows: Row[] = [];
  const max = Math.max(a.length, b.length);
  for (let i = 0; i < max; i++) {
    const ax = a[i] ?? "";
    const bx = b[i] ?? "";
    if (ax === bx) {
      if (ax) rows.push({ type: " ", text: ax });
    } else {
      if (ax) rows.push({ type: "-", text: ax });
      if (bx) rows.push({ type: "+", text: bx });
    }
  }
  return rows;
}

export function DiffViewer({
  before,
  after,
  className,
  title,
}: {
  before: unknown;
  after: unknown;
  className?: string;
  title?: ReactNode;
}) {
  const rows = diffLines(before, after);
  return (
    <div className={cn("surface overflow-hidden", className)}>
      {title ? (
        <div className="border-b bg-[color:var(--sand-soft)] px-4 py-2 text-xs uppercase tracking-wider text-muted-foreground">
          {title}
        </div>
      ) : null}
      <pre className="overflow-x-auto p-0 text-xs leading-relaxed">
        {rows.map((r, i) => (
          <div
            key={i}
            className={cn(
              "flex font-mono",
              r.type === "+" && "bg-[color:var(--success)]/10 text-[color:var(--success)]",
              r.type === "-" && "bg-destructive/10 text-destructive",
            )}
          >
            <span className="select-none px-3 text-muted-foreground">{r.type}</span>
            <span className="whitespace-pre">{r.text}</span>
          </div>
        ))}
        {rows.length === 0 && (
          <div className="px-4 py-3 text-sm text-muted-foreground">No changes</div>
        )}
      </pre>
    </div>
  );
}
