import { cn } from "@/lib/utils";
import type { ReactNode } from "react";

export function DataTable<T>({
  rows,
  columns,
  empty,
  getKey,
  onRowClick,
  className,
}: {
  rows: T[];
  columns: {
    key: string;
    header: ReactNode;
    cell: (row: T) => ReactNode;
    className?: string;
    width?: string;
  }[];
  empty?: ReactNode;
  getKey: (row: T, index: number) => string;
  onRowClick?: (row: T) => void;
  className?: string;
}) {
  return (
    <div className={cn("surface overflow-hidden", className)}>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b bg-[color:var(--sand-soft)] text-left text-xs uppercase tracking-wider text-muted-foreground">
              {columns.map((c) => (
                <th
                  key={c.key}
                  className={cn("px-4 py-3 font-medium", c.className)}
                  style={c.width ? { width: c.width } : undefined}
                >
                  {c.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td
                  colSpan={columns.length}
                  className="px-4 py-10 text-center text-sm text-muted-foreground"
                >
                  {empty ?? "No results"}
                </td>
              </tr>
            ) : (
              rows.map((r, index) => (
                <tr
                  key={getKey(r, index)}
                  className={cn(
                    "border-b last:border-0 transition-colors hover:bg-[color:var(--sand-soft)]/60",
                    onRowClick && "cursor-pointer",
                  )}
                  onClick={onRowClick ? () => onRowClick(r) : undefined}
                >
                  {columns.map((c) => (
                    <td key={c.key} className={cn("px-4 py-3 align-middle", c.className)}>
                      {c.cell(r)}
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
