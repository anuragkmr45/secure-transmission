import * as d from "./mock/data";

export type AuditAction = string;

export function audit(
  actor: string,
  action: AuditAction,
  object: string,
  risk: "low" | "medium" | "high" | "critical" = "low",
  before?: unknown,
  after?: unknown,
) {
  d.auditEvents.unshift({
    id: `a-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    at: new Date().toISOString(),
    actor,
    action,
    object,
    risk,
    before,
    after,
  });
}
