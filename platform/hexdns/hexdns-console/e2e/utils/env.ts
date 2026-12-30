export const managerURL = process.env.E2E_API_BASE_URL ?? "http://127.0.0.1:18080";

export function uniqueName(prefix: string) {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}
