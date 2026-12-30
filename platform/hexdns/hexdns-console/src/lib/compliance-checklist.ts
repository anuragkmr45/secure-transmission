export type PreflightStatus = "ok" | "warn" | "pending";

const MFA_READY_STATUSES = new Set(["configured"]);

export function mfaChecklistStatus(mfa: Record<string, unknown>): PreflightStatus {
  const status = String(mfa.status ?? "").trim();
  if (mfa.requiredForAdmins === true && MFA_READY_STATUSES.has(status)) {
    return "ok";
  }
  return "warn";
}
