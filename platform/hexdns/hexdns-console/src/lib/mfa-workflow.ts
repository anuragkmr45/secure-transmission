export interface MFACredential {
  id: string;
  userId: string;
  method: "totp" | string;
  displayName: string;
  status: "pending" | "active" | "revoked" | string;
  createdAt: string;
  activatedAt?: string;
  lastUsedAt?: string;
}

export type MFAEnrollmentState = "not_enrolled" | "pending" | "active";

export function mapMFACredentials(value: unknown): MFACredential[] {
  return mfaCredentialArray(value)
    .map((credential): MFACredential => {
      const item = credential as Record<string, unknown>;
      return {
        id: String(item.id ?? ""),
        userId: String(item.userId ?? item.user_id ?? ""),
        method: String(item.method ?? ""),
        displayName: String(item.displayName ?? item.display_name ?? "TOTP"),
        status: String(item.status ?? ""),
        createdAt: String(item.createdAt ?? item.created_at ?? ""),
        ...(typeof item.activatedAt === "string" || typeof item.activated_at === "string"
          ? { activatedAt: String(item.activatedAt ?? item.activated_at) }
          : {}),
        ...(typeof item.lastUsedAt === "string" || typeof item.last_used_at === "string"
          ? { lastUsedAt: String(item.lastUsedAt ?? item.last_used_at) }
          : {}),
      };
    })
    .filter((credential) => credential.id !== "" && credential.method === "totp");
}

export function mfaEnrollmentState(credentials: MFACredential[]): MFAEnrollmentState {
  if (credentials.some((credential) => credential.status === "active")) return "active";
  if (credentials.some((credential) => credential.status === "pending")) return "pending";
  return "not_enrolled";
}

function mfaCredentialArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  const record = value as Record<string, unknown>;
  if (Array.isArray(record.credentials)) return record.credentials;
  if (Array.isArray(record.mfaCredentials)) return record.mfaCredentials;
  if (Array.isArray(record.items)) return record.items;
  return [];
}
