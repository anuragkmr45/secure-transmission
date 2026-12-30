export type DNSSECProviderAction = "enable" | "disable";

export interface DNSSECProviderActionRequest {
  path: string;
  method: "POST";
  idempotencyKey: true;
}

export function dnssecProviderActionRequest(
  zoneId: string,
  action: DNSSECProviderAction,
): { request: DNSSECProviderActionRequest } | { error: string } {
  const normalizedZoneId = zoneId.trim();
  if (normalizedZoneId === "") {
    return { error: "Zone ID is required" };
  }
  if (normalizedZoneId !== zoneId || hasUnsafeText(normalizedZoneId)) {
    return { error: "Zone ID must be exact text without whitespace padding or control characters" };
  }
  if (normalizedZoneId.length > 256) {
    return { error: "Zone ID must be at most 256 characters" };
  }
  return {
    request: {
      path: `/api/v1/zones/${encodeURIComponent(normalizedZoneId)}/dnssec/${action}`,
      method: "POST",
      idempotencyKey: true,
    },
  };
}

export function dnssecActionPhrase(action: DNSSECProviderAction, zoneName: string): string {
  const normalizedZoneName = zoneName.trim();
  if (
    normalizedZoneName !== "" &&
    !hasUnsafeText(normalizedZoneName) &&
    normalizedZoneName.length <= 256
  ) {
    return normalizedZoneName;
  }
  return action === "enable" ? "ENABLE DNSSEC" : "DISABLE DNSSEC";
}

function hasUnsafeText(value: string): boolean {
  return Array.from(value).some((character) => {
    const codePoint = character.codePointAt(0) ?? 0;
    return codePoint <= 0x1f || codePoint === 0x7f;
  });
}
