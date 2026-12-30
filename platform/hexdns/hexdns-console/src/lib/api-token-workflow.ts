export type APITokenAction = "rotate" | "revoke";

export interface APITokenActionRequest {
  path: string;
  method: "POST";
  idempotencyKey: true;
}

export function apiTokenActionRequest(
  tokenId: string,
  action: APITokenAction,
): { request: APITokenActionRequest } | { error: string } {
  const normalizedTokenId = tokenId.trim();
  if (normalizedTokenId === "") {
    return { error: "API token ID is required" };
  }
  if (normalizedTokenId !== tokenId || hasUnsafeText(normalizedTokenId)) {
    return {
      error: "API token ID must be exact text without whitespace padding or control characters",
    };
  }
  if (normalizedTokenId.length > 256) {
    return { error: "API token ID must be at most 256 characters" };
  }
  return {
    request: {
      path: `/api/v1/auth/api-tokens/${encodeURIComponent(normalizedTokenId)}/${action}`,
      method: "POST",
      idempotencyKey: true,
    },
  };
}

export function apiTokenActionPhrase(action: APITokenAction, displayName: string): string {
  const normalizedDisplayName = displayName.trim();
  if (
    normalizedDisplayName !== "" &&
    !hasUnsafeText(normalizedDisplayName) &&
    normalizedDisplayName.length <= 128
  ) {
    return normalizedDisplayName;
  }
  return action === "rotate" ? "ROTATE TOKEN" : "REVOKE TOKEN";
}

function hasUnsafeText(value: string): boolean {
  return Array.from(value).some((character) => {
    const codePoint = character.codePointAt(0) ?? 0;
    return codePoint <= 0x1f || codePoint === 0x7f;
  });
}
