import { describe, expect, test } from "bun:test";
import { apiTokenActionPhrase, apiTokenActionRequest } from "./api-token-workflow";

describe("API token workflow helpers", () => {
  test("builds idempotent Manager rotate and revoke requests", () => {
    expect(apiTokenActionRequest("token:automation/reader", "rotate")).toEqual({
      request: {
        path: "/api/v1/auth/api-tokens/token%3Aautomation%2Freader/rotate",
        method: "POST",
        idempotencyKey: true,
      },
    });
    expect(apiTokenActionRequest("token-123", "revoke")).toEqual({
      request: {
        path: "/api/v1/auth/api-tokens/token-123/revoke",
        method: "POST",
        idempotencyKey: true,
      },
    });
  });

  test("rejects missing or ambiguous token IDs before posting", () => {
    expect(apiTokenActionRequest("", "rotate")).toEqual({ error: "API token ID is required" });
    expect(apiTokenActionRequest(" token-123 ", "rotate")).toEqual({
      error: "API token ID must be exact text without whitespace padding or control characters",
    });
    expect(apiTokenActionRequest("token-\n123", "revoke")).toEqual({
      error: "API token ID must be exact text without whitespace padding or control characters",
    });
    expect(apiTokenActionRequest("t".repeat(257), "revoke")).toEqual({
      error: "API token ID must be at most 256 characters",
    });
  });

  test("uses exact display names for confirmation when safe", () => {
    expect(apiTokenActionPhrase("rotate", "Automation reader")).toBe("Automation reader");
    expect(apiTokenActionPhrase("revoke", "Automation\nreader")).toBe("REVOKE TOKEN");
    expect(apiTokenActionPhrase("rotate", "")).toBe("ROTATE TOKEN");
  });
});
