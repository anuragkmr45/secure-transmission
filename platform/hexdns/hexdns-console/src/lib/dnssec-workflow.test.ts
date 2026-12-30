import { describe, expect, test } from "bun:test";
import { dnssecActionPhrase, dnssecProviderActionRequest } from "./dnssec-workflow";

describe("DNSSEC workflow helpers", () => {
  test("builds idempotent Manager enable and disable requests", () => {
    expect(dnssecProviderActionRequest("zone:corp/internal", "enable")).toEqual({
      request: {
        path: "/api/v1/zones/zone%3Acorp%2Finternal/dnssec/enable",
        method: "POST",
        idempotencyKey: true,
      },
    });
    expect(dnssecProviderActionRequest("zone-123", "disable")).toEqual({
      request: {
        path: "/api/v1/zones/zone-123/dnssec/disable",
        method: "POST",
        idempotencyKey: true,
      },
    });
  });

  test("rejects missing or ambiguous zone IDs before posting", () => {
    expect(dnssecProviderActionRequest("", "enable")).toEqual({ error: "Zone ID is required" });
    expect(dnssecProviderActionRequest(" zone-123 ", "enable")).toEqual({
      error: "Zone ID must be exact text without whitespace padding or control characters",
    });
    expect(dnssecProviderActionRequest("zone-\n123", "disable")).toEqual({
      error: "Zone ID must be exact text without whitespace padding or control characters",
    });
    expect(dnssecProviderActionRequest("z".repeat(257), "disable")).toEqual({
      error: "Zone ID must be at most 256 characters",
    });
  });

  test("uses exact zone names for confirmation when safe", () => {
    expect(dnssecActionPhrase("enable", "corp.internal.")).toBe("corp.internal.");
    expect(dnssecActionPhrase("disable", "corp\ninternal")).toBe("DISABLE DNSSEC");
    expect(dnssecActionPhrase("enable", "")).toBe("ENABLE DNSSEC");
  });
});
