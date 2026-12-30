import { describe, expect, test } from "bun:test";

Object.assign(globalThis, { __HEXDNS_PRODUCT_VERSION__: "quality-test" });
const { validateApiBaseUrl } = await import("./config");

describe("API-mode BFF origin boundary", () => {
  test.each(["/", "/console", "/console/"])("accepts same-origin path %s", (baseUrl) => {
    expect(validateApiBaseUrl("api", baseUrl)).toBe(baseUrl);
  });

  test.each(["http://127.0.0.1:18080", "https://manager.example.test", "//manager.example.test"])(
    "rejects cross-origin base %s",
    (baseUrl) => {
      expect(() => validateApiBaseUrl("api", baseUrl)).toThrow(
        "VITE_HEXDNS_API_BASE_URL must be a same-origin path",
      );
    },
  );

  test("keeps absolute mock fixtures available without enabling Manager traffic", () => {
    expect(validateApiBaseUrl("mock", "http://127.0.0.1:18080")).toBe("http://127.0.0.1:18080");
  });
});
