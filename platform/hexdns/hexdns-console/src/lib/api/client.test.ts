import { describe, expect, test } from "bun:test";

Object.assign(globalThis, { __HEXDNS_PRODUCT_VERSION__: "quality-test" });
const {
  ApiError,
  apiErrorMessage,
  apiRequest,
  clearLegacyBrowserCredentials,
  localReauthenticationPath,
  mfaVerificationPath,
  oidcStepUpRedirectPath,
} = await import("./client");

describe("OIDC step-up browser recovery", () => {
  test("never forwards a browser Authorization header to the BFF", async () => {
    const originalFetch = globalThis.fetch;
    let requestHeaders: Headers | undefined;
    globalThis.fetch = async (_input, init) => {
      requestHeaders = new Headers(init?.headers);
      return Response.json({ data: { ok: true } });
    };

    try {
      await apiRequest("/api/v1/auth/me", {
        headers: { Authorization: "Bearer browser-token-must-not-leave-client" },
      });
    } finally {
      globalThis.fetch = originalFetch;
    }

    expect(requestHeaders?.has("authorization")).toBe(false);
  });

  test.each([
    "https://manager.example.test/api/v1/auth/me",
    "//manager.example.test/api/v1/auth/me",
  ])(
    "rejects request path %s before fetch so callers cannot bypass the BFF origin",
    async (path) => {
      const originalFetch = globalThis.fetch;
      let fetched = false;
      globalThis.fetch = async () => {
        fetched = true;
        return Response.json({ data: { ok: true } });
      };

      try {
        await expect(apiRequest(path)).rejects.toMatchObject({
          code: "BFF_ORIGIN_REQUIRED",
          message: "Manager API request must use a same-origin BFF path",
        });
      } finally {
        globalThis.fetch = originalFetch;
      }

      expect(fetched).toBe(false);
    },
  );

  test("builds only the exact same-origin step-up route and preserves the current page", () => {
    expect(
      oidcStepUpRedirectPath(
        "/api/v1/auth/oidc/step-up",
        "/zones/example.test?view=active#records",
      ),
    ).toBe("/api/v1/auth/oidc/step-up?return_to=%2Fzones%2Fexample.test%3Fview%3Dactive%23records");
  });

  test.each([
    ["untrusted response location", "https://attacker.test/step-up", "/zones"],
    ["protocol-relative page", "/api/v1/auth/oidc/step-up", "//attacker.test/"],
    ["API return path", "/api/v1/auth/oidc/step-up", "/api/v1/auth/logout"],
    ["backslash path", "/api/v1/auth/oidc/step-up", "/zones\\attacker"],
  ])("rejects %s", (_name, responseLocation, currentPath) => {
    expect(oidcStepUpRedirectPath(responseLocation, currentPath)).toBeUndefined();
  });

  test("renders a deliberate-retry message without exposing provider detail", () => {
    expect(
      apiErrorMessage(new ApiError(428, "provider-internal detail", "OIDC_STEP_UP_REQUIRED")),
    ).toBe("Sign in again, then retry the action.");
  });

  test("redirects one denied mutation without replaying it", async () => {
    const originalFetch = globalThis.fetch;
    const hadWindow = Object.hasOwn(globalThis, "window");
    const originalWindow = globalThis.window;
    const assigned: string[] = [];
    let requestCount = 0;
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: {
        location: {
          pathname: "/zones/example.test",
          search: "?view=active",
          hash: "#records",
          assign: (value: string) => assigned.push(value),
        },
      },
    });
    globalThis.fetch = async () => {
      requestCount += 1;
      return new Response(
        JSON.stringify({
          errors: [
            {
              code: "OIDC_STEP_UP_REQUIRED",
              message: "fresh identity-provider authentication is required",
            },
          ],
        }),
        {
          status: 428,
          headers: {
            "content-type": "application/json",
            location: "/api/v1/auth/oidc/step-up",
          },
        },
      );
    };

    let caught: unknown;
    try {
      await apiRequest("/api/v1/zones/example.test/records", {
        method: "POST",
        body: { name: "api", type: "A", value: "10.20.30.40" },
      });
    } catch (error) {
      caught = error;
    } finally {
      globalThis.fetch = originalFetch;
      if (hadWindow) {
        Object.defineProperty(globalThis, "window", {
          configurable: true,
          value: originalWindow,
        });
      } else {
        Reflect.deleteProperty(globalThis, "window");
      }
    }

    expect(caught).toBeInstanceOf(ApiError);
    expect((caught as InstanceType<typeof ApiError>).code).toBe("OIDC_STEP_UP_REQUIRED");
    expect(requestCount).toBe(1);
    expect(assigned).toEqual([
      "/api/v1/auth/oidc/step-up?return_to=%2Fzones%2Fexample.test%3Fview%3Dactive%23records",
    ]);
  });
});

describe("local password reauthentication browser recovery", () => {
  test("builds only the exact local recovery route and preserves the current page", () => {
    expect(
      localReauthenticationPath("/reauthenticate", "/zones/example.test?view=active#records"),
    ).toBe("/reauthenticate?return_to=%2Fzones%2Fexample.test%3Fview%3Dactive%23records");
  });

  test.each([
    ["untrusted response location", "https://attacker.test/reauthenticate", "/zones"],
    ["protocol-relative page", "/reauthenticate", "//attacker.test/"],
    ["API return path", "/reauthenticate", "/api/v1/auth/logout"],
    ["recursive recovery path", "/reauthenticate", "/reauthenticate"],
  ])("rejects %s", (_name, responseLocation, currentPath) => {
    expect(localReauthenticationPath(responseLocation, currentPath)).toBeUndefined();
  });

  test("redirects one denied local mutation without replaying it", async () => {
    const originalFetch = globalThis.fetch;
    const hadWindow = Object.hasOwn(globalThis, "window");
    const originalWindow = globalThis.window;
    const assigned: string[] = [];
    let requestCount = 0;
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: {
        location: {
          pathname: "/zones/example.test",
          search: "?view=active",
          hash: "#records",
          assign: (value: string) => assigned.push(value),
        },
      },
    });
    globalThis.fetch = async () => {
      requestCount += 1;
      return new Response(
        JSON.stringify({
          errors: [
            {
              code: "LOCAL_STEP_UP_REQUIRED",
              message: "fresh local authentication is required",
            },
          ],
        }),
        {
          status: 428,
          headers: { "content-type": "application/json", location: "/reauthenticate" },
        },
      );
    };

    let caught: unknown;
    try {
      await apiRequest("/api/v1/zones/example.test/records", {
        method: "POST",
        body: { name: "api", type: "A", value: "10.20.30.40" },
      });
    } catch (error) {
      caught = error;
    } finally {
      globalThis.fetch = originalFetch;
      if (hadWindow) {
        Object.defineProperty(globalThis, "window", {
          configurable: true,
          value: originalWindow,
        });
      } else {
        Reflect.deleteProperty(globalThis, "window");
      }
    }

    expect(caught).toBeInstanceOf(ApiError);
    expect((caught as InstanceType<typeof ApiError>).code).toBe("LOCAL_STEP_UP_REQUIRED");
    expect(requestCount).toBe(1);
    expect(assigned).toEqual([
      "/reauthenticate?return_to=%2Fzones%2Fexample.test%3Fview%3Dactive%23records",
    ]);
  });

  test("preserves a server-renewed CSRF token after wrong credentials", async () => {
    const originalFetch = globalThis.fetch;
    const requests: Headers[] = [];
    let call = 0;
    globalThis.fetch = async (_input, init) => {
      call += 1;
      requests.push(new Headers(init?.headers));
      if (call === 1) {
        return Response.json(
          { data: { status: "authenticated" } },
          { headers: { "x-hexdns-csrf-token": "csrf-before-password-retry" } },
        );
      }
      if (call === 2) {
        return Response.json(
          { errors: [{ code: "INVALID_CREDENTIALS", message: "invalid credentials" }] },
          {
            status: 401,
            headers: { "x-hexdns-csrf-token": "csrf-after-password-retry" },
          },
        );
      }
      return Response.json({ data: { status: "reauthenticated" } });
    };

    try {
      await apiRequest("/api/v1/auth/me");
      let rejected: unknown;
      try {
        await apiRequest("/api/v1/auth/local/step-up", {
          method: "POST",
          body: { password: "wrong-password" },
        });
      } catch (error) {
        rejected = error;
      }
      expect(rejected).toBeInstanceOf(ApiError);
      expect(apiErrorMessage(rejected)).toBe("Password is incorrect. Try again.");

      await apiRequest("/api/v1/auth/local/step-up", {
        method: "POST",
        body: { password: "correct-password" },
      });
    } finally {
      globalThis.fetch = originalFetch;
    }

    expect(requests[1].get("x-hexdns-csrf-token")).toBe("csrf-before-password-retry");
    expect(requests[2].get("x-hexdns-csrf-token")).toBe("csrf-after-password-retry");
  });
});

describe("TOTP MFA step-up browser recovery", () => {
  test("builds only the Security MFA tab route and preserves the current page", () => {
    expect(mfaVerificationPath("/zones/example.test?view=active#records")).toBe(
      "/security?tab=mfa&return_to=%2Fzones%2Fexample.test%3Fview%3Dactive%23records",
    );
  });

  test.each([
    ["protocol-relative page", "//attacker.test/"],
    ["API return path", "/api/v1/auth/logout"],
    ["backslash path", "/zones\\attacker"],
    ["recursive MFA page", "/security?tab=mfa"],
  ])("rejects %s", (_name, currentPath) => {
    expect(mfaVerificationPath(currentPath)).toBeUndefined();
  });

  test("renders a TOTP-specific retry message", () => {
    expect(apiErrorMessage(new ApiError(428, "fresh MFA required", "MFA_REQUIRED"))).toBe(
      "Verify MFA, then retry the action.",
    );
  });

  test("redirects one denied mutation without replaying it", async () => {
    const originalFetch = globalThis.fetch;
    const hadWindow = Object.hasOwn(globalThis, "window");
    const originalWindow = globalThis.window;
    const assigned: string[] = [];
    let requestCount = 0;
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: {
        location: {
          pathname: "/zones/example.test",
          search: "?view=active",
          hash: "#records",
          assign: (value: string) => assigned.push(value),
        },
      },
    });
    globalThis.fetch = async () => {
      requestCount += 1;
      return new Response(
        JSON.stringify({
          errors: [{ code: "MFA_REQUIRED", message: "fresh MFA verification is required" }],
        }),
        { status: 428, headers: { "content-type": "application/json" } },
      );
    };

    let caught: unknown;
    try {
      await apiRequest("/api/v1/zones/example.test/records", {
        method: "POST",
        body: { name: "api", type: "A", value: "10.20.30.40" },
      });
    } catch (error) {
      caught = error;
    } finally {
      globalThis.fetch = originalFetch;
      if (hadWindow) {
        Object.defineProperty(globalThis, "window", {
          configurable: true,
          value: originalWindow,
        });
      } else {
        Reflect.deleteProperty(globalThis, "window");
      }
    }

    expect(caught).toBeInstanceOf(ApiError);
    expect((caught as InstanceType<typeof ApiError>).code).toBe("MFA_REQUIRED");
    expect(requestCount).toBe(1);
    expect(assigned).toEqual([
      "/security?tab=mfa&return_to=%2Fzones%2Fexample.test%3Fview%3Dactive%23records",
    ]);
  });
});

describe("BFF browser credential migration", () => {
  test("removes legacy bearer keys from both browser storage areas", () => {
    const originalWindow = globalThis.window;
    const local = new Map([
      ["hexdns.sessionToken", "legacy-local"],
      ["hexdns.accessToken", "legacy-access"],
      ["hexdns.refreshToken", "legacy-refresh"],
      ["hexdns.demoRole", "platform-admin"],
    ]);
    const session = new Map([["hexdns.sessionToken", "legacy-session"]]);
    const storage = (values: Map<string, string>) => ({
      removeItem(key: string) {
        values.delete(key);
      },
    });
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: {
        localStorage: storage(local),
        sessionStorage: storage(session),
      },
    });
    try {
      clearLegacyBrowserCredentials();
      expect([...local.keys()]).toEqual(["hexdns.demoRole"]);
      expect([...session.keys()]).toEqual([]);
    } finally {
      if (originalWindow) {
        Object.defineProperty(globalThis, "window", {
          configurable: true,
          value: originalWindow,
        });
      } else {
        Reflect.deleteProperty(globalThis, "window");
      }
    }
  });

  test("can remove a stale mock role when entering API mode", () => {
    const originalWindow = globalThis.window;
    const local = new Map([
      ["hexdns.demoRole", "platform-admin"],
      ["unrelated-ui-preference", "dark"],
    ]);
    const session = new Map([["hexdns.demoRole", "dns-admin"]]);
    const storage = (values: Map<string, string>) => ({
      removeItem(key: string) {
        values.delete(key);
      },
    });
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: {
        localStorage: storage(local),
        sessionStorage: storage(session),
      },
    });
    try {
      clearLegacyBrowserCredentials({ clearMockRole: true });
      expect([...local.keys()]).toEqual(["unrelated-ui-preference"]);
      expect([...session.keys()]).toEqual([]);
    } finally {
      if (originalWindow) {
        Object.defineProperty(globalThis, "window", {
          configurable: true,
          value: originalWindow,
        });
      } else {
        Reflect.deleteProperty(globalThis, "window");
      }
    }
  });
});
