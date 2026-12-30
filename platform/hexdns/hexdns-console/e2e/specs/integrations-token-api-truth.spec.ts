import { expect, test, type Page } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

type ActorOptions = {
  permissions: string[];
  type?: "user" | "api_token";
};

async function installSecurityRoutes(page: Page, options: ActorOptions) {
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/v1/auth/me") {
      await route.fulfill({
        json: {
          data: {
            id: "security-reviewer",
            type: options.type ?? "user",
            displayName: "Security reviewer",
            roles: ["Platform Admin"],
            scopes: options.permissions,
            permissions: options.permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/security/identity/providers") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "corp-ldap",
              type: "ldap",
              name: "Corp LDAP",
              enabled: false,
              profile: "ad-ready",
              ldapUrl: "ldaps://directory.corp.internal",
              baseDn: "dc=corp,dc=internal",
              status: "disabled",
              warning: "LDAP runtime login is disabled",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/auth/api-tokens" && request.method() === "GET") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "token-1",
              tokenPrefix: "issued",
              displayName: "Automation reader",
              ownerUserId: "security-reviewer",
              ownerName: "Security reviewer",
              scopes: ["zones:read", "records:read"],
              lastUsedAt: "",
              expiresAt: "2026-08-15T00:00:00Z",
              createdAt: "2026-07-15T00:00:00Z",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/integrations/hexshield/capabilities") {
      await route.fulfill({
        json: {
          contractVersion: "hexdns-hexshield-application-record-v1",
          product: "HexDNS",
          operations: [
            "GetCapabilities",
            "RequestApplicationRecord",
            "GetApplicationRecordChange",
            "GetApplicationRecordDesiredState",
            "GetApplicationRecordObservedState",
            "GetAuthoritativeVerification",
            "RequestDNS01Present",
            "GetDNS01Status",
            "RequestDNS01Cleanup",
            "RequestDNS01CleanupStale",
          ],
          applicationRecord: {
            allowedRecordTypes: ["A", "AAAA", "CNAME"],
            forbiddenRecordTypes: ["NS", "SOA", "DNSKEY", "DS"],
          },
          authorization: {
            scopePrefixes: ["hexshield:zone:", "hexshield:fqdn:"],
          },
          truthModel: {
            requestAccepted: "desired_state_recorded",
            requestAcceptedDoesNotMean: ["agent_applied", "authoritative_dns_live", "converged"],
            authoritativeSuccessRequires: [
              "agent_delivery",
              "PowerDNS_readback",
              "secondary_convergence",
              "dnsdist_vip_answer",
              "independent_observer_evidence",
            ],
          },
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
}

test("API-mode integrations render Manager identity-provider state without walkthrough facts", async ({
  page,
}) => {
  await installSecurityRoutes(page, { permissions: ["security:read", "hexshield:read"] });

  await page.goto("/integrations");
  await waitForAppHydration(page);

  await expect(page.getByText("Corp LDAP", { exact: true })).toBeVisible();
  await expect(page.getByText("HexShield lifecycle", { exact: true })).toBeVisible();
  await expect(page.getByText("Waiting for Agent", { exact: true })).toBeVisible();
  await expect(page.getByText("Authoritative verification passed", { exact: true })).toBeVisible();
  await expect(page.getByText("Drift detected", { exact: true })).toBeVisible();
  await expect(page.getByText("Cleanup completed", { exact: true })).toBeVisible();
  await expect(page.locator("main")).toContainText("desired_state_recorded");
  await expect(page.locator("main")).toContainText("authoritative_dns_live");
  await expect(page.locator("main")).toContainText("ldaps://directory.corp.internal");
  await expect(page.locator("main")).not.toContainText("7 active · 1 break-glass");
  await expect(page.locator("main")).not.toContainText("phpIPAM");
  await expect(page.getByRole("button", { name: "Test connection" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Configure" })).toHaveCount(0);
});

test("identity-provider test follows security:write and sends an idempotency key", async ({
  page,
}) => {
  await installSecurityRoutes(page, { permissions: ["security:read", "security:write"] });

  await page.goto("/integrations");
  await waitForAppHydration(page);

  const requestPromise = page.waitForRequest(
    (request) =>
      request.method() === "POST" &&
      new URL(request.url()).pathname === "/api/v1/security/identity/providers/corp-ldap/test",
  );
  await page.getByRole("button", { name: "Test connection" }).click();
  const request = await requestPromise;

  expect(request.headers()["idempotency-key"]).toBeTruthy();
});

test("API token issuance requires security:write and a user principal", async ({ page }) => {
  await installSecurityRoutes(page, { permissions: ["security:read"] });
  await page.goto("/security");
  await waitForAppHydration(page);
  await page.getByRole("tab", { name: "API tokens" }).click();
  await expect(page.getByRole("button", { name: "Issue token" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Rotate" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Revoke" })).toHaveCount(0);

  await installSecurityRoutes(page, {
    permissions: ["security:read", "security:write"],
    type: "api_token",
  });
  await page.reload();
  await waitForAppHydration(page);
  await page.getByRole("tab", { name: "API tokens" }).click();
  await expect(page.getByRole("button", { name: "Issue token" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Rotate" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Revoke" })).toHaveCount(0);
});

test("user token issuance calls Manager and exposes the raw value once", async ({ page }) => {
  await installSecurityRoutes(page, {
    permissions: ["security:read", "security:write"],
  });
  const issuedValue = "issued-value-visible-once";
  let requestBody: unknown;
  let idempotencyKey = "";
  await page.route("**/api/v1/auth/api-tokens", async (route) => {
    const request = route.request();
    if (request.method() === "POST") {
      requestBody = request.postDataJSON();
      idempotencyKey = request.headers()["idempotency-key"] ?? "";
      await route.fulfill({
        status: 201,
        json: {
          data: {
            token: issuedValue,
            apiToken: {
              id: "token-1",
              tokenPrefix: "issued",
              displayName: "Automation reader",
              ownerUserId: "security-reviewer",
              ownerName: "Security reviewer",
              scopes: ["zones:read", "records:read"],
              createdAt: "2026-07-15T00:00:00Z",
            },
          },
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });

  await page.goto("/security");
  await waitForAppHydration(page);
  await page.getByRole("tab", { name: "API tokens" }).click();
  await page.getByRole("button", { name: "Issue token" }).click();
  await page.getByLabel("Display name").fill("Automation reader");
  await page.getByLabel("Scopes").fill("zones:read, records:read");
  await page.getByRole("button", { name: "Create token" }).click();

  await expect(page.getByText("Copy this token now", { exact: true })).toBeVisible();
  await expect(page.getByText(issuedValue, { exact: true })).toBeVisible();
  expect(requestBody).toEqual({
    displayName: "Automation reader",
    scopes: ["zones:read", "records:read"],
  });
  expect(idempotencyKey).toBeTruthy();
});

test("user API token lifecycle actions rotate and revoke through Manager", async ({ page }) => {
  await installSecurityRoutes(page, {
    permissions: ["security:read", "security:write"],
  });
  const rotatedValue = "rotated-value-visible-once";
  let rotateIdempotencyKey = "";
  let revokeIdempotencyKey = "";
  await page.route("**/api/v1/auth/api-tokens/token-1/rotate", async (route) => {
    rotateIdempotencyKey = route.request().headers()["idempotency-key"] ?? "";
    await route.fulfill({
      json: {
        data: {
          token: rotatedValue,
          apiToken: {
            id: "token-1",
            tokenPrefix: "rotated",
            displayName: "Automation reader",
            ownerUserId: "security-reviewer",
            ownerName: "Security reviewer",
            scopes: ["zones:read", "records:read"],
            createdAt: "2026-07-15T00:00:00Z",
          },
        },
      },
    });
  });
  await page.route("**/api/v1/auth/api-tokens/token-1/revoke", async (route) => {
    revokeIdempotencyKey = route.request().headers()["idempotency-key"] ?? "";
    await route.fulfill({
      json: {
        data: {
          id: "token-1",
          tokenPrefix: "rotated",
          displayName: "Automation reader",
          ownerUserId: "security-reviewer",
          ownerName: "Security reviewer",
          scopes: ["zones:read", "records:read"],
          revokedAt: "2026-07-15T01:00:00Z",
          createdAt: "2026-07-15T00:00:00Z",
        },
      },
    });
  });

  await page.goto("/security");
  await waitForAppHydration(page);
  await page.getByRole("tab", { name: "API tokens" }).click();
  await page.getByRole("button", { name: "Rotate" }).click();
  await page.getByLabel(/Type Automation reader to confirm/).fill("Automation reader");
  await page.getByRole("button", { name: "Rotate token" }).click();

  await expect(page.getByText("Copy this token now", { exact: true })).toBeVisible();
  await expect(page.getByText(rotatedValue, { exact: true })).toBeVisible();
  expect(rotateIdempotencyKey).toBeTruthy();
  await page.getByRole("button", { name: "I stored it" }).click();

  await page.getByRole("button", { name: "Revoke" }).click();
  await page.getByLabel(/Type Automation reader to confirm/).fill("Automation reader");
  await page.getByRole("button", { name: "Revoke token" }).click();

  expect(revokeIdempotencyKey).toBeTruthy();
});
