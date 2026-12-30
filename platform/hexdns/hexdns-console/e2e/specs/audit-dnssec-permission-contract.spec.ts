import { expect, test, type Page } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

async function installPermissionRoutes(page: Page, role: string, permissions: string[]) {
  const requests: string[] = [];
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    requests.push(`${request.method()} ${path}`);
    if (path === "/api/v1/auth/me") {
      await route.fulfill({
        json: {
          data: {
            id: "permission-contract-actor",
            type: "api_token",
            displayName: `${role} token`,
            roles: [role],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/zones") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "zone-1",
              name: "example.com.",
              kind: "native",
              status: "active",
            },
          ],
        },
      });
      return;
    }
    if (/^\/api\/v1\/zones\/[^/]+\/dnssec$/.test(path)) {
      const zoneId = path.split("/")[4];
      await route.fulfill({
        json: {
          data: {
            policy: {
              zoneId,
              zoneName: `${zoneId}.example.`,
              enabled: false,
              mode: "provider-managed",
              algorithm: "ecdsa256",
              nsecMode: "nsec",
              status: "manager-policy-disabled",
              warnings: ["Manager policy warning"],
            },
            status: {
              zoneId,
              zoneName: `${zoneId}.example.`,
              enabled: false,
              signed: false,
              providerSupported: true,
              providerStatus: "manager-not-signed",
              trustAnchorPublished: false,
              keyCount: 0,
              validationStatus: "not_signed",
              warnings: ["Manager status warning"],
            },
            keys: [],
            configEnabled: false,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/audit/export" && route.request().method() === "GET") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "audit-source-1",
              createdAt: "2026-07-15T05:00:00Z",
              actorDisplayName: "Source auditor",
              action: "audit.source.loaded",
              resourceId: "source-object",
              risk: "low",
            },
          ],
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
  return requests;
}

test("API-mode audit actions honor the Manager permission for an Auditor", async ({ page }) => {
  await installPermissionRoutes(page, "Auditor", ["audit:read"]);

  await page.goto("/audit");
  await waitForAppHydration(page);

  await expect(page.getByRole("button", { name: "Export JSONL", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Anchor", exact: true })).toBeVisible();
  await expect(page.locator("main")).toContainText("audit.source.loaded");
  await expect(page.locator("main")).toContainText("Source auditor");
});

test("DNSSEC separates planning and validation from trust-anchor export", async ({ page }) => {
  const requests = await installPermissionRoutes(page, "Platform Admin", [
    "zones:read",
    "dns:plan",
  ]);

  await page.goto("/dnssec");
  await waitForAppHydration(page);

  await expect(page.getByTestId("action-dnssec-plan")).toBeVisible();
  await expect(page.getByTestId("action-dnssec-validate")).toBeVisible();
  await expect(page.getByRole("button", { name: "Export trust anchor" })).toHaveCount(0);
  await expect(page.locator("main")).toContainText("Manager status warning");
  await expect(page.locator("main")).not.toContainText("IANA root-anchors.xml");
  await expect(page.locator("main")).not.toContainText("dnssec-failed.org");
  expect(requests).toContain("GET /api/v1/zones");
  expect(requests).toContain("GET /api/v1/zones/zone-1/dnssec");
});

test("DNSSEC plan-only access uses a direct zone ID without fetching zone inventory", async ({
  page,
}) => {
  const requests = await installPermissionRoutes(page, "Platform Admin", ["dns:plan"]);

  await page.goto("/dnssec");
  await waitForAppHydration(page);

  await expect(page.getByLabel("DNSSEC zone ID")).toBeVisible();
  await expect(page.locator("main")).toContainText("Enter a Manager zone ID");
  expect(requests).not.toContain("GET /api/v1/zones");

  await page.getByLabel("DNSSEC zone ID").fill("direct-zone-1");
  await expect(page.locator("main")).toContainText("Manager status warning");
  await expect(page.locator("main")).not.toContainText("IANA root-anchors.xml");
  await expect(page.locator("main")).not.toContainText("dnssec-failed.org");
  expect(requests).toContain("GET /api/v1/zones/direct-zone-1/dnssec");
  expect(requests).not.toContain("GET /api/v1/zones");
});
