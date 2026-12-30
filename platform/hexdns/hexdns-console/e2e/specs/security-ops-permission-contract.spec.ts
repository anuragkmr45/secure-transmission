import { expect, test, type Page } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

async function installPermissionRoutes(page: Page, permissions: string[]) {
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") {
      await route.fulfill({
        json: {
          data: {
            id: "narrowed-platform-admin",
            type: "api_token",
            displayName: "Narrowed Platform Admin token",
            roles: ["Platform Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/ops/alerts/active") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "ops-alert-source-1",
              severity: "warning",
              title: "Manager async alert",
              detail: "Loaded after the initial Ops render",
              source: "manager",
              createdAt: "2026-07-15T05:00:00Z",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/ops/status") {
      await route.fulfill({
        json: {
          data: {
            manager: { status: "source-ready", version: "ops-source" },
            database: { status: "source-db" },
            generatedAt: "2026-07-15T05:00:00Z",
          },
        },
      });
      return;
    }
    if (path === "/api/v1/ops/metrics-summary") {
      await route.fulfill({ json: { data: { httpRequests: 17, authFailures: 2 } } });
      return;
    }
    if (path === "/api/v1/ops/diagnostics") {
      await route.fulfill({
        json: {
          data: {
            version: { version: "ops-source" },
            redaction: { status: "verified" },
            generatedAt: "2026-07-15T05:00:00Z",
          },
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
}

test("Security and audit actions follow their distinct effective permissions", async ({ page }) => {
  await installPermissionRoutes(page, ["security:read", "audit:read"]);

  await page.goto("/security-compliance");
  await waitForAppHydration(page);

  await expect(page.getByRole("button", { name: "Generate report snapshot" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Anchor now", exact: true })).toBeVisible();
});

test("Ops actions follow diagnostics-read and ops-write permissions independently", async ({
  page,
}) => {
  await installPermissionRoutes(page, ["ops:read", "diagnostics:read"]);

  await page.goto("/ops");
  await waitForAppHydration(page);

  await expect(page.getByRole("button", { name: "Snapshot diagnostics" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run acceptance" })).toHaveCount(0);
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Snapshot diagnostics" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/^hexdns-diagnostics-.*\.json$/);
  await expect(page.locator("main")).toContainText("source-ready");
  await expect(page.locator("main")).toContainText("Http Requests");
  await expect(page.locator("main")).toContainText("Manager async alert");
  await expect(page.locator("main")).not.toContainText("Queries/sec");
  await expect(page.locator("main")).not.toContainText("PowerDNS auth (primary)");
  await expect(page.locator("main")).not.toContainText("in-cluster Prometheus");
  await expect(page.locator("main")).not.toContainText("Control plane and edge are nominal");
});
