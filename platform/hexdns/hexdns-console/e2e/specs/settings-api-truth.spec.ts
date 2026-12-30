import { expect, test, type Page } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

async function installSettingsRoutes(page: Page, requestedPaths: string[]) {
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    requestedPaths.push(path);

    if (path === "/api/v1/auth/me") {
      await route.fulfill({
        json: {
          data: {
            id: "settings-reader",
            type: "api_token",
            displayName: "Settings Reader",
            roles: ["Platform Admin"],
            scopes: ["settings:read"],
            permissions: ["settings:read"],
          },
        },
      });
      return;
    }

    if (path === "/api/v1/version") {
      await route.fulfill({
        json: {
          data: {
            product: "Manager-reported HexDNS",
            service: "manager-api",
            version: "manager-version-27",
          },
        },
      });
      return;
    }

    await route.fulfill({ status: 404, json: { error: { message: "Unexpected test route" } } });
  });
}

test("Settings API mode does not present walkthrough values as persisted Manager configuration", async ({
  page,
}) => {
  const requestedPaths: string[] = [];
  await installSettingsRoutes(page, requestedPaths);

  await page.goto("/settings");
  await waitForAppHydration(page);

  const main = page.getByRole("main");
  await expect(
    main.getByText("Manager API does not expose product settings", { exact: true }),
  ).toBeVisible();
  await expect(main.getByRole("textbox")).toHaveCount(0);
  await expect(main.getByRole("switch")).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Add site", exact: true })).toHaveCount(0);
  await expect(main.getByText("hexdns-prod-corp", { exact: true })).toHaveCount(0);
  await expect(main.getByText("corp.internal", { exact: true })).toHaveCount(0);
  await expect(main.getByText("10.10.0.53", { exact: true })).toHaveCount(0);

  expect(requestedPaths.filter((path) => path !== "/api/v1/auth/me")).toEqual([]);
});

test("Open Source Notices child renders only Manager release identity", async ({ page }) => {
  const requestedPaths: string[] = [];
  await installSettingsRoutes(page, requestedPaths);

  await page.goto("/settings/notices");
  await waitForAppHydration(page);

  await expect(
    page.getByRole("heading", { name: "Open Source Notices", exact: true }),
  ).toBeVisible();
  await expect(page.getByText("manager-version-27", { exact: true })).toBeVisible();
  await expect(page.getByText("Not reported by API", { exact: true })).toBeVisible();
  await expect(page.getByText("hexdns-prod-corp", { exact: true })).toHaveCount(0);

  const badge = page.getByTestId("source-badge").first();
  await expect(badge).toHaveAttribute("data-source", "api");
  await expect(badge).toHaveAttribute("data-evidence", "foundation");
  expect(requestedPaths.filter((path) => path !== "/api/v1/auth/me")).toEqual(["/api/v1/version"]);
});
