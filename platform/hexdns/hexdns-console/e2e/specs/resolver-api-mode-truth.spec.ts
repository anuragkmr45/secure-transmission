import { expect, test } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { selectMockRole, waitForAppHydration } from "../utils/ui";

test("API-mode Resolver is explicit and inert without Manager mutation endpoints @api", async ({
  page,
}) => {
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") {
      await route.fulfill({
        json: {
          data: {
            id: "resolver-planner",
            type: "api_token",
            displayName: "Resolver planner token",
            roles: ["DNS Operator"],
            scopes: ["dns:plan"],
            permissions: ["dns:plan"],
          },
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });

  await page.goto("/resolver");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText(
    "Manager resolver read/write endpoints are not exposed",
  );
  await expect(page.getByRole("switch", { name: "Strict air-gapped mode" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add stub", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Remove 10.0.0.0/8" })).toHaveCount(0);
});

test("mock-mode Resolver retains the explicit training walkthrough @mock", async ({ page }) => {
  await selectMockRole(page, "DNS Admin");
  await page.goto("/resolver");
  await waitForAppHydration(page);

  await expect(page.getByText("Strict air-gapped mode", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add stub", exact: true })).toBeEnabled();
  await expect(page.locator("main")).not.toContainText(
    "Manager resolver read/write endpoints are not exposed",
  );
});
