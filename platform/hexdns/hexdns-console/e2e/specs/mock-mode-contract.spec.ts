import { test, expect } from "@playwright/test";
import { pageContracts } from "../fixtures/endpointMatrix";
import { selectMockRole, waitForAppHydration, withIsolatedPage } from "../utils/ui";

test("mock mode crawls every certified route with explicit source evidence and no Manager traffic", async ({
  page,
}) => {
  const apiRequests: string[] = [];
  page.context().on("request", (request) => {
    if (request.url().includes("/api/v1/")) apiRequests.push(request.url());
  });

  await selectMockRole(page, "Platform Admin");
  await expect(page.getByTestId("mock-mode-indicator")).toHaveAttribute("data-api-mode", "mock");
  await expect(page.getByTestId("source-badge").first()).toHaveAttribute("data-source", "mock");
  await page.goto("about:blank");

  for (const route of pageContracts) {
    await withIsolatedPage(page, async (routePage) => {
      await routePage.goto(route.path);
      await waitForAppHydration(routePage);
      await expect(routePage.getByRole("heading", { name: route.heading }).first()).toBeVisible();
      const badge = routePage.getByTestId("source-badge").first();
      const staticRoute = route.allowedSources.includes("static");
      await expect(badge).toHaveAttribute("data-source", staticRoute ? "static" : "mock");
      await expect(badge).toHaveAttribute(
        "data-evidence",
        staticRoute ? "foundation" : "unverified",
      );
    });
  }
  expect(apiRequests, "mock mode should not call Manager API").toEqual([]);
});
