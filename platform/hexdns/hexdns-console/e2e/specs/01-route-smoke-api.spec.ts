import { test, expect } from "@playwright/test";
import { apiRoutes } from "../fixtures/routes";
import { authenticateViaApi } from "../utils/api";
import { assertNoRawSecrets, assertPageHealthy } from "../utils/ui";

test.beforeEach(async ({ page, request }) => {
  await authenticateViaApi(page, request);
});

for (const route of apiRoutes) {
  test(`API route smoke ${route.path}`, async ({ page }) => {
    await page.goto(route.path);
    await assertPageHealthy(page, route.heading);
    await expect(page.locator("main")).not.toBeEmpty();
    await expect(page.locator("[data-status-label]").first()).toBeVisible();
    await assertNoRawSecrets(page);
  });
}
