import { test } from "@playwright/test";
import { apiRoutes } from "../fixtures/routes";
import { authenticateViaApi } from "../utils/api";
import { assertNoRawSecrets, waitForAppHydration, withIsolatedPage } from "../utils/ui";

test("Rendered API-mode pages do not expose raw secret material", async ({ page, request }) => {
  await authenticateViaApi(page, request);
  await page.goto("about:blank");
  for (const route of apiRoutes) {
    await withIsolatedPage(page, async (routePage) => {
      await routePage.goto(route.path);
      await assertNoRawSecrets(routePage);
      await waitForAppHydration(routePage);
      await assertNoRawSecrets(routePage);
    });
  }
});
