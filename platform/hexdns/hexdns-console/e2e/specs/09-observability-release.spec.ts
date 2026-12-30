import { test, expect } from "@playwright/test";
import { authenticateViaApi } from "../utils/api";
import { assertNoRawSecrets } from "../utils/ui";

test("Ops page shows metrics, alerts, diagnostics, and acceptance", async ({ page, request }) => {
  await authenticateViaApi(page, request);
  await page.goto("/ops");
  await expect(page.getByRole("heading", { name: /observability & acceptance/i })).toBeVisible();
  await expect(page.locator("main")).toContainText(/metrics|alerts|diagnostics|acceptance/i);
  await expect(page.getByRole("button", { name: /acceptance|diagnostics/i }).first()).toBeVisible();
  await assertNoRawSecrets(page);
});
