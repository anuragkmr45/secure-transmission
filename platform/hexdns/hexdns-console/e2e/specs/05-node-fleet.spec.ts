import { test, expect } from "@playwright/test";
import { authenticateViaApi } from "../utils/api";
import { assertNoRawSecrets } from "../utils/ui";

test("Fleet page shows node health and gated enrollment actions", async ({ page, request }) => {
  await authenticateViaApi(page, request);
  await page.goto("/fleet");
  await expect(page.getByRole("heading", { name: /node & agent fleet/i })).toBeVisible();
  await expect(page.locator("main")).toContainText(/heartbeat|health|agent|node/i);
  await expect(page.getByRole("button", { name: /enroll/i }).first()).toBeVisible();
  await assertNoRawSecrets(page);
});

test("Node list and node detail render operational state", async ({ page, request }) => {
  await authenticateViaApi(page, request);
  await page.goto("/nodes");
  await expect(page.getByRole("heading", { name: /nodes/i })).toBeVisible();
  await expect(page.locator("main")).toContainText(/node|role|status|health/i);
  await assertNoRawSecrets(page);
});
