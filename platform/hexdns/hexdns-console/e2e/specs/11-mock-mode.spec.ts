import { test, expect } from "@playwright/test";
import { selectMockRole, assertNoRawSecrets } from "../utils/ui";

test("Mock mode login and role selector work without Manager API", async ({ page }) => {
  await selectMockRole(page, "DNS Operator");
  await expect(page.getByText(/API/i).first()).toBeVisible();
  await expect(page.getByText(/Mock/i).first()).toBeVisible();
  await expect(page.getByText(/DNS Operator/i).first()).toBeVisible();
  await expect(page.getByText("DNS Operations", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("Security", { exact: true }).first()).toHaveCount(0);
  await assertNoRawSecrets(page);
});

test("Mock mode source badges do not claim API data", async ({ page }) => {
  await selectMockRole(page, "Platform Admin");
  await page.goto("/zones");
  await expect(page.getByRole("heading", { name: /zones/i })).toBeVisible();
  const sourceBadge = page.getByTestId("source-badge").first();
  await expect(sourceBadge).toHaveAttribute("data-source", "mock");
  await expect(sourceBadge).not.toHaveAttribute("data-source", "api");
});
