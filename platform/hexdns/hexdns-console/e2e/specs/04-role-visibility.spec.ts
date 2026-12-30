import { test, expect } from "@playwright/test";
import { roleExpectations } from "../fixtures/routes";
import { selectMockRole } from "../utils/ui";

for (const [role, expectations] of Object.entries(roleExpectations)) {
  test(`${role} sidebar visibility in mock mode`, async ({ page }) => {
    await selectMockRole(page, role);
    const sidebar = page.locator("aside");
    for (const label of expectations.visible) {
      await expect(sidebar.getByText(label, { exact: true }).first()).toBeVisible();
    }
    for (const label of expectations.hidden) {
      await expect(sidebar.getByText(label, { exact: true })).toHaveCount(0);
    }
  });
}

test("Restricted App Owner route renders forbidden state", async ({ page }) => {
  await selectMockRole(page, "App Owner");
  await page.goto("/topology");
  await expect(page.getByText(/your role can't access this surface/i)).toBeVisible();
  await expect(page.getByText(/app owner/i).first()).toBeVisible();
});

test("Auditor does not see high-risk mutation buttons", async ({ page }) => {
  await selectMockRole(page, "Auditor");
  await page.goto("/backup-dr");
  await expect(page.getByRole("heading", { name: /backup, dr & support/i })).toBeVisible();
  await expect(
    page.getByRole("button", { name: /run backup|restore|support bundle/i }),
  ).toHaveCount(0);
});
