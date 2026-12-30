import { test, expect } from "@playwright/test";
import { authenticateViaApi } from "../utils/api";
import { assertNoRawSecrets } from "../utils/ui";

test("Security compliance page renders compliance, identity, and break-glass state", async ({
  page,
  request,
}) => {
  await authenticateViaApi(page, request);
  await page.goto("/security-compliance");
  await expect(page.getByRole("heading", { name: /security & compliance/i })).toBeVisible();
  await expect(page.locator("main")).toContainText(/compliance|audit|break-glass|identity|secret/i);
  await assertNoRawSecrets(page);
});

test("Audit page exposes offline export and anchoring without secrets", async ({
  page,
  request,
}) => {
  await authenticateViaApi(page, request);
  await page.goto("/audit");
  await expect(page.getByRole("heading", { name: "Audit", exact: true })).toBeVisible();
  await expect(page.locator("main")).toContainText(/integrity|anchor|export|hash/i);
  await assertNoRawSecrets(page);
});
