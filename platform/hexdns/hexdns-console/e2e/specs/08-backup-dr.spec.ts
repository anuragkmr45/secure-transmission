import { test, expect } from "@playwright/test";
import { authenticateViaApi } from "../utils/api";
import { assertNoRawSecrets } from "../utils/ui";

test("Backup and DR page renders backup, restore-plan, and support actions", async ({
  page,
  request,
}) => {
  await authenticateViaApi(page, request);
  await page.goto("/backup-dr");
  await expect(page.getByRole("heading", { name: /backup, dr & support/i })).toBeVisible();
  await expect(page.locator("main")).toContainText(/backup|restore|support|encryption/i);
  await expect(
    page.getByRole("button", { name: /backup|restore plan|support/i }).first(),
  ).toBeVisible();
  await assertNoRawSecrets(page);
});

test("Snapshot list renders encrypted backup state without key exposure", async ({
  page,
  request,
}) => {
  await authenticateViaApi(page, request);
  await page.goto("/backups");
  await expect(page.getByRole("heading", { name: /backups/i })).toBeVisible();
  await expect(page.locator("main")).toContainText(/backup|checksum|encryption|verify|manifest/i);
  await assertNoRawSecrets(page);
});
