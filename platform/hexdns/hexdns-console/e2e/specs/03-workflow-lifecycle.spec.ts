import { test, expect } from "@playwright/test";
import { authenticateViaApi } from "../utils/api";
import { uniqueName } from "../utils/env";
import { assertNoRawSecrets } from "../utils/ui";

test("Change request can be created from the workflow UI", async ({ page, request }) => {
  await authenticateViaApi(page, request);
  const suffix = uniqueName("workflow");
  const record = `${suffix}.corp.internal.`;

  await page.goto("/workflows");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: /change workflow/i })).toBeVisible();
  await page.getByRole("button", { name: /new request/i }).click();

  const dialog = page.getByRole("dialog").filter({ hasText: /create change request/i });
  await expect(dialog.getByLabel(/^title$/i)).toBeVisible();
  await dialog.getByLabel(/^title$/i).fill(`E2E add ${record}`);
  await dialog.getByLabel(/ticket reference/i).fill(`E2E-${Date.now()}`);
  await dialog.getByLabel(/reason/i).fill("Browser E2E validation");
  await dialog.getByLabel(/record/i).fill(record);
  await dialog.getByLabel(/value/i).fill("10.20.4.88");
  await dialog.getByRole("button", { name: /create request/i }).click();

  await expect(dialog).toBeHidden({ timeout: 15_000 });
  await expect(page.getByText(/E2E add/i).first()).toBeVisible({ timeout: 15_000 });
  await expect(page.locator("main")).toContainText(/risk|approval|diff|pending/i);
  await assertNoRawSecrets(page);
});

test("Dangerous lifecycle controls are guarded or hidden for current state", async ({
  page,
  request,
}) => {
  await authenticateViaApi(page, request);
  await page.goto("/workflows");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: /change workflow/i })).toBeVisible();
  const dangerous = page.getByRole("button", { name: /execute now|rollback/i }).first();
  if (await dangerous.isVisible().catch(() => false)) {
    await dangerous.click();
    await expect(page.getByRole("alertdialog").or(page.getByRole("dialog"))).toBeVisible();
  } else {
    await expect(page.locator("main")).toContainText(/pending|approved|rollback|queue/i);
  }
});
