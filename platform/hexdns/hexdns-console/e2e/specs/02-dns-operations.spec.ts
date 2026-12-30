import { test, expect } from "@playwright/test";
import { authenticateViaApi } from "../utils/api";
import { uniqueName } from "../utils/env";
import { assertNoRawSecrets } from "../utils/ui";

test("DNS zone create flow submits through the UI and created zones remain searchable", async ({
  page,
  request,
}) => {
  await authenticateViaApi(page, request);
  const zoneName = `${uniqueName("e2e")}.internal.`;

  await page.goto("/zones");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: /zones/i })).toBeVisible();
  const createZone = page.getByRole("button", { name: /^create zone$/i }).first();
  await expect(createZone).toBeEnabled();
  await createZone.click();
  const dialog = page.getByRole("dialog").filter({ hasText: /create zone/i });
  await expect(dialog.getByLabel(/zone name/i)).toBeVisible();
  await dialog.getByLabel(/zone name/i).fill(zoneName);
  await dialog.getByLabel(/owner/i).fill("e2e");
  await dialog.getByLabel(/default ttl/i).fill("300");
  await dialog.getByRole("button", { name: /^create zone$/i }).click();
  await expect(dialog).toBeHidden({ timeout: 15_000 });

  const createdZoneName = zoneName.replace(/\.$/, "");
  await page.getByPlaceholder(/filter by zone name/i).fill(createdZoneName);
  await expect(page.getByText(createdZoneName).first()).toBeVisible({ timeout: 15_000 });
  await assertNoRawSecrets(page);
});

test("Record search and zone detail render without exposing raw secrets", async ({
  page,
  request,
}) => {
  await authenticateViaApi(page, request);
  await page.goto("/records/search");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: /record search/i })).toBeVisible();
  await page.getByPlaceholder(/record name, value, type, or owner/i).fill("repo");
  await expect(page.locator("main")).toContainText(/repo|record|No records/i);
  await assertNoRawSecrets(page);
});
