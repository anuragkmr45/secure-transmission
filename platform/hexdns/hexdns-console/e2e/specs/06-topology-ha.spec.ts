import { test, expect } from "@playwright/test";
import { authenticateViaApi } from "../utils/api";
import { assertNoRawSecrets } from "../utils/ui";

test("Topology page shows HA, replication, and redacted TSIG concepts", async ({
  page,
  request,
}) => {
  await authenticateViaApi(page, request);
  await page.goto("/topology");
  await expect(page.getByRole("heading", { name: /ha topology/i })).toBeVisible();
  await expect(page.locator("main")).toContainText(/hidden primary|secondary|resolver|edge|TSIG/i);
  await expect(page.locator("main")).toContainText(/replication|AXFR|IXFR|custody/i);
  await expect(page.getByRole("button", { name: /replication check|tsig/i }).first()).toBeVisible();
  await assertNoRawSecrets(page);
});
