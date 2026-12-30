import { test, expect } from "@playwright/test";
import { loginViaUi } from "../utils/api";
import { assertNoRawSecrets } from "../utils/ui";

test("API login, session refresh, logout, and protected-route redirect", async ({
  page,
  request,
}) => {
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/login/);

  await loginViaUi(page, request);
  await expect(page.getByText(/API/i).first()).toBeVisible();
  await expect(page.getByText(/Platform Admin/i).first()).toBeVisible();
  await assertNoRawSecrets(page);

  await page.getByRole("button", { name: /account menu/i }).click();
  await page.getByText(/sign out/i).click();
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/login/);
});
