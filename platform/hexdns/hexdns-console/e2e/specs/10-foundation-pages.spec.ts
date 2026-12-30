import { test, expect } from "@playwright/test";
import { authenticateViaApi } from "../utils/api";
import { assertNoRawSecrets } from "../utils/ui";

test("DNSSEC page renders policy-gated signing state", async ({ page, request }) => {
  await authenticateViaApi(page, request);
  await page.goto("/dnssec");
  await expect(page.getByRole("heading", { name: "DNSSEC", exact: true })).toBeVisible();
  await expect(page.locator("main")).toContainText(/disabled|policy|trust anchor|validate/i);
  await assertNoRawSecrets(page);
});

test("Secure DNS transports page renders policy-controlled state", async ({ page, request }) => {
  await authenticateViaApi(page, request);
  await page.goto("/secure-dns");
  await expect(page.getByRole("heading", { name: /secure dns/i })).toBeVisible();
  await expect(page.locator("main")).toContainText(/DoT|DoH|DoQ|disabled|certificate|listener/i);
  await assertNoRawSecrets(page);
});

test("Enterprise integrations page renders deployment status", async ({ page, request }) => {
  await authenticateViaApi(page, request);
  await page.goto("/integrations");
  await expect(page.getByRole("heading", { name: /integrations/i })).toBeVisible();
  await expect(page.locator("main")).toContainText(/LDAP|OIDC|MFA|disabled|configurable/i);
  await assertNoRawSecrets(page);
});
