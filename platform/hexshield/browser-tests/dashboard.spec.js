import { expect, test } from "@playwright/test";

const navigation = [
  "Overview",
  "Applications",
  "Certificates",
  "Gateways",
  "Access Policies",
  "Users and Devices",
  "Operations",
  "Audit",
  "Settings",
];

test("operator dashboard exposes persisted workflow states with keyboard access", async ({ page }) => {
  const response = await page.goto("/dashboard");
  expect(response?.status()).toBe(200);

  const primaryNavigation = page.getByRole("navigation", { name: "Primary" });
  await expect(primaryNavigation).toBeVisible();
  for (const label of navigation) {
    await expect(primaryNavigation.getByRole("link", { name: label, exact: true })).toBeVisible();
  }

  await expect(page.getByRole("heading", { name: "Application onboarding" })).toBeVisible();
  await expect(page.getByText("DNS was manually applied and independently verified", { exact: false }).first()).toBeVisible();
  await expect(page.getByText("It was not automatically deployed by HexShield", { exact: false }).first()).toBeVisible();
  await expect(page.getByText("Gateway NACK", { exact: true })).toBeVisible();
  await expect(page.getByText("Backend identity failure", { exact: true })).toBeVisible();
  await expect(page.getByText("Recovery flow", { exact: true })).toBeVisible();

  await page.keyboard.press("Tab");
  await expect(primaryNavigation.getByRole("link", { name: "Overview", exact: true })).toBeFocused();

  const body = await page.locator("body").innerText();
  expect(body).not.toMatch(/PRIVATE KEY|Authorization|Bearer|raw DNS-01|password/i);
});

test("mobile dashboard remains contained and labels status without color alone", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/dashboard");

  const dimensions = await page.evaluate(() => ({
    viewport: document.documentElement.clientWidth,
    document: document.documentElement.scrollWidth,
  }));
  expect(dimensions.document).toBeLessThanOrEqual(dimensions.viewport + 1);

  await expect(page.locator('[aria-label="Operator Workflow States"]')).toBeVisible();
  await expect(page.getByText("Active application persisted", { exact: false })).toBeVisible();
  await expect(page.getByText("DNS verification failure", { exact: true })).toBeVisible();

  const navBox = await page.getByRole("navigation", { name: "Primary" }).boundingBox();
  const mainBox = await page.locator("main").boundingBox();
  expect(navBox).not.toBeNull();
  expect(mainBox).not.toBeNull();
  expect(mainBox.y).toBeGreaterThanOrEqual(navBox.y + navBox.height - 1);
});
