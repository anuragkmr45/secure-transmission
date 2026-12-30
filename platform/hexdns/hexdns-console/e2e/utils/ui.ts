import type { Page } from "@playwright/test";
import { expect } from "@playwright/test";

// The pinned quality lane uses Vite's development server. Its first bounded
// route transform can exceed the generic assertion budget on a constrained,
// emulated ARM64 runner without indicating an application failure. Keep the
// assertion fail-closed while allowing the cold transform to complete.
const PAGE_RENDER_TIMEOUT_MS = 45_000;

const crashPatterns = [
  /Unhandled Runtime Error/i,
  /ReferenceError/i,
  /TypeError: Cannot/i,
  /Cannot read properties/i,
  /stack trace/i,
];

const secretPatterns = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /Bearer\s+[A-Za-z0-9._-]{20,}/,
  /\bdb[_-]?password\s*[:=]\s*\S+/i,
  /\bapi[_-]?key\s*[:=]\s*[A-Za-z0-9._-]{20,}/i,
  /\benrollment[_ -]?token\s*[:=]\s*[A-Za-z0-9._-]{20,}/i,
  /\bnode[_ -]?credential\s*[:=]\s*[A-Za-z0-9._-]{20,}/i,
  /\btsig[_ -]?secret\s*[:=]\s*[A-Za-z0-9+/=]{20,}/i,
];

export async function assertPageHealthy(page: Page, heading: RegExp | string) {
  await expect(page.locator("main")).toBeVisible({ timeout: PAGE_RENDER_TIMEOUT_MS });
  await waitForAppHydration(page, PAGE_RENDER_TIMEOUT_MS);
  await expect(page.getByRole("heading", { name: heading }).first()).toBeVisible({
    timeout: PAGE_RENDER_TIMEOUT_MS,
  });
  const text = await page.locator("body").innerText();
  for (const pattern of crashPatterns) {
    expect(text, `page should not contain ${pattern}`).not.toMatch(pattern);
  }
}

export async function waitForAppHydration(page: Page, timeout = PAGE_RENDER_TIMEOUT_MS) {
  await expect(page.getByTestId("app-shell")).toHaveAttribute("data-hydrated", "true", {
    timeout,
  });
}

export async function withIsolatedPage<T>(
  controlPage: Page,
  callback: (isolatedPage: Page) => Promise<T>,
): Promise<T> {
  const isolatedPage = await controlPage.context().newPage();
  try {
    return await callback(isolatedPage);
  } finally {
    await isolatedPage.close();
  }
}

export async function assertNoRawSecrets(page: Page) {
  const text = await page.locator("body").innerText();
  for (const pattern of secretPatterns) {
    expect(text, `rendered UI should not expose ${pattern}`).not.toMatch(pattern);
  }
}

export async function selectMockRole(page: Page, role: string) {
  const roleId = role.toLowerCase().replaceAll(" ", "-");
  await page.goto("/login");
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("heading", { name: /sign in to the console/i })).toBeVisible();
  await expect(page.getByTestId("login-form")).toHaveAttribute("data-hydrated", "true");
  await page.getByRole("button", { name: new RegExp(role, "i") }).click();
  await page
    .locator('input[autocomplete="username"]')
    .fill(`${role.toLowerCase().replaceAll(" ", ".")}@mock.local`);
  await page.locator('input[autocomplete="current-password"]').fill("mock-password");
  const submit = page.getByRole("button", { name: /sign in securely/i });
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(page).toHaveURL(/\/overview/);
  await expect(page.locator("main")).toBeVisible();
  await expect
    .poll(async () => page.evaluate(() => localStorage.getItem("hexdns.demoRole")), {
      message: "mock role should persist after submit",
      timeout: 10_000,
    })
    .toBe(roleId);
  await expect(page.locator("header").getByText(role, { exact: false }).first()).toBeVisible();
}
