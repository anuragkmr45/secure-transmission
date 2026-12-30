import { expect, test, type Page } from "@playwright/test";

test("OIDC login presents Keycloak while browser requests remain bearer-free", async ({ page }) => {
  const browserAuthorizationHeaders: Array<string | undefined> = [];
  await page.route("**/api/v1/auth/me", async (route) => {
    browserAuthorizationHeaders.push(route.request().headers()["authorization"]);
    await route.fulfill({
      status: 401,
      json: { errors: [{ code: "SESSION_REQUIRED", message: "authentication required" }] },
    });
  });
  await page.route("**/api/v1/auth/config", async (route) => {
    browserAuthorizationHeaders.push(route.request().headers()["authorization"]);
    await route.fulfill({ json: { data: { mode: "oidc" } } });
  });

  await page.goto("/login");
  await expect(page.getByTestId("keycloak-login")).toBeVisible();
  await expect(page.getByText("Local recovery", { exact: true })).toBeVisible();
  await expectNoBrowserTokenMaterial(page);
  expect(browserAuthorizationHeaders.every((value) => value === undefined)).toBe(true);
});

async function expectNoBrowserTokenMaterial(page: Page) {
  await expect
    .poll(() =>
      page.evaluate(() => {
        const tokenKey = /(^|[._:-])(access|refresh|id|session)[._:-]?token($|[._:-])|bearer/i;
        const tokenValue =
          /(^|\s)Bearer\s+\S+|hexdns_(sess|tok)_[A-Za-z0-9]+|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;
        const findings: string[] = [];
        for (const storageName of ["localStorage", "sessionStorage"] as const) {
          const storage = window[storageName];
          for (let index = 0; index < storage.length; index += 1) {
            const key = storage.key(index);
            const value = key ? storage.getItem(key) : null;
            if ((key && tokenKey.test(key) && value) || (value && tokenValue.test(value))) {
              findings.push(`${storageName}:${key ?? "<unknown>"}`);
            }
          }
        }
        return findings;
      }),
    )
    .toEqual([]);
}
