import { expect, test, type Page } from "@playwright/test";

test("API browser discovers an opaque BFF session without storing or sending a bearer", async ({
  page,
}) => {
  const requests: Array<{ path: string; authorization?: string }> = [];
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    requests.push({ path, authorization: request.headers()["authorization"] });
    if (path === "/api/v1/auth/me") {
      await route.fulfill({
        json: {
          data: {
            id: "bff-browser-user",
            type: "user",
            displayName: "BFF Browser User",
            roles: ["Platform Admin"],
            scopes: [],
            permissions: ["*"],
          },
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });

  await page.goto("/settings");
  await expect
    .poll(() => requests.length, { message: "browser should request the opaque BFF session" })
    .toBeGreaterThan(0);
  await expect(page.getByRole("heading", { name: "Settings", exact: true })).toBeVisible();
  await expectNoBrowserTokenMaterial(page);
  expect(requests.some((request) => request.path === "/api/v1/auth/me")).toBe(true);
  expect(
    requests.every((request) => request.authorization == null),
    "browser requests must never carry a Manager bearer",
  ).toBe(true);
});

test("local reauthentication submits only a password, preserves retry, and never replays an action", async ({
  page,
}) => {
  const stepUpRequests: Array<{
    body: unknown;
    authorization?: string;
    csrf?: string;
  }> = [];
  const paths: string[] = [];
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    paths.push(path);
    if (path === "/api/v1/auth/me") {
      await route.fulfill({
        headers: { "x-hexdns-csrf-token": "browser-local-step-up-csrf" },
        json: {
          data: {
            id: "bff-browser-user",
            type: "user",
            displayName: "BFF Browser User",
            roles: ["Platform Admin"],
            scopes: [],
            permissions: ["*"],
          },
        },
      });
      return;
    }
    if (path === "/api/v1/auth/local/step-up") {
      stepUpRequests.push({
        body: request.postDataJSON(),
        authorization: request.headers()["authorization"],
        csrf: request.headers()["x-hexdns-csrf-token"],
      });
      if (stepUpRequests.length === 1) {
        await route.fulfill({
          status: 401,
          headers: { "x-hexdns-csrf-token": "browser-local-step-up-retry-csrf" },
          json: { errors: [{ code: "INVALID_CREDENTIALS", message: "invalid credentials" }] },
        });
        return;
      }
      await route.fulfill({ json: { data: { status: "reauthenticated" } } });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });

  await page.goto("/reauthenticate?return_to=%2Fsettings");
  await expect(page.getByRole("heading", { name: "Confirm your identity" })).toBeVisible();
  await expect(page.getByTestId("local-reauthentication-actor")).toHaveText("BFF Browser User");
  await expect(page.locator('input[name="username"]')).toHaveCount(0);

  await page.getByTestId("local-reauthentication-password").fill("wrong-password");
  await page.getByTestId("local-reauthentication-submit").click();
  await expect(page.getByRole("alert")).toHaveText("Password is incorrect. Try again.");
  await expect(page).toHaveURL(/\/reauthenticate\?return_to=%2Fsettings$/);
  await expect(page.getByTestId("local-reauthentication-password")).toHaveValue("");

  await page.getByTestId("local-reauthentication-password").fill("correct-password");
  await page.getByTestId("local-reauthentication-submit").click();
  await expect(page).toHaveURL(/\/settings$/);
  expect(stepUpRequests).toEqual([
    {
      body: { password: "wrong-password" },
      authorization: undefined,
      csrf: "browser-local-step-up-csrf",
    },
    {
      body: { password: "correct-password" },
      authorization: undefined,
      csrf: "browser-local-step-up-retry-csrf",
    },
  ]);
  expect(paths.filter((path) => path === "/api/v1/auth/local/step-up")).toHaveLength(2);
  expect(
    paths.some((path) => path === "/api/v1/backups"),
    "no denied action may be replayed",
  ).toBe(false);
  await expectNoBrowserTokenMaterial(page);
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
