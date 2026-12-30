import { expect, test } from "@playwright/test";
import { waitForAppHydration } from "../utils/ui";

test("demo authentication remains isolated to the configured mock lane", async ({
  page,
}, testInfo) => {
  const managerRequests: Array<{ url: string; method: string; authorization?: string }> = [];
  page.context().on("request", (request) => {
    if (request.url().includes("/api/v1/")) {
      managerRequests.push({
        url: request.url(),
        method: request.method(),
        authorization: request.headers()["authorization"],
      });
    }
  });

  await page.goto("/login");
  await expect(page.getByTestId("login-form")).toHaveAttribute("data-hydrated", "true");

  if (testInfo.project.name === "api") {
    await expect(page.getByText("Manager API auth", { exact: false })).toBeVisible();
    await expect(page.getByTestId("mock-role-selector")).toHaveCount(0);
    await expect
      .poll(() => managerRequests.length, {
        message: "API mode should discover an opaque BFF session through /auth/me",
      })
      .toBeGreaterThanOrEqual(1);
    expect(
      managerRequests.every(isBearerFreeBffDiscovery),
      "session and auth-mode discovery must remain bearer-free BFF calls",
    ).toBe(true);

    await page.goto("/zones");
    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByTestId("mock-role-selector")).toHaveCount(0);
    expect(
      managerRequests.every(isBearerFreeBffDiscovery),
      "an unauthenticated deep link may discover BFF state but must not send a bearer",
    ).toBe(true);
    return;
  }

  await expect(page.getByText("role perspective", { exact: false }).first()).toBeVisible();
  await expect(page.getByTestId("mock-role-selector")).toBeVisible();
  await page.getByTestId("mock-role-dns-operator").click();
  await page.getByTestId("login-username").fill("dns.operator@mock.local");
  await page.getByTestId("login-password").fill("non-sensitive-walkthrough-password");
  await page.getByTestId("login-submit").click();

  await expect(page).toHaveURL(/\/overview$/);
  await waitForAppHydration(page);
  await expect(page.getByTestId("mock-mode-indicator")).toHaveAttribute("data-api-mode", "mock");
  await expect(page.getByText("DNS Operator", { exact: false }).first()).toBeVisible();
  await expect
    .poll(() => page.evaluate(() => localStorage.getItem("hexdns.sessionToken")))
    .toBeNull();

  await page.goto("/zones");
  await waitForAppHydration(page);
  await page.reload();
  await waitForAppHydration(page);
  await expect(page.getByTestId("mock-mode-indicator")).toHaveAttribute("data-api-mode", "mock");

  await page.goto("/dns-ops");
  await waitForAppHydration(page);
  await page.getByLabel("DNS name to verify").fill("mock.example.");
  await page.getByRole("button", { name: "Verify DNS" }).click();
  await expect(page.locator("main")).toContainText(
    "Mock walkthrough verification; no Manager or DNS listener was queried.",
  );
  expect(
    managerRequests,
    "mock login, deep links, refresh, and DNS verification must not call Manager APIs",
  ).toEqual([]);
});

function isBearerFreeBffDiscovery(request: {
  url: string;
  method: string;
  authorization?: string;
}) {
  const pathname = new URL(request.url).pathname;
  return (
    request.method === "GET" &&
    request.authorization == null &&
    (pathname === "/api/v1/auth/me" || pathname === "/api/v1/auth/config")
  );
}
