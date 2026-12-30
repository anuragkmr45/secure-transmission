import { test, expect } from "@playwright/test";
import { loginViaUi } from "../utils/api";
import { NetworkTracker, expectNoMockSourceInApiMode } from "../utils/networkTracker";

test("API mode login uses Manager auth endpoints and does not render core mock source", async ({
  page,
  request,
}) => {
  const tracker = new NetworkTracker(page);
  const pageErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  await loginViaUi(page, request);

  await tracker.expectCall({
    method: "POST",
    pattern: /\/api\/v1\/auth\/login$/,
    label: "login",
  });
  await tracker.expectCall({
    method: "GET",
    pattern: /\/api\/v1\/auth\/me$/,
    label: "auth me",
  });
  await expect(page.getByTestId("api-mode-indicator")).toHaveAttribute("data-api-mode", "api");
  await expectNoMockSourceInApiMode(page, "overview");
  await expect(page.getByText(/^47\.2k(?:\/s)?$/)).toHaveCount(0);
  await expect(page.getByText(/serial drift on dev\.corp/i)).toHaveCount(0);
  await expect(page.getByText(/cert in 12d.*TSIG rotated 2d ago/i)).toHaveCount(0);
  await expect(page.getByText("Telemetry unavailable", { exact: true })).toHaveCount(2);

  await page.goto("/security");
  await expect(page.getByRole("heading", { name: "Security" })).toBeVisible();
  await expect(page.getByText("Alice Chen", { exact: true })).toHaveCount(0);
  await expect(page.getByText("terraform-prod", { exact: true })).toHaveCount(0);
  await expect(page.getByText("CN=corp-internal-ca", { exact: true })).toHaveCount(0);
  await expect(page.getByText(/authenticated actor, not a complete user directory/i)).toBeVisible();

  await page.goto("/topology");
  await expect(page.getByRole("heading", { name: /HA topology/i })).toBeVisible();
  await expect(page.getByText(/DC1 — Frankfurt/i)).toHaveCount(0);
  await expect(page.getByText(/2026060801/)).toHaveCount(0);
  await expect(page.getByText(/passed 2h ago/i)).toHaveCount(0);
  expect(pageErrors, "API-only routes should not raise browser exceptions").toEqual([]);
  tracker.expectNoServerErrors();
});
