import { test, expect } from "@playwright/test";
import { loginViaUi } from "../utils/api";

const quality = {
  status: "PARTIAL",
  expectedTargets: 3,
  reportingTargets: 2,
  coveragePercent: 66.7,
  counterResets: 0,
  scrapeGaps: 1,
  analyticsEventsDropped: 0,
  partial: true,
  lastSuccessfulSampleAt: "2026-08-09T00:00:00Z",
  synchronizationLagSeconds: 15,
};

function telemetry(series: unknown[], overrides: Record<string, unknown> = {}) {
  return {
    data: {
      definition: "DNS query messages accepted by client-facing recursive dnsdist listeners",
      definitionVersion: "1",
      source: "prometheus",
      from: "2026-08-08T00:00:00Z",
      to: "2026-08-09T00:00:00Z",
      stepSeconds: 60,
      unit: "queries_per_second",
      estimatedTotal: 864000,
      averageQps: 10,
      peakQps: 25,
      series,
      dataQuality: quality,
      ...overrides,
    },
    meta: { requestId: "dns-telemetry-e2e", timestamp: "2026-08-09T00:00:00Z" },
    errors: [],
  };
}

test("overview renders API DNS telemetry and partial quality without mock fallback", async ({
  page,
  request,
}) => {
  await page.route("**/api/v1/ops/dns/query-volume?*", (route) =>
    route.fulfill({
      json: telemetry([
        {
          labels: { site_id: "dc1", plane: "recursive" },
          points: [
            { timestamp: "2026-08-08T23:59:00Z", value: 10 },
            { timestamp: "2026-08-09T00:00:00Z", value: 12 },
          ],
        },
      ]),
    }),
  );
  await page.route("**/api/v1/ops/dns/response-codes?*", (route) =>
    route.fulfill({
      json: telemetry(
        [
          {
            labels: { rcode: "NOERROR" },
            points: [{ timestamp: "2026-08-09T00:00:00Z", value: 11 }],
          },
          {
            labels: { rcode: "SERVFAIL" },
            points: [{ timestamp: "2026-08-09T00:00:00Z", value: 1 }],
          },
        ],
        { unit: "responses_per_second" },
      ),
    }),
  );
  await page.route("**/api/v1/ops/dns/cache?*", (route) =>
    route.fulfill({
      json: telemetry(
        [
          {
            labels: { plane: "recursive" },
            points: [{ timestamp: "2026-08-09T00:00:00Z", value: 0.75 }],
          },
        ],
        { unit: "ratio" },
      ),
    }),
  );

  await loginViaUi(page, request);
  await expect(page.getByText("DNS Queries Received", { exact: true }).first()).toBeVisible();
  await expect(page.getByText(/2\/3 targets.*66\.7% coverage/)).toBeVisible();
  await expect(page.getByText("PARTIAL", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("Telemetry unavailable", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Custom" }).click();
  await expect(page.getByLabel("DNS telemetry custom start")).toBeVisible();
  await expect(page.getByLabel("DNS telemetry custom end")).toBeVisible();
  if (process.env.E2E_CAPTURE_TELEMETRY_SCREENSHOT === "true") {
    await page.screenshot({
      path: "test-results/dns-telemetry-overview-desktop.png",
      fullPage: true,
    });
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(page.getByText("DNS Queries Received", { exact: true }).first()).toBeVisible();
    await page.waitForTimeout(300);
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    ).toBe(true);
    await page.screenshot({
      path: "test-results/dns-telemetry-overview-mobile.png",
      fullPage: true,
    });
  }
});
