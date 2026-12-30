import { expect, test, type Page } from "@playwright/test";
import {
  classifyEvidence,
  evidenceAllowsDangerousAction,
  resolveRouteSource,
} from "../../src/components/app/sourceMetadata";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

const actor = {
  id: "source-contract-admin",
  type: "user",
  displayName: "Source Contract Admin",
  roles: ["Platform Admin"],
  scopes: [],
  permissions: ["*"],
};

async function installSourceRoutes(page: Page) {
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/auth/me") {
      await route.fulfill({ json: { data: actor } });
      return;
    }
    if (path === "/api/v1/zones") {
      await route.fulfill({ json: { data: [] } });
      return;
    }
    if (path === "/api/v1/secure-dns/status") {
      await route.fulfill({ json: { data: { enabled: false, listeners: [] } } });
      return;
    }
    if (path === "/api/v1/version") {
      await route.fulfill({
        json: { data: { product: "HexDNS Airgap", service: "manager-api", version: "0.22.0-rc3" } },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
}

async function expectBadge(page: Page, source: string, evidence: string) {
  const badge = page.getByTestId("source-badge").first();
  await expect(badge).toBeVisible();
  await expect(badge).toHaveAttribute("data-source", source);
  await expect(badge).toHaveAttribute("data-evidence", evidence);
  if (evidence !== "observed") await expect(badge).toHaveAttribute("data-actionable", "false");
  return badge;
}

test("routes separate source origin from evidence freshness and capability maturity", async ({
  page,
}, testInfo) => {
  if (testInfo.project.name === "api") {
    await installSourceRoutes(page);

    await page.goto("/zones");
    await waitForAppHydration(page);
    const zonesBadge = await expectBadge(page, "api", "unverified");
    await expect(zonesBadge).toContainText("API");
    await expect(zonesBadge).toContainText("Unverified");
    await expect(zonesBadge).not.toContainText(/live|authoritative/i);

    await page.goto("/secure-dns");
    await waitForAppHydration(page);
    const foundationBadge = await expectBadge(page, "api", "foundation");
    await expect(foundationBadge).toContainText("Foundation");

    await page.goto("/audit");
    await waitForAppHydration(page);
    const auditBadge = await expectBadge(page, "api", "historical");
    await expect(auditBadge).toContainText("Historical");
    await expect(auditBadge).not.toContainText(/live|current/i);

    await page.goto("/settings");
    await waitForAppHydration(page);
    const staticBadge = await expectBadge(page, "static", "foundation");
    await expect(staticBadge).toContainText("Static");
    await expect(staticBadge).toContainText("Foundation");
    return;
  }

  const managerRequests: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/api/v1/")) managerRequests.push(request.url());
  });

  await page.goto("/zones");
  await waitForAppHydration(page);
  const badge = await expectBadge(page, "mock", "unverified");
  await expect(badge).toContainText("Walkthrough");
  await expect(badge).toContainText("Unverified");
  expect(managerRequests).toEqual([]);
});

test("freshness classification is fail-closed at missing, invalid, stale, and clock boundaries", () => {
  const now = Date.parse("2026-07-14T12:00:00.000Z");
  const threshold = 60_000;

  expect(classifyEvidence({}, now)).toBe("unverified");
  expect(classifyEvidence({ observedAt: "not-a-date", staleAfterMs: threshold }, now)).toBe(
    "unverified",
  );
  expect(
    classifyEvidence({ observedAt: "2026-07-14T11:59:00.000Z", staleAfterMs: threshold }, now),
  ).toBe("observed");
  expect(
    classifyEvidence({ observedAt: "2026-07-14T11:58:59.999Z", staleAfterMs: threshold }, now),
  ).toBe("stale");
  expect(
    classifyEvidence({ observedAt: "2026-07-14T12:01:00.001Z", staleAfterMs: threshold }, now),
  ).toBe("unverified");
  expect(classifyEvidence({ evidence: "historical" }, now)).toBe("historical");
  expect(classifyEvidence({ evidence: "foundation" }, now)).toBe("foundation");
  expect(
    classifyEvidence(
      {
        evidence: "live-serving-state" as never,
        observedAt: "2026-07-14T12:00:00.000Z",
        staleAfterMs: threshold,
      },
      now,
    ),
  ).toBe("unverified");

  expect(evidenceAllowsDangerousAction(resolveRouteSource("/zones", "api"))).toBe(false);
  expect(evidenceAllowsDangerousAction(resolveRouteSource("/unknown", "api"))).toBe(false);
  expect(
    evidenceAllowsDangerousAction(
      {
        source: "api",
        evidence: "observed",
        detail: "explicit current observation",
        observedAt: "2026-07-14T12:00:00.000Z",
        staleAfterMs: threshold,
      },
      now,
    ),
  ).toBe(true);
  expect(
    evidenceAllowsDangerousAction(
      {
        source: "api",
        evidence: "observed",
        detail: "invalid observation",
        observedAt: "not-a-date",
        staleAfterMs: threshold,
      },
      now,
    ),
  ).toBe(false);
});
