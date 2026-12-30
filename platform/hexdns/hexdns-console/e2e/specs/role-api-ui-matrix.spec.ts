import { test, expect } from "@playwright/test";
import { roleExpectations } from "../fixtures/routes";
import { selectMockRole, waitForAppHydration, withIsolatedPage } from "../utils/ui";

const highRiskLabels = [
  /execute now/i,
  /^rollback$/i,
  /^delete$/i,
  /disable node/i,
  /create enrollment token/i,
  /^restore$/i,
  /plan tsig rotation/i,
  /plan listener/i,
  /export jsonl/i,
  /^anchor$/i,
  /export evidence/i,
  /run acceptance/i,
  /run backup/i,
  /generate support bundle/i,
];

// This scenario deliberately opens a fresh browser page for every role/route
// pair. On the shared emulated ARM64 quality runner, the last cold route can
// still be compiling after the normal 45-second page budget. Keep the
// hydration assertion fail-closed, but give this intentionally page-heavy
// matrix a bounded startup window of its own.
const ROLE_MATRIX_RENDER_TIMEOUT_MS = 90_000;

test.describe("role UI contract in mock mode", () => {
  for (const [role, expectations] of Object.entries(roleExpectations)) {
    test(`${role} sidebar and restricted routes`, async ({ page }) => {
      await selectMockRole(page, role);
      const sidebar = page.locator("aside");
      for (const label of expectations.visible) {
        await expect(sidebar.getByText(label, { exact: true }).first()).toBeVisible();
      }
      for (const label of expectations.hidden) {
        await expect(sidebar.getByText(label, { exact: true })).toHaveCount(0);
      }

      if (role === "App Owner") {
        await page.goto("/topology");
        await expect(page.getByTestId("forbidden-panel")).toBeVisible();
      }
      if (role === "Auditor") {
        await page.goto("/workflows");
        await expect(page.getByTestId("forbidden-panel")).toBeVisible();
      }
    });
  }

  test("restricted roles do not expose obvious high-risk action buttons", async ({ page }) => {
    test.setTimeout(240_000);
    for (const role of ["DNS Operator", "Auditor", "App Owner"]) {
      await selectMockRole(page, role);
      await page.goto("about:blank");
      for (const route of ["/workflows", "/fleet", "/topology", "/backup-dr", "/audit", "/ops"]) {
        await withIsolatedPage(page, async (routePage) => {
          await routePage.goto(route);
          await waitForAppHydration(routePage, ROLE_MATRIX_RENDER_TIMEOUT_MS);
          if (role === "DNS Operator" && route === "/backup-dr") {
            await expect(routePage.getByTestId("forbidden-panel")).toBeVisible();
          }
          for (const label of highRiskLabels) {
            const buttons = routePage.getByRole("button", { name: label });
            await expect(
              buttons,
              `${role} should not see high-risk action ${label} on ${route}`,
            ).toHaveCount(0);
          }
        });
      }
    }
  });
});
