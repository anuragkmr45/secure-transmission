import { mkdir, writeFile } from "node:fs/promises";
import { test, expect } from "@playwright/test";
import { pageContracts } from "../fixtures/endpointMatrix";
import { loginViaUi, waitForManager } from "../utils/api";
import { expectSourceBadge } from "../utils/networkTracker";
import { assertNoRawSecrets, assertPageHealthy, withIsolatedPage } from "../utils/ui";

test("route crawler covers all certified routes without crashes", async ({ page, request }) => {
  await waitForManager(request);
  await loginViaUi(page, request);
  await page.goto("about:blank");
  const consoleErrors: string[] = [];

  const results: Array<{ route: string; status: string }> = [];
  for (const contract of pageContracts) {
    await withIsolatedPage(page, async (routePage) => {
      routePage.on("console", (message) => {
        if (message.type() === "error") consoleErrors.push(message.text());
      });
      await routePage.goto(contract.path);
      await assertPageHealthy(routePage, contract.heading);
      await expect(routePage.locator("main")).not.toBeEmpty();
      await expectSourceBadge(routePage, contract.allowedSources, contract.allowedEvidence);
      await assertNoRawSecrets(routePage);
      results.push({ route: contract.path, status: "pass" });
    });
  }

  const artifactDirectory = process.env.E2E_ROUTE_ARTIFACT_DIR ?? "e2e/artifacts";
  await mkdir(artifactDirectory, { recursive: true });
  await writeFile(
    `${artifactDirectory}/route-coverage.json`,
    `${JSON.stringify({ generatedAt: new Date().toISOString(), results }, null, 2)}\n`,
  );
  expect(consoleErrors, "no browser console errors on certified routes").toEqual([]);
});
