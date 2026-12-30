import { test, expect } from "@playwright/test";
import { pageContracts } from "../fixtures/endpointMatrix";
import { loginViaUi, waitForManager } from "../utils/api";
import { assertNoRawSecrets, assertPageHealthy } from "../utils/ui";
import {
  NetworkTracker,
  expectApiCalls,
  expectNoMockSourceInApiMode,
  expectSourceBadge,
} from "../utils/networkTracker";

test.beforeEach(async ({ request }) => {
  await waitForManager(request);
});

for (const contract of pageContracts) {
  test(`browser API contract ${contract.name}`, async ({ page, request }) => {
    await loginViaUi(page, request);
    const tracker = new NetworkTracker(page);

    await page.goto(contract.path);
    await assertPageHealthy(page, contract.heading);
    await expect(page.locator("main")).not.toBeEmpty();
    await expectSourceBadge(page, contract.allowedSources, contract.allowedEvidence);
    if (!contract.staticOnly) {
      await expectNoMockSourceInApiMode(page, contract.name);
    }
    await expectApiCalls(tracker, contract.required);
    await assertNoRawSecrets(page);
  });
}
