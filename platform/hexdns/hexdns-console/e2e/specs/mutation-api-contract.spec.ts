import { test, expect, type APIRequestContext, type Page } from "@playwright/test";
import { mutationContracts } from "../fixtures/endpointMatrix";
import { loginForToken, loginViaUi, waitForManager } from "../utils/api";
import { managerURL, uniqueName } from "../utils/env";
import { NetworkTracker } from "../utils/networkTracker";
import { assertNoRawSecrets, assertPageHealthy } from "../utils/ui";

async function authenticatedTracker(page: Page, request: Parameters<typeof loginForToken>[0]) {
  await waitForManager(request);
  const token = await loginForToken(request);
  await loginViaUi(page, request);
  return { tracker: new NetworkTracker(page), token };
}

async function provisionTopologyMutationFixtures(request: APIRequestContext, token: string) {
  const headers = {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  };
  const zoneResponse = await request.post(`${managerURL}/api/v1/zones`, {
    headers: { ...headers, "Idempotency-Key": uniqueName("topology-zone") },
    data: {
      name: `${uniqueName("topology")}.internal.`,
      type: "primary",
      kind: "primary",
      owner: "e2e",
      defaultTtl: 300,
    },
  });
  expect(zoneResponse.status(), "topology fixture zone should be created").toBe(201);

  for (const fixture of [
    { site: "DC1", role: "auth-primary", managementIp: "127.0.0.1" },
    { site: "DC2", role: "auth-secondary", managementIp: "127.0.0.2" },
  ]) {
    const tokenResponse = await request.post(`${managerURL}/api/v1/nodes/enrollment-tokens`, {
      headers: { ...headers, "Idempotency-Key": uniqueName(`enroll-${fixture.site}`) },
      data: { allowedRoles: [fixture.role], allowedSite: fixture.site },
    });
    expect(tokenResponse.status(), `${fixture.site} enrollment token should be created`).toBe(201);
    const tokenEnvelope = (await tokenResponse.json()) as { data?: { token?: string } };
    const enrollmentToken = tokenEnvelope.data?.token;
    expect(enrollmentToken, `${fixture.site} enrollment token should be returned`).toBeTruthy();
    const enrollResponse = await request.post(`${managerURL}/api/v1/agent/enroll`, {
      headers: { "Content-Type": "application/json" },
      data: {
        token: enrollmentToken,
        hostname: uniqueName(`topology-${fixture.site.toLowerCase()}`),
        site: fixture.site,
        managementIp: fixture.managementIp,
        roles: [fixture.role],
        agentVersion: "e2e-fixture",
      },
    });
    expect(enrollResponse.status(), `${fixture.site} fixture node should enroll`).toBe(201);
  }

  const tsigResponse = await request.post(`${managerURL}/api/v1/topology/tsig-keys`, {
    headers: { ...headers, "Idempotency-Key": uniqueName("topology-tsig") },
    data: { name: `${uniqueName("e2e")}.tsig.`, algorithm: "hmac-sha256" },
  });
  expect(tsigResponse.status(), "topology fixture TSIG key should be created").toBe(201);
}

async function safeClick(page: Page, name: RegExp | string) {
  const button = page.getByRole("button", { name }).first();
  await expect(button).toBeVisible();
  await expect(button).toBeEnabled();
  await button.click();
}

async function dialogClick(page: Page, name: RegExp | string) {
  const dialog = page.locator('[role="dialog"], [role="alertdialog"]').first();
  await expect(dialog).toBeVisible();
  const button = dialog.getByRole("button", { name }).last();
  await expect(button).toBeEnabled();
  await button.click();
}

async function dangerDialogClick(page: Page, name: RegExp | string) {
  const dialog = page.locator('[role="dialog"], [role="alertdialog"]').first();
  await expect(dialog).toBeVisible();
  const phrase = await dialog.locator("label span").first().textContent();
  if (phrase) {
    await dialog.getByRole("textbox").fill(phrase);
  }
  const button = dialog.getByRole("button", { name }).last();
  await expect(button).toBeEnabled();
  await button.click();
}

test.describe("browser mutation contract", () => {
  test("zones and workflow mutations call Manager API with idempotency keys", async ({
    page,
    request,
  }) => {
    const { tracker } = await authenticatedTracker(page, request);

    await page.goto("/zones");
    await assertPageHealthy(page, /zones/i);
    await safeClick(page, /create zone/i);
    await page.getByLabel(/zone name/i).fill(`${uniqueName("e2e")}.internal.`);
    await page.getByLabel(/owner/i).fill("e2e");
    await page.getByLabel(/default ttl/i).fill("300");
    await dialogClick(page, /^create zone$/i);
    await tracker.expectCall(mutationContracts.createZone);

    await page.goto("/workflows");
    await assertPageHealthy(page, /change workflow/i);
    await safeClick(page, /new request/i);
    await page.getByLabel(/title/i).fill(`E2E request ${uniqueName("cr")}`);
    await page.getByLabel(/reason/i).fill("Validate API-mode mutation contract.");
    await page.getByLabel(/ticket/i).fill("E2E-1234");
    await page.getByLabel(/^record$/i).fill(`e2e-${Date.now()}`);
    await page.getByLabel(/value/i).fill("10.20.4.99");
    await dialogClick(page, /create request/i);
    await tracker.expectCall(mutationContracts.createChangeRequest);

    tracker.expectNoServerErrors();
    await assertNoRawSecrets(page);
  });

  test("backup, support, restore, audit, compliance, and acceptance actions are API-backed", async ({
    page,
    request,
  }) => {
    const { tracker } = await authenticatedTracker(page, request);

    await page.goto("/backup-dr");
    await assertPageHealthy(page, /backup, dr & support/i);
    await safeClick(page, /run backup now/i);
    await dialogClick(page, /run backup/i);
    await tracker.expectCall(mutationContracts.createBackup);

    await safeClick(page, /generate support bundle/i);
    await dialogClick(page, /^generate/i);
    await tracker.expectCall(mutationContracts.createSupportBundle);

    await page.getByRole("tab", { name: /restore plans/i }).click();
    await safeClick(page, /create plan/i);
    await dialogClick(page, /create plan/i);
    await tracker.expectCall(mutationContracts.createRestorePlan);

    await page.goto("/audit");
    await assertPageHealthy(page, /audit/i);
    await safeClick(page, /export jsonl/i);
    await tracker.expectCall(mutationContracts.auditExport);
    await safeClick(page, /^anchor$/i);
    await tracker.expectCall(mutationContracts.auditAnchor);

    await page.goto("/security-compliance");
    await assertPageHealthy(page, /security & compliance/i);
    await safeClick(page, /generate report snapshot/i);
    await tracker.expectCall(mutationContracts.complianceReport);
    await safeClick(page, /anchor now/i);
    await tracker.expectCall(mutationContracts.auditAnchor);

    await page.goto("/ops");
    await assertPageHealthy(page, /observability & acceptance/i);
    await safeClick(page, /run acceptance/i);
    await tracker.expectCall(mutationContracts.acceptanceRun);

    tracker.expectNoServerErrors();
    await assertNoRawSecrets(page);
  });

  test("topology, DNSSEC, and secure DNS guarded actions are API-backed", async ({
    page,
    request,
  }) => {
    // This contract deliberately cold-loads three large route bundles. On the
    // constrained ARM64 quality runner the first Vite transform can consume
    // more than the suite's default 45 seconds, while the bounded page-health
    // assertions still fail closed. Keep this test's total budget explicit so
    // a cold transform is distinguished from a hung or unhealthy route.
    test.setTimeout(120_000);
    const { tracker, token } = await authenticatedTracker(page, request);
    await provisionTopologyMutationFixtures(request, token);

    await page.goto("/topology");
    await assertPageHealthy(page, /ha topology/i);
    await safeClick(page, /^validate$/i);
    await tracker.expectCall(mutationContracts.topologyValidate);
    await safeClick(page, /check replication/i);
    await tracker.expectCall(mutationContracts.replicationCheck);
    await safeClick(page, /tsig plan/i);
    await tracker.expectCall(mutationContracts.tsigRotationPlan);

    await page.goto("/dnssec");
    await assertPageHealthy(page, /dnssec/i);
    await page.waitForLoadState("networkidle");
    const plan = page.getByTestId("action-dnssec-plan");
    if (await plan.isEnabled()) {
      await plan.click();
      await tracker.expectCall(mutationContracts.dnssecPlan);
    }
    const validate = page.getByTestId("action-dnssec-validate");
    if (await validate.isEnabled()) {
      await validate.click();
      await tracker.expectCall(mutationContracts.dnssecValidate);
    }
    const enable = page.getByTestId("action-dnssec-enable");
    if (await enable.isEnabled()) {
      await enable.click();
      await dangerDialogClick(page, /enable dnssec/i);
      await tracker.expectCall(mutationContracts.dnssecEnable);
    }
    const disable = page.getByTestId("action-dnssec-disable");
    if (await disable.isEnabled()) {
      await disable.click();
      await dangerDialogClick(page, /disable dnssec/i);
      await tracker.expectCall(mutationContracts.dnssecDisable);
    }

    await page.goto("/secure-dns");
    await assertPageHealthy(page, /secure dns/i);
    await safeClick(page, /plan listener/i);
    await dialogClick(page, /^plan listener$/i);
    await tracker.expectCall(mutationContracts.secureDnsCreateListener);

    tracker.expectNoServerErrors();
    await assertNoRawSecrets(page);
  });
});
