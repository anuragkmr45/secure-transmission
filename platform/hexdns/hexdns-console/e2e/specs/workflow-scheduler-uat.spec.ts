import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import { apiGet, loginForToken, loginViaUi } from "../utils/api";
import { managerURL, uniqueName } from "../utils/env";
import { assertNoRawSecrets } from "../utils/ui";

type SchedulerPhase = "manual" | "automatic";

interface ApiEnvelope<T> {
  data?: T;
  errors?: { code?: string; message?: string }[];
}

interface ZoneResult {
  id: string;
  name: string;
}

interface ChangeRequestResult {
  id: string;
  title: string;
  status: string;
  scheduledFor?: string;
  executionResult?: {
    status?: string;
    provider?: string;
    itemResults?: Array<{ status?: string; applied?: boolean }>;
  };
}

const configuredPhase = process.env.E2E_SCHEDULER_UAT_PHASE?.trim() ?? "";
if (configuredPhase && configuredPhase !== "manual" && configuredPhase !== "automatic") {
  throw new Error("E2E_SCHEDULER_UAT_PHASE must be manual or automatic");
}

function localDateTimeValue(value: Date) {
  const local = new Date(value.getTime() - value.getTimezoneOffset() * 60_000);
  return local.toISOString().slice(0, 16);
}

function nextSafeMinute() {
  const minimum = Date.now() + 15_000;
  return new Date(Math.ceil(minimum / 60_000) * 60_000);
}

async function createDevZone(request: APIRequestContext, token: string, phase: SchedulerPhase) {
  const zoneName = `${uniqueName(`scheduler-${phase}`)}.dev.internal.`;
  const response = await request.post(`${managerURL}/api/v1/zones`, {
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      "Idempotency-Key": `scheduler-uat-zone-${phase}-${Date.now()}`,
    },
    data: {
      name: zoneName,
      type: "primary",
      kind: "primary",
      owner: "scheduler-uat",
      defaultTtl: 300,
    },
  });
  expect(response.status()).toBe(201);
  const body = (await response.json()) as ApiEnvelope<ZoneResult>;
  expect(body.data?.id).toBeTruthy();
  const zone = body.data as ZoneResult;
  const providerBootstrap = await request.post(`${managerURL}/api/v1/dns/apply`, {
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      "Idempotency-Key": `scheduler-uat-provider-zone-${phase}-${Date.now()}`,
    },
    data: {
      operation: "create_zone",
      zoneId: zone.id,
      reason: "Bootstrap the isolated provider zone before scheduler UAT",
    },
  });
  expect(providerBootstrap.ok()).toBe(true);
  return zone;
}

async function requestByTitle(request: APIRequestContext, token: string, title: string) {
  const result = await apiGet<ChangeRequestResult[]>(request, "/api/v1/change-requests", token);
  return result.data?.find((candidate) => candidate.title === title);
}

async function createApprovedRequest(
  page: Page,
  request: APIRequestContext,
  token: string,
  zone: ZoneResult,
  phase: SchedulerPhase,
) {
  const title = `Scheduler ${phase} ${uniqueName("uat")}`;
  await page.goto("/workflows");
  await expect(page.getByRole("heading", { name: /change workflow/i })).toBeVisible();
  await page.getByRole("button", { name: /new request/i }).click();

  const dialog = page.getByRole("dialog").filter({ hasText: /create change request/i });
  await dialog.getByLabel(/^title$/i).fill(title);
  await dialog.getByLabel(/zone/i).selectOption(zone.id);
  await dialog.getByLabel(/ticket reference/i).fill(`SCHED-${phase}-${Date.now()}`);
  await dialog.getByLabel(/reason/i).fill(`Verify ${phase} durable scheduler UAT`);
  await dialog.getByLabel(/record/i).fill(`api-${phase}`);
  await dialog.getByLabel(/value/i).fill(phase === "manual" ? "10.20.30.50" : "10.20.30.51");
  await dialog.getByRole("button", { name: /create request/i }).click();

  await expect(dialog).toBeHidden({ timeout: 15_000 });
  await expect(page.getByText("Change request submitted", { exact: true })).toBeVisible();
  await expect
    .poll(async () => (await requestByTitle(request, token, title))?.status, { timeout: 15_000 })
    .toBe("approved");

  const created = await requestByTitle(request, token, title);
  expect(created?.id).toBeTruthy();
  const row = page.getByRole("row").filter({ hasText: title });
  await expect(row).toBeVisible();
  await row.click();
  await expect(page.getByRole("button", { name: "Schedule", exact: true })).toBeVisible();
  return created as ChangeRequestResult;
}

async function scheduleFromBrowser(page: Page, when: Date) {
  await page.getByRole("button", { name: "Schedule", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("It does not execute this request inline");
  await dialog.getByLabel("Scheduled execution time").fill(localDateTimeValue(when));
  await dialog.getByRole("button", { name: "Save schedule", exact: true }).click();
  await expect(page.getByText("Schedule saved", { exact: true })).toBeVisible();
}

async function expectBearerFreeBrowser(page: Page) {
  expect(
    await page.evaluate(() =>
      Object.entries(localStorage).some(
        ([key, value]) => /token|bearer|authorization/i.test(key) || /bearer\s+/i.test(value),
      ),
    ),
  ).toBe(false);
  await assertNoRawSecrets(page);
}

if (configuredPhase === "manual") {
  test("authorized browser schedule can be unscheduled and dispatched through bodyless run-due @api", async ({
    page,
    request,
  }) => {
    test.setTimeout(90_000);
    const token = await loginForToken(request);
    const zone = await createDevZone(request, token, "manual");
    const browserMutations: Array<{
      path: string;
      authorization: string;
      body: string | null;
    }> = [];
    page.on("request", (browserRequest) => {
      const url = new URL(browserRequest.url());
      if (
        browserRequest.method() === "POST" &&
        /\/api\/v1\/change-requests\/(?:[0-9a-f-]+\/(?:schedule|unschedule)|run-due)$/.test(
          url.pathname,
        )
      ) {
        browserMutations.push({
          path: url.pathname,
          authorization: browserRequest.headers().authorization ?? "",
          body: browserRequest.postData(),
        });
      }
    });

    await loginViaUi(page, request);
    const changeRequest = await createApprovedRequest(page, request, token, zone, "manual");
    await scheduleFromBrowser(page, new Date(Date.now() + 5 * 60_000));
    await expect
      .poll(async () => (await requestByTitle(request, token, changeRequest.title))?.status)
      .toBe("scheduled");

    await page.getByRole("button", { name: "Unschedule", exact: true }).click();
    const unscheduleDialog = page.getByRole("alertdialog");
    await expect(unscheduleDialog).toContainText("does not execute or publish DNS");
    await unscheduleDialog.getByRole("button", { name: "Remove schedule", exact: true }).click();
    await expect(page.getByText("Schedule removed", { exact: true })).toBeVisible();
    await expect
      .poll(async () => (await requestByTitle(request, token, changeRequest.title))?.status)
      .toBe("approved");

    const dueAt = new Date(Date.now() + 1_500);
    const reschedule = await request.post(
      `${managerURL}/api/v1/change-requests/${changeRequest.id}/schedule`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Idempotency-Key": `scheduler-uat-manual-due-${Date.now()}`,
        },
        data: { scheduledFor: dueAt.toISOString() },
      },
    );
    expect(reschedule.ok()).toBe(true);
    await expect.poll(() => Date.now(), { timeout: 10_000 }).toBeGreaterThan(dueAt.getTime());

    const runDue = await request.post(`${managerURL}/api/v1/change-requests/run-due`, {
      headers: {
        Authorization: `Bearer ${token}`,
        "Idempotency-Key": `scheduler-uat-run-due-${Date.now()}`,
      },
    });
    expect(runDue.ok()).toBe(true);
    await expect
      .poll(async () => (await requestByTitle(request, token, changeRequest.title))?.status, {
        timeout: 20_000,
      })
      .toBe("succeeded");
    expect(await requestByTitle(request, token, changeRequest.title)).toMatchObject({
      executionResult: {
        status: "succeeded",
        provider: "powerdns",
        itemResults: [{ status: "applied", applied: true }],
      },
    });

    await page.reload();
    const row = page.getByRole("row").filter({ hasText: changeRequest.title });
    await expect(row).toBeVisible();
    await row.click();
    await expect(page.getByText("executed", { exact: true }).first()).toBeVisible();
    expect(browserMutations.map(({ path }) => path)).toEqual([
      `/api/v1/change-requests/${changeRequest.id}/schedule`,
      `/api/v1/change-requests/${changeRequest.id}/unschedule`,
    ]);
    expect(browserMutations.every(({ authorization }) => authorization === "")).toBe(true);
    expect(browserMutations[1]?.body).toBeNull();
    await expect(page.getByText(/published to authoritative servers/i)).toHaveCount(0);
    await expectBearerFreeBrowser(page);
  });
}

if (configuredPhase === "automatic") {
  test("enabled durable worker automatically completes a browser-scheduled request @api", async ({
    page,
    request,
  }) => {
    test.setTimeout(130_000);
    const token = await loginForToken(request);
    const zone = await createDevZone(request, token, "automatic");
    const browserMutations: Array<{ path: string; authorization: string }> = [];
    page.on("request", (browserRequest) => {
      const url = new URL(browserRequest.url());
      if (
        browserRequest.method() === "POST" &&
        /\/api\/v1\/change-requests\/(?:[0-9a-f-]+\/(?:schedule|execute)|run-due)$/.test(
          url.pathname,
        )
      ) {
        browserMutations.push({
          path: url.pathname,
          authorization: browserRequest.headers().authorization ?? "",
        });
      }
    });

    await loginViaUi(page, request);
    const changeRequest = await createApprovedRequest(page, request, token, zone, "automatic");
    const scheduledFor = nextSafeMinute();
    await scheduleFromBrowser(page, scheduledFor);
    await expect
      .poll(async () => (await requestByTitle(request, token, changeRequest.title))?.status, {
        timeout: 100_000,
        intervals: [500, 1_000, 2_000],
      })
      .toBe("succeeded");
    expect(await requestByTitle(request, token, changeRequest.title)).toMatchObject({
      executionResult: {
        status: "succeeded",
        provider: "powerdns",
        itemResults: [{ status: "applied", applied: true }],
      },
    });

    await page.reload();
    const row = page.getByRole("row").filter({ hasText: changeRequest.title });
    await expect(row).toBeVisible();
    await row.click();
    await expect(page.getByText("executed", { exact: true }).first()).toBeVisible();
    expect(browserMutations).toEqual([
      {
        path: `/api/v1/change-requests/${changeRequest.id}/schedule`,
        authorization: "",
      },
    ]);
    await expect(page.getByText(/published to authoritative servers/i)).toHaveCount(0);
    await expectBearerFreeBrowser(page);
  });
}
