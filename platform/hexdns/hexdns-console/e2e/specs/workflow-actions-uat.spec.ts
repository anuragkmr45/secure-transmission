import { expect, test, type APIRequestContext, type Page } from "@playwright/test";
import { apiGet, loginForToken, loginViaUi } from "../utils/api";
import { workflowRequesterToken } from "../utils/credentials";
import { managerURL, uniqueName } from "../utils/env";
import { assertNoRawSecrets } from "../utils/ui";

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

interface BrowserMutation {
  action: "approve" | "reject" | "schedule" | "unschedule" | "execute";
  path: string;
  authorization: string;
  idempotencyKey: string;
  body: string | null;
}

const enabled = process.env.E2E_WORKFLOW_ACTIONS_UAT === "true";

function localDateTimeValue(value: Date) {
  const local = new Date(value.getTime() - value.getTimezoneOffset() * 60_000);
  return local.toISOString().slice(0, 16);
}

async function createDevZone(request: APIRequestContext, token: string) {
  const zoneName = `${uniqueName("workflow-actions")}.dev.internal.`;
  const response = await request.post(`${managerURL}/api/v1/zones`, {
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      "Idempotency-Key": `workflow-actions-zone-${Date.now()}`,
    },
    data: {
      name: zoneName,
      type: "primary",
      kind: "primary",
      owner: "workflow-actions-uat",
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
      "Idempotency-Key": `workflow-actions-provider-zone-${Date.now()}`,
    },
    data: {
      operation: "create_zone",
      zoneId: zone.id,
      reason: "Bootstrap the isolated provider zone before workflow-action UAT",
    },
  });
  expect(providerBootstrap.ok()).toBe(true);
  return zone;
}

async function createSubmittedRequest(
  request: APIRequestContext,
  token: string,
  zone: ZoneResult,
  disposition: "execute" | "reject",
) {
  const title = `Workflow ${disposition} ${uniqueName("uat")}`;
  const recordName = disposition === "execute" ? "api-approved" : "api-rejected";
  const response = await request.post(`${managerURL}/api/v1/change-requests`, {
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      "Idempotency-Key": `workflow-actions-create-${disposition}-${Date.now()}`,
    },
    data: {
      title,
      description: "T0378 real-role acceptance",
      reason: `Prove ${disposition} is a separate workflow action`,
      ticketRef: `T0378-${disposition}-${Date.now()}`,
      zoneId: zone.id,
      items: [
        {
          operation: "upsert_record",
          zoneId: zone.id,
          record: {
            name: recordName,
            type: "A",
            ttl: 300,
            value: disposition === "execute" ? "10.20.30.60" : "10.20.30.61",
            owner: "workflow-actions-uat",
          },
        },
      ],
    },
  });
  expect(response.status()).toBe(201);
  const created = (await response.json()) as ApiEnvelope<ChangeRequestResult>;
  expect(created.data?.id).toBeTruthy();

  const submit = await request.post(
    `${managerURL}/api/v1/change-requests/${created.data?.id}/submit`,
    {
      headers: {
        Authorization: `Bearer ${token}`,
        "Idempotency-Key": `workflow-actions-submit-${disposition}-${Date.now()}`,
      },
    },
  );
  expect(submit.ok()).toBe(true);
  const submitted = (await submit.json()) as ApiEnvelope<ChangeRequestResult>;
  expect(submitted.data?.status).toBe("pending_approval");
  return submitted.data as ChangeRequestResult;
}

async function requestByTitle(request: APIRequestContext, token: string, title: string) {
  const result = await apiGet<ChangeRequestResult[]>(request, "/api/v1/change-requests", token);
  return result.data?.find((candidate) => candidate.title === title);
}

async function openRequest(page: Page, title: string) {
  const row = page.getByRole("row").filter({ hasText: title });
  await expect(row).toBeVisible();
  await row.click();
}

function expectMutation(
  mutation: BrowserMutation | undefined,
  requestId: string,
  action: BrowserMutation["action"],
) {
  expect(mutation).toMatchObject({
    action,
    path: `/api/v1/change-requests/${requestId}/${action}`,
    authorization: "",
  });
  expect(mutation?.idempotencyKey.length).toBeGreaterThanOrEqual(8);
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

  const cookie = (await page.context().cookies()).find(
    (candidate) => candidate.name === "hexdns_dev_session",
  );
  expect(cookie).toMatchObject({ httpOnly: true, sameSite: "Strict" });
  expect(cookie?.expires ?? 0).toBeGreaterThan(Date.now() / 1000);
  expect(cookie?.expires ?? Number.POSITIVE_INFINITY).toBeLessThanOrEqual(
    Date.now() / 1000 + 20 * 60,
  );
}

if (enabled) {
  test("distinct requester and browser approver keep decisions, scheduling, and execution separate @api", async ({
    page,
    request,
  }) => {
    test.setTimeout(120_000);
    const adminToken = await loginForToken(request);
    const requesterToken = workflowRequesterToken();
    const zone = await createDevZone(request, adminToken);
    const executionRequest = await createSubmittedRequest(request, requesterToken, zone, "execute");
    const rejectionRequest = await createSubmittedRequest(request, requesterToken, zone, "reject");
    const browserMutations: BrowserMutation[] = [];

    page.on("request", (browserRequest) => {
      const url = new URL(browserRequest.url());
      const match = url.pathname.match(
        /^\/api\/v1\/change-requests\/[0-9a-f-]+\/(approve|reject|schedule|unschedule|execute)$/,
      );
      if (browserRequest.method() !== "POST" || !match) return;
      browserMutations.push({
        action: match[1] as BrowserMutation["action"],
        path: url.pathname,
        authorization: browserRequest.headers().authorization ?? "",
        idempotencyKey: browserRequest.headers()["idempotency-key"] ?? "",
        body: browserRequest.postData(),
      });
    });

    await loginViaUi(page, request);
    await page.goto("/workflows");
    await expect(page.getByRole("heading", { name: /change workflow/i })).toBeVisible();
    await openRequest(page, executionRequest.title);

    await page.getByRole("button", { name: "Approve", exact: true }).click();
    const approveDialog = page.getByRole("alertdialog");
    await expect(approveDialog).toContainText("Approval does not schedule or execute the request");
    await expect(approveDialog.getByText("Approve & execute", { exact: true })).toHaveCount(0);
    await approveDialog.getByRole("button", { name: "Approve", exact: true }).click();
    await expect(page.getByText("Approval recorded", { exact: true })).toBeVisible();
    await expect(page.getByText(/execution is a separate authorized action/i)).toBeVisible();
    await expect
      .poll(async () => (await requestByTitle(request, adminToken, executionRequest.title))?.status)
      .toBe("approved");
    expect(browserMutations).toHaveLength(1);
    expectMutation(browserMutations[0], executionRequest.id, "approve");
    expect(JSON.parse(browserMutations[0]?.body ?? "null")).toEqual({ note: "UI approval" });
    expect(await requestByTitle(request, adminToken, executionRequest.title)).not.toHaveProperty(
      "executionResult",
    );

    await page.reload();
    await openRequest(page, executionRequest.title);
    await page.getByRole("button", { name: "Schedule", exact: true }).click();
    const scheduleDialog = page.getByRole("dialog");
    await expect(scheduleDialog).toContainText("It does not execute this request inline");
    await scheduleDialog
      .getByLabel("Scheduled execution time")
      .fill(localDateTimeValue(new Date(Date.now() + 5 * 60_000)));
    await scheduleDialog.getByRole("button", { name: "Save schedule", exact: true }).click();
    await expect(page.getByText("Schedule saved", { exact: true })).toBeVisible();
    await expect
      .poll(async () => (await requestByTitle(request, adminToken, executionRequest.title))?.status)
      .toBe("scheduled");
    expect(browserMutations).toHaveLength(2);
    expectMutation(browserMutations[1], executionRequest.id, "schedule");
    expect(await requestByTitle(request, adminToken, executionRequest.title)).not.toHaveProperty(
      "executionResult",
    );

    await page.getByRole("button", { name: "Unschedule", exact: true }).click();
    const unscheduleDialog = page.getByRole("alertdialog");
    await expect(unscheduleDialog).toContainText("does not execute or publish DNS");
    await unscheduleDialog.getByRole("button", { name: "Remove schedule", exact: true }).click();
    await expect(page.getByText("Schedule removed", { exact: true })).toBeVisible();
    await expect
      .poll(async () => (await requestByTitle(request, adminToken, executionRequest.title))?.status)
      .toBe("approved");
    expect(browserMutations).toHaveLength(3);
    expectMutation(browserMutations[2], executionRequest.id, "unschedule");
    expect(browserMutations[2]?.body).toBeNull();

    await page.getByRole("button", { name: "Execute now", exact: true }).click();
    const executeDialog = page.getByRole("alertdialog");
    await expect(executeDialog).toContainText("Manager success does not prove publication");
    await executeDialog.locator("input").fill("EXECUTE");
    await executeDialog.getByRole("button", { name: "Execute now", exact: true }).click();
    await expect(page.getByText("Execution completed", { exact: true })).toBeVisible();
    await expect
      .poll(
        async () => (await requestByTitle(request, adminToken, executionRequest.title))?.status,
        {
          timeout: 20_000,
        },
      )
      .toBe("succeeded");
    expect(browserMutations).toHaveLength(4);
    expectMutation(browserMutations[3], executionRequest.id, "execute");
    expect(browserMutations[3]?.body).toBeNull();
    expect(await requestByTitle(request, adminToken, executionRequest.title)).toMatchObject({
      executionResult: {
        status: "succeeded",
        provider: "powerdns",
        itemResults: [{ status: "applied", applied: true }],
      },
    });

    await page.reload();
    await openRequest(page, rejectionRequest.title);
    await page.getByRole("button", { name: "Reject", exact: true }).click();
    const rejectDialog = page.getByRole("alertdialog");
    await expect(rejectDialog).toContainText("Closes this request without applying");
    await rejectDialog.locator("input").fill("REJECT");
    await rejectDialog.getByRole("button", { name: "Reject", exact: true }).click();
    await expect(page.getByText(`${rejectionRequest.id} rejected`, { exact: true })).toBeVisible();
    await expect
      .poll(async () => (await requestByTitle(request, adminToken, rejectionRequest.title))?.status)
      .toBe("rejected");
    expect(browserMutations).toHaveLength(5);
    expectMutation(browserMutations[4], rejectionRequest.id, "reject");
    expect(JSON.parse(browserMutations[4]?.body ?? "null")).toEqual({ note: "UI rejection" });
    expect(await requestByTitle(request, adminToken, rejectionRequest.title)).not.toHaveProperty(
      "executionResult",
    );

    expect(browserMutations.every(({ authorization }) => authorization === "")).toBe(true);
    const uniqueIdempotencyKeys = new Set(
      browserMutations.map(({ idempotencyKey }) => idempotencyKey),
    );
    expect(uniqueIdempotencyKeys.size).toBe(5);
    await expect(page.getByText(/published to authoritative servers/i)).toHaveCount(0);
    await expectBearerFreeBrowser(page);
  });
}
