import { expect, test, type Page } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

const changeRequestId = "4a8f9f3e-8e8d-4f5d-9b5a-037000000001";
const secondChangeRequestId = "4a8f9f3e-8e8d-4f5d-9b5a-037000000002";
const requestNumber = "CR-E2E-SCHEDULE-CONTRACT";

type WorkflowStatus =
  | "draft"
  | "pending_approval"
  | "approved"
  | "scheduled"
  | "queued"
  | "executing"
  | "delivered"
  | "succeeded"
  | "applied"
  | "failed"
  | "forward_recovery"
  | "forward_recovery_required"
  | "rollback_ready"
  | "rolled_back"
  | "executed";

type WorkflowAction = "schedule" | "unschedule" | "execute" | "run-due";

type WorkflowCall = {
  changeRequestId: string;
  outboundRequestId: string;
  action: WorkflowAction;
  body: unknown;
  rawBody: string | null;
  method: string;
  hasIdempotencyKey: boolean;
  idempotencyKey: string;
  authorization: string;
};

type WorkflowFailure = {
  action: Exclude<WorkflowAction, "run-due">;
  status: number;
  code: string;
  message: string;
  echoOutboundRequestId?: boolean;
  headerRequestId?: string;
  metaRequestId?: string;
};

type RouteOptions = {
  status: WorkflowStatus;
  scheduledFor?: string;
  permissions?: string[];
  roles?: string[];
  failure?: WorkflowFailure;
  failListAfterMutation?: boolean;
  staleListAfterMutation?: boolean;
  includeSecondRequest?: boolean;
  extraStatuses?: WorkflowStatus[];
  delayMutationAction?: "schedule" | "unschedule" | "execute";
  delayListAfterMutation?: boolean;
};

const responseTimestamp = "2026-07-14T00:06:00Z";

function managerEnvelope<T>(data: T, requestId: string) {
  return {
    data,
    meta: { requestId, timestamp: responseTimestamp },
    errors: [],
  };
}

function managerErrorEnvelope(code: string, message: string, requestId: string) {
  return {
    data: null,
    meta: { requestId, timestamp: responseTimestamp },
    errors: [{ code, message, severity: "error" }],
  };
}

function managerTimestamp(value: string) {
  return new Date(value).toISOString().replace(".000Z", "Z");
}

function changeRequest(options: RouteOptions, id = changeRequestId, number = requestNumber) {
  return {
    id,
    requestNumber: number,
    title: "Schedule api.corp.internal",
    requesterDisplayName: "Distinct Requester",
    reason: "Verify scheduling and execution remain separate.",
    ticketRef: "E2E-SCHEDULE-1",
    zoneName: "corp.internal.",
    risk: "low",
    status: options.status,
    requesterActorId: "00000000-0000-4000-8000-000000000101",
    scheduledFor: options.scheduledFor,
    createdAt: "2026-07-14T00:00:00Z",
    updatedAt: "2026-07-14T00:05:00Z",
    diff: {
      operation: "upsert_record",
      before: null,
      after: { name: "api.corp.internal.", type: "A", ttl: 300, value: "10.20.30.40" },
      changes: [
        {
          path: "record",
          before: null,
          after: { name: "api.corp.internal.", type: "A", ttl: 300, value: "10.20.30.40" },
        },
      ],
    },
    items: [
      {
        id: "00000000-0000-4000-8000-000000000201",
        changeRequestId: id,
        operation: "upsert_record",
        zoneId: "00000000-0000-4000-8000-000000000301",
        zoneName: "corp.internal.",
        record: {
          name: "api.corp.internal.",
          type: "A",
          ttl: 300,
          value: "10.20.30.40",
        },
        diff: {
          operation: "upsert_record",
          before: null,
          after: { name: "api.corp.internal.", type: "A", ttl: 300, value: "10.20.30.40" },
          changes: [
            {
              path: "record",
              before: null,
              after: {
                name: "api.corp.internal.",
                type: "A",
                ttl: 300,
                value: "10.20.30.40",
              },
            },
          ],
        },
        applied: options.status === "succeeded",
        createdAt: "2026-07-14T00:00:00Z",
      },
    ],
    approvals:
      options.status === "pending_approval"
        ? []
        : [
            {
              approverDisplayName: "Distinct Approver",
              decision: "approved",
              note: "Reviewed exact schedule contract",
              createdAt: "2026-07-14T00:04:00Z",
            },
          ],
  };
}

async function installWorkflowRoutes(page: Page, options: RouteOptions) {
  const calls: WorkflowCall[] = [];
  const currentRequests = [
    changeRequest(options),
    ...(options.includeSecondRequest
      ? [changeRequest(options, secondChangeRequestId, "CR-E2E-SCHEDULE-CONTRACT-2")]
      : []),
    ...(options.extraStatuses ?? []).map((status, index) =>
      changeRequest(
        { ...options, status },
        `4a8f9f3e-8e8d-4f5d-9b5a-${String(index + 10).padStart(12, "0")}`,
        `CR-E2E-M1-STATUS-${index + 1}`,
      ),
    ),
  ];
  let listReads = 0;
  let mutationCommitted = false;
  let failListAfterMutation = options.failListAfterMutation ?? false;
  let releaseMutationGate: (() => void) | undefined;
  let releaseListGate: (() => void) | undefined;
  const mutationGate = options.delayMutationAction
    ? new Promise<void>((resolve) => {
        releaseMutationGate = resolve;
      })
    : undefined;
  const listGate = options.delayListAfterMutation
    ? new Promise<void>((resolve) => {
        releaseListGate = resolve;
      })
    : undefined;
  await prepareInterceptedSession(page);

  await page.route("**/api/v1/auth/me", async (route) => {
    const requestId = route.request().headers()["x-request-id"] ?? "";
    await route.fulfill({
      json: managerEnvelope(
        {
          id: "schedule-operator",
          type: "user",
          displayName: "Schedule Operator",
          roles: options.roles ?? ["Platform Admin"],
          scopes: [],
          permissions: options.permissions ?? ["*"],
        },
        requestId,
      ),
    });
  });
  await page.route("**/api/v1/change-requests", async (route) => {
    listReads += 1;
    const requestId = route.request().headers()["x-request-id"] ?? "";
    if (mutationCommitted && failListAfterMutation) {
      await route.fulfill({
        status: 503,
        json: managerErrorEnvelope(
          "WORKFLOW_REFRESH_FAILED",
          "workflow list unavailable",
          requestId,
        ),
      });
      return;
    }
    if (mutationCommitted && listGate) await listGate;
    await route.fulfill({ json: managerEnvelope(currentRequests, requestId) });
  });
  await page.route("**/api/v1/zones", async (route) => {
    const requestId = route.request().headers()["x-request-id"] ?? "";
    await route.fulfill({
      json: managerEnvelope(
        [
          {
            id: "zone-schedule-contract",
            name: "corp.internal.",
            type: "primary",
            status: "active",
            defaultTtl: 300,
          },
        ],
        requestId,
      ),
    });
  });
  await page.route(
    /\/api\/v1\/change-requests\/(?:[0-9a-f-]+\/(?:schedule|unschedule|execute)|run-due)$/,
    async (route) => {
      const request = route.request();
      const pathParts = new URL(request.url()).pathname.split("/");
      const action = pathParts.at(-1);
      if (
        action !== "schedule" &&
        action !== "unschedule" &&
        action !== "execute" &&
        action !== "run-due"
      ) {
        throw new Error(`unexpected workflow endpoint: ${request.url()}`);
      }
      const rawBody = request.postData();
      const body = rawBody ? request.postDataJSON() : undefined;
      const requestId = action === "run-due" ? "run-due" : (pathParts.at(-2) ?? "");
      const current = currentRequests.find((candidate) => candidate.id === requestId);
      if (action !== "run-due" && !current) {
        throw new Error(`unexpected workflow request: ${request.url()}`);
      }
      calls.push({
        changeRequestId: requestId,
        outboundRequestId: request.headers()["x-request-id"] ?? "",
        action,
        body,
        rawBody,
        method: request.method(),
        hasIdempotencyKey: Boolean(request.headers()["idempotency-key"]),
        idempotencyKey: request.headers()["idempotency-key"] ?? "",
        authorization: request.headers().authorization ?? "",
      });

      if (options.failure?.action === action) {
        const outboundRequestId = request.headers()["x-request-id"] ?? "";
        const headerRequestId = options.failure.echoOutboundRequestId
          ? outboundRequestId
          : (options.failure.headerRequestId ?? outboundRequestId);
        const metaRequestId = options.failure.echoOutboundRequestId
          ? outboundRequestId
          : (options.failure.metaRequestId ?? outboundRequestId);
        await route.fulfill({
          status: options.failure.status,
          headers: headerRequestId ? { "X-Request-ID": headerRequestId } : undefined,
          json: managerErrorEnvelope(options.failure.code, options.failure.message, metaRequestId),
        });
        return;
      }

      if (action === "run-due") {
        const outboundRequestId = request.headers()["x-request-id"] ?? "";
        await route.fulfill({
          status: 500,
          json: managerErrorEnvelope(
            "UNEXPECTED_RUN_DUE",
            "unexpected browser dispatch",
            outboundRequestId,
          ),
        });
        return;
      }
      if (!current) throw new Error(`missing workflow request for ${action}`);
      if (options.delayMutationAction === action && mutationGate) await mutationGate;
      const responseRequest = { ...current };
      if (action === "schedule") {
        responseRequest.status = "scheduled";
        responseRequest.scheduledFor = managerTimestamp(
          (body as { scheduledFor: string }).scheduledFor,
        );
      } else if (action === "unschedule") {
        responseRequest.status = "approved";
        responseRequest.scheduledFor = undefined;
      } else {
        responseRequest.status = "succeeded";
        responseRequest.scheduledFor = undefined;
        responseRequest.items = current.items.map((item) => ({ ...item, applied: true }));
      }
      if (!options.staleListAfterMutation) {
        Object.assign(current, responseRequest);
      }
      mutationCommitted = true;
      await route.fulfill({
        json: managerEnvelope(responseRequest, request.headers()["x-request-id"] ?? ""),
      });
    },
  );

  return {
    calls,
    listReads: () => listReads,
    setListRefreshFailure: (value: boolean) => {
      failListAfterMutation = value;
    },
    setRequestStatus: (status: WorkflowStatus, scheduledFor?: string, id = changeRequestId) => {
      const request = currentRequests.find((candidate) => candidate.id === id);
      if (!request) throw new Error(`unknown workflow request ${id}`);
      request.status = status;
      request.scheduledFor = scheduledFor ? managerTimestamp(scheduledFor) : undefined;
    },
    releaseMutation: () => releaseMutationGate?.(),
    releaseList: () => releaseListGate?.(),
  };
}

async function openWorkflow(page: Page) {
  await page.goto("/workflows");
  await waitForAppHydration(page);
  await expect(page.getByRole("heading", { name: /change workflow/i })).toBeVisible();
  await expect(page.getByText(changeRequestId, { exact: true }).first()).toBeVisible();
}

function expectBffSessionCall(call: WorkflowCall) {
  expect(call.method).toBe("POST");
  expect(call.hasIdempotencyKey).toBe(true);
  expect(call.idempotencyKey.length).toBeGreaterThanOrEqual(8);
  expect(call.authorization).toBe("");
  expect(call.outboundRequestId).toMatch(
    /^req-(?:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|\d{10,17}-[0-9a-f]+)$/i,
  );
}

function expectActionBody(call: WorkflowCall) {
  if (call.action === "schedule") {
    expect(Object.keys(call.body as Record<string, unknown>)).toEqual(["scheduledFor"]);
    return;
  }
  expect(call.rawBody).toBeNull();
}

async function expectMutationControlsBlocked(page: Page) {
  for (const label of ["Schedule", "Unschedule", "Execute now", "Rollback"]) {
    await expect(page.getByRole("button", { name: label, exact: true })).toHaveCount(0);
  }
}

function managerStatusForAction(action: Exclude<WorkflowAction, "run-due">): WorkflowStatus {
  if (action === "schedule") return "scheduled";
  if (action === "unschedule") return "approved";
  return "succeeded";
}

async function expectVerifiedControls(page: Page, action: Exclude<WorkflowAction, "run-due">) {
  if (action === "schedule") {
    await expect(page.getByRole("button", { name: "Unschedule", exact: true })).toBeVisible();
  } else if (action === "unschedule") {
    await expect(page.getByRole("button", { name: "Schedule", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Execute now", exact: true })).toBeVisible();
  } else {
    await expect(page.getByRole("button", { name: "Rollback", exact: true })).toBeVisible();
  }
}

async function selectWorkflowRequest(page: Page, requestId: string) {
  const row = page.getByRole("row").filter({ hasText: requestId });
  await row.evaluate((element: HTMLElement) => element.click());
  await expect(page.getByRole("link", { name: "Open detail", exact: true })).toHaveAttribute(
    "href",
    `/requests/${requestId}`,
  );
}

async function submitWorkflowAction(page: Page, action: Exclude<WorkflowAction, "run-due">) {
  if (action === "schedule") {
    await page.getByRole("button", { name: "Schedule", exact: true }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Scheduled execution time").fill("2099-01-02T03:04");
    await dialog.getByRole("button", { name: "Save schedule", exact: true }).click();
    return;
  }

  await page
    .getByRole("button", {
      name: action === "unschedule" ? "Unschedule" : "Execute now",
      exact: true,
    })
    .click();
  const dialog = page.getByRole("alertdialog");
  if (action === "execute") {
    await dialog.getByLabel("Type EXECUTE to confirm", { exact: true }).fill("EXECUTE");
  }
  await dialog
    .getByRole("button", {
      name: action === "unschedule" ? "Remove schedule" : "Execute now",
      exact: true,
    })
    .click();
}

function routeOptionsForAction(
  action: Exclude<WorkflowAction, "run-due">,
  failure?: WorkflowFailure,
): RouteOptions {
  if (action === "schedule") return { status: "approved", failure };
  if (action === "unschedule") {
    return { status: "scheduled", scheduledFor: "2099-01-02T03:04:00Z", failure };
  }
  return { status: "scheduled", scheduledFor: "2020-01-02T03:04:00Z", failure };
}

test("pending requests keep approval separate and cannot be scheduled or executed", async ({
  page,
}) => {
  const { calls } = await installWorkflowRoutes(page, { status: "pending_approval" });
  await openWorkflow(page);

  await expect(page.getByRole("button", { name: "Schedule", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Execute now", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toContainText("Records one approval only");
  await expect(dialog).toContainText("does not schedule or execute");
  expect(calls).toEqual([]);
});

test("workflow badges use governed M1 delivery labels without observed-state claims", async ({
  page,
}) => {
  const statusCases = [
    ["draft", "Draft"],
    ["pending_approval", "Pending approval"],
    ["approved", "Approved"],
    ["scheduled", "Queued"],
    ["delivered", "Delivered"],
    ["succeeded", "Applied"],
    ["failed", "Failed"],
    ["rollback_ready", "Forward recovery"],
  ] as const;

  await installWorkflowRoutes(page, {
    status: statusCases[0][0],
    extraStatuses: statusCases.slice(1).map(([status]) => status),
  });
  await openWorkflow(page);

  for (const [, label] of statusCases) {
    await expect(page.getByText(label, { exact: true }).first()).toBeVisible();
  }
  await expect(page.getByText("Active", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Converged", { exact: true })).toHaveCount(0);
});

test("approved requests send only future scheduledFor and explain durable dispatch", async ({
  page,
}) => {
  const { calls, listReads } = await installWorkflowRoutes(page, { status: "approved" });
  await openWorkflow(page);

  await page.getByRole("button", { name: "Schedule", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText(
    "Scheduling stores a future time and durable queue job. It does not execute this request inline.",
  );
  await expect(dialog).toContainText(
    "An enabled Manager scheduler worker can claim it when due; otherwise an authorized operator must dispatch it.",
  );
  await dialog.getByLabel("Scheduled execution time").fill("2099-01-02T03:04");
  await dialog.getByRole("button", { name: "Save schedule", exact: true }).click();

  await expect(page.getByText("Schedule saved", { exact: true })).toBeVisible();
  await expect(
    page.getByText(`${changeRequestId} is queued for its saved Manager time`, { exact: true }),
  ).toBeVisible();
  await expect.poll(listReads).toBeGreaterThanOrEqual(2);
  await expect(page.getByRole("button", { name: "Unschedule", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Schedule", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Execute now", exact: true })).toHaveCount(0);
  await expect.poll(() => calls.length).toBe(1);
  expect(calls[0].action).toBe("schedule");
  expectBffSessionCall(calls[0]);
  expectActionBody(calls[0]);
  expect(new Date((calls[0].body as { scheduledFor: string }).scheduledFor).getTime()).toBe(
    new Date("2099-01-02T03:04").getTime(),
  );
});

test("future scheduled requests can be unscheduled but cannot execute early", async ({ page }) => {
  const { calls, listReads } = await installWorkflowRoutes(page, {
    status: "scheduled",
    scheduledFor: "2099-01-02T03:04:00Z",
  });
  await openWorkflow(page);

  await expect(page.getByRole("button", { name: "Execute now", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Unschedule", exact: true }).click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toContainText("Removes the saved execution time only");
  await expect(dialog).toContainText("does not execute or publish DNS");
  await dialog.getByRole("button", { name: "Remove schedule", exact: true }).click();

  await expect(page.getByText("Schedule removed", { exact: true })).toBeVisible();
  await expect.poll(listReads).toBeGreaterThanOrEqual(2);
  await expect(page.getByRole("button", { name: "Schedule", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Execute now", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Unschedule", exact: true })).toHaveCount(0);
  await expect.poll(() => calls.length).toBe(1);
  expect(calls[0].action).toBe("unschedule");
  expectActionBody(calls[0]);
  expectBffSessionCall(calls[0]);
});

test("a scheduled request becomes executable when due without navigation", async ({ page }) => {
  const initialTime = new Date("2026-07-14T12:00:00Z");
  await page.clock.install({ time: initialTime });
  const { calls } = await installWorkflowRoutes(page, {
    status: "scheduled",
    scheduledFor: new Date(initialTime.getTime() + 60_000).toISOString(),
  });
  await openWorkflow(page);

  const executeButton = page.getByRole("button", { name: "Execute now", exact: true });
  await expect(executeButton).toHaveCount(0);
  await page.clock.fastForward(60_100);
  await expect(executeButton).toBeVisible();
  await page.clock.fastForward(60_000);
  expect(calls).toEqual([]);
  expect(calls.filter((call) => call.action === "run-due")).toEqual([]);
});

test("due scheduled execution is bodyless and makes no unsupported publication claims", async ({
  page,
}) => {
  const { calls, listReads } = await installWorkflowRoutes(page, {
    status: "scheduled",
    scheduledFor: "2020-01-02T03:04:00Z",
  });
  await openWorkflow(page);

  await expect(page.getByText("Distinct Approver", { exact: true })).toBeVisible();
  await expect(page.getByText("Reviewed exact schedule contract", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Execute now", exact: true }).click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toContainText("Requests one execution now");
  await expect(dialog).toContainText("independent DNS verification is still required");
  for (const unsupported of ["bypass", "snapshot", "DC1", "DC2", "authoritative servers"]) {
    await expect(dialog).not.toContainText(unsupported);
  }
  await dialog.getByLabel("Type EXECUTE to confirm", { exact: true }).fill("EXECUTE");
  await dialog.getByRole("button", { name: "Execute now", exact: true }).click();

  await expect(page.getByText("Execution completed", { exact: true })).toBeVisible();
  await expect(
    page.getByText(
      "Manager returned success; DNS publication still requires independent verification.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect.poll(listReads).toBeGreaterThanOrEqual(2);
  await expect(page.getByRole("button", { name: "Rollback", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Schedule", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Unschedule", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Execute now", exact: true })).toHaveCount(0);
  await expect.poll(() => calls.length).toBe(1);
  expect(calls[0].action).toBe("execute");
  expectActionBody(calls[0]);
  expectBffSessionCall(calls[0]);
});

test("schedule slow response cannot be dismissed or resubmitted while POST is in flight", async ({
  page,
}) => {
  const routes = await installWorkflowRoutes(page, {
    status: "approved",
    delayMutationAction: "schedule",
  });
  await openWorkflow(page);

  await page.getByRole("button", { name: "Schedule", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Scheduled execution time").fill("2099-01-02T03:04");
  const save = dialog.getByRole("button", { name: "Save schedule", exact: true });
  await save.evaluate((button: HTMLElement) => {
    button.click();
    button.click();
  });

  await expect.poll(() => routes.calls.length).toBe(1);
  await expect(dialog.getByRole("button", { name: "Saving…", exact: true })).toBeDisabled();
  await expect(dialog.getByRole("button", { name: "Cancel", exact: true })).toBeDisabled();
  await expectMutationControlsBlocked(page);
  const idempotencyKey = routes.calls[0].idempotencyKey;
  expectBffSessionCall(routes.calls[0]);
  expectActionBody(routes.calls[0]);

  await page.keyboard.press("Escape");
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(dialog).toBeVisible();
  await page.mouse.click(4, 4);
  await expect(dialog).toBeVisible();
  await page.waitForTimeout(100);
  expect(routes.calls).toHaveLength(1);
  expect(routes.calls[0].idempotencyKey).toBe(idempotencyKey);

  routes.releaseMutation();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Schedule saved", { exact: true })).toBeVisible();
  await expectVerifiedControls(page, "schedule");
  expect(routes.calls).toHaveLength(1);
});

for (const action of ["execute", "unschedule"] as const) {
  test(`${action} slow response locks the request before POST and suppresses double submit`, async ({
    page,
  }) => {
    const routes = await installWorkflowRoutes(page, {
      ...routeOptionsForAction(action),
      delayMutationAction: action,
      delayListAfterMutation: true,
    });
    await openWorkflow(page);

    await page
      .getByRole("button", {
        name: action === "execute" ? "Execute now" : "Unschedule",
        exact: true,
      })
      .click();
    const dialog = page.getByRole("alertdialog");
    if (action === "execute") {
      await dialog.getByLabel("Type EXECUTE to confirm", { exact: true }).fill("EXECUTE");
    }
    const confirmButton = dialog.getByRole("button", {
      name: action === "execute" ? "Execute now" : "Remove schedule",
      exact: true,
    });
    await confirmButton.evaluate((button: HTMLElement) => {
      button.click();
      button.click();
    });

    await expect.poll(() => routes.calls.length).toBe(1);
    await page.waitForTimeout(100);
    expect(routes.calls).toHaveLength(1);
    expectBffSessionCall(routes.calls[0]);
    expectActionBody(routes.calls[0]);
    const idempotencyKey = routes.calls[0].idempotencyKey;
    const submittingStatus = page.getByRole("status").filter({
      hasText: "Submitting workflow action",
    });
    await expect(submittingStatus).toBeVisible();
    await expect(
      page.getByRole("alert").filter({ hasText: "Submitting workflow action" }),
    ).toHaveCount(0);
    await expectMutationControlsBlocked(page);

    routes.releaseMutation();
    const checkingStatus = page.getByRole("status").filter({
      hasText: "Checking Manager workflow state",
    });
    await expect(checkingStatus).toBeVisible();
    await expect(
      page.getByRole("alert").filter({ hasText: "Checking Manager workflow state" }),
    ).toHaveCount(0);
    await expectMutationControlsBlocked(page);

    routes.releaseList();
    await expect(checkingStatus).toHaveCount(0);
    await expect(
      page.getByText(action === "execute" ? "Execution completed" : "Schedule removed", {
        exact: true,
      }),
    ).toBeVisible();
    await expectVerifiedControls(page, action);
    expect(routes.calls).toHaveLength(1);
    expect(routes.calls[0].idempotencyKey).toBe(idempotencyKey);
  });
}

test("invalid local schedule times never reach Manager", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-07-14T12:00:00Z") });
  const { calls } = await installWorkflowRoutes(page, { status: "approved" });
  await openWorkflow(page);

  await page.getByRole("button", { name: "Schedule", exact: true }).click();
  const dialog = page.getByRole("dialog");
  const scheduledFor = dialog.getByLabel("Scheduled execution time");
  const save = dialog.getByRole("button", { name: "Save schedule", exact: true });

  await scheduledFor.fill("");
  await save.click();
  const scheduleError = dialog.getByRole("alert");
  await expect(scheduleError).toHaveText("Choose a valid future date and time.");
  await expect(scheduleError).toHaveAttribute("id", "workflow-scheduled-for-error");
  await expect(scheduledFor).toHaveAttribute("aria-describedby", "workflow-scheduled-for-error");
  expect(calls).toEqual([]);

  await scheduledFor.fill("2020-01-02T03:04");
  await save.click();
  await expect(dialog.getByRole("alert")).toHaveText("Choose a valid future date and time.");
  await expect(dialog).toBeVisible();
  expect(calls).toEqual([]);
});

for (const action of ["schedule", "unschedule", "execute"] as const) {
  test(`${action} 200 with a failed state refresh remains unverified and blocks stale actions`, async ({
    page,
  }) => {
    const routes = await installWorkflowRoutes(page, {
      ...routeOptionsForAction(action),
      failListAfterMutation: true,
    });
    await openWorkflow(page);

    await submitWorkflowAction(page, action);

    const outcomeAlert = page.getByRole("alert").filter({
      hasText: "Workflow outcome not verified",
    });
    await expect(outcomeAlert).toBeVisible();
    await expect(outcomeAlert).toContainText(
      "Current Manager state does not yet verify the requested outcome.",
    );
    await expect(outcomeAlert).toContainText("Actions are disabled until state is verified.");
    for (const unsupportedClaim of ["accepted", "committed", "rolled back", "rollback"]) {
      await expect(outcomeAlert).not.toContainText(unsupportedClaim);
    }
    await expect.poll(() => routes.calls.length).toBe(1);
    expect(routes.calls[0].action).toBe(action);
    expectBffSessionCall(routes.calls[0]);
    expectActionBody(routes.calls[0]);
    await expect.poll(routes.listReads).toBeGreaterThanOrEqual(3);

    await expectMutationControlsBlocked(page);
    for (const successTitle of ["Schedule saved", "Schedule removed", "Execution completed"]) {
      await expect(page.getByText(successTitle, { exact: true })).toHaveCount(0);
    }

    routes.setListRefreshFailure(false);
    await outcomeAlert.getByRole("button", { name: "Check Manager state", exact: true }).click();
    await expect(outcomeAlert).toHaveCount(0);
    await expect(page.getByText("Workflow state verified", { exact: true })).toBeVisible();
    await expectVerifiedControls(page, action);
  });
}

for (const action of ["schedule", "unschedule", "execute"] as const) {
  test(`${action} 200 with stale Manager state remains blocked until the expected state is observed`, async ({
    page,
  }) => {
    const routes = await installWorkflowRoutes(page, {
      ...routeOptionsForAction(action),
      staleListAfterMutation: true,
    });
    await openWorkflow(page);

    await submitWorkflowAction(page, action);

    const outcomeAlert = page.getByRole("alert").filter({
      hasText: "Workflow outcome not verified",
    });
    await expect(outcomeAlert).toBeVisible();
    await expect(outcomeAlert).toContainText(
      "Current Manager state does not yet verify the requested outcome.",
    );
    for (const unsupportedClaim of ["accepted", "committed", "rolled back", "rollback"]) {
      await expect(outcomeAlert).not.toContainText(unsupportedClaim);
    }
    await expectMutationControlsBlocked(page);
    await expect.poll(() => routes.calls.length).toBe(1);
    for (const successTitle of ["Schedule saved", "Schedule removed", "Execution completed"]) {
      await expect(page.getByText(successTitle, { exact: true })).toHaveCount(0);
    }

    const requestedSchedule =
      action === "schedule"
        ? (routes.calls[0].body as { scheduledFor: string }).scheduledFor
        : undefined;
    if (action === "schedule") {
      routes.setRequestStatus(
        "scheduled",
        new Date(new Date(requestedSchedule ?? "").getTime() + 60_000).toISOString(),
      );
      await outcomeAlert.getByRole("button", { name: "Check Manager state", exact: true }).click();
      await expect(outcomeAlert).toBeVisible();
      await expectMutationControlsBlocked(page);
    } else if (action === "unschedule") {
      routes.setRequestStatus("approved", "2099-01-02T03:04:00Z");
      await outcomeAlert.getByRole("button", { name: "Check Manager state", exact: true }).click();
      await expect(outcomeAlert).toBeVisible();
      await expectMutationControlsBlocked(page);
    } else {
      for (const nonExecutionStatus of [
        "rollback_ready",
        "rolled_back",
        "forward_recovery",
      ] as const) {
        routes.setRequestStatus(nonExecutionStatus);
        await outcomeAlert
          .getByRole("button", { name: "Check Manager state", exact: true })
          .click();
        await expect(outcomeAlert).toBeVisible();
        await expectMutationControlsBlocked(page);
      }
    }
    routes.setRequestStatus(managerStatusForAction(action), requestedSchedule);
    await outcomeAlert.getByRole("button", { name: "Check Manager state", exact: true }).click();
    await expect(outcomeAlert).toHaveCount(0);
    await expect(page.getByText("Workflow state verified", { exact: true })).toBeVisible();
    await expectVerifiedControls(page, action);
    expect(routes.calls).toHaveLength(1);
  });
}

test("reconciling one request never clears another request's outcome lock", async ({ page }) => {
  const routes = await installWorkflowRoutes(page, {
    status: "approved",
    includeSecondRequest: true,
    failListAfterMutation: true,
  });
  await openWorkflow(page);

  await submitWorkflowAction(page, "schedule");
  await expect(
    page.getByRole("alert").filter({ hasText: "Workflow outcome not verified" }),
  ).toBeVisible();

  await selectWorkflowRequest(page, secondChangeRequestId);
  await submitWorkflowAction(page, "schedule");
  await expect.poll(() => routes.calls.length).toBe(2);
  await expect(
    page.getByRole("alert").filter({ hasText: "Workflow outcome not verified" }),
  ).toBeVisible();

  routes.setListRefreshFailure(false);
  await selectWorkflowRequest(page, changeRequestId);
  const firstOutcomeAlert = page
    .getByRole("alert")
    .filter({ hasText: "Workflow outcome not verified" });
  await firstOutcomeAlert.getByRole("button", { name: "Check Manager state", exact: true }).click();
  await expect(firstOutcomeAlert).toHaveCount(0);

  await selectWorkflowRequest(page, secondChangeRequestId);
  await expect(
    page.getByRole("alert").filter({ hasText: "Workflow outcome not verified" }),
  ).toBeVisible();
  await expectMutationControlsBlocked(page);
  expect(routes.calls).toHaveLength(2);
});

for (const failureCase of [
  {
    action: "schedule" as const,
    status: 400,
    code: "SCHEDULE_TIME_NOT_FUTURE",
    expected: "Choose a valid future date and time.",
  },
  {
    action: "schedule" as const,
    status: 403,
    code: "FORBIDDEN",
    expected: "You do not have permission for this action.",
  },
  {
    action: "unschedule" as const,
    status: 409,
    code: "INVALID_CHANGE_REQUEST_STATE",
    expected: "The current state conflicts with this action.",
    errorTitle: "Unschedule failed",
  },
]) {
  test(`${failureCase.action} definitive ${failureCase.status} is sanitized and non-retrying`, async ({
    page,
  }) => {
    const rawSecret = `Bearer schedule-${failureCase.action}-${failureCase.status}-backend-secret`;
    const failure: WorkflowFailure = {
      action: failureCase.action,
      status: failureCase.status,
      code: failureCase.code,
      message: `backend detail containing ${rawSecret}`,
      echoOutboundRequestId: true,
    };
    const { calls } = await installWorkflowRoutes(
      page,
      routeOptionsForAction(failureCase.action, failure),
    );
    await openWorkflow(page);
    await page.clock.install();

    await submitWorkflowAction(page, failureCase.action);

    await expect.poll(() => calls.length).toBe(1);
    const expectedMessage = `${failureCase.expected} Request ${calls[0].outboundRequestId}.`;
    if (failureCase.action === "schedule") {
      await expect(page.getByRole("dialog").getByRole("alert")).toHaveText(expectedMessage);
    } else {
      await expect(page.getByText(failureCase.errorTitle, { exact: true })).toBeVisible();
      await expect(page.getByText(expectedMessage, { exact: true })).toBeVisible();
    }
    await expect(page.locator("body")).not.toContainText(rawSecret);
    for (const successTitle of ["Schedule saved", "Schedule removed", "Execution completed"]) {
      await expect(page.getByText(successTitle, { exact: true })).toHaveCount(0);
    }

    expect(calls[0].action).toBe(failureCase.action);
    expectBffSessionCall(calls[0]);
    expectActionBody(calls[0]);
    await page.clock.fastForward(30_000);
    expect(calls).toHaveLength(1);

    if (failureCase.action === "schedule") {
      await expect(page.getByRole("dialog")).toBeVisible();
    } else if (failureCase.action === "unschedule") {
      await expect(page.getByRole("button", { name: "Unschedule", exact: true })).toBeVisible();
    } else {
      await expect(page.getByRole("button", { name: "Execute now", exact: true })).toBeVisible();
    }
  });
}

for (const failureCase of [
  {
    action: "schedule" as const,
    status: 408,
    code: "REQUEST_TIMEOUT",
  },
  {
    action: "execute" as const,
    status: 500,
    code: "CHANGE_REQUEST_EXECUTION_FAILED",
  },
  {
    action: "unschedule" as const,
    status: 200,
    code: "CONTRADICTORY_SUCCESS_ENVELOPE",
  },
]) {
  test(`${failureCase.action} ${failureCase.status} is outcome-uncertain and only reconciles with Manager state`, async ({
    page,
  }) => {
    const routes = await installWorkflowRoutes(
      page,
      routeOptionsForAction(failureCase.action, {
        ...failureCase,
        message: "backend detail that must not determine browser outcome",
      }),
    );
    await openWorkflow(page);
    await page.clock.install();

    await submitWorkflowAction(page, failureCase.action);

    const outcomeAlert = page.getByRole("alert").filter({
      hasText: "Workflow outcome not verified",
    });
    await expect(outcomeAlert).toBeVisible();
    await expect(outcomeAlert).toContainText(
      "The action response was unavailable or inconclusive.",
    );
    await expect(outcomeAlert).toContainText(
      "Current Manager state does not yet verify the requested outcome.",
    );
    for (const unsupportedClaim of ["accepted", "committed", "rolled back", "rollback"]) {
      await expect(outcomeAlert).not.toContainText(unsupportedClaim);
    }
    await expectMutationControlsBlocked(page);
    await expect.poll(() => routes.calls.length).toBe(1);
    await expect.poll(routes.listReads).toBeGreaterThanOrEqual(2);
    for (const title of [
      "Schedule saved",
      "Schedule removed",
      "Execution completed",
      "Execute failed",
      "Unschedule failed",
    ]) {
      await expect(page.getByText(title, { exact: true })).toHaveCount(0);
    }
    await expect(page.getByRole("dialog")).toHaveCount(0);

    const originalIdempotencyKey = routes.calls[0].idempotencyKey;
    await page.clock.fastForward(30_000);
    expect(routes.calls).toHaveLength(1);

    routes.setRequestStatus(
      managerStatusForAction(failureCase.action),
      failureCase.action === "schedule"
        ? (routes.calls[0].body as { scheduledFor: string }).scheduledFor
        : undefined,
    );
    await outcomeAlert.getByRole("button", { name: "Check Manager state", exact: true }).click();
    await expect(outcomeAlert).toHaveCount(0);
    await expect(page.getByText("Workflow state verified", { exact: true })).toBeVisible();
    await expectVerifiedControls(page, failureCase.action);
    expect(routes.calls).toHaveLength(1);
    expect(routes.calls[0].idempotencyKey).toBe(originalIdempotencyKey);
  });
}

for (const responseIds of [
  {
    label: "short alphanumeric secret",
    header: "shortSecret42",
    meta: "shortSecret42",
    hiddenText: "shortSecret42",
  },
  {
    label: "different valid UUID",
    header: "00000000-0000-4000-8000-000000000401",
    meta: "00000000-0000-4000-8000-000000000402",
    hiddenText: "00000000-0000-4000-8000-00000000040",
  },
  {
    label: "overlong and control-bearing values",
    header: `backend-request-id-secret-${"x".repeat(160)}`,
    meta: "backend-control-id\u0007",
    hiddenText: "backend-request-id-secret",
  },
]) {
  test(`${responseIds.label} response request IDs are not rendered`, async ({ page }) => {
    const failure: WorkflowFailure = {
      action: "schedule",
      status: 400,
      code: "INVALID_JSON",
      message: "safe backend failure",
      headerRequestId: responseIds.header,
      metaRequestId: responseIds.meta,
    };
    const { calls } = await installWorkflowRoutes(page, routeOptionsForAction("schedule", failure));
    await openWorkflow(page);

    await submitWorkflowAction(page, "schedule");

    await expect.poll(() => calls.length).toBe(1);
    await expect(page.getByRole("dialog").getByRole("alert")).toHaveText(
      "Manager rejected the request body.",
    );
    await expect(page.locator("body")).not.toContainText(responseIds.hiddenText);
    await expect(page.locator("body")).not.toContainText(calls[0].outboundRequestId);
  });
}

test("schedule timeout keeps controls locked and reconciles state without retrying the mutation", async ({
  page,
}) => {
  const routes = await installWorkflowRoutes(page, { status: "approved" });
  await page.addInitScript(() => {
    type CapturedCall = {
      method: string;
      headers: Record<string, string>;
      body: string | null;
    };
    const state = window as typeof window & { __hexdnsScheduleTimeoutCalls?: CapturedCall[] };
    const nativeFetch = window.fetch.bind(window);
    state.__hexdnsScheduleTimeoutCalls = [];
    window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (/\/api\/v1\/change-requests\/[^/]+\/schedule$/.test(url)) {
        const headers: Record<string, string> = {};
        new Headers(
          init?.headers ?? (input instanceof Request ? input.headers : undefined),
        ).forEach((value, key) => {
          headers[key] = value;
        });
        state.__hexdnsScheduleTimeoutCalls?.push({
          method: init?.method ?? (input instanceof Request ? input.method : "GET"),
          headers,
          body: typeof init?.body === "string" ? init.body : null,
        });
        const signal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
        return new Promise<Response>((_resolve, reject) => {
          const abort = () => reject(new DOMException("request aborted", "AbortError"));
          if (signal?.aborted) {
            abort();
            return;
          }
          signal?.addEventListener("abort", abort, { once: true });
        });
      }
      return nativeFetch(input, init);
    };
  });
  await openWorkflow(page);
  await page.clock.install();

  await submitWorkflowAction(page, "schedule");
  await expect
    .poll(() =>
      page.evaluate(
        () =>
          (
            window as typeof window & {
              __hexdnsScheduleTimeoutCalls?: Array<unknown>;
            }
          ).__hexdnsScheduleTimeoutCalls?.length,
      ),
    )
    .toBe(1);

  await page.clock.fastForward(16_000);
  const outcomeAlert = page.getByRole("alert").filter({
    hasText: "Workflow outcome not verified",
  });
  await expect(outcomeAlert).toBeVisible();
  await expect(outcomeAlert).toContainText("The action response was unavailable or inconclusive.");
  await expect(outcomeAlert).toContainText(
    "Current Manager state does not yet verify the requested outcome.",
  );
  for (const unsupportedClaim of ["accepted", "committed", "rolled back", "rollback"]) {
    await expect(outcomeAlert).not.toContainText(unsupportedClaim);
  }
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expectMutationControlsBlocked(page);
  await expect.poll(routes.listReads).toBeGreaterThanOrEqual(2);
  await expect(page.getByText("Schedule saved", { exact: true })).toHaveCount(0);
  expect(routes.calls).toEqual([]);

  const captured = await page.evaluate(
    () =>
      (
        window as typeof window & {
          __hexdnsScheduleTimeoutCalls?: Array<{
            method: string;
            headers: Record<string, string>;
            body: string | null;
          }>;
        }
      ).__hexdnsScheduleTimeoutCalls ?? [],
  );
  expect(captured).toHaveLength(1);
  expect(captured[0].method).toBe("POST");
  expect(captured[0].headers.authorization).toBeUndefined();
  expect(captured[0].headers["idempotency-key"]?.length).toBeGreaterThanOrEqual(8);
  expect(captured[0].headers["x-request-id"]).toMatch(/^req-/);
  const body = JSON.parse(captured[0].body ?? "null") as Record<string, string>;
  expect(Object.keys(body)).toEqual(["scheduledFor"]);
  expect(new Date(body.scheduledFor).getTime()).toBe(new Date("2099-01-02T03:04").getTime());

  await page.clock.fastForward(30_000);
  expect(
    await page.evaluate(
      () =>
        (
          window as typeof window & {
            __hexdnsScheduleTimeoutCalls?: Array<unknown>;
          }
        ).__hexdnsScheduleTimeoutCalls?.length,
    ),
  ).toBe(1);

  routes.setRequestStatus("scheduled", body.scheduledFor);
  await outcomeAlert.getByRole("button", { name: "Check Manager state", exact: true }).click();
  await expect(outcomeAlert).toHaveCount(0);
  await expect(page.getByText("Workflow state verified", { exact: true })).toBeVisible();
  await expectVerifiedControls(page, "schedule");
  expect(routes.calls).toEqual([]);
  expect(
    await page.evaluate(
      () =>
        (
          window as typeof window & {
            __hexdnsScheduleTimeoutCalls?: Array<unknown>;
          }
        ).__hexdnsScheduleTimeoutCalls?.length,
    ),
  ).toBe(1);
});

test("workflow mutation controls remain hidden for a non-apply role", async ({ page }) => {
  const { calls } = await installWorkflowRoutes(page, {
    status: "approved",
    roles: ["DNS Operator"],
    permissions: ["requests:read", "requests:write"],
  });
  await openWorkflow(page);

  await expect(page.getByRole("button", { name: "Schedule", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Execute now", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Unschedule", exact: true })).toHaveCount(0);
  expect(calls).toEqual([]);
});

test("effective permissions hide create and apply controls from a narrowed DNS Admin", async ({
  page,
}) => {
  const { calls } = await installWorkflowRoutes(page, {
    status: "approved",
    roles: ["DNS Admin"],
    permissions: ["requests:read"],
  });
  await openWorkflow(page);

  await expect(page.getByRole("button", { name: "New request", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Schedule", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Execute now", exact: true })).toHaveCount(0);
  expect(calls).toEqual([]);
});
