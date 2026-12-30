import { expect, test, type Page } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

const requestId = "CR-E2E-DECISION-CONTRACT";

const pendingRequest = {
  id: requestId,
  title: "Review decision request payload",
  requesterDisplayName: "Distinct Requester",
  reason: "Verify the browser decision contract.",
  ticketRef: "E2E-DECISION-1",
  zoneName: "corp.internal.",
  risk: "low",
  status: "pending_approval",
  createdAt: "2026-07-14T00:00:00Z",
  updatedAt: "2026-07-14T00:00:00Z",
  diff: {
    before: null,
    after: { name: "decision.corp.internal.", type: "A", value: "10.20.30.40" },
  },
  approvals: [],
};

type DecisionCall = {
  action: "approve" | "reject" | "schedule" | "execute" | "run-due";
  body: unknown;
  hasIdempotencyKey: boolean;
  idempotencyKey: string;
  outboundRequestId: string;
  authorization: string;
};

type DecisionRouteOptions = {
  roles?: string[];
  permissions?: string[];
  failure?: {
    status: number;
    code: string;
    message: string;
    requestId?: string;
    echoOutboundRequestId?: boolean;
  };
};

async function installDecisionContractRoutes(page: Page, options: DecisionRouteOptions = {}) {
  const calls: DecisionCall[] = [];
  await prepareInterceptedSession(page);

  await page.route("**/api/v1/auth/me", async (route) => {
    await route.fulfill({
      json: {
        data: {
          id: "distinct-approver",
          type: "user",
          displayName: "Distinct Approver",
          roles: options.roles ?? ["Platform Admin"],
          scopes: [],
          permissions: options.permissions ?? ["*"],
        },
      },
    });
  });
  await page.route("**/api/v1/change-requests", async (route) => {
    await route.fulfill({ json: { data: [pendingRequest] } });
  });
  await page.route("**/api/v1/zones", async (route) => {
    await route.fulfill({
      json: {
        data: [
          {
            id: "zone-decision-contract",
            name: "corp.internal.",
            type: "primary",
            status: "active",
            defaultTtl: 300,
          },
        ],
      },
    });
  });
  await page.route(
    new RegExp(
      `/api/v1/change-requests/(?:${requestId}/(?:approve|reject|schedule|execute)|run-due)$`,
    ),
    async (route) => {
      const request = route.request();
      const match = new URL(request.url()).pathname.match(
        /\/(approve|reject|schedule|execute|run-due)$/,
      );
      if (!match) {
        throw new Error(`unexpected decision endpoint: ${request.url()}`);
      }
      calls.push({
        action: match[1] as DecisionCall["action"],
        body: request.postData() ? request.postDataJSON() : undefined,
        hasIdempotencyKey: Boolean(request.headers()["idempotency-key"]),
        idempotencyKey: request.headers()["idempotency-key"] ?? "",
        outboundRequestId: request.headers()["x-request-id"] ?? "",
        authorization: request.headers().authorization ?? "",
      });
      if (options.failure) {
        const responseRequestId = options.failure.echoOutboundRequestId
          ? (request.headers()["x-request-id"] ?? "")
          : options.failure.requestId;
        await route.fulfill({
          status: options.failure.status,
          headers: responseRequestId ? { "X-Request-ID": responseRequestId } : undefined,
          json: {
            data: null,
            meta: responseRequestId ? { requestId: responseRequestId } : {},
            errors: [{ code: options.failure.code, message: options.failure.message }],
          },
        });
        return;
      }
      await route.fulfill({ json: { data: pendingRequest } });
    },
  );

  return calls;
}

async function expectDecisionCalls(
  calls: DecisionCall[],
  expected: Array<Omit<DecisionCall, "outboundRequestId">>,
) {
  await expect.poll(() => calls.length).toBe(expected.length);
  expect(
    calls.map(({ action, body, hasIdempotencyKey }) => ({ action, body, hasIdempotencyKey })),
  ).toEqual(
    expected.map(({ action, body, hasIdempotencyKey }) => ({ action, body, hasIdempotencyKey })),
  );
  for (const call of calls) {
    expect(call.idempotencyKey.length).toBeGreaterThanOrEqual(8);
    expect(call.outboundRequestId).toMatch(
      /^req-(?:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|\d{10,17}-[0-9a-f]+)$/i,
    );
    expect(call.authorization).toBe("");
  }
}

test("request detail sends note-only approval and rejection decisions", async ({ page }) => {
  const calls = await installDecisionContractRoutes(page);
  await page.goto(`/requests/${requestId}`);
  await waitForAppHydration(page);
  await expect(page.getByRole("heading", { name: pendingRequest.title })).toBeVisible();

  await page.getByRole("button", { name: "Approve", exact: true }).click();
  const approveDialog = page.getByRole("alertdialog");
  await expect(approveDialog).toBeVisible();
  await expect(approveDialog).toContainText("Approve this change request?");
  await expect(approveDialog).toContainText(
    `Records your approval for ${requestId}. Approval does not schedule, execute, or publish this DNS change.`,
  );
  await expect(approveDialog.getByText("Approve & execute", { exact: true })).toHaveCount(0);
  await approveDialog.getByRole("button", { name: "Approve request", exact: true }).click();
  await expect(page.getByText("Approval recorded", { exact: true })).toBeVisible();
  await expect(
    page.getByText(`${requestId} approval recorded · execution is a separate authorized action`, {
      exact: true,
    }),
  ).toBeVisible();
  await expectDecisionCalls(calls, [
    {
      action: "approve",
      body: { note: "UI approval" },
      hasIdempotencyKey: true,
      idempotencyKey: "",
      authorization: "",
    },
  ]);

  await page.getByRole("button", { name: "Reject", exact: true }).click();
  const rejectDialog = page.getByRole("alertdialog");
  await expect(rejectDialog).toBeVisible();
  await expect(rejectDialog).toContainText(
    "Closes this request without applying the change. The rejection is recorded in the audit log.",
  );
  await expect(rejectDialog).not.toContainText("requester will be notified");
  await rejectDialog.getByRole("button", { name: "Reject request", exact: true }).click();
  await expect(page.getByText("Request rejected", { exact: true })).toBeVisible();
  await expect(
    page.getByText(`${requestId} closed · rejection recorded in audit trail`, { exact: true }),
  ).toBeVisible();
  await expect(page.locator("body")).not.toContainText("requester notified");

  await expectDecisionCalls(calls, [
    {
      action: "approve",
      body: { note: "UI approval" },
      hasIdempotencyKey: true,
      idempotencyKey: "",
      authorization: "",
    },
    {
      action: "reject",
      body: { note: "UI rejection" },
      hasIdempotencyKey: true,
      idempotencyKey: "",
      authorization: "",
    },
  ]);
  expect(calls[0].idempotencyKey).not.toBe(calls[1].idempotencyKey);
});

test("requests list links to its child route and preserves unknown request handling", async ({
  page,
}) => {
  const calls = await installDecisionContractRoutes(page);
  await page.goto("/requests");
  await waitForAppHydration(page);
  await expect(page.getByRole("heading", { name: "Change requests" })).toBeVisible();
  const allTab = page.getByRole("tab", { name: "All", exact: true });
  await allTab.click();
  await expect(allTab).toHaveAttribute("aria-selected", "true");

  await page.getByRole("link", { name: requestId, exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/requests/${requestId}$`));
  await expect(page.getByRole("heading", { name: pendingRequest.title })).toBeVisible();

  await page.getByRole("link", { name: "Requests", exact: true }).click();
  await expect(page).toHaveURL(/\/requests$/);
  await expect(page.getByRole("heading", { name: "Change requests" })).toBeVisible();
  await expect(allTab).toHaveAttribute("aria-selected", "true");

  await page.goto("/requests/CR-E2E-NOT-FOUND");
  await expect(page.getByText("Request not found.", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reject", exact: true })).toHaveCount(0);
  expect(calls).toEqual([]);
});

test("workflow page sends note-only approval and rejection decisions", async ({ page }) => {
  const calls = await installDecisionContractRoutes(page);
  await page.goto("/workflows");
  await waitForAppHydration(page);
  await expect(page.getByRole("heading", { name: /change workflow/i })).toBeVisible();
  await expect(page.getByText(requestId, { exact: true }).first()).toBeVisible();

  await page.getByRole("button", { name: "Approve", exact: true }).click();
  const approveDialog = page.getByRole("alertdialog");
  await expect(approveDialog).toBeVisible();
  await approveDialog.getByRole("button", { name: "Approve", exact: true }).click();

  await page.getByRole("button", { name: "Reject", exact: true }).click();
  const rejectDialog = page.getByRole("alertdialog");
  await expect(rejectDialog).toBeVisible();
  await rejectDialog.locator("input").fill("REJECT");
  await rejectDialog.getByRole("button", { name: "Reject", exact: true }).click();

  await expectDecisionCalls(calls, [
    {
      action: "approve",
      body: { note: "UI approval" },
      hasIdempotencyKey: true,
      idempotencyKey: "",
      authorization: "",
    },
    {
      action: "reject",
      body: { note: "UI rejection" },
      hasIdempotencyKey: true,
      idempotencyKey: "",
      authorization: "",
    },
  ]);
  expect(calls[0].idempotencyKey).not.toBe(calls[1].idempotencyKey);
});

test("decision controls remain hidden for a role without approval permission", async ({ page }) => {
  const calls = await installDecisionContractRoutes(page, {
    roles: ["DNS Operator"],
    permissions: ["requests:read", "requests:write"],
  });

  for (const path of [`/requests/${requestId}`, "/workflows"]) {
    await page.goto(path);
    await waitForAppHydration(page);
    await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Reject", exact: true })).toHaveCount(0);
  }
  expect(calls).toEqual([]);
});

test("effective permissions hide approval controls from a narrowed DNS Admin", async ({ page }) => {
  const calls = await installDecisionContractRoutes(page, {
    roles: ["DNS Admin"],
    permissions: ["requests:read"],
  });

  await page.goto("/workflows");
  await waitForAppHydration(page);
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reject", exact: true })).toHaveCount(0);
  expect(calls).toEqual([]);
});

test("decision store failure renders a generic message without backend secrets", async ({
  page,
}) => {
  const rawSecret = "Bearer workflow-backend-secret-1234567890";
  const requestIdForFailure = "safe-workflow-request-id";
  const calls = await installDecisionContractRoutes(page, {
    failure: {
      status: 500,
      code: "CHANGE_REQUEST_APPROVE_FAILED",
      message: `database failed with ${rawSecret}`,
      requestId: requestIdForFailure,
    },
  });

  await page.goto(`/requests/${requestId}`);
  await waitForAppHydration(page);
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  const dialog = page.getByRole("alertdialog");
  await dialog.getByRole("button", { name: "Approve request", exact: true }).click();

  await expect.poll(() => calls.length).toBe(1);
  await expect(page.getByText("Approval failed", { exact: true })).toBeVisible();
  await expect(page.getByText("Manager API request failed.", { exact: true })).toBeVisible();
  await expect(page.locator("body")).not.toContainText(requestIdForFailure);
  await expect(page.locator("body")).not.toContainText(rawSecret);
  await expect(page.getByText("Approval recorded", { exact: true })).toHaveCount(0);
});

test("decision timeout is explicit, sanitized, and non-retrying", async ({ page }) => {
  const routeCalls = await installDecisionContractRoutes(page);
  await page.addInitScript(() => {
    const state = window as typeof window & { __hexdnsDecisionTimeoutCalls?: number };
    const nativeFetch = window.fetch.bind(window);
    state.__hexdnsDecisionTimeoutCalls = 0;
    window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (/\/api\/v1\/change-requests\/[^/]+\/(approve|reject)$/.test(url)) {
        state.__hexdnsDecisionTimeoutCalls = (state.__hexdnsDecisionTimeoutCalls ?? 0) + 1;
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

  await page.goto(`/requests/${requestId}`);
  await waitForAppHydration(page);
  await page.clock.install();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  const dialog = page.getByRole("alertdialog");
  await dialog.getByRole("button", { name: "Approve request", exact: true }).click();
  await expect
    .poll(() =>
      page.evaluate(
        () =>
          (window as typeof window & { __hexdnsDecisionTimeoutCalls?: number })
            .__hexdnsDecisionTimeoutCalls,
      ),
    )
    .toBe(1);

  await page.clock.fastForward(16_000);
  await expect(page.getByText("Manager API request timed out.", { exact: true })).toBeVisible();
  await expect(page.getByText("Approval recorded", { exact: true })).toHaveCount(0);
  await page.clock.fastForward(1_000);
  expect(
    await page.evaluate(
      () =>
        (window as typeof window & { __hexdnsDecisionTimeoutCalls?: number })
          .__hexdnsDecisionTimeoutCalls,
    ),
  ).toBe(1);
  expect(routeCalls).toEqual([]);
});

for (const failureCase of [
  {
    action: "approve" as const,
    status: 403,
    code: "APPROVAL_DENIED",
    expected: "You do not have permission for this action.",
  },
  {
    action: "reject" as const,
    status: 403,
    code: "REJECTION_DENIED",
    expected: "You do not have permission for this action.",
  },
  {
    action: "approve" as const,
    status: 409,
    code: "CHANGE_REQUEST_DECISION_CONFLICT",
    expected: "The current state conflicts with this action.",
  },
  {
    action: "reject" as const,
    status: 409,
    code: "CHANGE_REQUEST_DECISION_CONFLICT",
    expected: "The current state conflicts with this action.",
  },
]) {
  test(`${failureCase.action} ${failureCase.status} remains sanitized and non-retrying`, async ({
    page,
  }) => {
    const rawSecret = `Bearer workflow-${failureCase.action}-${failureCase.status}-secret`;
    const calls = await installDecisionContractRoutes(page, {
      failure: {
        status: failureCase.status,
        code: failureCase.code,
        message: `backend detail containing ${rawSecret}`,
        echoOutboundRequestId: true,
      },
    });

    await page.goto(`/requests/${requestId}`);
    await waitForAppHydration(page);
    await page
      .getByRole("button", {
        name: failureCase.action === "approve" ? "Approve" : "Reject",
        exact: true,
      })
      .click();
    const dialog = page.getByRole("alertdialog");
    await dialog
      .getByRole("button", {
        name: failureCase.action === "approve" ? "Approve request" : "Reject request",
        exact: true,
      })
      .click();

    await expect.poll(() => calls.length).toBe(1);
    await expect(
      page.getByText(`${failureCase.expected} Request ${calls[0].outboundRequestId}.`, {
        exact: true,
      }),
    ).toBeVisible();
    await expect(page.locator("body")).not.toContainText(rawSecret);
    await expect(page.getByText("Approval recorded", { exact: true })).toHaveCount(0);
    await expect(page.getByText("Request rejected", { exact: true })).toHaveCount(0);
    await page.waitForTimeout(100);
    expect(calls).toHaveLength(1);
  });
}
