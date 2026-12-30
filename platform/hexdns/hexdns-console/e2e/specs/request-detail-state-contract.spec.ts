import { expect, test, type Page, type Route } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

const requestId = "CR-E2E-DETAIL-STATE";
const secretFailure = "postgresql://root:do-not-render@manager-db/hexdns";

const request = {
  id: requestId,
  title: "Request detail state contract",
  requesterDisplayName: "State Contract Requester",
  reason: "Prove loading, failure, retry, and not-found states.",
  ticketRef: "E2E-DETAIL-STATE-1",
  zoneName: "corp.internal.",
  risk: "low",
  status: "pending_approval",
  createdAt: "2026-07-15T00:00:00Z",
  updatedAt: "2026-07-15T00:00:00Z",
  diff: {
    before: null,
    after: { name: "state.corp.internal.", type: "A", value: "10.20.30.40" },
  },
  approvals: [],
};

async function installBaseRoutes(page: Page) {
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/auth/me", async (route) => {
    await route.fulfill({
      json: {
        data: {
          id: "detail-state-approver",
          type: "user",
          displayName: "Detail State Approver",
          roles: ["Platform Admin"],
          scopes: [],
          permissions: ["*"],
        },
      },
    });
  });
}

async function fulfillCollection(route: Route, items: unknown[]) {
  await route.fulfill({ json: { data: items } });
}

test("request detail distinguishes loading from a loaded request", async ({ page }) => {
  await installBaseRoutes(page);
  let releaseCollection!: () => void;
  const collectionReleased = new Promise<void>((resolve) => {
    releaseCollection = resolve;
  });
  await page.route("**/api/v1/change-requests", async (route) => {
    await collectionReleased;
    await fulfillCollection(route, [request]);
  });

  await page.goto(`/requests/${requestId}`);
  await waitForAppHydration(page);
  await expect(page.getByRole("status")).toContainText("Loading request details");
  await expect(page.getByText("Request not found.", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);

  releaseCollection();
  await expect(page.getByRole("heading", { name: request.title })).toBeVisible();
});

test("request detail renders a sanitized API failure and recovers only after retry", async ({
  page,
}) => {
  await installBaseRoutes(page);
  let failCollection = true;
  let collectionCalls = 0;
  const decisionCalls: string[] = [];

  await page.route(/\/api\/v1\/change-requests\/.+\/(approve|reject|rollback)$/, async (route) => {
    decisionCalls.push(route.request().url());
    await route.fulfill({ status: 500, json: { data: null } });
  });
  await page.route("**/api/v1/change-requests", async (route) => {
    collectionCalls += 1;
    if (failCollection) {
      await route.fulfill({
        status: 500,
        json: {
          data: null,
          meta: { requestId: "attacker-controlled-request-id" },
          errors: [{ code: "STORE_FAILURE", message: secretFailure }],
        },
      });
      return;
    }
    await fulfillCollection(route, [request]);
  });

  await page.goto(`/requests/${requestId}`);
  await waitForAppHydration(page);
  await expect(page.getByRole("heading", { name: "Request details unavailable" })).toBeVisible();
  await expect(page.getByText("Manager API request failed.", { exact: true })).toBeVisible();
  await expect(page.locator("body")).not.toContainText(secretFailure);
  await expect(page.locator("body")).not.toContainText("attacker-controlled-request-id");
  await expect(page.getByText("Request not found.", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reject", exact: true })).toHaveCount(0);
  expect(collectionCalls).toBe(2);
  expect(decisionCalls).toEqual([]);

  failCollection = false;
  await page.getByRole("button", { name: "Retry loading request" }).click();
  await expect(page.getByRole("heading", { name: request.title })).toBeVisible();
  expect(collectionCalls).toBe(3);
  expect(decisionCalls).toEqual([]);
});

test("request detail reports an unknown ID only after a successful collection response", async ({
  page,
}) => {
  await installBaseRoutes(page);
  const decisionCalls: string[] = [];
  await page.route(/\/api\/v1\/change-requests\/.+\/(approve|reject|rollback)$/, async (route) => {
    decisionCalls.push(route.request().url());
    await route.fulfill({ status: 500, json: { data: null } });
  });
  await page.route("**/api/v1/change-requests", async (route) => {
    await fulfillCollection(route, []);
  });

  await page.goto("/requests/CR-E2E-UNKNOWN");
  await waitForAppHydration(page);
  await expect(page.getByText("Request not found.", { exact: true })).toBeVisible();
  await expect(page.getByText("The Manager request collection loaded successfully")).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reject", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Rollback", exact: true })).toHaveCount(0);
  expect(decisionCalls).toEqual([]);

  await page.getByRole("link", { name: "Back to requests" }).click();
  await expect(page).toHaveURL(/\/requests$/);
  await expect(page.getByRole("heading", { name: "Change requests" })).toBeVisible();
  expect(decisionCalls).toEqual([]);
});
