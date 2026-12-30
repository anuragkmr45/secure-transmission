import { expect, test, type Page } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

const requestId = "CR-E2E-ACTOR-CONTRACT";

const pendingRequest = {
  id: requestId,
  title: "Actor authorization contract",
  requesterDisplayName: "Actor Contract Requester",
  reason: "Prove that effective permissions, not credential scopes or role labels, gate actions.",
  ticketRef: "E2E-ACTOR-1",
  zoneName: "corp.internal.",
  risk: "low",
  status: "pending_approval",
  createdAt: "2026-07-15T00:00:00Z",
  updatedAt: "2026-07-15T00:00:00Z",
  diff: {
    before: null,
    after: { name: "actor.corp.internal.", type: "A", value: "10.20.30.40" },
  },
  approvals: [],
};

type ActorResponse = {
  id: string;
  type: string;
  displayName: string;
  roles: string[];
  scopes: string[];
  permissions?: string[];
};

async function installActorRoutes(page: Page, actor: ActorResponse) {
  await prepareInterceptedSession(page);
  const decisions: string[] = [];
  await page.route("**/api/v1/auth/me", async (route) => {
    await route.fulfill({ json: { data: actor } });
  });
  await page.route("**/api/v1/change-requests", async (route) => {
    await route.fulfill({ json: { data: [pendingRequest] } });
  });
  await page.route(/\/api\/v1\/change-requests\/.+\/(approve|reject|rollback)$/, async (route) => {
    decisions.push(route.request().url());
    await route.fulfill({ status: 500, json: { data: null } });
  });
  return decisions;
}

test("effective permissions restrict a privileged role without treating scopes as grants", async ({
  page,
}) => {
  const decisions = await installActorRoutes(page, {
    id: "scoped-dns-admin",
    type: "api_token",
    displayName: "Scoped DNS Admin token",
    roles: ["DNS Admin"],
    scopes: ["requests:read"],
    permissions: ["requests:read"],
  });

  await page.goto(`/requests/${requestId}`);
  await waitForAppHydration(page);
  await expect(page.getByRole("heading", { name: pendingRequest.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reject", exact: true })).toHaveCount(0);
  expect(decisions).toEqual([]);
});

test("effective permissions hide and forbid role routes outside a credential scope", async ({
  page,
}) => {
  const decisions = await installActorRoutes(page, {
    id: "requests-only-dns-admin",
    type: "api_token",
    displayName: "Requests-only DNS Admin token",
    roles: ["DNS Admin"],
    scopes: ["requests:read"],
    permissions: ["requests:read"],
  });

  await page.goto("/zones");
  await waitForAppHydration(page);
  await expect(page.getByTestId("forbidden-panel")).toBeVisible();
  await expect(page.getByRole("link", { name: "Zones", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Change requests", exact: true })).toBeVisible();
  expect(decisions).toEqual([]);
});

test("effective approval permission exposes convenience controls for an eligible role", async ({
  page,
}) => {
  const decisions = await installActorRoutes(page, {
    id: "dns-admin",
    type: "user",
    displayName: "DNS Admin",
    roles: ["DNS Admin"],
    scopes: [],
    permissions: ["requests:read", "approvals:approve"],
  });

  await page.goto(`/requests/${requestId}`);
  await waitForAppHydration(page);
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Reject", exact: true })).toBeVisible();
  expect(decisions).toEqual([]);
});

test("delayed actor resolution keeps protected route content behind the neutral boundary", async ({
  page,
}) => {
  await prepareInterceptedSession(page);
  let releaseActor!: () => void;
  const actorHeld = new Promise<void>((resolve) => {
    releaseActor = resolve;
  });
  await page.route("**/api/v1/auth/me", async (route) => {
    await actorHeld;
    await route.fulfill({
      json: {
        data: {
          id: "delayed-platform-admin",
          type: "user",
          displayName: "Delayed Platform Admin",
          roles: ["Platform Admin"],
          scopes: [],
          permissions: ["security:read"],
        },
      },
    });
  });

  try {
    await page.goto("/security");
    await expect(page.getByTestId("session-boundary")).toHaveAttribute(
      "data-session-state",
      "loading",
    );
    await expect(page.getByTestId("app-shell")).toHaveCount(0);
    await expect(page.getByPlaceholder("Search zones, records, nodes…")).toHaveCount(0);
  } finally {
    releaseActor();
  }

  await waitForAppHydration(page);
  await expect(page.getByRole("heading", { name: "Security", exact: true })).toBeVisible();
});

test("a malformed actor projection fails the API-mode session closed", async ({ page }) => {
  await page.addInitScript(() => {
    const observedWindow = window as typeof window & { hexdnsPrivilegedShellMounted?: boolean };
    observedWindow.hexdnsPrivilegedShellMounted = false;
    new MutationObserver(() => {
      if (document.querySelector('[data-testid="app-shell"]')) {
        observedWindow.hexdnsPrivilegedShellMounted = true;
      }
    }).observe(document, { childList: true, subtree: true });
  });
  const decisions = await installActorRoutes(page, {
    id: "malformed-platform-admin",
    type: "user",
    displayName: "Malformed Platform Admin",
    roles: ["Platform Admin"],
    scopes: [],
  });

  await page.goto(`/requests/${requestId}`);
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole("heading", { name: /sign in to the console/i })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  expect(
    await page.evaluate(
      () =>
        (window as typeof window & { hexdnsPrivilegedShellMounted?: boolean })
          .hexdnsPrivilegedShellMounted,
    ),
  ).toBe(false);
  expect(decisions).toEqual([]);
});

test("custom Manager role uses only backend effective permissions for API routes", async ({
  page,
}) => {
  const requests: string[] = [];
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    requests.push(`${request.method()} ${path}`);
    if (path === "/api/v1/auth/me") {
      await route.fulfill({
        json: {
          data: {
            id: "custom-observer",
            type: "user",
            displayName: "Custom Observer",
            roles: ["Custom Observer"],
            scopes: [],
            permissions: ["security:read"],
          },
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });

  await page.goto("/security");
  await waitForAppHydration(page);
  await expect(page.getByRole("heading", { name: "Security", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Identity", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Settings", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Zones", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Change requests", exact: true })).toHaveCount(0);
  await expect(page.getByTestId("forbidden-panel")).toHaveCount(0);
  expect(requests).toContain("GET /api/v1/auth/me");
  expect(requests).toContain("GET /api/v1/auth/api-tokens");
});
