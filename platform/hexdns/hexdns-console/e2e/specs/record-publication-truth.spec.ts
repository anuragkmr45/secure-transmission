import { expect, test, type Page, type Route } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

const zoneId = "zone-record-publication-contract";
const zoneName = "prod.contract.internal.";

type RecordFixture = {
  id: string;
  zoneId: string;
  name: string;
  type: string;
  ttl: number;
  value: string;
  status: string;
  owner: string;
  updatedAt: string;
};

type CRUDCall = {
  method: string;
  path: string;
  body: unknown;
  idempotencyKey: string;
  authorization: string;
};

type RouteOptions = {
  roles?: string[];
  permissions?: string[];
  initialRecords?: RecordFixture[];
  mutationFailure?: {
    method: "POST" | "PATCH" | "DELETE";
    status: number;
    code: string;
    message: string;
  };
};

const existingRecord: RecordFixture = {
  id: "record-publication-contract",
  zoneId,
  name: "api",
  type: "A",
  ttl: 300,
  value: "10.20.30.40",
  status: "active",
  owner: "contract",
  updatedAt: "2026-07-15T00:00:00Z",
};

async function fulfillData(route: Route, data: unknown, status = 200) {
  await route.fulfill({ status, json: { data, meta: {}, errors: [] } });
}

async function fulfillMutationFailure(
  route: Route,
  failure: NonNullable<RouteOptions["mutationFailure"]>,
) {
  await route.fulfill({
    status: failure.status,
    json: {
      data: null,
      meta: { requestId: "attacker-controlled-request-id" },
      errors: [{ code: failure.code, message: failure.message }],
    },
  });
}

async function installRecordContractRoutes(page: Page, options: RouteOptions = {}) {
  const calls: CRUDCall[] = [];
  const forbiddenSideEffects: string[] = [];
  let records: RecordFixture[] = options.initialRecords ?? [];
  await prepareInterceptedSession(page);

  await page.route("**/api/v1/auth/me", (route) =>
    fulfillData(route, {
      id: "record-contract-admin",
      type: "user",
      displayName: "Record Contract Admin",
      roles: options.roles ?? ["Platform Admin"],
      scopes: [],
      permissions: options.permissions ?? ["*"],
    }),
  );
  await page.route("**/api/v1/zones", (route) =>
    fulfillData(route, [
      {
        id: zoneId,
        name: zoneName,
        type: "primary",
        status: "active",
        defaultTtl: 300,
        owner: "contract",
        site: "test",
        serial: 1,
      },
    ]),
  );
  await page.route(`**/api/v1/zones/${zoneId}/records`, async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      await fulfillData(route, records);
      return;
    }
    const body = request.postDataJSON() as Record<string, unknown>;
    const created: RecordFixture = {
      id: "record-publication-contract",
      zoneId,
      name: String(body.name),
      type: String(body.type),
      ttl: Number(body.ttl),
      value: String(body.value),
      status: "active",
      owner: "contract",
      updatedAt: "2026-07-15T00:00:00Z",
    };
    calls.push({
      method: request.method(),
      path: new URL(request.url()).pathname,
      body,
      idempotencyKey: request.headers()["idempotency-key"] ?? "",
      authorization: request.headers().authorization ?? "",
    });
    if (options.mutationFailure?.method === request.method()) {
      await fulfillMutationFailure(route, options.mutationFailure);
      return;
    }
    records = [created];
    await fulfillData(route, created, 201);
  });
  await page.route("**/api/v1/records/record-publication-contract", async (route) => {
    const request = route.request();
    const body = request.postData() ? request.postDataJSON() : undefined;
    calls.push({
      method: request.method(),
      path: new URL(request.url()).pathname,
      body,
      idempotencyKey: request.headers()["idempotency-key"] ?? "",
      authorization: request.headers().authorization ?? "",
    });
    if (options.mutationFailure?.method === request.method()) {
      await fulfillMutationFailure(route, options.mutationFailure);
      return;
    }
    if (request.method() === "PATCH") {
      records = records.map((record) => ({
        ...record,
        ...(body as Partial<RecordFixture>),
        updatedAt: "2026-07-15T00:01:00Z",
      }));
    } else if (request.method() === "DELETE") {
      records = records.map((record) => ({ ...record, status: "disabled" }));
    }
    await fulfillData(route, records[0]);
  });
  await page.route("**/api/v1/zones/*/engine/export", (route) => fulfillData(route, null, 404));
  await page.route("**/api/v1/dns/provider/health", (route) =>
    fulfillData(route, { status: "healthy" }),
  );
  await page.route("**/api/v1/audit/export", (route) => fulfillData(route, []));
  await page.route(/\/api\/v1\/(?:dns\/apply|change-requests)(?:\/|$)/, async (route) => {
    forbiddenSideEffects.push(new URL(route.request().url()).pathname);
    await fulfillData(route, null, 500);
  });

  return { calls, forbiddenSideEffects };
}

function expectBffSessionCRUD(calls: CRUDCall[]) {
  for (const call of calls) {
    // Browser requests authenticate with the HttpOnly BFF session cookie. The
    // server-side BFF, not browser JavaScript, adds the upstream bearer token.
    expect(call.authorization).toBe("");
    expect(call.idempotencyKey.length).toBeGreaterThanOrEqual(8);
  }
}

test("record CRUD reports Manager persistence without workflow or publication claims", async ({
  page,
}) => {
  const { calls, forbiddenSideEffects } = await installRecordContractRoutes(page);
  await page.goto(`/zones/${zoneId}`);
  await waitForAppHydration(page);
  await expect(page.getByRole("heading", { name: zoneName })).toBeVisible();

  await page.getByRole("button", { name: "Add record", exact: true }).click();
  let drawer = page.getByRole("dialog");
  await expect(drawer).toContainText(
    "Stores Manager control-plane state only. DNS publication is a separate authorized action.",
  );
  await drawer.getByPlaceholder(/api\s+or\s+@/i).fill("api");
  await drawer.getByPlaceholder("10.20.4.11").fill("10.20.30.40");
  await drawer.getByRole("spinbutton").fill("300");
  await expect(drawer.getByText("Submit for approval", { exact: true })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Create Manager record", exact: true }).click();
  await expect(page.getByText("Manager record created", { exact: true })).toBeVisible();
  await expect(
    page.getByText(
      "Stored in HexDNS control-plane state. DNS publication is a separate authorized action.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Publish and verify api A in DNS" })).toBeVisible();

  await page.getByRole("button", { name: "Edit api A Manager record" }).click();
  drawer = page.getByRole("dialog");
  await drawer.getByPlaceholder("10.20.4.11").fill("10.20.30.41");
  await drawer.getByRole("button", { name: "Save Manager record", exact: true }).click();
  await expect(page.getByText("Manager record updated", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Disable api A Manager record" }).click();
  const confirmation = page.getByRole("alertdialog");
  await expect(confirmation).toContainText(
    "This marks api.prod.contract.internal. (A) disabled in Manager control-plane state. It does not create a change request or remove the value from DNS.",
  );
  await confirmation.getByRole("button", { name: "Disable Manager record", exact: true }).click();
  await expect(page.getByText("Manager record disabled", { exact: true })).toBeVisible();
  await expect(
    page.getByText(
      "Stored in HexDNS control-plane state. DNS withdrawal is a separate authorized action.",
      { exact: true },
    ),
  ).toBeVisible();

  await expect.poll(() => calls.length).toBe(3);
  expect(calls.map(({ method, path, body }) => ({ method, path, body }))).toEqual([
    {
      method: "POST",
      path: `/api/v1/zones/${zoneId}/records`,
      body: { name: "api", type: "A", ttl: 300, value: "10.20.30.40" },
    },
    {
      method: "PATCH",
      path: "/api/v1/records/record-publication-contract",
      body: { name: "api", type: "A", ttl: 300, value: "10.20.30.41" },
    },
    {
      method: "DELETE",
      path: "/api/v1/records/record-publication-contract",
      body: undefined,
    },
  ]);
  expectBffSessionCRUD(calls);
  expect(forbiddenSideEffects).toEqual([]);
  await expect(page.getByText("Record applied", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Propagated to authoritative servers.", { exact: true })).toHaveCount(
    0,
  );
  await expect(page.getByText("Submitted for approval", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Change request submitted", { exact: true })).toHaveCount(0);
});

test("effective permissions hide zone mutation controls from a read-only DNS Admin", async ({
  page,
}) => {
  const { calls, forbiddenSideEffects } = await installRecordContractRoutes(page, {
    roles: ["DNS Admin"],
    permissions: ["zones:read"],
  });

  await page.goto("/zones");
  await waitForAppHydration(page);
  await expect(page.getByRole("button", { name: "Create zone", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Import", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Export", exact: true })).toBeVisible();
  expect(calls).toEqual([]);
  expect(forbiddenSideEffects).toEqual([]);
});

test("effective permissions hide record mutation and apply controls from a read-only DNS Admin", async ({
  page,
}) => {
  const { calls, forbiddenSideEffects } = await installRecordContractRoutes(page, {
    roles: ["DNS Admin"],
    permissions: ["zones:read", "records:read"],
    initialRecords: [existingRecord],
  });

  await page.goto(`/zones/${zoneId}`);
  await waitForAppHydration(page);
  await expect(page.getByRole("button", { name: "Add record", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit api A Manager record" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Disable api A Manager record" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Publish and verify api A in DNS" })).toHaveCount(
    0,
  );
  await expect(page.getByRole("button", { name: "Publish zone", exact: true })).toHaveCount(0);
  expect(calls).toEqual([]);
  expect(forbiddenSideEffects).toEqual([]);
});

test("malformed Manager record create fails closed without rendering backend text", async ({
  page,
}) => {
  const rawSecret = "postgres://record_writer:do-not-render@manager-db/hexdns";
  const { calls, forbiddenSideEffects } = await installRecordContractRoutes(page, {
    mutationFailure: {
      method: "POST",
      status: 400,
      code: "INVALID_JSON",
      message: rawSecret,
    },
  });

  await page.goto(`/zones/${zoneId}`);
  await waitForAppHydration(page);
  await page.getByRole("button", { name: "Add record", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await drawer.getByPlaceholder(/api\s+or\s+@/i).fill("api");
  await drawer.getByPlaceholder("10.20.4.11").fill("10.20.30.40");
  await drawer.getByRole("button", { name: "Create Manager record", exact: true }).click();

  await expect(page.getByText("Manager record save failed", { exact: true })).toBeVisible();
  await expect(page.getByText("Manager rejected the request body.", { exact: true })).toBeVisible();
  await expect(page.locator("body")).not.toContainText(rawSecret);
  await expect(page.getByText("Manager record created", { exact: true })).toHaveCount(0);
  await expect(drawer).toBeVisible();
  await expect.poll(() => calls.length).toBe(1);
  expectBffSessionCRUD(calls);
  expect(forbiddenSideEffects).toEqual([]);
});

test("forbidden Manager record disable is sanitized and non-retrying", async ({ page }) => {
  const rawSecret = "record-delete-policy-secret";
  const { calls, forbiddenSideEffects } = await installRecordContractRoutes(page, {
    initialRecords: [existingRecord],
    mutationFailure: {
      method: "DELETE",
      status: 403,
      code: "FORBIDDEN",
      message: rawSecret,
    },
  });

  await page.goto(`/zones/${zoneId}`);
  await waitForAppHydration(page);
  await page.getByRole("button", { name: "Disable api A Manager record" }).click();
  await page
    .getByRole("alertdialog")
    .getByRole("button", { name: "Disable Manager record", exact: true })
    .click();

  await expect(page.getByText("Manager record disable failed", { exact: true })).toBeVisible();
  await expect(
    page.getByText("You do not have permission for this action.", { exact: true }),
  ).toBeVisible();
  await expect(page.locator("body")).not.toContainText(rawSecret);
  await expect(page.getByText("Manager record disabled", { exact: true })).toHaveCount(0);
  await expect.poll(() => calls.length).toBe(1);
  await page.waitForTimeout(250);
  expect(calls).toHaveLength(1);
  expectBffSessionCRUD(calls);
  expect(forbiddenSideEffects).toEqual([]);
});

test("conflicting Manager record edit remains uncommitted and sanitized", async ({ page }) => {
  const rawSecret = "record-generation-conflict-secret";
  const { calls, forbiddenSideEffects } = await installRecordContractRoutes(page, {
    initialRecords: [existingRecord],
    mutationFailure: {
      method: "PATCH",
      status: 409,
      code: "CONFLICT",
      message: rawSecret,
    },
  });

  await page.goto(`/zones/${zoneId}`);
  await waitForAppHydration(page);
  await page.getByRole("button", { name: "Edit api A Manager record" }).click();
  const drawer = page.getByRole("dialog");
  await drawer.getByPlaceholder("10.20.4.11").fill("10.20.30.41");
  await drawer.getByRole("button", { name: "Save Manager record", exact: true }).click();

  await expect(page.getByText("Manager record save failed", { exact: true })).toBeVisible();
  await expect(
    page.getByText("The current state conflicts with this action.", { exact: true }),
  ).toBeVisible();
  await expect(page.locator("body")).not.toContainText(rawSecret);
  await expect(page.getByText("Manager record updated", { exact: true })).toHaveCount(0);
  await expect(drawer).toBeVisible();
  await expect.poll(() => calls.length).toBe(1);
  await page.waitForTimeout(250);
  expect(calls).toHaveLength(1);
  expectBffSessionCRUD(calls);
  expect(forbiddenSideEffects).toEqual([]);
});

test("Manager record create timeout is explicit sanitized and non-retrying", async ({ page }) => {
  const { calls, forbiddenSideEffects } = await installRecordContractRoutes(page);
  await page.addInitScript(() => {
    const state = window as typeof window & { __hexdnsRecordTimeoutCalls?: number };
    const nativeFetch = window.fetch.bind(window);
    state.__hexdnsRecordTimeoutCalls = 0;
    window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (/\/api\/v1\/zones\/[^/]+\/records$/.test(url) && init?.method === "POST") {
        state.__hexdnsRecordTimeoutCalls = (state.__hexdnsRecordTimeoutCalls ?? 0) + 1;
        const signal = init.signal;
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

  await page.goto(`/zones/${zoneId}`);
  await waitForAppHydration(page);
  await page.clock.install();
  await page.getByRole("button", { name: "Add record", exact: true }).click();
  const drawer = page.getByRole("dialog");
  await drawer.getByPlaceholder(/api\s+or\s+@/i).fill("api");
  await drawer.getByPlaceholder("10.20.4.11").fill("10.20.30.40");
  await drawer.getByRole("button", { name: "Create Manager record", exact: true }).click();
  await expect
    .poll(() =>
      page.evaluate(
        () =>
          (window as typeof window & { __hexdnsRecordTimeoutCalls?: number })
            .__hexdnsRecordTimeoutCalls,
      ),
    )
    .toBe(1);

  await page.clock.fastForward(16_000);
  await expect(page.getByText("Manager record save failed", { exact: true })).toBeVisible();
  await expect(page.getByText("Manager API request timed out.", { exact: true })).toBeVisible();
  await expect(page.getByText("Manager record created", { exact: true })).toHaveCount(0);
  await expect(drawer).toBeVisible();
  await page.clock.fastForward(1_000);
  expect(
    await page.evaluate(
      () =>
        (window as typeof window & { __hexdnsRecordTimeoutCalls?: number })
          .__hexdnsRecordTimeoutCalls,
    ),
  ).toBe(1);
  expect(calls).toEqual([]);
  expect(forbiddenSideEffects).toEqual([]);
});
