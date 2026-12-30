import { expect, test } from "@playwright/test";
import { apiGet, loginForToken, loginViaUi } from "../utils/api";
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

interface RecordResult {
  id: string;
  name: string;
  type: string;
  ttl: number;
  value: string;
  status: string;
}

test("authorized browser stores record state in Manager without claiming publication @api", async ({
  page,
  request,
}) => {
  const token = await loginForToken(request);
  const zoneName = `${uniqueName("record-uat")}.internal.`;
  const canonicalZoneName = zoneName.replace(/\.$/, "");
  const changeRequestsBefore = await apiGet<unknown[]>(request, "/api/v1/change-requests", token);

  const createZoneResponse = await request.post(`${managerURL}/api/v1/zones`, {
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      "Idempotency-Key": `record-uat-zone-${Date.now()}`,
    },
    data: {
      name: zoneName,
      type: "primary",
      kind: "primary",
      owner: "record-uat",
      defaultTtl: 300,
    },
  });
  expect(createZoneResponse.status()).toBe(201);
  const createZoneBody = (await createZoneResponse.json()) as ApiEnvelope<ZoneResult>;
  const zone = createZoneBody.data;
  expect(zone?.id).toBeTruthy();
  expect(zone?.name).toBe(canonicalZoneName);

  const browserMutationHeaders: Array<{ method: string; path: string; authorization: string }> = [];
  const forbiddenBrowserMutations: string[] = [];
  page.on("request", (browserRequest) => {
    const url = new URL(browserRequest.url());
    const method = browserRequest.method();
    if (
      ["POST", "PATCH", "DELETE"].includes(method) &&
      (/\/api\/v1\/zones\/[^/]+\/records$/.test(url.pathname) ||
        /\/api\/v1\/records\/[^/]+$/.test(url.pathname))
    ) {
      browserMutationHeaders.push({
        method,
        path: url.pathname,
        authorization: browserRequest.headers().authorization ?? "",
      });
    }
    if (
      ["POST", "PATCH", "DELETE"].includes(method) &&
      (/\/api\/v1\/dns\/apply$/.test(url.pathname) ||
        /\/api\/v1\/change-requests(?:\/|$)/.test(url.pathname))
    ) {
      forbiddenBrowserMutations.push(`${method} ${url.pathname}`);
    }
  });

  await loginViaUi(page, request);
  await page.goto(`/zones/${zone?.id}`);
  await expect(page.getByRole("heading", { name: canonicalZoneName })).toBeVisible();

  await page.getByRole("button", { name: "Add record", exact: true }).click();
  let drawer = page.getByRole("dialog");
  await expect(drawer).toContainText(
    "Stores Manager control-plane state only. DNS publication is a separate authorized action.",
  );
  await expect(drawer.getByText("Submit for approval", { exact: true })).toHaveCount(0);
  await drawer.getByPlaceholder(/api\s+or\s+@/i).fill("api");
  await drawer.getByPlaceholder("10.20.4.11").fill("10.20.30.40");
  await drawer.getByRole("spinbutton").fill("300");
  await drawer.getByRole("button", { name: "Create Manager record", exact: true }).click();

  await expect(page.getByText("Manager record created", { exact: true })).toBeVisible();
  await expect(
    page.getByText(
      "Stored in HexDNS control-plane state. DNS publication is a separate authorized action.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(page.getByText("10.20.30.40", { exact: true })).toBeVisible();

  let recordList = await apiGet<RecordResult[]>(
    request,
    `/api/v1/zones/${encodeURIComponent(zone?.id ?? "")}/records`,
    token,
  );
  let record = recordList.data?.find(
    (candidate) => candidate.name === "api" && candidate.type === "A",
  );
  expect(record).toMatchObject({ ttl: 300, value: "10.20.30.40", status: "active" });

  await page.getByRole("button", { name: "Edit api A Manager record" }).click();
  drawer = page.getByRole("dialog");
  await drawer.getByPlaceholder("10.20.4.11").fill("10.20.30.41");
  await drawer.getByRole("button", { name: "Save Manager record", exact: true }).click();
  await expect(page.getByText("Manager record updated", { exact: true })).toBeVisible();
  await expect(page.getByText("10.20.30.41", { exact: true })).toBeVisible();

  recordList = await apiGet<RecordResult[]>(
    request,
    `/api/v1/zones/${encodeURIComponent(zone?.id ?? "")}/records`,
    token,
  );
  record = recordList.data?.find((candidate) => candidate.id === record?.id);
  expect(record).toMatchObject({ ttl: 300, value: "10.20.30.41", status: "active" });

  await page.getByRole("button", { name: "Disable api A Manager record" }).click();
  const confirmation = page.getByRole("alertdialog");
  await expect(confirmation).toContainText("disabled in Manager control-plane state");
  await expect(confirmation).toContainText(
    "It does not create a change request or remove the value from DNS.",
  );
  await confirmation.getByRole("button", { name: "Disable Manager record", exact: true }).click();
  await expect(page.getByText("Manager record disabled", { exact: true })).toBeVisible();
  await expect(
    page.getByText(
      "Stored in HexDNS control-plane state. DNS withdrawal is a separate authorized action.",
      { exact: true },
    ),
  ).toBeVisible();

  recordList = await apiGet<RecordResult[]>(
    request,
    `/api/v1/zones/${encodeURIComponent(zone?.id ?? "")}/records`,
    token,
  );
  expect(recordList.data?.some((candidate) => candidate.id === record?.id)).toBe(false);
  const changeRequestsAfter = await apiGet<unknown[]>(request, "/api/v1/change-requests", token);
  expect(changeRequestsAfter.data).toHaveLength(changeRequestsBefore.data?.length ?? 0);

  await expect.poll(() => browserMutationHeaders.length).toBe(3);
  expect(browserMutationHeaders.map(({ method }) => method)).toEqual(["POST", "PATCH", "DELETE"]);
  expect(browserMutationHeaders.every(({ authorization }) => authorization === "")).toBe(true);
  expect(forbiddenBrowserMutations).toEqual([]);
  expect(
    await page.evaluate(() =>
      Object.entries(localStorage).some(
        ([key, value]) => /token|bearer|authorization/i.test(key) || /bearer\s+/i.test(value),
      ),
    ),
  ).toBe(false);
  await expect(page.getByText("Record applied", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Propagated to authoritative servers.", { exact: true })).toHaveCount(
    0,
  );
  await expect(page.getByText("Submitted for approval", { exact: true })).toHaveCount(0);
  await assertNoRawSecrets(page);
});
