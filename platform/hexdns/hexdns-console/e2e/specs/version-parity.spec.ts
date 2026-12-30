import { readFileSync } from "node:fs";
import { test, expect, type Page } from "@playwright/test";
import { apiGet, loginForToken, loginViaUi } from "../utils/api";
import { managerURL } from "../utils/env";
import { NetworkTracker } from "../utils/networkTracker";
import { selectMockRole } from "../utils/ui";

const versionBody = readFileSync(new URL("../../../VERSION", import.meta.url), "utf8");
if (!versionBody.endsWith("\n") || versionBody.match(/\n/g)?.length !== 1) {
  throw new Error("root VERSION must contain exactly one line with one terminal newline");
}
const rootVersion = versionBody.slice(0, -1);

async function expectLoginVersion(page: Page) {
  await expect(page.getByTestId("login-brand-product-version")).toBeVisible();
  await expect(page.getByTestId("login-brand-product-version")).toHaveText(
    `v${rootVersion} · offline channel`,
  );
  await expect(page.getByTestId("login-card-product-version")).toBeVisible();
  await expect(page.getByTestId("login-card-product-version")).toHaveText(`v${rootVersion}`);
}

async function expectShellVersion(page: Page, mode: "api" | "mock") {
  await expect(page.getByTestId(`${mode}-mode-indicator`)).toHaveAttribute("data-api-mode", mode);
  await expect(page.getByTestId("sidebar-product-version")).toBeVisible();
  await expect(page.getByTestId("sidebar-product-version")).toHaveText(`Airgap · v${rootVersion}`);
  await expect(page.getByTestId("topbar-product-version")).toBeVisible();
  await expect(page.getByTestId("topbar-product-version")).toHaveText(`v${rootVersion}`);
  await page.getByRole("button", { name: "Cluster context" }).click();
  await expect(page.getByTestId("topbar-popover-product-version")).toHaveText(`v${rootVersion}`);
  await page.keyboard.press("Escape");
}

test("mock browser labels share the exact root version without Manager traffic", async ({
  page,
}, testInfo) => {
  test.skip(testInfo.project.name !== "mock", "mock-mode version contract");
  const managerRequests: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/api/v1/")) managerRequests.push(request.url());
  });

  await page.goto("/login");
  await expectLoginVersion(page);
  await selectMockRole(page, "Platform Admin");
  await expectShellVersion(page, "mock");
  await expect(page.getByTestId("source-badge").first()).toHaveAttribute("data-source", "mock");
  expect(managerRequests, "mock version proof must not call Manager API").toEqual([]);
});

test("API browser, Manager, and enrolled fleet Agent share the exact root version", async ({
  page,
  request,
}, testInfo) => {
  test.skip(testInfo.project.name !== "api", "real-API version contract");

  await page.goto("/login");
  await expectLoginVersion(page);
  const tracker = new NetworkTracker(page);
  await loginViaUi(page, request);
  await expectShellVersion(page, "api");
  await expect(page.getByTestId("source-badge").first()).not.toHaveAttribute("data-source", "mock");
  await tracker.expectCall({
    method: "GET",
    pattern: /\/api\/v1\/ops\/status$/,
    label: "Manager ops status",
    allowedStatuses: [200],
  });
  await tracker.expectCall({
    method: "GET",
    pattern: /\/api\/v1\/nodes$/,
    label: "overview fleet nodes",
    allowedStatuses: [200],
  });
  await expect(page.getByTestId("manager-runtime-version")).toBeVisible();
  await expect(page.getByTestId("manager-runtime-version")).toHaveText(`Manager ${rootVersion}`);

  const browserToken = await page.evaluate(() =>
    window.localStorage.getItem("hexdns.sessionToken"),
  );
  expect(browserToken, "API login must not install a browser bearer token").toBeNull();
  const token = await loginForToken(request);

  const publicVersionResponse = await request.get(`${managerURL}/api/v1/version`);
  expect(
    publicVersionResponse.ok(),
    "public Manager version endpoint should return 2xx",
  ).toBeTruthy();
  const versionEnvelope = (await publicVersionResponse.json()) as {
    data?: {
      apiVersion: string;
      product: string;
      service: string;
      version: string;
    };
  };
  expect(versionEnvelope.data).toEqual({
    apiVersion: "v1",
    product: "HexDNS Airgap",
    service: "manager-api",
    version: rootVersion,
  });

  const opsEnvelope = await apiGet<{ manager?: { version?: string } }>(
    request,
    "/api/v1/ops/status",
    token,
  );
  expect(opsEnvelope.data?.manager?.version).toBe(rootVersion);

  const expectedAgentHostname = process.env.E2E_EXPECTED_AGENT_HOSTNAME;
  expect(expectedAgentHostname, "isolated harness must identify its enrolled Agent").toBeTruthy();
  if (!expectedAgentHostname) return;
  let enrolledAgent: { id?: string; hostname?: string; agentVersion?: string } | undefined;
  await expect
    .poll(
      async () => {
        const nodesEnvelope = await apiGet<
          Array<{ id?: string; hostname?: string; agentVersion?: string }>
        >(request, "/api/v1/nodes", token);
        enrolledAgent = nodesEnvelope.data?.find(
          (node) => node.hostname === expectedAgentHostname && node.agentVersion === rootVersion,
        );
        return enrolledAgent?.hostname ?? "";
      },
      {
        message: `fleet should contain a real Agent reporting ${rootVersion}`,
        timeout: 30_000,
      },
    )
    .not.toBe("");

  await page.getByRole("link", { name: "Node & agent fleet", exact: true }).click();
  await expect(page.getByTestId("source-badge").first()).not.toHaveAttribute("data-source", "mock");
  const agentRow = page.getByRole("row").filter({ hasText: expectedAgentHostname });
  await agentRow.getByRole("button", { name: new RegExp(expectedAgentHostname) }).click();
  await expect(page.getByText(expectedAgentHostname).last()).toBeVisible();
  await expect(page.getByTestId("fleet-agent-version")).toHaveText(rootVersion);
});
