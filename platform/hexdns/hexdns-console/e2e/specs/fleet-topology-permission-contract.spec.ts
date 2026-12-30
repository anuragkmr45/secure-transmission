import { expect, test, type Page } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

async function installPermissionRoutes(
  page: Page,
  permissions: string[],
  options: {
    nodes?: Record<string, unknown>[];
    nodeDetail?: Record<string, unknown>;
    desiredState?: Record<string, unknown>;
    nodeHealth?: Record<string, unknown>;
    configApplies?: Record<string, unknown>[];
    requestedPaths?: string[];
  } = {},
) {
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    options.requestedPaths?.push(path);
    if (path === "/api/v1/auth/me") {
      await route.fulfill({
        json: {
          data: {
            id: "narrowed-dns-admin",
            type: "api_token",
            displayName: "Narrowed DNS Admin token",
            roles: ["DNS Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/nodes") {
      await route.fulfill({ json: { data: options.nodes ?? [] } });
      return;
    }
    if (path === "/api/v1/nodes/manager-node-detail") {
      await route.fulfill({ json: { data: options.nodeDetail ?? null } });
      return;
    }
    if (path === "/api/v1/nodes/manager-node-detail/desired-state") {
      await route.fulfill({ json: { data: options.desiredState ?? null } });
      return;
    }
    if (path === "/api/v1/nodes/manager-node-detail/health") {
      await route.fulfill({ json: { data: options.nodeHealth ?? null } });
      return;
    }
    if (path === "/api/v1/nodes/manager-node-detail/config-applies") {
      await route.fulfill({ json: { data: options.configApplies ?? [] } });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
}

test("Fleet actions follow their distinct effective node permissions", async ({ page }) => {
  await installPermissionRoutes(page, ["nodes:read", "nodes:enroll"]);

  await page.goto("/fleet");
  await waitForAppHydration(page);

  await expect(page.getByRole("button", { name: "Enroll node", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Re-sync agents", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reconcile now", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Disable node", exact: true })).toHaveCount(0);
});

test("Topology actions follow read, write, and TSIG-read permissions independently", async ({
  page,
}) => {
  await installPermissionRoutes(page, ["topology:read", "topology:tsig_read"]);

  await page.goto("/topology");
  await waitForAppHydration(page);

  await expect(page.getByTestId("action-topology-validate")).toBeVisible();
  await expect(page.getByTestId("action-topology-replication-check")).toHaveCount(0);
  await expect(page.getByTestId("action-topology-tsig-plan")).toBeVisible();
});

test("Fleet API mode renders Manager inventory without walkthrough reconciliation claims", async ({
  page,
}) => {
  const requestedPaths: string[] = [];
  await installPermissionRoutes(page, ["nodes:read"], {
    requestedPaths,
    nodes: [
      {
        id: "manager-node-1",
        hostname: "manager-fleet-node.example.test",
        site: "Manager Site",
        managementIp: "10.50.60.70",
        roles: ["resolver"],
        status: "healthy",
        agentVersion: "0.22.0-manager",
        configVersion: "manager-cfg-42",
        lastKnownGoodVersion: "manager-lkg-41",
        lastHeartbeatAt: "2026-07-15T05:00:00Z",
        certFingerprint: "sha256:manager-node-fingerprint",
        certExpiresAt: "2027-02-03T00:00:00Z",
      },
    ],
  });

  await page.goto("/fleet");
  await waitForAppHydration(page);

  await expect(
    page.getByText("manager-fleet-node.example.test", { exact: true }).first(),
  ).toBeVisible();
  await expect(page.getByText("manager-cfg-42", { exact: true })).toBeVisible();
  await expect(page.getByText("manager-lkg-41", { exact: true })).toBeVisible();
  await expect(page.getByText("sha256:manager-node-fingerprint", { exact: true })).toBeVisible();

  await expect(page.getByText("cfg-2026-06-07-a", { exact: true })).toHaveCount(0);
  await expect(page.getByText("cfg-2026-06-06-c", { exact: true })).toHaveCount(0);
  await expect(page.getByText("sha256:9f81…4e22", { exact: true })).toHaveCount(0);
  await expect(page.getByText("carol@corp", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Re-sync agents", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reconcile now", exact: true })).toHaveCount(0);

  expect(requestedPaths.filter((path) => path !== "/api/v1/auth/me")).toEqual(["/api/v1/nodes"]);
});

const nodeDetail = {
  id: "manager-node-detail",
  hostname: "node-detail.manager.example",
  site: "Manager Detail Site",
  managementIp: "10.80.90.100",
  roles: ["resolver"],
  status: "warning",
  agentVersion: "manager-agent-7",
  configVersion: "manager-active-44",
  lastKnownGoodVersion: "manager-lkg-43",
  lastHeartbeatAt: "2026-07-15T05:30:00Z",
  certFingerprint: "sha256:manager-detail-fingerprint",
  certSubject: "CN=manager-node-detail",
  certExpiresAt: "2027-03-04T00:00:00Z",
};

const desiredState = {
  nodeId: "manager-node-detail",
  configVersion: "manager-desired-45",
  roles: ["resolver"],
  site: "Manager Detail Site",
  internalZones: ["manager.internal"],
  trustedCidrs: ["10.80.0.0/16"],
  strictAirgap: true,
  payloadHash: "manager-desired-payload-hash",
  signature: {
    algorithm: "Ed25519",
    keyId: "manager-signing-key-9",
    payloadHash: "manager-signed-payload-hash",
    signedAt: "2026-07-15T05:29:00Z",
  },
};

test("Node Detail API mode renders only nodes:read Manager sources", async ({ page }) => {
  const requestedPaths: string[] = [];
  await installPermissionRoutes(page, ["nodes:read"], {
    nodes: [nodeDetail],
    nodeDetail,
    desiredState,
    requestedPaths,
  });

  await page.goto("/nodes/manager-node-detail");
  await waitForAppHydration(page);

  await expect(
    page.getByText("node-detail.manager.example", { exact: true }).first(),
  ).toBeVisible();
  await expect(page.getByText("manager-active-44", { exact: true })).toBeVisible();
  await expect(page.getByText("manager-lkg-43", { exact: true })).toBeVisible();

  await page.getByRole("tab", { name: "Desired state", exact: true }).click();
  await expect(page.getByText("manager-desired-45", { exact: true })).toBeVisible();
  await expect(page.getByText("manager-signing-key-9", { exact: true })).toBeVisible();

  await page.getByRole("tab", { name: "Certificates", exact: true }).click();
  await expect(page.getByText("CN=manager-node-detail", { exact: true })).toBeVisible();
  await expect(page.getByText("sha256:manager-detail-fingerprint", { exact: true })).toBeVisible();

  await expect(page.getByRole("tab", { name: "Health", exact: true })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Apply history", exact: true })).toHaveCount(0);
  await expect(page.getByText("/var/log/hexdns/agent.log", { exact: true })).toHaveCount(0);
  await expect(page.getByText("QPS — last 24h", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Drain", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Rotate now", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Stage upgrade", exact: true })).toHaveCount(0);

  expect(requestedPaths.filter((path) => path !== "/api/v1/auth/me").sort()).toEqual(
    ["/api/v1/nodes/manager-node-detail", "/api/v1/nodes/manager-node-detail/desired-state"].sort(),
  );
});

test("Node Detail adds health and apply sources only with nodes:health_read", async ({ page }) => {
  const requestedPaths: string[] = [];
  await installPermissionRoutes(page, ["nodes:read", "nodes:health_read"], {
    nodes: [nodeDetail],
    nodeDetail,
    desiredState,
    nodeHealth: {
      node: nodeDetail,
      heartbeat: {
        nodeId: "manager-node-detail",
        hostname: "node-detail.manager.example",
        roles: ["resolver"],
        agentVersion: "manager-agent-7",
        activeConfigVersion: "manager-active-health-44",
        lastKnownGoodVersion: "manager-health-lkg-43",
        signatureStatus: "verified",
        healthGateStatus: "passed",
        serviceReloadStatus: "reloaded",
        rollbackStatus: "not-required",
        warnings: ["manager-health-warning"],
        errors: [],
        createdAt: "2026-07-15T05:31:00Z",
      },
      serviceHealth: [
        {
          service: "unbound",
          status: "healthy",
          detail: "manager-unbound-health-detail",
          checkedAt: "2026-07-15T05:31:00Z",
        },
      ],
    },
    configApplies: [
      {
        id: "manager-apply-1",
        nodeId: "manager-node-detail",
        configVersion: "manager-apply-45",
        status: "success",
        signatureStatus: "verified",
        healthGateStatus: "passed",
        serviceReloadStatus: "reloaded",
        rollbackStatus: "not-required",
        validationStatus: "passed",
        dnsProbeStatus: "passed",
        createdAt: "2026-07-15T05:32:00Z",
      },
    ],
    requestedPaths,
  });

  await page.goto("/nodes/manager-node-detail");
  await waitForAppHydration(page);

  await page.getByRole("tab", { name: "Health", exact: true }).click();
  await expect(page.getByText("manager-active-health-44", { exact: true })).toBeVisible();
  await expect(page.getByText("manager-health-lkg-43", { exact: true })).toBeVisible();
  await expect(page.getByText("manager-unbound-health-detail", { exact: true })).toBeVisible();
  await expect(page.getByText("manager-health-warning", { exact: true })).toBeVisible();

  await page.getByRole("tab", { name: "Apply history", exact: true }).click();
  await expect(page.getByText("manager-apply-45", { exact: true })).toBeVisible();
  await expect(page.getByText("not-required", { exact: true })).toBeVisible();

  expect(requestedPaths.filter((path) => path !== "/api/v1/auth/me").sort()).toEqual(
    [
      "/api/v1/nodes/manager-node-detail",
      "/api/v1/nodes/manager-node-detail/config-applies",
      "/api/v1/nodes/manager-node-detail/desired-state",
      "/api/v1/nodes/manager-node-detail/health",
    ].sort(),
  );
});

test("Node list marks absent Manager operational fields as unreported", async ({ page }) => {
  const requestedPaths: string[] = [];
  await installPermissionRoutes(page, ["nodes:read"], {
    nodes: [
      {
        id: "manager-node-list",
        hostname: "node-list.manager.example",
        site: "Manager List Site",
        managementIp: "10.90.100.110",
        roles: ["edge"],
        status: "healthy",
        agentVersion: "manager-list-agent-8",
        configVersion: "manager-list-config-50",
      },
    ],
    requestedPaths,
  });

  await page.goto("/nodes");
  await waitForAppHydration(page);
  await expect(page.getByText("node-list.manager.example", { exact: true })).toBeVisible();

  await page.getByRole("tab", { name: "Table", exact: true }).click();
  const table = page.locator("table");
  await expect(table.getByText("Invalid Date", { exact: true })).toHaveCount(0);
  await expect(table.getByText("not reported", { exact: true })).toHaveCount(2);

  expect(requestedPaths.filter((path) => path !== "/api/v1/auth/me")).toEqual(["/api/v1/nodes"]);
});
