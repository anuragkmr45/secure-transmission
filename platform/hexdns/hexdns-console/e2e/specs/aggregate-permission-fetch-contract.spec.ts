import { expect, test, type Page } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

async function installAggregateRoutes(page: Page, permissions: string[]) {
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
            id: "aggregate-reviewer",
            type: "api_token",
            displayName: "Aggregate reviewer",
            roles: ["Platform Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/backups") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "backup-source-1",
              createdAt: "2026-07-15T04:00:00Z",
              sizeBytes: 4096,
              kind: "manual",
              status: "succeeded",
              checksumSha256: "sha256:source-backed-backup",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/support-bundles") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "support-source-1",
              createdAt: "2026-07-15T05:00:00Z",
              reason: "Manager-sourced diagnostics",
              sizeBytes: 2048,
              checksumSha256: "sha256:source-backed-support",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/restores/plan") {
      await route.fulfill({
        json: {
          data: {
            backupNumber: "backup-source-1",
            latestRehearsalStatus: "passed",
            compatibility: "portable-json-rehearsal-only",
            destructiveExecutionAvailable: false,
            satisfiedDestructiveRestoreProofs: ["successful-restore-rehearsal"],
            missingDestructiveRestoreProofs: ["assigned-recovery-epoch"],
            requiredPostRestoreControls: [
              "assign recovery epoch",
              "reconcile Manager database with PowerDNS state",
              "verify independent authoritative observations",
              "reject stale writers",
              "advance forward recovery generation",
            ],
            warnings: [],
            steps: [{ name: "portable-json-rehearsal", status: "passed" }],
          },
        },
      });
      return;
    }
    if (path === "/api/v1/topology/tsig-keys") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "tsig-source-1",
              name: "transfer.source.",
              algorithm: "hmac-sha256",
              createdAt: "2026-07-15T05:00:00Z",
            },
          ],
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
  return requests;
}

test("support-only Backup/DR fetches and renders only the authorized source", async ({ page }) => {
  const requests = await installAggregateRoutes(page, ["support:read"]);

  await page.goto("/backup-dr");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("Manager-sourced diagnostics");
  await expect(page.locator("main")).not.toContainText("scheduled diagnostics");
  await expect(page.locator("main")).not.toContainText("Full cluster");
  expect(requests).toContain("GET /api/v1/support-bundles");
  expect(requests).not.toContain("GET /api/v1/backups");
});

test("backup-only Backup/DR does not fetch or present support state", async ({ page }) => {
  const requests = await installAggregateRoutes(page, ["backups:read"]);

  await page.goto("/backup-dr");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("sha256:source-backed-b");
  await expect(page.getByRole("tab", { name: "Support bundles" })).toHaveCount(0);
  expect(requests).toContain("GET /api/v1/backups");
  expect(requests).not.toContain("GET /api/v1/support-bundles");
});

test("Backup/DR API mode renders Manager artifact links and restore controls", async ({ page }) => {
  const requests = await installAggregateRoutes(page, ["backups:read", "support:read"]);

  await page.goto("/backup-dr");
  await waitForAppHydration(page);

  await expect(page.getByRole("link", { name: "Download backup artifact" })).toHaveAttribute(
    "href",
    "/api/v1/backups/backup-source-1/download",
  );
  await expect(page.locator("main")).not.toContainText("/var/lib/hexdns");

  await page.getByRole("tab", { name: "Support bundles" }).click();
  await expect(page.getByRole("link", { name: "Download support bundle" })).toHaveAttribute(
    "href",
    "/api/v1/support-bundles/support-source-1/download",
  );

  await page.getByRole("tab", { name: "Restore plans" }).click();
  await page.getByRole("button", { name: "Create plan" }).click();
  await page
    .getByRole("button", { name: /^Create plan$/ })
    .last()
    .click();

  await expect(page.locator("main")).toContainText("Required post-restore controls");
  await expect(page.locator("main")).toContainText("assign recovery epoch");
  await expect(page.locator("main")).toContainText(
    "reconcile Manager database with PowerDNS state",
  );
  expect(requests).toContain("POST /api/v1/restores/plan");
});

test("Security fetches TSIG inventory only with topology:tsig_read", async ({ page }) => {
  let requests = await installAggregateRoutes(page, ["security:read"]);

  await page.goto("/security");
  await waitForAppHydration(page);
  await expect(page.getByRole("tab", { name: "TSIG keys" })).toHaveCount(0);
  expect(requests).not.toContain("GET /api/v1/topology/tsig-keys");

  requests = await installAggregateRoutes(page, ["security:read", "topology:tsig_read"]);
  await page.reload();
  await waitForAppHydration(page);
  await page.getByRole("tab", { name: "TSIG keys" }).click();
  await expect(page.locator("main")).toContainText("transfer.source.");
  expect(requests).toContain("GET /api/v1/topology/tsig-keys");
});

async function installOverviewRoutes(page: Page, permissions: string[]) {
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
            id: "overview-reviewer",
            type: "api_token",
            displayName: "Overview reviewer",
            roles: ["Platform Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/zones") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "zone-source-1",
              name: "source.example.",
              type: "primary",
              status: "active",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/ops/status") {
      await route.fulfill({
        json: { data: { manager: { version: "overview-source" }, features: {} } },
      });
      return;
    }
    if (path === "/api/v1/ops/metrics-summary") {
      await route.fulfill({ json: { data: { httpRequests: 17 } } });
      return;
    }
    if (path === "/api/v1/ops/alerts/active") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "overview-alert-1",
              severity: "warning",
              title: "Manager-sourced alert",
              detail: "Source-backed operational warning",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/audit/export") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "overview-audit-1",
              action: "manager.source.event",
              resourceId: "source-object",
              actorDisplayName: "Source actor",
              createdAt: "2026-07-15T05:00:00Z",
            },
          ],
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
  return requests;
}

test("Overview with zones:read fetches and renders only zone inventory", async ({ page }) => {
  const requests = await installOverviewRoutes(page, ["zones:read"]);

  await page.goto("/overview");
  await waitForAppHydration(page);

  await expect(page.locator("main").getByText("Zones", { exact: true })).toBeVisible();
  await expect(page.locator("main")).toContainText("1 primary");
  await expect(page.locator("main")).not.toContainText("All systems nominal");
  await expect(page.getByText("Agent fleet", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Pending approvals", { exact: true })).toHaveCount(0);
  expect(requests).toContain("GET /api/v1/zones");
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me")).toEqual([
    "GET /api/v1/zones",
  ]);
});

test("Overview with ops:read fetches only operational sources", async ({ page }) => {
  const requests = await installOverviewRoutes(page, ["ops:read"]);

  await page.goto("/overview");
  await waitForAppHydration(page);

  await expect(page.getByText("Manager-sourced alert", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("Active alerts", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("Zones", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Pending approvals", { exact: true })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me").sort()).toEqual(
    [
      "GET /api/v1/ops/alerts/active",
      "GET /api/v1/ops/metrics-summary",
      "GET /api/v1/ops/status",
    ].sort(),
  );
});

test("Overview with audit:read fetches only recent audit activity", async ({ page }) => {
  const requests = await installOverviewRoutes(page, ["audit:read"]);

  await page.goto("/overview");
  await waitForAppHydration(page);

  await expect(page.getByText("manager.source.event", { exact: true })).toBeVisible();
  await expect(page.getByText("Recent changes", { exact: true })).toBeVisible();
  await expect(page.getByText("DNS health", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Pending approvals", { exact: true })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me")).toEqual([
    "GET /api/v1/audit/export",
  ]);
});

async function installSecurityComplianceRoutes(page: Page, permissions: string[]) {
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
            id: "security-compliance-reviewer",
            type: "api_token",
            displayName: "Security compliance reviewer",
            roles: ["Platform Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/security/compliance/summary") {
      await route.fulfill({
        json: {
          data: {
            generatedAt: "2026-07-15T05:00:00Z",
            auditIntegrity: { status: "summary-only" },
            knownGaps: ["security-source-only"],
          },
        },
      });
      return;
    }
    if (path === "/api/v1/audit/integrity/status") {
      await route.fulfill({
        json: {
          data: {
            status: "verified",
            message: "audit-source-only",
            verifiedEvents: 3,
            legacyEvents: 0,
            hashAlgorithm: "sha256",
          },
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
  return requests;
}

test("Security/Compliance with security:read does not fetch audit-only state", async ({ page }) => {
  const requests = await installSecurityComplianceRoutes(page, ["security:read"]);

  await page.goto("/security-compliance");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("security-source-only");
  await expect(page.locator("main")).not.toContainText("audit-source-only");
  expect(requests).toContain("GET /api/v1/security/compliance/summary");
  expect(requests).not.toContain("GET /api/v1/audit/integrity/status");
});

test("Security/Compliance with audit:read renders only audit integrity", async ({ page }) => {
  const requests = await installSecurityComplianceRoutes(page, ["audit:read"]);

  await page.goto("/security-compliance");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("audit-source-only");
  await expect(page.locator("main")).not.toContainText("security-source-only");
  expect(requests).toContain("GET /api/v1/audit/integrity/status");
  expect(requests).not.toContain("GET /api/v1/security/compliance/summary");
});

async function installDNSOpsRoutes(page: Page, permissions: string[]) {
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
            id: "dns-ops-reviewer",
            type: "api_token",
            displayName: "DNS operations reviewer",
            roles: ["Platform Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/zones") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "zone-source-1",
              name: "source.zone.",
              type: "primary",
              status: "active",
              recordCount: 1,
              serial: 2026071501,
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/records/search") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "record-source-1",
              zoneId: "zone-source-1",
              name: "api.source.zone.",
              type: "A",
              ttl: 300,
              value: "10.20.30.40",
              status: "active",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/dns/query") {
      await route.fulfill({
        json: {
          data: {
            status: "passed",
            protocol: "udp",
            server: "dnsdist",
            port: 53,
            queryName: "api.source.zone.",
            queryType: "A",
            rcode: "NOERROR",
            answers: ["10.20.30.40"],
            message: "Manager DNS verification passed",
            startedAt: "2026-07-15T05:00:00Z",
            endedAt: "2026-07-15T05:00:01Z",
          },
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
  return requests;
}

test("DNS Operations with zones:read fetches and renders only zone inventory", async ({ page }) => {
  const requests = await installDNSOpsRoutes(page, ["zones:read"]);

  await page.goto("/dns-ops");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("source.zone.");
  await expect(page.locator("main")).not.toContainText("10.20.30.40");
  await expect(page.getByText("Provider health", { exact: true })).toHaveCount(0);
  await expect(page.getByText("DNS query check", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Import" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Restore snapshot" })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me")).toEqual([
    "GET /api/v1/zones",
  ]);
});

test("DNS Operations with records:read fetches and renders only record inventory", async ({
  page,
}) => {
  const requests = await installDNSOpsRoutes(page, ["records:read"]);

  await page.goto("/dns-ops");
  await waitForAppHydration(page);

  await page.getByRole("tab", { name: /Records \(1\)/ }).click();
  await expect(page.locator("main")).toContainText("10.20.30.40");
  await expect(page.locator("main")).not.toContainText("2026071501");
  await expect(page.getByText("Provider health", { exact: true })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me")).toEqual([
    "GET /api/v1/records/search",
  ]);
});

test("DNS Operations with dns:export exposes only Manager DNS verification", async ({ page }) => {
  const requests = await installDNSOpsRoutes(page, ["dns:export"]);

  await page.goto("/dns-ops");
  await waitForAppHydration(page);

  await expect(page.getByText("DNS query check", { exact: true })).toBeVisible();
  await page.getByLabel("DNS name to verify").fill("api.source.zone.");
  await page.getByRole("button", { name: "Verify DNS" }).click();
  await expect(page.locator("main")).toContainText("Manager DNS verification passed");
  await expect(page.getByText("Provider health", { exact: true })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me")).toEqual([
    "POST /api/v1/dns/query",
  ]);
});

test("DNS Operations with dns:plan shows a bounded no-inventory state", async ({ page }) => {
  const requests = await installDNSOpsRoutes(page, ["dns:plan"]);

  await page.goto("/dns-ops");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText(
    "No Manager-backed DNS inventory is available for this credential",
  );
  await expect(page.getByText("Provider health", { exact: true })).toHaveCount(0);
  await expect(page.getByText("DNS query check", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Import" })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me")).toEqual([]);
});

async function installTopologyAggregateRoutes(page: Page, permissions: string[]) {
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
            id: "topology-aggregate-reviewer",
            type: "api_token",
            displayName: "Topology aggregate reviewer",
            roles: ["Platform Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/topology") {
      await route.fulfill({
        json: { data: { sites: [{ id: "site-source-1", name: "source-site" }] } },
      });
      return;
    }
    if (path === "/api/v1/topology/health") {
      await route.fulfill({ json: { data: [{ id: "health-source-1", status: "ready" }] } });
      return;
    }
    if (path === "/api/v1/topology/replication-status") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "replication-source-1",
              zoneName: "topology-source.example.",
              status: "in-sync",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/topology/observed-state") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "observed-source-1",
              zoneId: "zone-source-1",
              zoneName: "observed-evidence.example.",
              fqdn: "api.observed-evidence.example.",
              recordType: "A",
              soaSerial: "2026072401",
              convergenceState: "RRSET_CONVERGED",
              driftState: "SOA_SERIAL_DIVERGED",
              dnsdistVipResult: "DNSDIST_VIP_OK",
              resolverResult: "RESOLVER_OK",
              observationTimestamp: "2026-07-24T12:00:00Z",
              artifact: {
                expectedRRset: ["10.20.4.98"],
                observations: [
                  {
                    observationSource: "topology-observer-source",
                    role: "authoritative_vip",
                    completeObservedRRset: ["10.20.4.98"],
                    observedTTL: 300,
                    soaSerial: "2026072401",
                    rrsetState: "MATCH",
                  },
                ],
              },
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/nodes") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "node-source-1",
              hostname: "node-source.example",
              role: "edge",
              site: "source-site",
              status: "healthy",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/zones") {
      await route.fulfill({
        json: {
          data: [{ id: "zone-source-1", name: "zone-source.example.", status: "active" }],
        },
      });
      return;
    }
    if (path === "/api/v1/topology/tsig-keys") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "tsig-source-1",
              name: "tsig-source.example.",
              algorithm: "hmac-sha256",
              createdAt: "2026-07-15T05:00:00Z",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/topology/tsig-keys/custody-status") {
      await route.fulfill({ json: { data: { mode: "source-custody" } } });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
  return requests;
}

test("Topology with topology:read fetches only topology-owned sources", async ({ page }) => {
  const requests = await installTopologyAggregateRoutes(page, ["topology:read"]);

  await page.goto("/topology");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("topology-source.example.");
  await expect(page.locator("main")).toContainText("api.observed-evidence.example.");
  await expect(page.locator("main")).toContainText("SOA_SERIAL_DIVERGED");
  await expect(page.locator("main")).not.toContainText("node-source.example");
  await expect(page.locator("main")).not.toContainText("zone-source.example.");
  await expect(page.locator("main")).not.toContainText("tsig-source.example.");
  await expect(page.getByText("Registered nodes", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Managed zones", { exact: true })).toHaveCount(0);
  await expect(page.getByText("TSIG keys", { exact: true })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me").sort()).toEqual(
    [
      "GET /api/v1/topology",
      "GET /api/v1/topology/health",
      "GET /api/v1/topology/observed-state",
      "GET /api/v1/topology/replication-status",
    ].sort(),
  );
});

test("Topology adds TSIG sources only with topology:tsig_read", async ({ page }) => {
  const requests = await installTopologyAggregateRoutes(page, [
    "topology:read",
    "topology:tsig_read",
  ]);

  await page.goto("/topology");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("tsig-source.example.");
  await expect(page.locator("main")).toContainText("source-custody");
  await expect(page.locator("main")).not.toContainText("node-source.example");
  await expect(page.locator("main")).not.toContainText("zone-source.example.");
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me").sort()).toEqual(
    [
      "GET /api/v1/topology",
      "GET /api/v1/topology/health",
      "GET /api/v1/topology/observed-state",
      "GET /api/v1/topology/replication-status",
      "GET /api/v1/topology/tsig-keys",
      "GET /api/v1/topology/tsig-keys/custody-status",
    ].sort(),
  );
});

async function installRecordSearchAggregateRoutes(page: Page, permissions: string[]) {
  const requests: string[] = [];
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    requests.push(`${request.method()} ${path}`);
    if (path === "/api/v1/auth/me") {
      await route.fulfill({
        json: {
          data: {
            id: "record-search-aggregate-reviewer",
            type: "api_token",
            displayName: "Record search aggregate reviewer",
            roles: ["Platform Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/records/search") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "record-search-source-1",
              zoneId: "zone-records-only",
              name: "api",
              type: "A",
              ttl: 300,
              value: "10.20.30.40",
              status: "active",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/zones") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "zone-records-only",
              name: "records-source.example.",
              type: "primary",
              status: "active",
            },
          ],
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
  return requests;
}

test("Record Search with records:read fetches only records and renders a zone identifier", async ({
  page,
}) => {
  const requests = await installRecordSearchAggregateRoutes(page, ["records:read"]);

  await page.goto("/records/search");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("10.20.30.40");
  await expect(page.locator("main")).toContainText("zone-records-only");
  await expect(page.locator("main")).not.toContainText("records-source.example.");
  await expect(page.getByRole("link", { name: "api" })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me")).toEqual([
    "GET /api/v1/records/search",
  ]);
});

test("Record Search adds zone-name enrichment only with zones:read", async ({ page }) => {
  const requests = await installRecordSearchAggregateRoutes(page, ["records:read", "zones:read"]);

  await page.goto("/records/search");
  await waitForAppHydration(page);

  await expect(page.getByRole("link", { name: "api.records-source.example." })).toBeVisible();
  await expect(page.locator("main")).toContainText("records-source.example.");
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me").sort()).toEqual(
    ["GET /api/v1/records/search", "GET /api/v1/zones"].sort(),
  );
});

async function installWorkflowAggregateRoutes(page: Page, permissions: string[]) {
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
            id: "workflow-aggregate-reviewer",
            type: "api_token",
            displayName: "Workflow aggregate reviewer",
            roles: ["Platform Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/change-requests") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "workflow-source-1",
              title: "Manager-sourced workflow request",
              requesterDisplayName: "Source requester",
              reason: "Source-backed approval state",
              ticketRef: "SOURCE-1",
              zoneName: "request-projected.example.",
              risk: "low",
              status: "pending_approval",
              createdAt: "2026-07-15T05:00:00Z",
              diff: { before: null, after: { name: "api", type: "A", value: "10.20.30.40" } },
              approvals: [],
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/zones") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "workflow-zone-source-1",
              name: "zone-inventory.example.",
              type: "primary",
              status: "active",
            },
          ],
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
  return requests;
}

test("Workflows with request permissions does not fetch zones or expose an unusable create form", async ({
  page,
}) => {
  const requests = await installWorkflowAggregateRoutes(page, ["requests:read", "requests:write"]);

  await page.goto("/workflows");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("Manager-sourced workflow request");
  await expect(page.locator("main")).toContainText("request-projected.example.");
  await expect(page.locator("main")).not.toContainText("zone-inventory.example.");
  await expect(page.getByRole("button", { name: "New request" })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me")).toEqual([
    "GET /api/v1/change-requests",
  ]);
});

test("Workflows adds the zone-backed create form only with zones:read", async ({ page }) => {
  const requests = await installWorkflowAggregateRoutes(page, [
    "requests:read",
    "requests:write",
    "zones:read",
  ]);

  await page.goto("/workflows");
  await waitForAppHydration(page);
  await page.getByRole("button", { name: "New request" }).click();

  await expect(page.locator("#cr-zone")).toContainText("zone-inventory.example.");
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me").sort()).toEqual(
    ["GET /api/v1/change-requests", "GET /api/v1/zones"].sort(),
  );
});

async function installZoneDetailAggregateRoutes(page: Page, permissions: string[]) {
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
            id: "zone-detail-aggregate-reviewer",
            type: "api_token",
            displayName: "Zone detail aggregate reviewer",
            roles: ["Platform Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/zones") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "zone-detail-source",
              name: "zone-detail.example.",
              type: "primary",
              status: "active",
              site: "source-site",
              serial: 2026071501,
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/zones/zone-detail-source/records") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "zone-detail-record-source",
              zoneId: "zone-detail-source",
              name: "api",
              type: "A",
              ttl: 300,
              value: "10.20.30.41",
              status: "active",
              owner: "source-owner",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/zones/zone-detail-source/engine/export") {
      await route.fulfill({
        json: {
          data: {
            provider: "source-engine",
            zoneName: "zone-detail.example.",
            format: "bind",
            content: "@ 300 IN NS ns1.zone-detail.example.",
            at: "2026-07-15T05:00:00Z",
          },
        },
      });
      return;
    }
    if (path === "/api/v1/dns/provider/health") {
      await route.fulfill({
        json: { data: { status: "healthy", message: "Manager provider source" } },
      });
      return;
    }
    if (path === "/api/v1/zones/zone-detail-source/observed-state/history") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "zone-detail-observed-source",
              zoneId: "zone-detail-source",
              zoneName: "zone-detail.example.",
              fqdn: "api.zone-detail.example.",
              recordType: "A",
              expectedRRset: ["10.20.30.41"],
              rrsetDigest: "1111111111111111222222222222222233333333333333334444444444444444",
              zoneDigest: "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccdddddddddddddddd",
              soaSerial: "2026071502",
              convergenceState: "RRSET_CONVERGED",
              driftState: "SOA_SERIAL_DIVERGED",
              observationTimestamp: "2026-07-24T12:00:00Z",
              artifact: {
                observations: [{ observationSource: "hidden-primary", role: "hidden_primary" }],
                failedObservations: [
                  { observationSource: "site-a-authoritative-vip", role: "authoritative_vip" },
                ],
              },
            },
            {
              id: "zone-detail-observed-history-source",
              zoneId: "zone-detail-source",
              zoneName: "zone-detail.example.",
              fqdn: "api.zone-detail.example.",
              recordType: "A",
              rrsetDigest: "5555555555555555666666666666666677777777777777778888888888888888",
              zoneDigest: "eeeeeeeeeeeeeeeeffffffffffffffff00000000000000001111111111111111",
              soaSerial: "2026071501",
              convergenceState: "RRSET_OBSERVATION_INCOMPLETE",
              driftState: "OBSERVATION_INCOMPLETE",
              observationTimestamp: "2026-07-24T11:30:00Z",
              artifact: {
                observations: [{ observationSource: "hidden-primary", role: "hidden_primary" }],
                failedObservations: [],
              },
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/zones/zone-detail-source/observed-state") {
      await route.fulfill({
        json: {
          data: {
            id: "zone-detail-observed-source",
            zoneId: "zone-detail-source",
            zoneName: "zone-detail.example.",
            fqdn: "api.zone-detail.example.",
            recordType: "A",
            expectedRRset: ["10.20.30.41"],
            observedTTL: { "hidden-primary": 300, "secondary-1": 300 },
            rrsetDigest: "1111111111111111222222222222222233333333333333334444444444444444",
            zoneDigest: "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccdddddddddddddddd",
            soaSerial: "2026071502",
            convergenceState: "RRSET_CONVERGED",
            driftState: "SOA_SERIAL_DIVERGED",
            dnssecState: "DNSSEC_NOT_OBSERVED",
            secondaryTransferState: "SECONDARIES_CONVERGED",
            dnsdistVipResult: "DNSDIST_VIP_OK",
            resolverResult: "RESOLVER_OK",
            observationTimestamp: "2026-07-24T12:00:00Z",
            artifact: {
              expectedRRset: ["10.20.30.41"],
              observations: [
                {
                  observationSource: "hidden-primary",
                  role: "hidden_primary",
                  completeObservedRRset: ["10.20.30.41"],
                  observedTTL: 300,
                  soaSerial: "2026071502",
                  rrsetState: "MATCH",
                },
                {
                  observationSource: "secondary-1",
                  role: "secondary",
                  completeObservedRRset: ["10.20.30.41"],
                  observedTTL: 300,
                  soaSerial: "2026071501",
                  rrsetState: "MATCH",
                },
              ],
              failedObservations: [
                {
                  observationSource: "site-a-authoritative-vip",
                  role: "authoritative_vip",
                  server: "ha-dnsdist-site-a",
                  port: 53,
                  protocol: "udp",
                  zoneId: "zone-detail-source",
                  zone: "zone-detail.example.",
                  fqdn: "api.zone-detail.example.",
                  recordType: "A",
                  message: "complete RRset observation failed",
                  observationTimestamp: "2026-07-24T12:00:00Z",
                },
              ],
            },
          },
        },
      });
      return;
    }
    if (path === "/api/v1/audit/export") {
      await route.fulfill({
        json: {
          data: [
            {
              id: "zone-detail-audit-source",
              createdAt: "2026-07-15T05:00:00Z",
              actorDisplayName: "Source auditor",
              action: "zone.detail.source.event",
              resourceId: "zone-detail-source",
              risk: "low",
            },
          ],
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
  return requests;
}

test("Zone Detail with zones:read fetches and renders only zone state", async ({ page }) => {
  const requests = await installZoneDetailAggregateRoutes(page, ["zones:read"]);

  await page.goto("/zones/zone-detail-source");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("zone-detail.example.");
  await expect(page.getByRole("tab", { name: "Settings" })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Records" })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Delegation" })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Health" })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Audit" })).toHaveCount(0);
  await expect(page.locator("main")).not.toContainText("10.20.30.41");
  await expect(page.locator("main")).not.toContainText("zone.detail.source.event");
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me")).toEqual([
    "GET /api/v1/zones",
  ]);
});

test("Zone Detail adds record inventory only with records:read", async ({ page }) => {
  const requests = await installZoneDetailAggregateRoutes(page, ["zones:read", "records:read"]);

  await page.goto("/zones/zone-detail-source");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("10.20.30.41");
  await expect(page.getByRole("tab", { name: "Records" })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Delegation" })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Audit" })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me").sort()).toEqual(
    ["GET /api/v1/zones", "GET /api/v1/zones/zone-detail-source/records"].sort(),
  );
});

test("Zone Detail adds engine and provider state only with dns:export", async ({ page }) => {
  const requests = await installZoneDetailAggregateRoutes(page, ["zones:read", "dns:export"]);

  await page.goto("/zones/zone-detail-source");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("ns1.zone-detail.example");
  await expect(page.getByRole("tab", { name: "Delegation" })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Records" })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Audit" })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me").sort()).toEqual(
    [
      "GET /api/v1/dns/provider/health",
      "GET /api/v1/zones",
      "GET /api/v1/zones/zone-detail-source/engine/export",
    ].sort(),
  );
});

test("Zone Detail adds observed DNS evidence only with topology:read", async ({ page }) => {
  const requests = await installZoneDetailAggregateRoutes(page, ["zones:read", "topology:read"]);

  await page.goto("/zones/zone-detail-source");
  await waitForAppHydration(page);

  await expect(page.getByRole("tab", { name: "Observed DNS" })).toBeVisible();
  await page.getByRole("tab", { name: "Observed DNS" }).click();
  await expect(page.locator("main")).toContainText("Primary serving state");
  await expect(page.locator("main")).toContainText("Gateway/VIP answer");
  await expect(page.locator("main")).toContainText("SOA_SERIAL_DIVERGED");
  await expect(page.locator("main")).toContainText("DNSSEC_NOT_OBSERVED");
  await expect(page.locator("main")).toContainText("site-a-authoritative-vip");
  await expect(page.locator("main")).toContainText("Verification history");
  await expect(page.locator("main")).toContainText("RRSET_OBSERVATION_INCOMPLETE");
  await expect(page.locator("main")).not.toContainText("Zone not found");
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me").sort()).toEqual(
    [
      "GET /api/v1/zones",
      "GET /api/v1/zones/zone-detail-source/observed-state",
      "GET /api/v1/zones/zone-detail-source/observed-state/history",
    ].sort(),
  );
});

test("Zone Detail adds audit state only with audit:read", async ({ page }) => {
  const requests = await installZoneDetailAggregateRoutes(page, ["zones:read", "audit:read"]);

  await page.goto("/zones/zone-detail-source");
  await waitForAppHydration(page);

  await expect(page.locator("main")).toContainText("zone.detail.source.event");
  await expect(page.getByRole("tab", { name: "Audit" })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Records" })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Delegation" })).toHaveCount(0);
  expect(requests.filter((entry) => entry !== "GET /api/v1/auth/me").sort()).toEqual(
    ["GET /api/v1/audit/export", "GET /api/v1/zones"].sort(),
  );
});
