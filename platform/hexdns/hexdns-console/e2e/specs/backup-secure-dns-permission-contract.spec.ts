import { expect, test, type Page } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { waitForAppHydration } from "../utils/ui";

async function installPermissionRoutes(
  page: Page,
  permissions: string[],
  secureDnsStatus: Record<string, unknown> = {
    status: "planned",
    listeners: [{ id: "listener-1" }],
  },
  options: {
    backups?: Record<string, unknown>[];
    requestedPaths?: string[];
    restorePlanBodies?: unknown[];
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
            id: "narrowed-platform-admin",
            type: "api_token",
            displayName: "Narrowed Platform Admin token",
            roles: ["Platform Admin"],
            scopes: permissions,
            permissions,
          },
        },
      });
      return;
    }
    if (path === "/api/v1/secure-dns/status") {
      await route.fulfill({ json: { data: secureDnsStatus } });
      return;
    }
    if (path === "/api/v1/backups") {
      await route.fulfill({
        json: {
          data: options.backups ?? [
            {
              id: "backup-1",
              kind: "full",
              status: "verified",
              sizeBytes: 1024,
              checksumSha256: "abc123",
              createdAt: "2026-07-15T00:00:00Z",
            },
          ],
        },
      });
      return;
    }
    if (path === "/api/v1/restores/plan") {
      options.restorePlanBodies?.push(route.request().postDataJSON());
      await route.fulfill({
        json: {
          data: {
            backupNumber: "manager-backup-number-9",
            dryRun: true,
            canExecute: false,
            executionEnabled: false,
            compatibility: "plan-only",
            latestRehearsalStatus: "verified",
            destructiveExecutionAvailable: false,
            satisfiedDestructiveRestoreProofs: ["successful-restore-rehearsal"],
            missingDestructiveRestoreProofs: [
              "verified-pre-restore-backup",
              "assigned-recovery-epoch",
              "post-restore-manager-powerdns-reconciliation",
            ],
            warnings: ["restore execution is disabled"],
            steps: [{ name: "restore-control-plane-state", status: "blocked" }],
          },
        },
      });
      return;
    }
    await route.fulfill({ json: { data: [] } });
  });
}

test("Backups separates read-only restore planning from backup writes", async ({ page }) => {
  await installPermissionRoutes(page, ["backups:read"]);

  await page.goto("/backups");
  await waitForAppHydration(page);

  await expect(page.getByRole("button", { name: "Manual backup", exact: true })).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Plan restore", exact: true }).first(),
  ).toBeVisible();
});

test("Backups API mode renders Manager fields and creates only a dry-run restore plan", async ({
  page,
}) => {
  const requestedPaths: string[] = [];
  const restorePlanBodies: unknown[] = [];
  await installPermissionRoutes(page, ["backups:read"], undefined, {
    requestedPaths,
    restorePlanBodies,
    backups: [
      {
        id: "manager-backup-9",
        backupNumber: "manager-backup-number-9",
        kind: "database-only",
        status: "succeeded",
        sizeBytes: 4096,
        checksumSha256: "sha256:manager-backup-checksum",
        encryptionStatus: "manager-envelope-encrypted",
        createdAt: "2026-07-15T06:00:00Z",
      },
    ],
  });

  await page.goto("/backups");
  await waitForAppHydration(page);

  await expect(page.getByText("sha256:manager-backup-checksum", { exact: true })).toBeVisible();
  await expect(page.getByText("database-only", { exact: true })).toBeVisible();
  await expect(page.getByRole("table").getByText("succeeded", { exact: true })).toBeVisible();
  await expect(page.getByText("manager-envelope-encrypted", { exact: true })).toBeVisible();

  await expect(page.getByText("Daily 02:00", { exact: true })).toHaveCount(0);
  await expect(page.getByText("2.4 GB", { exact: true })).toHaveCount(0);
  await expect(page.getByText("key in local HSM", { exact: true })).toHaveCount(0);
  await expect(page.getByText("verified", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run DR drill", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Execute restore", exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: "Plan restore", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Create dry-run restore plan" })).toBeVisible();
  await expect(page.getByText(/No restore will be executed\./)).toBeVisible();
  await page.getByRole("button", { name: "Create dry-run plan", exact: true }).click();
  await expect(page.getByText("successful restore rehearsal", { exact: true })).toBeVisible();
  await expect(page.getByText("verified pre restore backup", { exact: true })).toBeVisible();
  await expect(page.getByText("restore execution is disabled", { exact: true })).toBeVisible();
  await expect(
    page.getByText("restore control plane state:blocked", { exact: true }),
  ).toBeVisible();

  await expect
    .poll(() => requestedPaths.filter((path) => path !== "/api/v1/auth/me").length)
    .toBe(3);
  expect(restorePlanBodies).toEqual([{ backupId: "manager-backup-9", dryRun: true }]);
  expect(requestedPaths.filter((path) => path !== "/api/v1/auth/me")).toEqual([
    "/api/v1/backups",
    "/api/v1/restores/plan",
    "/api/v1/backups",
  ]);
});

test("Backup and DR separates support writes from backup writes and restore planning", async ({
  page,
}) => {
  const restorePlanBodies: unknown[] = [];
  await installPermissionRoutes(page, ["backups:read", "support:write"], undefined, {
    restorePlanBodies,
  });

  await page.goto("/backup-dr");
  await waitForAppHydration(page);

  await expect(page.getByRole("button", { name: "Generate support bundle" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run backup now" })).toHaveCount(0);

  await page.getByRole("tab", { name: "Restore plans" }).click();
  await expect(page.getByRole("button", { name: "Create plan", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Create plan", exact: true }).click();
  await page.getByRole("button", { name: "Create plan", exact: true }).last().click();
  await expect(page.getByText("successful restore rehearsal", { exact: true })).toBeVisible();
  await expect(page.getByText("verified pre restore backup", { exact: true })).toBeVisible();
  expect(restorePlanBodies).toEqual([{ backupId: "backup-1", dryRun: true }]);
});

test("Secure DNS separates listener planning from validation", async ({ page }) => {
  await installPermissionRoutes(page, ["dns:plan"]);

  await page.goto("/secure-dns");
  await waitForAppHydration(page);

  await expect(page.getByRole("button", { name: "Plan listener", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Validate listener", exact: true })).toBeVisible();
});

test("Secure DNS API mode renders only Manager status and recorded probe evidence", async ({
  page,
}) => {
  await installPermissionRoutes(page, ["dns:plan"], {
    enabled: false,
    policies: [
      {
        id: "manager-policy-1",
        name: "Manager transport policy",
        status: "disabled",
        protocols: ["dot"],
        warnings: ["Manager policy warning"],
      },
    ],
    listeners: [
      {
        id: "manager-listener-1",
        name: "Manager edge listener",
        protocol: "dot",
        site: "Manager Site",
        service: "dnsdist",
        address: "10.20.30.53",
        port: 8853,
        status: "planned",
        enabled: false,
        supported: true,
        warnings: ["Manager listener warning"],
      },
    ],
    certificates: [
      {
        id: "manager-certificate-1",
        name: "Manager certificate",
        commonName: "manager-dns.example.test",
        sans: ["manager-dns.example.test"],
        issuer: "Manager Test CA",
        fingerprint: "sha256:manager-certificate-fingerprint",
        notAfter: "2027-01-02T00:00:00Z",
        status: "issued",
      },
    ],
    certificateLifecycle: {
      owner: "approved-site-pki-or-securecommkit-hexshield",
      hexDnsRole: "certificate-metadata-and-temporary-acme-dns01-proof-only",
      supportsIssue: false,
      supportsRenewal: false,
      supportsRevocation: false,
      acmeDns01TxtOnly: true,
    },
    recentProbeResults: [
      {
        id: "manager-probe-1",
        listenerId: "manager-listener-1",
        protocol: "dot",
        status: "disabled",
        supported: true,
        message: "Manager recorded local planning probe",
        checkedAt: "2026-07-15T05:00:00Z",
      },
    ],
    supportedProtocols: ["dot", "doh"],
    unsupportedProtocols: ["doq"],
    warnings: ["Manager secure DNS warning"],
  });

  await page.goto("/secure-dns");
  await waitForAppHydration(page);

  await expect(page.getByText("Manager transport policy")).toBeVisible();
  await expect(page.getByText("Manager edge listener")).toBeVisible();
  await expect(page.getByText("manager-dns.example.test", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("Manager recorded local planning probe")).toBeVisible();
  await expect(page.getByText("Manager secure DNS warning")).toBeVisible();
  await expect(page.getByTestId("secure-dns-certificate-lifecycle")).toContainText(
    "Certificate lifecycle is external to HexDNS",
  );
  await expect(page.getByTestId("secure-dns-certificate-lifecycle")).toContainText(
    "temporary _acme-challenge TXT proof",
  );

  await expect(page.getByText("dns.internal.hexdns.local", { exact: true })).toHaveCount(0);
  await expect(page.getByText("HexDNS Internal CA", { exact: true })).toHaveCount(0);
  await expect(page.getByText("0.0.0.0:853 (config rendered, not bound)")).toHaveCount(0);
  await expect(page.getByText("bound · primary", { exact: true })).toHaveCount(0);
});
