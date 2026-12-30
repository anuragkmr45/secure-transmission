import { defineConfig, devices } from "@playwright/test";

const apiPort = Number(process.env.E2E_API_PORT ?? "6173");
const mockPort = Number(process.env.E2E_MOCK_PORT ?? "6174");
const host = process.env.E2E_HOST ?? "127.0.0.1";
const apiBaseURL = process.env.E2E_BASE_URL ?? `http://${host}:${apiPort}`;
const mockBaseURL = process.env.E2E_MOCK_BASE_URL ?? `http://${host}:${mockPort}`;
const managerURL = process.env.E2E_API_BASE_URL ?? "http://127.0.0.1:18080";
const reuseExistingServer = process.env.E2E_REUSE_SERVER === "true";
const ignoreHTTPSErrors = process.env.E2E_IGNORE_HTTPS_ERRORS === "true";
const qualityContainer = process.env.HEXDNS_FRONTEND_QUALITY_CONTAINER === "true";
const artifactRoot = process.env.E2E_ARTIFACT_ROOT;
const packageRunner = process.env.E2E_PACKAGE_RUNNER ?? "npm";
if (packageRunner !== "npm" && packageRunner !== "bun") {
  throw new Error("E2E_PACKAGE_RUNNER must be npm or bun");
}

export default defineConfig({
  testDir: "./e2e/specs",
  timeout: 45_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: qualityContainer ? 1 : process.env.CI ? 2 : 1,
  reporter: qualityContainer
    ? [["list"], ["json", { outputFile: `${artifactRoot}/playwright-results.json` }]]
    : [
        ["list"],
        [
          "html",
          {
            open: "never",
            outputFolder: artifactRoot ? `${artifactRoot}/playwright-report` : "playwright-report",
          },
        ],
        ...(artifactRoot
          ? [["json", { outputFile: `${artifactRoot}/playwright-results.json` }] as const]
          : []),
      ],
  outputDir: artifactRoot ? `${artifactRoot}/test-results` : "test-results",
  use: {
    trace: qualityContainer ? "off" : "on-first-retry",
    screenshot: qualityContainer ? "off" : "only-on-failure",
    video: qualityContainer ? "off" : "retain-on-failure",
    viewport: { width: 1440, height: 1000 },
    ignoreHTTPSErrors,
  },
  webServer: [
    {
      command: `${packageRunner} run dev -- --host ${host} --port ${apiPort}`,
      url: apiBaseURL,
      reuseExistingServer,
      timeout: 120_000,
      env: {
        ...process.env,
        VITE_HEXDNS_API_MODE: "api",
        VITE_HEXDNS_USE_MOCKS: "false",
        VITE_HEXDNS_API_BASE_URL: "/",
        VITE_HEXDNS_ENVIRONMENT: "airgap-lab-e2e",
        HEXDNS_BFF_MANAGER_URL: managerURL,
        HEXDNS_BFF_PUBLIC_ORIGIN: apiBaseURL,
        // The full contract intentionally creates many isolated browser sessions.
        // Keep the test peer bounded while avoiding the production login budget.
        HEXDNS_BFF_LOGIN_RATE_LIMIT_MAX_ATTEMPTS: "1000",
        HEXDNS_BFF_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS: "1000",
      },
    },
    {
      command: `${packageRunner} run dev -- --host ${host} --port ${mockPort}`,
      url: mockBaseURL,
      reuseExistingServer,
      timeout: 120_000,
      env: {
        ...process.env,
        VITE_HEXDNS_API_MODE: "mock",
        VITE_HEXDNS_USE_MOCKS: "true",
        VITE_HEXDNS_API_BASE_URL: managerURL,
        VITE_HEXDNS_ENVIRONMENT: "airgap-mock-e2e",
        HEXDNS_BFF_MANAGER_URL: "",
        HEXDNS_BFF_PUBLIC_ORIGIN: "",
      },
    },
  ],
  projects: [
    {
      name: "api",
      grepInvert: /@mock\b/,
      testMatch: [
        "**/00-login-api.spec.ts",
        "**/01-route-smoke-api.spec.ts",
        "**/02-dns-operations.spec.ts",
        "**/03-workflow-lifecycle.spec.ts",
        "**/05-node-fleet.spec.ts",
        "**/06-topology-ha.spec.ts",
        "**/07-security-audit.spec.ts",
        "**/08-backup-dr.spec.ts",
        "**/09-observability-release.spec.ts",
        "**/10-foundation-pages.spec.ts",
        "**/12-no-secret-exposure.spec.ts",
        "**/version-parity.spec.ts",
        "**/api-mode-hard-fail.spec.ts",
        "**/dns-telemetry-overview.spec.ts",
        "**/page-api-contract.spec.ts",
        "**/mutation-api-contract.spec.ts",
        "**/actor-contract.spec.ts",
        "**/aggregate-permission-fetch-contract.spec.ts",
        "**/audit-dnssec-permission-contract.spec.ts",
        "**/backup-secure-dns-permission-contract.spec.ts",
        "**/bff-browser-session-contract.spec.ts",
        "**/bff-keycloak-session-security.spec.ts",
        "**/compliance-evidence-truth.spec.ts",
        "**/fleet-topology-permission-contract.spec.ts",
        "**/integrations-token-api-truth.spec.ts",
        "**/mock-isolation.spec.ts",
        "**/record-publication-truth.spec.ts",
        "**/record-persistence-uat.spec.ts",
        "**/request-detail-state-contract.spec.ts",
        "**/resolver-api-mode-truth.spec.ts",
        "**/security-ops-permission-contract.spec.ts",
        "**/settings-api-truth.spec.ts",
        "**/source-freshness.spec.ts",
        "**/workflow-decision-contract.spec.ts",
        "**/workflow-actions-uat.spec.ts",
        "**/workflow-schedule-contract.spec.ts",
        "**/workflow-scheduler-uat.spec.ts",
        "**/route-crawler.spec.ts",
      ],
      use: { ...devices["Desktop Chrome"], baseURL: apiBaseURL },
    },
    {
      name: "mock",
      grepInvert: /@api\b/,
      testMatch: [
        "**/04-role-visibility.spec.ts",
        "**/11-mock-mode.spec.ts",
        "**/mock-mode-contract.spec.ts",
        "**/mock-isolation.spec.ts",
        "**/compliance-evidence-truth.spec.ts",
        "**/role-api-ui-matrix.spec.ts",
        "**/resolver-api-mode-truth.spec.ts",
        "**/source-freshness.spec.ts",
        "**/version-parity.spec.ts",
      ],
      use: { ...devices["Desktop Chrome"], baseURL: mockBaseURL },
    },
  ],
});
