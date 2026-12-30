import { defineConfig } from "@playwright/test";

const port = 18188;

export default defineConfig({
  testDir: "./browser-tests",
  outputDir: "/tmp/hexshield-playwright-results",
  reporter: [["line"]],
  fullyParallel: false,
  retries: 0,
  timeout: 15000,
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  webServer: {
    command: `HEXSHIELD_DASHBOARD_FIXTURE=true HEXSHIELD_DASHBOARD_PORT=${port} node scripts/cp3/dashboard-workflow-smoke.mjs --serve`,
    url: `http://127.0.0.1:${port}/dashboard`,
    reuseExistingServer: false,
    timeout: 15000,
  },
});
