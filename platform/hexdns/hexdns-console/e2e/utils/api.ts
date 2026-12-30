import type { APIRequestContext, Page } from "@playwright/test";
import { expect } from "@playwright/test";
import { adminCredentials } from "./credentials";
import { managerURL } from "./env";

interface ApiEnvelope<T> {
  data?: T;
  errors?: { code?: string; message?: string }[];
}

interface LoginData {
  token: string;
}

export async function waitForManager(request: APIRequestContext) {
  await expect
    .poll(
      async () => {
        const response = await request.get(`${managerURL}/readyz`);
        return response.ok();
      },
      { message: "Manager API should become ready", timeout: 60_000 },
    )
    .toBe(true);
}

export async function bootstrapAdmin(request: APIRequestContext) {
  const { username, password } = adminCredentials();
  const response = await request.post(`${managerURL}/api/v1/auth/bootstrap`, {
    headers: {
      "Content-Type": "application/json",
      "Idempotency-Key": `e2e-bootstrap-${Date.now()}`,
    },
    data: {
      username,
      password,
      displayName: "E2E Lab Admin",
    },
  });
  if (response.status() === 201 || response.status() === 409) return;
  throw new Error(`bootstrap failed with HTTP ${response.status()}`);
}

export async function loginForToken(request: APIRequestContext) {
  await bootstrapAdmin(request);
  const { username, password } = adminCredentials();
  const response = await request.post(`${managerURL}/api/v1/auth/login`, {
    headers: { "Content-Type": "application/json" },
    data: { username, password },
  });
  expect(response.ok()).toBeTruthy();
  const json = (await response.json()) as ApiEnvelope<LoginData>;
  const token = json.data?.token;
  if (!token) throw new Error("login did not return a token");
  return token;
}

export async function apiGet<T>(request: APIRequestContext, path: string, token: string) {
  const response = await request.get(`${managerURL}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  expect(response.ok(), `${path} should return 2xx`).toBeTruthy();
  return (await response.json()) as ApiEnvelope<T>;
}

export async function loginViaUi(page: Page, request: APIRequestContext) {
  await waitForManager(request);
  await bootstrapAdmin(request);
  const { username, password } = adminCredentials();
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: /sign in to the console/i })).toBeVisible();
  await expect(page.getByTestId("login-form")).toHaveAttribute("data-hydrated", "true");
  await page.getByTestId("login-username").fill(username);
  await page.getByTestId("login-password").fill(password);
  await expect(page.getByTestId("login-username")).toHaveValue(username);
  await page.getByTestId("login-submit").click();
  await expect(page).toHaveURL(/\/overview/);
  await expect(page.getByRole("heading", { name: /command center/i })).toBeVisible();
}

export async function authenticateViaApi(page: Page, request: APIRequestContext) {
  await loginViaUi(page, request);
}

export async function prepareInterceptedSession(page: Page) {
  await page.context().addInitScript(() => {
    // Intercepted API contracts install /auth/me before navigation. No browser credential is seeded.
  });
}
