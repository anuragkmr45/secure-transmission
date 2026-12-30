import type { Page, Request, Response } from "@playwright/test";
import { expect } from "@playwright/test";
import type { EndpointExpectation } from "../fixtures/endpointMatrix";

export interface ApiCall {
  method: string;
  path: string;
  status?: number;
  failed?: string;
  hasIdempotencyKey: boolean;
}

export class NetworkTracker {
  readonly calls: ApiCall[] = [];

  constructor(page: Page) {
    page.on("request", (request) => {
      if (!isApiRequest(request)) return;
      const headers = request.headers();
      this.calls.push({
        method: request.method(),
        path: new URL(request.url()).pathname,
        hasIdempotencyKey: Boolean(headers["idempotency-key"]),
      });
    });
    page.on("response", (response) => {
      if (!isApiResponse(response)) return;
      const call = this.findOpenCall(response);
      if (call) call.status = response.status();
    });
    page.on("requestfailed", (request) => {
      if (!isApiRequest(request)) return;
      const call = this.findOpenRequest(request);
      if (call) call.failed = request.failure()?.errorText ?? "request failed";
    });
  }

  matching(method: string, pattern: RegExp) {
    return this.calls.filter((call) => call.method === method && pattern.test(call.path));
  }

  async expectCall(expectation: EndpointExpectation) {
    await expect
      .poll(
        () =>
          this.calls.some(
            (call) => call.method === expectation.method && expectation.pattern.test(call.path),
          ),
        { message: `expected ${expectation.method} ${expectation.label}`, timeout: 15_000 },
      )
      .toBe(true);
    const call = this.matching(expectation.method, expectation.pattern).at(-1);
    expect(call, `observed ${expectation.method} ${expectation.label}`).toBeTruthy();
    if (!call) return;
    await expect
      .poll(() => call.status !== undefined || call.failed !== undefined, {
        message: `expected response for ${expectation.method} ${expectation.label}`,
        timeout: 15_000,
      })
      .toBe(true);
    expect(call.failed, `${expectation.label} request should not fail`).toBeUndefined();
    if (expectation.idempotencyKey) {
      expect(call.hasIdempotencyKey, `${expectation.label} needs Idempotency-Key`).toBe(true);
    }
    if (expectation.allowedStatuses?.length && call.status !== undefined) {
      expect(expectation.allowedStatuses, `${expectation.label} status`).toContain(call.status);
    }
  }

  expectNoServerErrors() {
    const serverErrors = this.calls.filter(
      (call) => call.status !== undefined && call.status >= 500,
    );
    expect(serverErrors, "browser API traffic should not include 5xx responses").toEqual([]);
  }

  summary() {
    return this.calls.map((call) => ({
      method: call.method,
      path: call.path,
      status: call.status,
      idempotency: call.hasIdempotencyKey,
      failed: call.failed,
    }));
  }

  private findOpenCall(response: Response) {
    const method = response.request().method();
    const path = new URL(response.url()).pathname;
    return [...this.calls]
      .reverse()
      .find((call) => call.method === method && call.path === path && call.status === undefined);
  }

  private findOpenRequest(request: Request) {
    const path = new URL(request.url()).pathname;
    return [...this.calls]
      .reverse()
      .find(
        (call) =>
          call.method === request.method() && call.path === path && call.failed === undefined,
      );
  }
}

export async function expectApiCalls(tracker: NetworkTracker, expectations: EndpointExpectation[]) {
  for (const expectation of expectations) {
    if (expectation.optional) continue;
    await tracker.expectCall(expectation);
  }
  tracker.expectNoServerErrors();
}

export async function expectSourceBadge(
  page: Page,
  allowedSources: string[],
  allowedEvidence: string[],
) {
  const badge = page.getByTestId("source-badge").first();
  await expect(badge).toBeVisible();
  const source = await badge.getAttribute("data-source");
  expect(allowedSources, `source badge should be one of ${allowedSources.join(", ")}`).toContain(
    source,
  );
  const evidence = await badge.getAttribute("data-evidence");
  expect(
    allowedEvidence,
    `evidence badge should be one of ${allowedEvidence.join(", ")}`,
  ).toContain(evidence);
}

export async function expectNoMockSourceInApiMode(page: Page, pageName: string) {
  const badge = page.getByTestId("source-badge").first();
  await expect(badge, `${pageName} source badge`).toBeVisible();
  const source = await badge.getAttribute("data-source");
  expect(source, `${pageName} must not silently use mock data in API mode`).not.toBe("mock");
}

export async function expectNoApiTraffic(page: Page) {
  const tracker = new NetworkTracker(page);
  await page.waitForLoadState("networkidle");
  expect(tracker.calls, "mock mode should not call Manager /api/v1 endpoints").toEqual([]);
}

function isApiRequest(request: Request) {
  return request.url().includes("/api/v1/");
}

function isApiResponse(response: Response) {
  return response.url().includes("/api/v1/");
}
