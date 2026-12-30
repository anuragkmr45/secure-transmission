import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";

import { chromium, request } from "playwright";

const bffOrigin = "https://bff:3443";
const username = requiredEnvironment("HEXDNS_LIVE_OIDC_USERNAME");
const password = requiredEnvironment("HEXDNS_LIVE_OIDC_USER_PASSWORD");
const sourceCommit = requiredEnvironment("HEXDNS_LIVE_OIDC_SOURCE_COMMIT");
const sourceFingerprint = requiredEnvironment("HEXDNS_LIVE_OIDC_SOURCE_FINGERPRINT");
const qualityImageId = requiredEnvironment("HEXDNS_LIVE_OIDC_QUALITY_IMAGE_ID");
const managerImageId = requiredEnvironment("HEXDNS_LIVE_OIDC_MANAGER_IMAGE_ID");
const postgresImageId = requiredEnvironment("HEXDNS_LIVE_OIDC_POSTGRES_IMAGE_ID");
const keycloakImageId = requiredEnvironment("HEXDNS_LIVE_OIDC_KEYCLOAK_IMAGE_ID");
const keycloakRuntimeImageId = requiredEnvironment("HEXDNS_LIVE_OIDC_KEYCLOAK_RUNTIME_IMAGE_ID");
const managerTlsEvidence = JSON.parse(readFileSync("/artifacts/manager-mtls-result.json", "utf8"));
assert.equal(managerTlsEvidence.managerTlsValidated, true);
assert.equal(managerTlsEvidence.managerMutualTlsRequired, true);

const api = await request.newContext({ ignoreHTTPSErrors: true });
await waitForProvider(api);

const browser = await chromium.launch({ headless: true });
const context = await browser.newContext({ ignoreHTTPSErrors: true });
const page = await context.newPage();
const authorizationHeaders = [];
page.on("request", (browserRequest) => {
  const value = browserRequest.headers().authorization;
  if (value) authorizationHeaders.push(value);
});

try {
  await page.goto(`${bffOrigin}/api/v1/auth/oidc/login`, {
    waitUntil: "domcontentloaded",
  });
  await page.locator('input[name="username"]').fill(username);
  await page.locator('input[name="password"]').fill(password);
  await page.locator('button[type="submit"]').click();
  await waitForOverview(page);
  assert.equal(await page.title(), "HexDNS live OIDC QA");

  const cookies = await context.cookies(bffOrigin);
  const sessionCookie = cookies.find((value) => value.name === "__Host-hexdns_session");
  assert.ok(sessionCookie);
  assert.equal(sessionCookie.httpOnly, true);
  assert.equal(sessionCookie.secure, true);
  assert.equal(sessionCookie.sameSite, "Strict");
  const cookieMaxAgeSeconds = sessionCookie.expires - Date.now() / 1000;
  assert.ok(cookieMaxAgeSeconds > 0 && cookieMaxAgeSeconds <= 121);

  const initialStorage = await storageCounts(page);
  assert.equal(initialStorage.localStorage.length, 0);
  assert.equal(initialStorage.sessionStorage.length, 0);

  const firstMe = await fetchMe(page);
  assert.equal(firstMe.status, 200);
  assert.equal(firstMe.body.data.type, "user");
  assert.equal(firstMe.body.data.displayName, "QA Operator");
  assert.deepEqual(firstMe.body.data.roles, ["Platform Admin"]);
  assert.deepEqual(firstMe.body.data.permissions, ["*"]);
  assert.match(firstMe.csrf, /^[A-Za-z0-9_-]{32,}$/);

  const beforeRefresh = await fixtureState(page);
  assert.equal(beforeRefresh.refreshCalls, 0);
  assert.equal(beforeRefresh.accessTokenChanged, false);
  assert.equal(beforeRefresh.confidentialClient, true);
  assert.equal(beforeRefresh.managerOidcAuthorized, true);
  assert.equal(beforeRefresh.managerTlsValidated, true);
  assert.equal(beforeRefresh.managerAuthenticationAssuranceEnforced, true);
  assert.equal(beforeRefresh.authenticationAssuranceEnforced, true);
  assert.equal(beforeRefresh.postgresStoreReady, true);
  assert.equal(beforeRefresh.managerRelationAccessDenied, true);
  assert.equal(beforeRefresh.encryptedSessionRows, 1);

  await page.waitForTimeout(10_000);
  const refreshedMe = await fetchMe(page);
  assert.equal(refreshedMe.status, 200);
  const afterRefresh = await fixtureState(page);
  assert.ok(afterRefresh.refreshCalls >= 1);
  assert.equal(afterRefresh.accessTokenChanged, true);
  assert.equal(afterRefresh.confidentialClient, true);
  assert.equal(afterRefresh.managerOidcAuthorized, true);
  assert.equal(afterRefresh.managerTlsValidated, true);
  assert.equal(afterRefresh.managerAuthenticationAssuranceEnforced, true);
  assert.equal(afterRefresh.authenticationAssuranceEnforced, true);
  assert.equal(afterRefresh.postgresStoreReady, true);
  assert.equal(afterRefresh.managerRelationAccessDenied, true);
  assert.equal(afterRefresh.encryptedSessionRows, 1);

  const managerRequestsBeforeStepUp = afterRefresh.managerRequests;
  const staleMutation = await page.evaluate(async (csrf) => {
    const response = await fetch("/api/v1/__qa/step-up-probe", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-hexdns-csrf-token": csrf,
      },
      body: "{}",
    });
    return {
      status: response.status,
      location: response.headers.get("location"),
      body: await response.json(),
    };
  }, refreshedMe.csrf);
  assert.equal(staleMutation.status, 428);
  assert.equal(staleMutation.body.errors[0].code, "OIDC_STEP_UP_REQUIRED");
  assert.equal(staleMutation.location, "/api/v1/auth/oidc/step-up");
  const deniedState = await fixtureState(page);
  assert.equal(deniedState.managerRequests, managerRequestsBeforeStepUp);

  await page.evaluate(() => {
    window.location.assign("/api/v1/auth/oidc/step-up?return_to=%2Foverview");
  });
  await page.waitForURL((value) => value.origin === "https://keycloak:8443");
  assert.equal(new URL(page.url()).origin, "https://keycloak:8443");
  const stepUpUsernameInput = page.locator('input[name="username"]');
  const stepUpUsernamePrompted = await stepUpUsernameInput.isVisible();
  if (stepUpUsernamePrompted) await stepUpUsernameInput.fill(username);
  await page.locator('input[name="password"]').fill(password);
  await page.locator('button[type="submit"]').click();
  await waitForOverview(page);
  const afterStepUpMe = await fetchMe(page);
  assert.equal(afterStepUpMe.status, 200);
  assert.match(afterStepUpMe.csrf, /^[A-Za-z0-9_-]{32,}$/);

  const beforeDeliberateRetry = await fixtureState(page);
  const deliberateRetry = await page.evaluate(async (csrf) => {
    const response = await fetch("/api/v1/__qa/step-up-probe", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-hexdns-csrf-token": csrf,
      },
      body: "{}",
    });
    return { status: response.status };
  }, afterStepUpMe.csrf);
  assert.notEqual(deliberateRetry.status, 428);
  const afterDeliberateRetry = await fixtureState(page);
  assert.equal(afterDeliberateRetry.managerRequests, beforeDeliberateRetry.managerRequests + 1);

  const refreshCallsBeforeStepUpRefresh = afterDeliberateRetry.refreshCalls;
  await page.waitForTimeout(10_000);
  const afterStepUpRefreshMe = await fetchMe(page);
  assert.equal(afterStepUpRefreshMe.status, 200);
  const afterStepUpRefresh = await fixtureState(page);
  assert.ok(afterStepUpRefresh.refreshCalls > refreshCallsBeforeStepUpRefresh);
  assert.equal(afterStepUpRefresh.encryptedSessionRows, 1);

  const logout = await page.evaluate(async (csrf) => {
    const response = await fetch("/api/v1/auth/logout", {
      method: "POST",
      headers: { "x-hexdns-csrf-token": csrf },
    });
    return { status: response.status, body: await response.json() };
  }, afterStepUpRefreshMe.csrf);
  assert.equal(logout.status, 200);
  assert.equal(logout.body.data.status, "logged_out");

  const rejectedMe = await fetchMe(page);
  assert.equal(rejectedMe.status, 401);
  assert.equal(rejectedMe.body.errors[0].code, "SESSION_REQUIRED");

  const remainingCookies = await context.cookies(bffOrigin);
  assert.equal(
    remainingCookies.some((value) => value.name === "__Host-hexdns_session"),
    false,
  );
  const finalStorage = await storageCounts(page);
  assert.equal(finalStorage.localStorage.length, 0);
  assert.equal(finalStorage.sessionStorage.length, 0);
  assert.deepEqual(authorizationHeaders, []);

  const revocation = await api.post(`${bffOrigin}/__qa/revocation-status`);
  assert.equal(revocation.status(), 200);
  const revocationBody = await revocation.json();
  assert.equal(revocationBody.refreshTokenRejected, true);

  const finalState = await api.get(`${bffOrigin}/__qa/state`);
  assert.equal(finalState.status(), 200);
  const finalStateBody = await finalState.json();
  assert.ok(finalStateBody.cleanupCalls >= 1);
  assert.equal(finalStateBody.managerOidcAuthorized, true);
  assert.equal(finalStateBody.managerAuthenticationAssuranceEnforced, true);
  assert.equal(finalStateBody.authenticationAssuranceEnforced, true);
  assert.equal(finalStateBody.postgresStoreReady, true);
  assert.equal(finalStateBody.managerRelationAccessDenied, true);
  const sessionRowsAfterLogout = finalStateBody.encryptedSessionRows;
  assert.equal(sessionRowsAfterLogout, 0);

  writeFileSync(
    "/artifacts/live-oidc-result.json",
    `${JSON.stringify({
      schemaVersion: "hexdns.live-oidc-qa/v7",
      status: "pass",
      sourceCommit,
      sourceFingerprint,
      qualityImageId,
      managerImageId,
      postgresImageId,
      keycloakImageId,
      keycloakRuntimeImageId,
      provider: {
        product: "Keycloak",
        version: "26.7.0",
        confidentialClient: finalStateBody.confidentialClient,
        authorizationCode: true,
        pkceS256: true,
        discoveryAndJwks: true,
        authenticationAssuranceEnforced: finalStateBody.authenticationAssuranceEnforced,
        refreshCalls: finalStateBody.refreshCalls,
        accessTokenChanged: finalStateBody.accessTokenChanged,
        actionStepUp: {
          staleMutationDenied: staleMutation.status === 428,
          deniedMutationForwarded: deniedState.managerRequests !== managerRequestsBeforeStepUp,
          sameIdentity: afterStepUpMe.body.data.id === firstMe.body.data.id,
          providerUsernamePrompted: stepUpUsernamePrompted,
          deliberateRetryForwarded:
            afterDeliberateRetry.managerRequests === beforeDeliberateRetry.managerRequests + 1,
          replacementRefreshTokenAccepted:
            afterStepUpRefresh.refreshCalls > refreshCallsBeforeStepUpRefresh,
        },
        cleanupCalls: finalStateBody.cleanupCalls,
        refreshTokenRejected: revocationBody.refreshTokenRejected,
      },
      manager: {
        oidcAuthorized: finalStateBody.managerOidcAuthorized,
        authenticationAssuranceEnforced: finalStateBody.managerAuthenticationAssuranceEnforced,
        requests: finalStateBody.managerRequests,
        tlsValidated: managerTlsEvidence.managerTlsValidated,
        mutualTlsRequired: managerTlsEvidence.managerMutualTlsRequired,
      },
      postgres: {
        storeReady: finalStateBody.postgresStoreReady,
        managerRelationAccessDenied: finalStateBody.managerRelationAccessDenied,
        encryptedSessionRowsBeforeLogout: afterRefresh.encryptedSessionRows,
        sessionRowsAfterLogout,
      },
      browser: {
        bearerRequestHeaders: authorizationHeaders.length,
        localStorageEntries: finalStorage.localStorage.length,
        sessionStorageEntries: finalStorage.sessionStorage.length,
        cookie: {
          name: sessionCookie.name,
          httpOnly: sessionCookie.httpOnly,
          secure: sessionCookie.secure,
          sameSite: sessionCookie.sameSite,
          maxAgeSecondsUpperBound: 121,
        },
      },
    })}\n`,
    { encoding: "utf8", mode: 0o600 },
  );
  process.stdout.write("live-oidc-qa: PASS\n");
} finally {
  await context.close();
  await browser.close();
  await api.dispose();
}

async function waitForProvider(apiContext) {
  const deadline = Date.now() + 120_000;
  while (Date.now() < deadline) {
    try {
      const response = await apiContext.get(`${bffOrigin}/__qa/provider-ready`, { timeout: 5_000 });
      if (response.status() === 200) return;
    } catch {
      // The bounded startup window permits connection and discovery failures.
    }
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }
  throw new Error("live OIDC provider did not become ready");
}

async function waitForOverview(currentPage) {
  try {
    await currentPage.waitForURL(`${bffOrigin}/overview`, {
      timeout: 30_000,
    });
  } catch {
    const current = new URL(currentPage.url());
    let errorCode = "UNAVAILABLE";
    try {
      const payload = JSON.parse(await currentPage.locator("body").innerText());
      const candidate = payload?.errors?.[0]?.code;
      if (typeof candidate === "string" && /^[A-Z0-9_]{1,64}$/.test(candidate)) {
        errorCode = candidate;
      }
    } catch {
      // Only the bounded structured BFF code is retained as failure evidence.
    }
    throw new Error(
      `live OIDC login did not reach the BFF overview; location=${current.origin}${current.pathname}; code=${errorCode}`,
    );
  }
}

async function fetchMe(page) {
  return page.evaluate(async () => {
    const response = await fetch("/api/v1/auth/me");
    return {
      status: response.status,
      csrf: response.headers.get("x-hexdns-csrf-token"),
      body: await response.json(),
    };
  });
}

async function fixtureState(page) {
  return page.evaluate(async () => {
    const response = await fetch("/__qa/state");
    if (!response.ok) throw new Error("fixture state is unavailable");
    return response.json();
  });
}

async function storageCounts(page) {
  return page.evaluate(() => ({
    localStorage: { length: window.localStorage.length },
    sessionStorage: { length: window.sessionStorage.length },
  }));
}

function requiredEnvironment(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
}
