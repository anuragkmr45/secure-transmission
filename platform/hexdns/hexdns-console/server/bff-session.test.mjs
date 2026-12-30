import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  createBffSessionHandler,
  createManagerTransport,
  createNodeBffMiddleware,
  parseTrustedProxyAddresses,
} from "./bff-session.mjs";
import { createMemoryBffSessionStore } from "./bff-session-store.mjs";
import { OidcRefreshTokenRejectedError } from "./oidc-client.mjs";

const consoleOrigin = "https://console.test";
const managerToken = "manager-secret-that-must-never-reach-the-browser";
const managerRequests = [];
const managerBaseUrl = "http://manager.test";

function createManagerClientCredentialPair(
  directory,
  name,
  {
    basicConstraints = "critical,CA:FALSE",
    keyUsage = "critical,digitalSignature",
    extendedKeyUsage = "clientAuth",
  } = {},
) {
  const certificateFile = join(directory, `${name}.crt`);
  const keyFile = join(directory, `${name}.key`);
  const extensions = [
    "-addext",
    `basicConstraints=${basicConstraints}`,
    "-addext",
    `keyUsage=${keyUsage}`,
  ];
  if (extendedKeyUsage) {
    extensions.push("-addext", `extendedKeyUsage=${extendedKeyUsage}`);
  }
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-sha256",
      "-days",
      "2",
      "-nodes",
      "-subj",
      `/CN=${name}`,
      ...extensions,
      "-keyout",
      keyFile,
      "-out",
      certificateFile,
    ],
    { stdio: "ignore" },
  );
  chmodSync(keyFile, 0o600);
  return { certificateFile, keyFile };
}

test("login keeps the Manager bearer server-side and issues only a hardened opaque cookie", async () => {
  managerRequests.length = 0;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
  });

  const response = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );

  assert.equal(response.status, 200);
  const cookie = response.headers.get("set-cookie");
  assert.match(cookie, /^__Host-hexdns_session=[A-Za-z0-9_-]+;/);
  assert.match(cookie, /; Path=\//);
  assert.match(cookie, /; HttpOnly/);
  assert.match(cookie, /; Secure/);
  assert.match(cookie, /; SameSite=Strict/);
  assert.match(cookie, /; Max-Age=900/);
  const csrf = response.headers.get("x-hexdns-csrf-token");
  assert.match(csrf, /^[A-Za-z0-9_-]{32,}$/);

  const body = await response.json();
  assert.equal(body.data.token, undefined);
  assert.equal(body.data.tokenType, undefined);
  assert.equal(body.data.accessToken, undefined);
  assert.equal(body.data.refreshToken, undefined);
  assert.equal(body.data.idToken, undefined);
  assert.deepEqual(body.data.actor, actor());
  assert.equal(JSON.stringify(body).includes(managerToken), false);

  const browserCookie = cookie.split(";", 1)[0];
  const me = await bff.handle(request("/api/v1/auth/me", { cookie: browserCookie }));
  assert.equal(me.status, 200);
  assert.equal(me.headers.get("x-hexdns-csrf-token"), csrf);
  assert.equal(managerRequests.at(-1).authorization, `Bearer ${managerToken}`);
});

test("mutations fail closed without same-origin CSRF proof and strip browser authorization", async () => {
  managerRequests.length = 0;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
  });
  const login = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const csrf = login.headers.get("x-hexdns-csrf-token");
  const managerCountAfterLogin = managerRequests.length;

  const missing = await bff.handle(
    request("/api/v1/backups", { method: "POST", cookie, body: "{}" }),
  );
  assert.equal(missing.status, 403);
  assert.equal(managerRequests.length, managerCountAfterLogin);

  const crossOrigin = await bff.handle(
    request("/api/v1/backups", {
      method: "POST",
      cookie,
      csrf,
      origin: "https://attacker.test",
      body: "{}",
    }),
  );
  assert.equal(crossOrigin.status, 403);
  assert.equal(managerRequests.length, managerCountAfterLogin);

  const accepted = await bff.handle(
    request("/api/v1/backups", {
      method: "POST",
      cookie,
      csrf,
      authorization: ["Bearer", "browser-controlled-value"].join(" "),
      body: "{}",
    }),
  );
  assert.equal(accepted.status, 200);
  assert.equal(managerRequests.at(-1).authorization, `Bearer ${managerToken}`);
});

test("local step-up freshness is positive and bounded by the session lifetime", () => {
  const base = {
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
  };
  assert.throws(
    () => createBffSessionHandler({ ...base, localStepUpMaxAgeMs: 0 }),
    /positive integer/,
  );
  assert.throws(
    () =>
      createBffSessionHandler({
        ...base,
        sessionAbsoluteTtlMs: 60_000,
        localStepUpMaxAgeMs: 60_001,
      }),
    /must not exceed the session lifetime/,
  );
  assert.throws(
    () =>
      createBffSessionHandler({
        ...base,
        authMode: "oidc",
        oidcClient: fakeOidcClient(),
        localStepUpMaxAgeMs: 30_000,
      }),
    /requires local authentication/,
  );
});

test("stale local mutations require password reauthentication before Manager transport", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-18T00:00:00Z");
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    localStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const login = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const csrf = login.headers.get("x-hexdns-csrf-token");
  now += 121_000;

  assert.equal((await bff.handle(request("/api/v1/auth/me", { cookie }))).status, 200);
  const afterRead = managerRequests.length;
  const staleWrite = await bff.handle(
    request("/api/v1/zones/example.test/records", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ name: "api", type: "A", ttl: 300, value: "10.20.30.40" }),
    }),
  );

  assert.equal(staleWrite.status, 428);
  assert.equal((await staleWrite.json()).errors[0].code, "LOCAL_STEP_UP_REQUIRED");
  assert.equal(staleWrite.headers.get("location"), "/reauthenticate");
  assert.equal(managerRequests.length, afterRead);
});

test("local password reauthentication retains the same browser session and rotates only server state", async () => {
  let now = Date.parse("2026-07-18T00:00:00Z");
  let loginCalls = 0;
  const requests = [];
  const localTransport = async (incoming, accessToken) => {
    const url = new URL(incoming.url);
    const body = await incoming.text();
    requests.push({ path: url.pathname, body, accessToken });
    if (url.pathname === "/api/v1/auth/login") {
      loginCalls += 1;
      return localLoginResponse(
        loginCalls === 1 ? "initial-manager-token" : "rotated-manager-token",
      );
    }
    if (url.pathname === "/api/v1/auth/logout") {
      return Response.json({ data: { status: "logged_out" } });
    }
    if (!new Set(["initial-manager-token", "rotated-manager-token"]).has(accessToken)) {
      return Response.json({ errors: [{ code: "UNAUTHORIZED" }] }, { status: 401 });
    }
    if (url.pathname === "/api/v1/auth/me") return Response.json({ data: actor() });
    return Response.json({ data: { status: "ok" } });
  };
  const sessionStore = createMemoryBffSessionStore();
  const first = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport: localTransport,
    sessionStore,
    localStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const second = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport: localTransport,
    sessionStore,
    localStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const login = await first.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const csrf = login.headers.get("x-hexdns-csrf-token");
  now += 121_000;

  const reauthenticated = await second.handle(
    request("/api/v1/auth/local/step-up", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ password: "a-valid-password" }),
    }),
  );
  assert.equal(reauthenticated.status, 200);
  assert.deepEqual(await reauthenticated.json(), { data: { status: "reauthenticated" } });
  assert.equal(reauthenticated.headers.get("set-cookie"), null);
  assert.equal(JSON.stringify([...reauthenticated.headers]).includes("manager-token"), false);
  const reauthenticationLogin = requests.filter(({ path }) => path === "/api/v1/auth/login").at(-1);
  assert.deepEqual(JSON.parse(reauthenticationLogin.body), {
    username: "admin",
    password: "a-valid-password",
  });
  assert.equal(
    requests.some(
      ({ path, accessToken }) =>
        path === "/api/v1/auth/logout" && accessToken === "initial-manager-token",
    ),
    true,
  );

  const retry = await first.handle(
    request("/api/v1/zones/example.test/records", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ name: "api", type: "A", ttl: 300, value: "10.20.30.40" }),
    }),
  );
  assert.equal(retry.status, 200);
  assert.equal(requests.at(-1).accessToken, "rotated-manager-token");
});

test("local password reauthentication rejects identity substitution and keeps the original session", async () => {
  let now = Date.parse("2026-07-18T00:00:00Z");
  let loginCalls = 0;
  const requests = [];
  const localTransport = async (incoming, accessToken) => {
    const url = new URL(incoming.url);
    const body = await incoming.text();
    requests.push({ path: url.pathname, body, accessToken });
    if (url.pathname === "/api/v1/auth/login") {
      loginCalls += 1;
      return loginCalls === 1
        ? localLoginResponse("initial-manager-token")
        : localLoginResponse("substituted-manager-token", {
            id: "user-2",
            username: "other-admin",
          });
    }
    if (url.pathname === "/api/v1/auth/logout") {
      return Response.json({ data: { status: "logged_out" } });
    }
    if (url.pathname === "/api/v1/auth/me" && accessToken === "initial-manager-token") {
      return Response.json({ data: actor() });
    }
    return Response.json({ data: { status: "ok" } });
  };
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport: localTransport,
    localStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const login = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const csrf = login.headers.get("x-hexdns-csrf-token");
  now += 121_000;

  const rejected = await bff.handle(
    request("/api/v1/auth/local/step-up", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ password: "a-valid-password" }),
    }),
  );
  assert.equal(rejected.status, 403);
  assert.equal((await rejected.json()).errors[0].code, "LOCAL_STEP_UP_IDENTITY_MISMATCH");
  assert.equal(
    requests.some(
      ({ path, accessToken }) =>
        path === "/api/v1/auth/logout" && accessToken === "substituted-manager-token",
    ),
    true,
  );

  const me = await bff.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(me.status, 200);
  assert.equal(requests.at(-1).accessToken, "initial-manager-token");
});

test("local password reauthentication rejects browser identity input and preserves retry after bad credentials", async () => {
  let now = Date.parse("2026-07-18T00:00:00Z");
  let loginCalls = 0;
  const requests = [];
  const localTransport = async (incoming, accessToken) => {
    const url = new URL(incoming.url);
    const body = await incoming.text();
    requests.push({ path: url.pathname, body, accessToken });
    if (url.pathname === "/api/v1/auth/login") {
      loginCalls += 1;
      if (loginCalls === 1) return localLoginResponse("initial-manager-token");
      return Response.json(
        { errors: [{ code: "INVALID_CREDENTIALS", message: "invalid credentials" }] },
        { status: 401 },
      );
    }
    if (url.pathname === "/api/v1/auth/logout") {
      return Response.json({ data: { status: "logged_out" } });
    }
    if (url.pathname === "/api/v1/auth/me" && accessToken === "initial-manager-token") {
      return Response.json({ data: actor() });
    }
    return Response.json({ errors: [{ code: "UNAUTHORIZED" }] }, { status: 401 });
  };
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport: localTransport,
    localStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const login = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const csrf = login.headers.get("x-hexdns-csrf-token");
  now += 121_000;

  const browserSelectedIdentity = await bff.handle(
    request("/api/v1/auth/local/step-up", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ username: "other-admin", password: "wrong-password" }),
    }),
  );
  assert.equal(browserSelectedIdentity.status, 400);
  assert.equal(loginCalls, 1);

  const rejected = await bff.handle(
    request("/api/v1/auth/local/step-up", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ password: "wrong-password" }),
    }),
  );
  assert.equal(rejected.status, 401);
  assert.equal((await rejected.json()).errors[0].code, "INVALID_CREDENTIALS");
  assert.equal(rejected.headers.get("x-hexdns-csrf-token"), csrf);
  assert.equal(rejected.headers.get("set-cookie"), null);
  assert.deepEqual(
    JSON.parse(requests.filter(({ path }) => path === "/api/v1/auth/login").at(-1).body),
    {
      username: "admin",
      password: "wrong-password",
    },
  );

  const me = await bff.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(me.status, 200);
  assert.equal(requests.at(-1).accessToken, "initial-manager-token");
});

test("local password reauthentication revokes a token from a malformed Manager response", async () => {
  let now = Date.parse("2026-07-18T00:00:00Z");
  let loginCalls = 0;
  const requests = [];
  const localTransport = async (incoming, accessToken) => {
    const url = new URL(incoming.url);
    requests.push({ path: url.pathname, accessToken });
    if (url.pathname === "/api/v1/auth/login") {
      loginCalls += 1;
      if (loginCalls === 1) return localLoginResponse("initial-manager-token");
      return Response.json({
        data: {
          token: "malformed-candidate-token",
          expiresAt: "2030-01-01T00:00:00Z",
          actor: actor(),
        },
      });
    }
    if (url.pathname === "/api/v1/auth/logout") {
      return Response.json({ data: { status: "logged_out" } });
    }
    if (url.pathname === "/api/v1/auth/me" && accessToken === "initial-manager-token") {
      return Response.json({ data: actor() });
    }
    return Response.json({ data: { status: "ok" } });
  };
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport: localTransport,
    localStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const login = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const csrf = login.headers.get("x-hexdns-csrf-token");
  now += 121_000;

  const rejected = await bff.handle(
    request("/api/v1/auth/local/step-up", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ password: "a-valid-password" }),
    }),
  );
  assert.equal(rejected.status, 502);
  assert.equal((await rejected.json()).errors[0].code, "LOGIN_CONTRACT_INVALID");
  assert.equal(
    requests.some(
      ({ path, accessToken }) =>
        path === "/api/v1/auth/logout" && accessToken === "malformed-candidate-token",
    ),
    true,
  );
  assert.equal((await bff.handle(request("/api/v1/auth/me", { cookie }))).status, 200);
  assert.equal(requests.at(-1).accessToken, "initial-manager-token");
});

test("legacy local sessions require a full sign-in without forwarding reauthentication credentials", async () => {
  managerRequests.length = 0;
  const backingStore = createMemoryBffSessionStore();
  const legacyStore = {
    ...backingStore,
    async completeSession(values) {
      const session = { ...values.session };
      delete session.localUserId;
      delete session.localUsername;
      delete session.localAuthenticatedAt;
      return backingStore.completeSession({ ...values, session });
    },
  };
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    sessionStore: legacyStore,
  });
  const login = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const csrf = login.headers.get("x-hexdns-csrf-token");
  const loginCalls = managerRequests.filter(({ url }) => url === "/api/v1/auth/login").length;

  const deniedMutation = await bff.handle(
    request("/api/v1/backups", { method: "POST", cookie, csrf, body: "{}" }),
  );
  assert.equal(deniedMutation.status, 428);
  assert.equal((await deniedMutation.json()).errors[0].code, "LOCAL_STEP_UP_REQUIRED");

  const rejected = await bff.handle(
    request("/api/v1/auth/local/step-up", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ password: "must-not-be-forwarded" }),
    }),
  );
  assert.equal(rejected.status, 401);
  assert.equal((await rejected.json()).errors[0].code, "SESSION_REAUTHENTICATION_REQUIRED");
  assert.match(rejected.headers.get("set-cookie"), /Max-Age=0/);
  assert.equal(
    managerRequests.filter(({ url }) => url === "/api/v1/auth/login").length,
    loginCalls,
  );
  assert.equal((await bff.handle(request("/api/v1/auth/me", { cookie }))).status, 401);
});

test("local password reauthentication revokes its candidate when session storage fails", async () => {
  let now = Date.parse("2026-07-18T00:00:00Z");
  let loginCalls = 0;
  const requests = [];
  const localTransport = async (incoming, accessToken) => {
    const path = new URL(incoming.url).pathname;
    requests.push({ path, accessToken });
    if (path === "/api/v1/auth/login") {
      loginCalls += 1;
      return localLoginResponse(
        loginCalls === 1 ? "initial-manager-token" : "uncommitted-manager-token",
      );
    }
    if (path === "/api/v1/auth/logout") {
      return Response.json({ data: { status: "logged_out" } });
    }
    if (path === "/api/v1/auth/me" && accessToken === "initial-manager-token") {
      return Response.json({ data: actor() });
    }
    return Response.json({ data: { status: "ok" } });
  };
  const backingStore = createMemoryBffSessionStore();
  let failNextMutation = true;
  const failingStore = {
    ...backingStore,
    mutateSession: (values) => {
      if (!failNextMutation) return backingStore.mutateSession(values);
      failNextMutation = false;
      return backingStore.mutateSession({
        ...values,
        mutate: async (session) => {
          await values.mutate(session);
          throw new Error("simulated commit failure");
        },
      });
    },
  };
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport: localTransport,
    sessionStore: failingStore,
    localStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const login = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const csrf = login.headers.get("x-hexdns-csrf-token");
  now += 121_000;

  const failed = await bff.handle(
    request("/api/v1/auth/local/step-up", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ password: "a-valid-password" }),
    }),
  );
  assert.equal(failed.status, 503);
  assert.equal((await failed.json()).errors[0].code, "SESSION_STORE_UNAVAILABLE");
  assert.equal(
    requests.some(
      ({ path, accessToken }) =>
        path === "/api/v1/auth/logout" && accessToken === "uncommitted-manager-token",
    ),
    true,
  );
  assert.equal((await bff.handle(request("/api/v1/auth/me", { cookie }))).status, 200);
  assert.equal(requests.at(-1).accessToken, "initial-manager-token");
});

test("concurrent local session removal fails closed before Manager credentials are forwarded", async () => {
  let now = Date.parse("2026-07-18T00:00:00Z");
  let loginCalls = 0;
  const localTransport = async (incoming, accessToken) => {
    const path = new URL(incoming.url).pathname;
    if (path === "/api/v1/auth/login") {
      loginCalls += 1;
      return localLoginResponse("initial-manager-token");
    }
    if (path === "/api/v1/auth/logout") {
      return Response.json({ data: { status: "logged_out" } });
    }
    if (path === "/api/v1/auth/me" && accessToken === "initial-manager-token") {
      return Response.json({ data: actor() });
    }
    return Response.json({ data: { status: "ok" } });
  };
  const backingStore = createMemoryBffSessionStore();
  let removeBeforeMutation = true;
  const removingStore = {
    ...backingStore,
    async mutateSession(values) {
      if (removeBeforeMutation) {
        removeBeforeMutation = false;
        await backingStore.takeSession({ key: values.key, currentTime: values.currentTime });
      }
      return backingStore.mutateSession(values);
    },
  };
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport: localTransport,
    sessionStore: removingStore,
    localStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const login = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const csrf = login.headers.get("x-hexdns-csrf-token");
  now += 121_000;

  const rejected = await bff.handle(
    request("/api/v1/auth/local/step-up", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ password: "must-not-be-forwarded" }),
    }),
  );
  assert.equal(rejected.status, 401);
  assert.match(rejected.headers.get("set-cookie"), /Max-Age=0/);
  assert.equal(loginCalls, 1);
});

test("login rotates an existing BFF session and logout revokes it", async () => {
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
  });
  const first = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const firstCookie = first.headers.get("set-cookie").split(";", 1)[0];
  const second = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      cookie: firstCookie,
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const secondCookie = second.headers.get("set-cookie").split(";", 1)[0];
  assert.notEqual(firstCookie, secondCookie);
  assert.equal((await bff.handle(request("/api/v1/auth/me", { cookie: firstCookie }))).status, 401);

  const logout = await bff.handle(
    request("/api/v1/auth/logout", {
      method: "POST",
      cookie: secondCookie,
      csrf: second.headers.get("x-hexdns-csrf-token"),
    }),
  );
  assert.equal(logout.status, 200);
  assert.match(logout.headers.get("set-cookie"), /Max-Age=0/);
  assert.equal(
    (await bff.handle(request("/api/v1/auth/me", { cookie: secondCookie }))).status,
    401,
  );
});

test("idle and absolute expiry fail closed without forwarding a stale token", async () => {
  let now = Date.parse("2026-07-15T00:00:00Z");
  managerRequests.length = 0;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    now: () => now,
    sessionAbsoluteTtlMs: 60_000,
    sessionIdleTtlMs: 10_000,
  });
  const login = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const managerCountAfterLogin = managerRequests.length;
  now += 10_001;

  const expired = await bff.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(expired.status, 401);
  assert.match(expired.headers.get("set-cookie"), /Max-Age=0/);
  assert.equal(managerRequests.length, managerCountAfterLogin);
});

test("session capacity is bounded and expired entries are reclaimed", async () => {
  let now = Date.parse("2026-07-15T00:00:00Z");
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    maxSessions: 1,
    now: () => now,
    sessionAbsoluteTtlMs: 60_000,
    sessionIdleTtlMs: 10_000,
  });

  const first = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "first", password: "a-valid-password" }),
    }),
  );
  assert.equal(first.status, 200);

  const full = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "second", password: "a-valid-password" }),
    }),
  );
  assert.equal(full.status, 503);
  assert.equal((await full.json()).errors[0].code, "SESSION_CAPACITY_REACHED");

  now += 10_001;
  const reclaimed = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "second", password: "a-valid-password" }),
    }),
  );
  assert.equal(reclaimed.status, 200);
});

test("a pending login reserves capacity until its response is validated and stored", async () => {
  let loginCalls = 0;
  let releaseFirstBody;
  let signalFirstBody;
  const firstBodyStarted = new Promise((resolve) => {
    signalFirstBody = resolve;
  });
  const transport = async (upstreamRequest) => {
    if (new URL(upstreamRequest.url).pathname !== "/api/v1/auth/login") {
      return Response.json({ data: { status: "ok" } });
    }
    loginCalls += 1;
    if (loginCalls > 1) return managerLoginResponse();
    const stream = new ReadableStream({
      start(controller) {
        signalFirstBody();
        releaseFirstBody = () => {
          controller.enqueue(new TextEncoder().encode(JSON.stringify(managerLoginEnvelope())));
          controller.close();
        };
      },
    });
    return new Response(stream, { headers: { "content-type": "application/json" } });
  };
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport: transport,
    maxSessions: 1,
  });

  const firstLogin = bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "first", password: "a-valid-password" }),
    }),
  );
  await firstBodyStarted;
  const concurrent = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "second", password: "a-valid-password" }),
    }),
  );
  assert.equal(concurrent.status, 503);
  assert.equal((await concurrent.json()).errors[0].code, "SESSION_CAPACITY_REACHED");
  assert.equal(loginCalls, 1);

  releaseFirstBody();
  assert.equal((await firstLogin).status, 200);
});

test("local login is rate limited per trusted client and resets only after the configured window", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-17T00:00:00Z");
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    now: () => now,
    loginRateLimitWindowMs: 1_000,
    loginRateLimitMaxAttempts: 2,
  });
  const loginRequest = () =>
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    });

  assert.equal((await bff.handle(loginRequest(), { clientAddress: "192.0.2.10" })).status, 200);
  assert.equal((await bff.handle(loginRequest(), { clientAddress: "192.0.2.10" })).status, 200);
  const denied = await bff.handle(loginRequest(), { clientAddress: "192.0.2.10" });
  assert.equal(denied.status, 429);
  assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");
  assert.equal(denied.headers.get("retry-after"), "1");
  assert.equal(managerRequests.filter((entry) => entry.url === "/api/v1/auth/login").length, 2);

  assert.equal((await bff.handle(loginRequest(), { clientAddress: "192.0.2.11" })).status, 200);
  now += 1_001;
  assert.equal((await bff.handle(loginRequest(), { clientAddress: "192.0.2.10" })).status, 200);
});

test("local login applies an independent normalized account budget across clients", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-17T00:00:00Z");
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    now: () => now,
    loginRateLimitWindowMs: 60_000,
    loginRateLimitMaxAttempts: 100,
    loginAccountRateLimitWindowMs: 1_000,
    loginAccountRateLimitMaxAttempts: 2,
    rateLimitHashKey: Buffer.alloc(32, 0x5a),
  });
  const loginRequest = (username) =>
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password: "a-valid-password" }),
    });

  assert.equal(
    (await bff.handle(loginRequest(" Admin "), { clientAddress: "192.0.2.70" })).status,
    200,
  );
  assert.equal(
    (await bff.handle(loginRequest("ADMIN"), { clientAddress: "192.0.2.71" })).status,
    200,
  );
  const denied = await bff.handle(loginRequest("admin"), { clientAddress: "192.0.2.72" });
  assert.equal(denied.status, 429);
  const deniedText = await denied.text();
  assert.deepEqual(JSON.parse(deniedText), {
    errors: [{ code: "BFF_RATE_LIMITED", message: "too many requests; try again later" }],
  });
  assert.equal(deniedText.includes("admin"), false);
  assert.equal(deniedText.includes("account"), false);
  assert.equal(managerRequests.filter((entry) => entry.url === "/api/v1/auth/login").length, 2);

  assert.equal(
    (await bff.handle(loginRequest("operator"), { clientAddress: "192.0.2.73" })).status,
    200,
  );
  now += 1_001;
  assert.equal(
    (await bff.handle(loginRequest("admin"), { clientAddress: "192.0.2.74" })).status,
    200,
  );
});

test("non-ASCII login names share a conservative account budget", async () => {
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    loginRateLimitWindowMs: 60_000,
    loginRateLimitMaxAttempts: 100,
    loginAccountRateLimitWindowMs: 60_000,
    loginAccountRateLimitMaxAttempts: 1,
    rateLimitHashKey: Buffer.alloc(32, 0x5a),
  });
  const loginRequest = (username) =>
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password: "a-valid-password" }),
    });

  assert.equal(
    (await bff.handle(loginRequest("\u0130"), { clientAddress: "192.0.2.75" })).status,
    200,
  );
  const denied = await bff.handle(loginRequest("utilisateur-\u00e9"), {
    clientAddress: "192.0.2.76",
  });
  assert.equal(denied.status, 429);
  assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");
  assert.equal(
    (await bff.handle(loginRequest("operator"), { clientAddress: "192.0.2.77" })).status,
    200,
  );
});

test("OIDC login initiation shares the trusted-client login limiter", async () => {
  const oidc = fakeOidcClient();
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    loginRateLimitWindowMs: 60_000,
    loginRateLimitMaxAttempts: 1,
  });

  assert.equal(
    (await bff.handle(request("/api/v1/auth/oidc/login"), { clientAddress: "192.0.2.20" })).status,
    302,
  );
  const denied = await bff.handle(request("/api/v1/auth/oidc/login"), {
    clientAddress: "192.0.2.20",
  });
  assert.equal(denied.status, 429);
  assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");
  assert.equal(oidc.authorizationCalls, 1);
});

test("bootstrap creation shares the trusted-client login limiter", async () => {
  let bootstrapCalls = 0;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport: async (upstreamRequest) => {
      assert.equal(new URL(upstreamRequest.url).pathname, "/api/v1/auth/bootstrap");
      bootstrapCalls += 1;
      return Response.json({ data: { status: "created" } }, { status: 201 });
    },
    loginRateLimitWindowMs: 60_000,
    loginRateLimitMaxAttempts: 1,
  });
  const bootstrap = () =>
    request("/api/v1/auth/bootstrap", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    });

  assert.equal((await bff.handle(bootstrap(), { clientAddress: "192.0.2.21" })).status, 201);
  const denied = await bff.handle(bootstrap(), { clientAddress: "192.0.2.21" });
  assert.equal(denied.status, 429);
  assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");
  assert.equal(bootstrapCalls, 1);
});

test("authenticated API traffic is rate limited per opaque session while logout remains available", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-17T00:00:00Z");
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    now: () => now,
    apiRateLimitWindowMs: 1_000,
    apiRateLimitMaxRequests: 2,
  });
  const login = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
    { clientAddress: "192.0.2.30" },
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];

  const first = await bff.handle(request("/api/v1/auth/me", { cookie }), {
    clientAddress: "192.0.2.30",
  });
  const second = await bff.handle(request("/api/v1/auth/me", { cookie }), {
    clientAddress: "198.51.100.99",
  });
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  const managerCount = managerRequests.length;

  const denied = await bff.handle(request("/api/v1/auth/me", { cookie }), {
    clientAddress: "203.0.113.77",
  });
  assert.equal(denied.status, 429);
  assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");
  assert.equal(managerRequests.length, managerCount);

  now += 1_001;
  assert.equal(
    (
      await bff.handle(request("/api/v1/auth/me", { cookie }), {
        clientAddress: "203.0.113.77",
      })
    ).status,
    200,
  );
  const logout = await bff.handle(
    request("/api/v1/auth/logout", {
      method: "POST",
      cookie,
      csrf: first.headers.get("x-hexdns-csrf-token"),
      body: "{}",
    }),
    { clientAddress: "203.0.113.77" },
  );
  assert.equal(logout.status, 200);
  assert.match(logout.headers.get("set-cookie"), /Max-Age=0/);
});

test("shared session storage enforces login and API budgets across BFF handlers", async () => {
  const sessionStore = createMemoryBffSessionStore();
  const rateLimitHashKey = Buffer.alloc(32, 0x5a);
  const options = {
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    sessionStore,
    rateLimitHashKey,
    loginRateLimitWindowMs: 60_000,
    loginRateLimitMaxAttempts: 1,
    apiRateLimitWindowMs: 60_000,
    apiRateLimitMaxRequests: 1,
  };
  const first = createBffSessionHandler(options);
  const second = createBffSessionHandler(options);
  const loginRequest = () =>
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    });

  const login = await first.handle(loginRequest(), { clientAddress: "192.0.2.60" });
  assert.equal(login.status, 200);
  const deniedLogin = await second.handle(loginRequest(), { clientAddress: "192.0.2.60" });
  assert.equal(deniedLogin.status, 429);
  assert.equal((await deniedLogin.json()).errors[0].code, "BFF_RATE_LIMITED");

  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  assert.equal((await first.handle(request("/api/v1/auth/me", { cookie }))).status, 200);
  const deniedAPI = await second.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(deniedAPI.status, 429);
  assert.equal((await deniedAPI.json()).errors[0].code, "BFF_RATE_LIMITED");
});

test("shared rate-limit key rotation preserves one budget across active-key order", async () => {
  const sessionStore = createMemoryBffSessionStore();
  const oldKey = Buffer.alloc(32, 0x41);
  const newKey = Buffer.alloc(32, 0x42);
  const options = {
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    sessionStore,
    loginRateLimitWindowMs: 60_000,
    loginRateLimitMaxAttempts: 3,
    apiRateLimitWindowMs: 60_000,
    apiRateLimitMaxRequests: 2,
  };
  const oldOnly = createBffSessionHandler({ ...options, rateLimitHashKey: oldKey });
  const bridgeOldActive = createBffSessionHandler({
    ...options,
    rateLimitHashKeys: [oldKey, newKey],
  });
  const bridgeNewActive = createBffSessionHandler({
    ...options,
    rateLimitHashKeys: [newKey, oldKey],
  });
  const loginRequest = () =>
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    });
  const context = { clientAddress: "192.0.2.62" };

  const firstLogin = await oldOnly.handle(loginRequest(), context);
  assert.equal(firstLogin.status, 200);
  assert.equal((await bridgeOldActive.handle(loginRequest(), context)).status, 200);
  assert.equal((await bridgeNewActive.handle(loginRequest(), context)).status, 200);
  const denied = await bridgeOldActive.handle(loginRequest(), context);
  assert.equal(denied.status, 429);
  assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");

  const cookie = firstLogin.headers.get("set-cookie").split(";", 1)[0];
  assert.equal((await oldOnly.handle(request("/api/v1/auth/me", { cookie }))).status, 200);
  assert.equal((await bridgeOldActive.handle(request("/api/v1/auth/me", { cookie }))).status, 200);
  const deniedAPI = await bridgeNewActive.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(deniedAPI.status, 429);
  assert.equal((await deniedAPI.json()).errors[0].code, "BFF_RATE_LIMITED");
});

test("shared rate-limit identity key must be exactly 32 bytes", () => {
  for (const rateLimitHashKey of ["not-a-buffer", Buffer.alloc(31), Buffer.alloc(33)]) {
    assert.throws(
      () =>
        createBffSessionHandler({
          managerBaseUrl,
          allowedOrigin: consoleOrigin,
          managerTransport,
          rateLimitHashKey,
        }),
      /rateLimitHashKey.*32 bytes/,
    );
  }

  for (const rateLimitHashKeys of [
    [],
    [Buffer.alloc(32), Buffer.alloc(32)],
    [Buffer.alloc(31)],
    Array.from({ length: 5 }, (_, index) => Buffer.alloc(32, index + 1)),
  ]) {
    assert.throws(
      () =>
        createBffSessionHandler({
          managerBaseUrl,
          allowedOrigin: consoleOrigin,
          managerTransport,
          rateLimitHashKeys,
        }),
      /rateLimitHashKeys/,
    );
  }

  assert.throws(
    () =>
      createBffSessionHandler({
        managerBaseUrl,
        allowedOrigin: consoleOrigin,
        managerTransport,
        rateLimitHashKey: Buffer.alloc(32, 0x41),
        rateLimitHashKeys: [Buffer.alloc(32, 0x42)],
      }),
    /cannot both be configured/,
  );
});

test("shared rate-limit storage failure denies login before Manager receives credentials", async () => {
  managerRequests.length = 0;
  const shared = createMemoryBffSessionStore();
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    sessionStore: {
      ...shared,
      async consumeRateLimit() {
        throw new Error("database detail must not be returned");
      },
    },
  });

  const response = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
    { clientAddress: "192.0.2.61" },
  );
  assert.equal(response.status, 503);
  assert.equal((await response.json()).errors[0].code, "SESSION_STORE_UNAVAILABLE");
  assert.equal(managerRequests.length, 0);
});

test("account rate-limit storage failure denies login before Manager receives credentials", async () => {
  managerRequests.length = 0;
  const shared = createMemoryBffSessionStore();
  const consumedScopes = [];
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    sessionStore: {
      ...shared,
      async consumeRateLimit(values) {
        consumedScopes.push(values.scope);
        if (values.scope === "login_account") {
          throw new Error("database detail must not be returned");
        }
        return shared.consumeRateLimit(values);
      },
    },
  });

  const response = await bff.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
    { clientAddress: "192.0.2.63" },
  );
  assert.equal(response.status, 503);
  assert.equal((await response.json()).errors[0].code, "SESSION_STORE_UNAVAILABLE");
  assert.deepEqual(consumedScopes, ["login", "login_account"]);
  assert.equal(managerRequests.length, 0);
});

test("rate-limit key capacity fails closed instead of accepting unbounded client identities", async () => {
  let now = Date.parse("2026-07-17T00:00:00Z");
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    loginRateLimitWindowMs: 60_000,
    loginRateLimitMaxAttempts: 2,
    rateLimitMaxKeysPerLimiter: 1,
    now: () => now,
  });
  const loginRequest = () =>
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    });

  assert.equal((await bff.handle(loginRequest(), { clientAddress: "192.0.2.40" })).status, 200);
  const denied = await bff.handle(loginRequest(), { clientAddress: "192.0.2.41" });
  assert.equal(denied.status, 429);
  assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");

  now += 60_001;
  assert.equal((await bff.handle(loginRequest(), { clientAddress: "192.0.2.41" })).status, 200);
});

test("rate-limit configuration rejects zero, fractional, and unsafe integer values", () => {
  for (const [name, value] of [
    ["loginRateLimitWindowMs", 0],
    ["loginRateLimitMaxAttempts", 1.5],
    ["loginAccountRateLimitWindowMs", -1],
    ["loginAccountRateLimitMaxAttempts", Number.NaN],
    ["apiRateLimitWindowMs", -1],
    ["apiRateLimitMaxRequests", Number.MAX_SAFE_INTEGER + 1],
    ["rateLimitMaxKeysPerLimiter", Number.NaN],
  ]) {
    assert.throws(
      () =>
        createBffSessionHandler({
          managerBaseUrl,
          allowedOrigin: consoleOrigin,
          secureCookies: true,
          managerTransport,
          [name]: value,
        }),
      new RegExp(`${name} must be a positive integer`),
    );
  }
});

test("BFF session numeric options reject signed string values", () => {
  for (const [name, value] of [
    ["sessionAbsoluteTtlMs", "+900000"],
    ["sessionIdleTtlMs", "+300000"],
    ["maxSessions", "+10000"],
    ["loginRateLimitWindowMs", "+60000"],
    ["apiRateLimitMaxRequests", "+600"],
  ]) {
    assert.throws(
      () =>
        createBffSessionHandler({
          managerBaseUrl,
          allowedOrigin: consoleOrigin,
          secureCookies: true,
          managerTransport,
          [name]: value,
        }),
      new RegExp(`${name} must be a positive integer`),
    );
  }
});

test("insecure development cookies are rejected for an HTTPS public origin", () => {
  assert.throws(
    () =>
      createBffSessionHandler({
        managerBaseUrl,
        allowedOrigin: consoleOrigin,
        secureCookies: false,
        managerTransport,
      }),
    /secureCookies=false requires an http allowedOrigin/,
  );
});

test("node middleware ignores spoofed forwarding headers for login throttling", async (context) => {
  let middleware;
  const server = createServer((incoming, outgoing) => {
    void middleware(incoming, outgoing, () => {
      outgoing.statusCode = 404;
      outgoing.end();
    });
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));
  const address = server.address();
  assert.notEqual(address, null);
  assert.equal(typeof address, "object");
  const origin = `http://127.0.0.1:${address.port}`;
  middleware = createNodeBffMiddleware(
    createBffSessionHandler({
      managerBaseUrl,
      allowedOrigin: origin,
      secureCookies: false,
      managerTransport,
      loginRateLimitWindowMs: 60_000,
      loginRateLimitMaxAttempts: 2,
    }),
    { trustedProxyAddresses: ["192.0.2.200"] },
  );

  const login = (forwardedFor) =>
    fetch(`${origin}/api/v1/auth/login`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin,
        "x-forwarded-for": forwardedFor,
      },
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    });

  assert.equal((await login("192.0.2.1")).status, 200);
  assert.equal((await login("198.51.100.2")).status, 200);
  const denied = await login("203.0.113.3");
  assert.equal(denied.status, 429);
  assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");
});

test("trusted proxy configuration accepts only a bounded list of exact IP literals", () => {
  assert.deepEqual(parseTrustedProxyAddresses(undefined), []);
  assert.deepEqual(parseTrustedProxyAddresses(" 127.0.0.1, 2001:db8::10 "), [
    "127.0.0.1",
    "2001:db8::10",
  ]);

  for (const invalid of [
    "proxy.internal",
    "127.0.0.1/32",
    "127.0.0.1,",
    "127.0.0.1,127.0.0.1",
    Array.from({ length: 17 }, (_, index) => `192.0.2.${index + 1}`).join(","),
  ]) {
    assert.throws(() => parseTrustedProxyAddresses(invalid), /trusted proxy addresses/);
  }
});

test("trusted proxy mode separates clients only through one validated forwarded address", async (context) => {
  let middleware;
  const server = createServer((incoming, outgoing) => {
    void middleware(incoming, outgoing, () => {
      outgoing.statusCode = 404;
      outgoing.end();
    });
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));
  const address = server.address();
  assert.notEqual(address, null);
  assert.equal(typeof address, "object");
  const origin = `http://127.0.0.1:${address.port}`;
  middleware = createNodeBffMiddleware(
    createBffSessionHandler({
      managerBaseUrl,
      allowedOrigin: origin,
      secureCookies: false,
      managerTransport,
      loginRateLimitWindowMs: 60_000,
      loginRateLimitMaxAttempts: 2,
    }),
    {
      trustedProxyAddresses: ["127.0.0.1"],
    },
  );

  const login = (forwardedFor) =>
    fetch(`${origin}/api/v1/auth/login`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin,
        "x-forwarded-for": forwardedFor,
      },
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    });

  assert.equal((await login("192.0.2.10")).status, 200);
  assert.equal((await login("192.0.2.10")).status, 200);
  assert.equal((await login("198.51.100.20")).status, 200);
  const denied = await login("192.0.2.10");
  assert.equal(denied.status, 429);
  assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");
});

test("trusted proxy mode rejects missing or ambiguous identity before Manager credentials", async (context) => {
  managerRequests.length = 0;
  let middleware;
  const server = createServer((incoming, outgoing) => {
    void middleware(incoming, outgoing, () => {
      outgoing.statusCode = 404;
      outgoing.end();
    });
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));
  const address = server.address();
  assert.notEqual(address, null);
  assert.equal(typeof address, "object");
  const origin = `http://127.0.0.1:${address.port}`;
  middleware = createNodeBffMiddleware(
    createBffSessionHandler({
      managerBaseUrl,
      allowedOrigin: origin,
      secureCookies: false,
      managerTransport,
    }),
    { trustedProxyAddresses: ["127.0.0.1"] },
  );

  const login = (forwardedFor) => {
    const headers = { "content-type": "application/json", origin };
    if (forwardedFor !== undefined) headers["x-forwarded-for"] = forwardedFor;
    return fetch(`${origin}/api/v1/auth/login`, {
      method: "POST",
      headers,
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    });
  };

  for (const forwardedFor of [undefined, "not-an-ip", "192.0.2.10, 198.51.100.20"]) {
    const response = await login(forwardedFor);
    assert.equal(response.status, 400);
    assert.equal((await response.json()).errors[0].code, "BFF_PROXY_IDENTITY_INVALID");
  }
  assert.equal(managerRequests.length, 0);
});

test("oversized request bodies are rejected before reaching Manager", async () => {
  const transport = createManagerTransport({
    managerBaseUrl,
    maxBodyBytes: 64,
  });
  const response = await transport(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "x".repeat(128) }),
    }),
  );
  assert.equal(response.status, 413);
});

test("Manager mTLS transport requires and accepts a complete HTTPS client credential pair", (context) => {
  assert.throws(
    () =>
      createManagerTransport({
        managerBaseUrl: "https://manager.test",
        clientCertificateFile: "/unused/client.crt",
      }),
    /client certificate and key files must be configured together/,
  );
  assert.throws(
    () =>
      createManagerTransport({
        managerBaseUrl: "https://manager.test",
        clientKeyFile: "/unused/client.key",
      }),
    /client certificate and key files must be configured together/,
  );
  assert.throws(
    () =>
      createManagerTransport({
        managerBaseUrl: "http://manager.test",
        clientCertificateFile: "/unused/client.crt",
        clientKeyFile: "/unused/client.key",
      }),
    /client certificates require an HTTPS Manager URL/,
  );

  const tlsDirectory = mkdtempSync(join(tmpdir(), "hexdns-manager-mtls-"));
  context.after(() => rmSync(tlsDirectory, { recursive: true, force: true }));
  const { certificateFile, keyFile } = createManagerClientCredentialPair(
    tlsDirectory,
    "hexdns-bff-client",
  );

  const transport = createManagerTransport({
    managerBaseUrl: "https://manager.test",
    clientCertificateFile: certificateFile,
    clientKeyFile: keyFile,
  });
  assert.equal(typeof transport, "function");
  assert.equal(typeof transport.reload, "function");
});

test("Manager mTLS transport reload retains the last valid bundle after a bad replacement", (context) => {
  const tlsDirectory = mkdtempSync(join(tmpdir(), "hexdns-manager-mtls-reload-"));
  context.after(() => rmSync(tlsDirectory, { recursive: true, force: true }));
  const first = createManagerClientCredentialPair(tlsDirectory, "hexdns-bff-client-reload");
  const transport = createManagerTransport({
    managerBaseUrl: "https://manager.test",
    clientCertificateFile: first.certificateFile,
    clientKeyFile: first.keyFile,
  });

  const replacement = createManagerClientCredentialPair(
    tlsDirectory,
    "hexdns-bff-client-replacement",
  );
  writeFileSync(first.certificateFile, readFileSync(replacement.certificateFile));
  writeFileSync(first.keyFile, readFileSync(replacement.keyFile), { mode: 0o600 });
  assert.doesNotThrow(() => transport.reload());

  writeFileSync(first.certificateFile, "not-a-certificate");
  assert.throws(
    () => transport.reload(),
    /^ManagerClientCredentialError: Manager client certificate and key must be a valid current pair$/,
  );

  writeFileSync(first.certificateFile, readFileSync(replacement.certificateFile));
  assert.doesNotThrow(() => transport.reload());
});

test("Manager mTLS transport rejects malformed or mismatched client credentials at startup", (context) => {
  const tlsDirectory = mkdtempSync(join(tmpdir(), "hexdns-manager-mtls-invalid-pair-"));
  context.after(() => rmSync(tlsDirectory, { recursive: true, force: true }));
  const first = createManagerClientCredentialPair(tlsDirectory, "hexdns-bff-client-first");
  const second = createManagerClientCredentialPair(tlsDirectory, "hexdns-bff-client-second");

  assert.throws(
    () =>
      createManagerTransport({
        managerBaseUrl: "https://manager.test",
        clientCertificateFile: first.certificateFile,
        clientKeyFile: second.keyFile,
      }),
    /^ManagerClientCredentialError: Manager client certificate and key must be a valid current pair$/,
  );

  writeFileSync(first.certificateFile, "not-a-certificate");
  assert.throws(
    () =>
      createManagerTransport({
        managerBaseUrl: "https://manager.test",
        clientCertificateFile: first.certificateFile,
        clientKeyFile: first.keyFile,
      }),
    /^ManagerClientCredentialError: Manager client certificate and key must be a valid current pair$/,
  );
});

test("Manager mTLS transport rejects a client certificate outside its validity window", (context) => {
  const tlsDirectory = mkdtempSync(join(tmpdir(), "hexdns-manager-mtls-validity-"));
  context.after(() => rmSync(tlsDirectory, { recursive: true, force: true }));
  const { certificateFile, keyFile } = createManagerClientCredentialPair(
    tlsDirectory,
    "hexdns-bff-client-validity",
  );
  const certificate = new X509Certificate(readFileSync(certificateFile));
  const validFrom = Date.parse(certificate.validFrom);
  const validTo = Date.parse(certificate.validTo);
  assert.equal(Number.isFinite(validFrom), true);
  assert.equal(Number.isFinite(validTo), true);

  const dateNow = context.mock.method(Date, "now", () => validFrom - 1_000);
  const createTransport = () =>
    createManagerTransport({
      managerBaseUrl: "https://manager.test",
      clientCertificateFile: certificateFile,
      clientKeyFile: keyFile,
    });
  assert.throws(
    createTransport,
    /^ManagerClientCredentialError: Manager client certificate and key must be a valid current pair$/,
  );

  dateNow.mock.mockImplementation(() => validTo + 1_000);
  assert.throws(
    createTransport,
    /^ManagerClientCredentialError: Manager client certificate and key must be a valid current pair$/,
  );
});

test("Manager mTLS transport rejects a serverAuth-only client certificate", (context) => {
  const tlsDirectory = mkdtempSync(join(tmpdir(), "hexdns-manager-mtls-server-auth-"));
  context.after(() => rmSync(tlsDirectory, { recursive: true, force: true }));
  const { certificateFile, keyFile } = createManagerClientCredentialPair(
    tlsDirectory,
    "hexdns-bff-server-only",
    { extendedKeyUsage: "serverAuth" },
  );

  assert.throws(
    () =>
      createManagerTransport({
        managerBaseUrl: "https://manager.test",
        clientCertificateFile: certificateFile,
        clientKeyFile: keyFile,
      }),
    /^ManagerClientCredentialError: Manager client certificate and key must be a valid current pair$/,
  );
});

test("Manager mTLS transport rejects a client certificate without explicit EKU", (context) => {
  const tlsDirectory = mkdtempSync(join(tmpdir(), "hexdns-manager-mtls-no-eku-"));
  context.after(() => rmSync(tlsDirectory, { recursive: true, force: true }));
  const { certificateFile, keyFile } = createManagerClientCredentialPair(
    tlsDirectory,
    "hexdns-bff-no-eku",
    { extendedKeyUsage: "" },
  );

  assert.throws(
    () =>
      createManagerTransport({
        managerBaseUrl: "https://manager.test",
        clientCertificateFile: certificateFile,
        clientKeyFile: keyFile,
      }),
    /^ManagerClientCredentialError: Manager client certificate and key must be a valid current pair$/,
  );
});

test("Manager mTLS transport rejects a CA-marked client certificate", (context) => {
  const tlsDirectory = mkdtempSync(join(tmpdir(), "hexdns-manager-mtls-ca-leaf-"));
  context.after(() => rmSync(tlsDirectory, { recursive: true, force: true }));
  const { certificateFile, keyFile } = createManagerClientCredentialPair(
    tlsDirectory,
    "hexdns-bff-ca-client",
    {
      basicConstraints: "critical,CA:TRUE",
      keyUsage: "critical,digitalSignature,keyCertSign,cRLSign",
    },
  );

  assert.throws(
    () =>
      createManagerTransport({
        managerBaseUrl: "https://manager.test",
        clientCertificateFile: certificateFile,
        clientKeyFile: keyFile,
      }),
    /^ManagerClientCredentialError: Manager client certificate and key must be a valid current pair$/,
  );
});

test("Manager mTLS transport rejects an exposed client private key at startup", (context) => {
  const tlsDirectory = mkdtempSync(join(tmpdir(), "hexdns-manager-mtls-exposed-"));
  context.after(() => rmSync(tlsDirectory, { recursive: true, force: true }));
  const certificateFile = join(tlsDirectory, "client.crt");
  const keyFile = join(tlsDirectory, "client.key");
  writeFileSync(certificateFile, "test-client-certificate");
  writeFileSync(keyFile, "test-client-key", { mode: 0o600 });
  chmodSync(keyFile, 0o644);

  assert.throws(
    () =>
      createManagerTransport({
        managerBaseUrl: "https://manager.test",
        clientCertificateFile: certificateFile,
        clientKeyFile: keyFile,
      }),
    /client key file must not be accessible to group or other users/,
  );
});

test("Manager mTLS transport rejects a symlink client private key at startup", (context) => {
  const tlsDirectory = mkdtempSync(join(tmpdir(), "hexdns-manager-mtls-symlink-"));
  context.after(() => rmSync(tlsDirectory, { recursive: true, force: true }));
  const certificateFile = join(tlsDirectory, "client.crt");
  const keyTargetFile = join(tlsDirectory, "client-target.key");
  const keyFile = join(tlsDirectory, "client.key");
  writeFileSync(certificateFile, "test-client-certificate");
  writeFileSync(keyTargetFile, "test-client-key", { mode: 0o600 });
  symlinkSync(keyTargetFile, keyFile);

  assert.throws(
    () =>
      createManagerTransport({
        managerBaseUrl: "https://manager.test",
        clientCertificateFile: certificateFile,
        clientKeyFile: keyFile,
      }),
    /client key file must be a bounded regular non-symlink file/,
  );
});

test("Manager mTLS transport rejects an empty or oversized client private key at startup", (context) => {
  const tlsDirectory = mkdtempSync(join(tmpdir(), "hexdns-manager-mtls-bounds-"));
  context.after(() => rmSync(tlsDirectory, { recursive: true, force: true }));
  const certificateFile = join(tlsDirectory, "client.crt");
  const keyFile = join(tlsDirectory, "client.key");
  writeFileSync(certificateFile, "test-client-certificate");
  writeFileSync(keyFile, "", { mode: 0o600 });

  const createTransport = () =>
    createManagerTransport({
      managerBaseUrl: "https://manager.test",
      clientCertificateFile: certificateFile,
      clientKeyFile: keyFile,
    });
  assert.throws(createTransport, /client key file must be a bounded regular non-symlink file/);

  writeFileSync(keyFile, Buffer.alloc(64 * 1024 + 1, "x"), { mode: 0o600 });
  assert.throws(createTransport, /client key file must be a bounded regular non-symlink file/);
});

test("OIDC login binds state to a short-lived HttpOnly transaction cookie and stores all tokens server-side", async () => {
  managerRequests.length = 0;
  const oidc = fakeOidcClient();
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
  });

  const start = await bff.handle(request("/api/v1/auth/oidc/login"));
  assert.equal(start.status, 302);
  assert.equal(start.headers.get("location"), "https://keycloak.test/authorize");
  const transactionCookie = start.headers.get("set-cookie");
  assert.match(transactionCookie, /^__Host-hexdns_oidc=[A-Za-z0-9_-]+;/);
  assert.match(transactionCookie, /HttpOnly/);
  assert.match(transactionCookie, /Secure/);
  assert.match(transactionCookie, /SameSite=Lax/);
  assert.match(transactionCookie, /Max-Age=300/);
  assert.match(oidc.authorization.state, /^[A-Za-z0-9_-]{32,}$/);
  assert.match(oidc.authorization.nonce, /^[A-Za-z0-9_-]{32,}$/);
  assert.match(oidc.authorization.codeChallenge, /^[A-Za-z0-9_-]{43}$/);

  const callback = await bff.handle(
    request(
      `/api/v1/auth/oidc/callback?code=authorization-code&state=${oidc.authorization.state}`,
      { cookie: transactionCookie.split(";", 1)[0] },
    ),
  );
  assert.equal(callback.status, 303);
  assert.equal(callback.headers.get("location"), "/overview");
  const sessionCookie = callback.headers
    .getSetCookie()
    .find((value) => value.startsWith("__Host-hexdns_session="));
  assert.ok(sessionCookie);
  assert.equal(callback.headers.get("x-hexdns-csrf-token"), null);
  for (const secret of [oidc.accessToken, oidc.refreshToken, oidc.idToken]) {
    assert.equal(
      [...callback.headers].some((entry) => entry.join(":").includes(secret)),
      false,
    );
  }

  const browserCookie = sessionCookie.split(";", 1)[0];
  const me = await bff.handle(request("/api/v1/auth/me", { cookie: browserCookie }));
  assert.equal(me.status, 200);
  assert.equal(managerRequests.at(-1).authorization, `Bearer ${oidc.accessToken}`);
});

test("OIDC step-up freshness configuration is explicit and bounded by the session lifetime", () => {
  const base = {
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
  };
  assert.throws(
    () => createBffSessionHandler({ ...base, oidcStepUpMaxAgeMs: 120_000 }),
    /requires OIDC/,
  );
  assert.throws(
    () =>
      createBffSessionHandler({
        ...base,
        authMode: "oidc",
        oidcClient: fakeOidcClient(),
        oidcStepUpMaxAgeMs: 0,
      }),
    /positive integer/,
  );
  assert.throws(
    () =>
      createBffSessionHandler({
        ...base,
        authMode: "oidc",
        oidcClient: fakeOidcClient(),
        sessionAbsoluteTtlMs: 60_000,
        oidcStepUpMaxAgeMs: 60_001,
      }),
    /must not exceed the session lifetime/,
  );
});

test("OIDC authentication assurance caps the opaque browser and encrypted server session", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-15T00:00:00Z");
  const oidc = fakeOidcClient({ now: () => now });
  oidc.acr = "urn:hexdns:assurance:mfa";
  oidc.amr = ["pwd", "otp"];
  oidc.authenticatedAt = now - 60_000;
  oidc.assuranceExpiresAt = now + 30_000;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    now: () => now,
    sessionAbsoluteTtlMs: 900_000,
    sessionIdleTtlMs: 300_000,
  });

  const { callback, cookie } = await completeOidcLogin(bff, oidc);
  const sessionCookie = callback.headers
    .getSetCookie()
    .find((value) => value.startsWith("__Host-hexdns_session="));
  assert.match(sessionCookie, /Max-Age=30(?:;|$)/);

  now += 31_000;
  const expired = await bff.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(expired.status, 401);
  assert.equal((await expired.json()).errors[0].code, "SESSION_REQUIRED");
  assert.match(expired.headers.get("set-cookie"), /Max-Age=0/);
  assert.equal(managerRequests.length, 0);
});

test("OIDC refresh cannot extend the original authentication assurance deadline", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-15T00:00:00Z");
  const initialAssuranceExpiresAt = now + 60_000;
  const oidc = fakeOidcClient({ now: () => now });
  oidc.acr = "urn:hexdns:assurance:mfa";
  oidc.amr = ["pwd", "otp"];
  oidc.authenticatedAt = now - 60_000;
  oidc.assuranceExpiresAt = initialAssuranceExpiresAt;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    now: () => now,
    oidcRefreshSkewMs: 5_000,
    sessionAbsoluteTtlMs: 900_000,
    sessionIdleTtlMs: 300_000,
  });

  const { cookie } = await completeOidcLogin(bff, oidc);
  now += 56_000;
  oidc.authenticatedAt = now;
  oidc.assuranceExpiresAt = now + 300_000;
  const refreshed = await bff.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(refreshed.status, 200);
  assert.equal(oidc.refreshCalls, 1);

  const forwardedAfterRefresh = managerRequests.length;
  now = initialAssuranceExpiresAt + 1;
  const expired = await bff.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(expired.status, 401);
  assert.equal((await expired.json()).errors[0].code, "SESSION_REQUIRED");
  assert.match(expired.headers.get("set-cookie"), /Max-Age=0/);
  assert.equal(managerRequests.length, forwardedAfterRefresh);
});

test("stale OIDC browser mutations require step-up before Manager transport while reads continue", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-18T00:00:00Z");
  const oidc = fakeOidcClient({ now: () => now });
  oidc.authenticatedAt = now - 121_000;
  oidc.assuranceExpiresAt = now + 300_000;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    oidcStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const { cookie } = await completeOidcLogin(bff, oidc);
  const me = await bff.handle(request("/api/v1/auth/me", { cookie }));
  const csrf = me.headers.get("x-hexdns-csrf-token");
  const afterRead = managerRequests.length;

  const staleWrite = await bff.handle(
    request("/api/v1/zones/example.test/records", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ name: "api", type: "A", ttl: 300, value: "10.20.30.40" }),
    }),
  );

  assert.equal(staleWrite.status, 428);
  assert.equal((await staleWrite.json()).errors[0].code, "OIDC_STEP_UP_REQUIRED");
  assert.equal(staleWrite.headers.get("location"), "/api/v1/auth/oidc/step-up");
  assert.equal(managerRequests.length, afterRead);
});

test("OIDC step-up rotates only server-side tokens without revoking the active provider grant", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-18T00:00:00Z");
  const oidc = fakeOidcClient({ now: () => now });
  oidc.authenticatedAt = now - 121_000;
  oidc.assuranceExpiresAt = now + 300_000;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    oidcStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const { cookie } = await completeOidcLogin(bff, oidc);
  const me = await bff.handle(request("/api/v1/auth/me", { cookie }));
  const csrf = me.headers.get("x-hexdns-csrf-token");
  const managerCountBeforeStepUp = managerRequests.length;

  const start = await bff.handle(
    request("/api/v1/auth/oidc/step-up?return_to=%2Fzones%3Fview%3Dactive", { cookie }),
  );
  assert.equal(start.status, 302);
  assert.equal(start.headers.get("location"), "https://keycloak.test/authorize");
  assert.equal(oidc.authorization.forceReauthentication, true);
  const transactionCookie = start.headers.get("set-cookie").split(";", 1)[0];

  oidc.accessToken = "rotated-keycloak-access-token";
  oidc.refreshToken = "rotated-keycloak-refresh-token";
  oidc.idToken = "rotated-keycloak-id-token";
  oidc.authenticatedAt = now;
  oidc.assuranceExpiresAt = now + 300_000;
  const callbackPath = `/api/v1/auth/oidc/callback?code=step-up-code&state=${oidc.authorization.state}`;
  const callback = await bff.handle(request(callbackPath, { cookie: transactionCookie }));

  assert.equal(callback.status, 303);
  assert.equal(callback.headers.get("location"), "/zones?view=active");
  assert.equal(
    callback.headers.getSetCookie().some((value) => value.startsWith("__Host-hexdns_session=")),
    false,
  );
  assert.equal(managerRequests.length, managerCountBeforeStepUp);
  assert.deepEqual(oidc.revocations, []);

  const retry = await bff.handle(
    request("/api/v1/zones/example.test/records", {
      method: "POST",
      cookie,
      csrf,
      body: JSON.stringify({ name: "api", type: "A", ttl: 300, value: "10.20.30.40" }),
    }),
  );
  assert.equal(retry.status, 200);
  assert.equal(managerRequests.at(-1).authorization, "Bearer rotated-keycloak-access-token");

  const replay = await bff.handle(request(callbackPath, { cookie: transactionCookie }));
  assert.equal(replay.status, 400);
  assert.equal((await replay.json()).errors[0].code, "OIDC_STATE_INVALID");

  const mismatchStart = await bff.handle(
    request("/api/v1/auth/oidc/step-up?return_to=%2Fzones", { cookie }),
  );
  const mismatchTransactionCookie = mismatchStart.headers.get("set-cookie").split(";", 1)[0];
  const exchangesBeforeMismatch = oidc.exchangeCalls;
  const mismatchCallback = await bff.handle(
    request(`/api/v1/auth/oidc/callback?code=mismatch-code&state=${oidc.authorization.state}`, {
      cookie: `__Host-hexdns_session=${"d".repeat(43)}; ${mismatchTransactionCookie}`,
    }),
  );
  assert.equal(mismatchCallback.status, 400);
  assert.equal((await mismatchCallback.json()).errors[0].code, "OIDC_STATE_INVALID");
  assert.equal(oidc.exchangeCalls, exchangesBeforeMismatch);

  const malformedStart = await bff.handle(
    request("/api/v1/auth/oidc/step-up?return_to=%2Fzones", { cookie }),
  );
  const malformedTransactionCookie = malformedStart.headers.get("set-cookie").split(";", 1)[0];
  const exchangesBeforeMalformed = oidc.exchangeCalls;
  const malformedCallback = await bff.handle(
    request(`/api/v1/auth/oidc/callback?code=malformed-code&state=${oidc.authorization.state}`, {
      cookie: `__Host-hexdns_session=short; ${malformedTransactionCookie}`,
    }),
  );
  assert.equal(malformedCallback.status, 400);
  assert.equal((await malformedCallback.json()).errors[0].code, "OIDC_STATE_INVALID");
  assert.equal(oidc.exchangeCalls, exchangesBeforeMalformed);
});

test("OIDC step-up rejects identity substitution and preserves the original read session", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-18T00:00:00Z");
  const oidc = fakeOidcClient({ now: () => now });
  oidc.authenticatedAt = now - 121_000;
  oidc.assuranceExpiresAt = now + 300_000;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    oidcStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const { cookie } = await completeOidcLogin(bff, oidc);
  const start = await bff.handle(request("/api/v1/auth/oidc/step-up", { cookie }));
  const transactionCookie = start.headers.get("set-cookie").split(";", 1)[0];

  oidc.subject = "substituted-subject";
  oidc.accessToken = "substituted-access-token";
  oidc.refreshToken = "substituted-refresh-token";
  oidc.authenticatedAt = now;
  oidc.assuranceExpiresAt = now + 300_000;
  const callback = await bff.handle(
    request(`/api/v1/auth/oidc/callback?code=code&state=${oidc.authorization.state}`, {
      cookie: `${cookie}; ${transactionCookie}`,
    }),
  );

  assert.equal(callback.status, 403);
  assert.equal((await callback.json()).errors[0].code, "OIDC_STEP_UP_IDENTITY_MISMATCH");
  assert.deepEqual(oidc.revocations.at(-1), {
    accessToken: "substituted-access-token",
    refreshToken: "substituted-refresh-token",
  });
  oidc.subject = "subject-1";
  assert.equal((await bff.handle(request("/api/v1/auth/me", { cookie }))).status, 200);
  assert.equal(managerRequests.at(-1).authorization, "Bearer keycloak-access-token");
});

test("OIDC step-up rejects a provider callback that did not establish fresh authentication", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-18T00:00:00Z");
  const oidc = fakeOidcClient({ now: () => now });
  oidc.authenticatedAt = now - 121_000;
  oidc.assuranceExpiresAt = now + 300_000;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    oidcStepUpMaxAgeMs: 120_000,
    now: () => now,
  });
  const { cookie } = await completeOidcLogin(bff, oidc);
  const start = await bff.handle(request("/api/v1/auth/oidc/step-up", { cookie }));
  const transactionCookie = start.headers.get("set-cookie").split(";", 1)[0];

  oidc.accessToken = "stale-step-up-access-token";
  oidc.refreshToken = "stale-step-up-refresh-token";
  oidc.authenticatedAt = now - 120_001;
  const callback = await bff.handle(
    request(`/api/v1/auth/oidc/callback?code=code&state=${oidc.authorization.state}`, {
      cookie: `${cookie}; ${transactionCookie}`,
    }),
  );

  assert.equal(callback.status, 401);
  assert.equal((await callback.json()).errors[0].code, "OIDC_STEP_UP_FAILED");
  assert.deepEqual(oidc.revocations.at(-1), {
    accessToken: "stale-step-up-access-token",
    refreshToken: "stale-step-up-refresh-token",
  });
  assert.equal((await bff.handle(request("/api/v1/auth/me", { cookie }))).status, 200);
  assert.equal(managerRequests.at(-1).authorization, "Bearer keycloak-access-token");
});

test("OIDC step-up rejects cross-origin and malformed return paths before provider redirect", async () => {
  const oidc = fakeOidcClient();
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    oidcStepUpMaxAgeMs: 120_000,
  });
  const { cookie } = await completeOidcLogin(bff, oidc);
  const priorAuthorizationCalls = oidc.authorizationCalls;

  const crossOrigin = await bff.handle(
    request("/api/v1/auth/oidc/step-up", {
      cookie,
      origin: "https://attacker.test",
    }),
  );
  assert.equal(crossOrigin.status, 403);
  assert.equal((await crossOrigin.json()).errors[0].code, "ORIGIN_FORBIDDEN");

  for (const returnTo of ["https://attacker.test/", "//attacker.test/", "/api/v1/auth/logout"]) {
    const response = await bff.handle(
      request(`/api/v1/auth/oidc/step-up?return_to=${encodeURIComponent(returnTo)}`, { cookie }),
    );
    assert.equal(response.status, 400);
    assert.equal((await response.json()).errors[0].code, "OIDC_STEP_UP_RETURN_INVALID");
  }
  assert.equal(oidc.authorizationCalls, priorAuthorizationCalls);
});

test("authentication mode discovery exposes configuration but never provider tokens", async () => {
  const oidc = fakeOidcClient();
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
  });
  const response = await bff.handle(request("/api/v1/auth/config"));
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { data: { mode: "oidc" } });
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("set-cookie"), null);
});

test("OIDC callback rejects missing, mismatched, and replayed browser-bound state", async () => {
  const oidc = fakeOidcClient();
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
  });
  const start = await bff.handle(request("/api/v1/auth/oidc/login"));
  const cookie = start.headers.get("set-cookie").split(";", 1)[0];

  const missingCookie = await bff.handle(
    request(`/api/v1/auth/oidc/callback?code=code&state=${oidc.authorization.state}`),
  );
  assert.equal(missingCookie.status, 400);
  assert.equal((await missingCookie.json()).errors[0].code, "OIDC_STATE_INVALID");

  const mismatched = await bff.handle(
    request("/api/v1/auth/oidc/callback?code=code&state=attacker-state", { cookie }),
  );
  assert.equal(mismatched.status, 400);

  const restarted = await bff.handle(request("/api/v1/auth/oidc/login"));
  const restartedCookie = restarted.headers.get("set-cookie").split(";", 1)[0];
  const accepted = await bff.handle(
    request(`/api/v1/auth/oidc/callback?code=code&state=${oidc.authorization.state}`, {
      cookie: restartedCookie,
    }),
  );
  assert.equal(accepted.status, 303);
  const replay = await bff.handle(
    request(`/api/v1/auth/oidc/callback?code=code&state=${oidc.authorization.state}`, { cookie }),
  );
  assert.equal(replay.status, 400);
  assert.equal(oidc.exchangeCalls, 1);
});

test("OIDC callback preserves provider rejection after validating browser-bound state", async () => {
  const oidc = fakeOidcClient();
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
  });
  const start = await bff.handle(request("/api/v1/auth/oidc/login"));
  const cookie = start.headers.get("set-cookie").split(";", 1)[0];
  const rejected = await bff.handle(
    request(`/api/v1/auth/oidc/callback?error=access_denied&state=${oidc.authorization.state}`, {
      cookie,
    }),
  );
  assert.equal(rejected.status, 401);
  assert.equal((await rejected.json()).errors[0].code, "OIDC_LOGIN_FAILED");
  assert.equal(oidc.exchangeCalls, 0);
  assert.match(rejected.headers.get("set-cookie"), /Max-Age=0/);
});

test("OIDC access tokens refresh once on the server and refresh failure revokes the browser session", async () => {
  let now = Date.parse("2026-07-15T00:00:00Z");
  const oidc = fakeOidcClient({ now: () => now });
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    now: () => now,
    oidcRefreshSkewMs: 5_000,
  });
  const { cookie } = await completeOidcLogin(bff, oidc);

  now += 56_000;
  const refreshed = await bff.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(refreshed.status, 200);
  assert.equal(oidc.refreshCalls, 1);
  assert.equal(
    managerRequests.at(-1).authorization,
    ["Bearer", "rotated-keycloak-access-token"].join(" "),
  );

  oidc.failRefresh = true;
  now += 56_000;
  const expired = await bff.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(expired.status, 401);
  assert.equal((await expired.json()).errors[0].code, "SESSION_REFRESH_FAILED");
  assert.match(expired.headers.get("set-cookie"), /Max-Age=0/);
  assert.deepEqual(oidc.revoked, {
    accessToken: "rotated-keycloak-access-token",
    refreshToken: "rotated-keycloak-refresh-token",
  });
});

test("OIDC invalid-grant containment revokes every server-held session for the identity", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-17T00:00:00Z");
  const oidc = fakeOidcClient({ now: () => now });
  const securityEvents = [];
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    onSecurityEvent: async (event) => securityEvents.push(event),
    now: () => now,
    oidcRefreshSkewMs: 5_000,
  });
  const first = await completeOidcLogin(bff, oidc);
  const second = await completeOidcLogin(bff, oidc);

  oidc.rejectRefreshToken = true;
  now += 56_000;
  const rejected = await bff.handle(request("/api/v1/auth/me", { cookie: first.cookie }));
  assert.equal(rejected.status, 401);
  assert.equal((await rejected.json()).errors[0].code, "SESSION_REFRESH_FAILED");
  assert.match(rejected.headers.get("set-cookie"), /Max-Age=0/);

  const related = await bff.handle(request("/api/v1/auth/me", { cookie: second.cookie }));
  assert.equal(related.status, 401);
  assert.equal((await related.json()).errors[0].code, "SESSION_REQUIRED");
  assert.equal(managerRequests.length, 0);
  assert.equal(oidc.revocations.length, 2);
  assert.deepEqual(
    oidc.revocations.map(({ refreshToken }) => refreshToken),
    [oidc.refreshToken, oidc.refreshToken],
  );
  assert.deepEqual(securityEvents, [
    {
      eventType: "bff.oidc.invalid_grant_containment",
      affectedSessionCount: 2,
    },
  ]);
  assert.equal(Object.isFrozen(securityEvents[0]), true);
  const serializedEvent = JSON.stringify(securityEvents);
  for (const sensitiveValue of [
    oidc.issuer,
    oidc.subject,
    oidc.accessToken,
    oidc.refreshToken,
    oidc.idToken,
    first.cookie,
    second.cookie,
  ]) {
    assert.equal(serializedEvent.includes(sensitiveValue), false);
  }
});

test("ordinary OIDC refresh failure removes only the requesting session", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-17T00:00:00Z");
  const oidc = fakeOidcClient({ now: () => now });
  const securityEvents = [];
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    onSecurityEvent: async (event) => securityEvents.push(event),
    now: () => now,
    oidcRefreshSkewMs: 5_000,
  });
  const first = await completeOidcLogin(bff, oidc);
  const second = await completeOidcLogin(bff, oidc);

  oidc.failRefresh = true;
  now += 56_000;
  const failed = await bff.handle(request("/api/v1/auth/me", { cookie: first.cookie }));
  assert.equal(failed.status, 401);
  assert.equal((await failed.json()).errors[0].code, "SESSION_REFRESH_FAILED");
  assert.equal(oidc.revocations.length, 1);

  oidc.failRefresh = false;
  const retained = await bff.handle(request("/api/v1/auth/me", { cookie: second.cookie }));
  assert.equal(retained.status, 200);
  assert.equal(oidc.refreshCalls, 2);
  assert.equal(managerRequests.length, 1);
  assert.deepEqual(securityEvents, []);
});

test("OIDC containment and provider cleanup continue when the security event sink fails", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-17T00:00:00Z");
  const oidc = fakeOidcClient({ now: () => now });
  let securityEventCalls = 0;
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    onSecurityEvent: async () => {
      securityEventCalls += 1;
      throw new Error("security event sink unavailable");
    },
    now: () => now,
    oidcRefreshSkewMs: 5_000,
  });
  const first = await completeOidcLogin(bff, oidc);
  const second = await completeOidcLogin(bff, oidc);

  oidc.rejectRefreshToken = true;
  now += 56_000;
  const rejected = await bff.handle(request("/api/v1/auth/me", { cookie: first.cookie }));

  assert.equal(rejected.status, 401);
  assert.equal((await rejected.json()).errors[0].code, "SESSION_REFRESH_FAILED");
  assert.match(rejected.headers.get("set-cookie"), /Max-Age=0/);
  assert.equal(securityEventCalls, 1);
  assert.equal(oidc.revocations.length, 2);
  const related = await bff.handle(request("/api/v1/auth/me", { cookie: second.cookie }));
  assert.equal(related.status, 401);
  assert.equal((await related.json()).errors[0].code, "SESSION_REQUIRED");
});

test("OIDC invalid-grant containment does not remove a different subject", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-17T00:00:00Z");
  const oidc = fakeOidcClient({ now: () => now });
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    now: () => now,
    oidcRefreshSkewMs: 5_000,
  });
  const first = await completeOidcLogin(bff, oidc);
  oidc.subject = "subject-2";
  const unrelated = await completeOidcLogin(bff, oidc);

  oidc.rejectRefreshToken = true;
  now += 56_000;
  assert.equal(
    (await bff.handle(request("/api/v1/auth/me", { cookie: first.cookie }))).status,
    401,
  );

  oidc.rejectRefreshToken = false;
  const retained = await bff.handle(request("/api/v1/auth/me", { cookie: unrelated.cookie }));
  assert.equal(retained.status, 200);
  assert.equal(managerRequests.length, 1);
});

test("OIDC logout revokes provider tokens server-side without returning them to the browser", async () => {
  const oidc = fakeOidcClient();
  const bff = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
  });
  const { cookie } = await completeOidcLogin(bff, oidc);
  const me = await bff.handle(request("/api/v1/auth/me", { cookie }));
  const logout = await bff.handle(
    request("/api/v1/auth/logout", {
      method: "POST",
      cookie,
      csrf: me.headers.get("x-hexdns-csrf-token"),
      body: "{}",
    }),
  );
  assert.equal(logout.status, 200);
  assert.deepEqual(oidc.revoked, {
    accessToken: oidc.accessToken,
    refreshToken: oidc.refreshToken,
  });
  const body = await logout.text();
  assert.equal(body.includes(oidc.accessToken), false);
  assert.equal(body.includes(oidc.refreshToken), false);
});

test("a shared store preserves local sessions across handlers and distributes logout revocation", async () => {
  managerRequests.length = 0;
  const sessionStore = createMemoryBffSessionStore();
  const first = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    sessionStore,
  });
  const second = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    sessionStore,
  });

  const login = await first.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const csrf = login.headers.get("x-hexdns-csrf-token");

  assert.equal((await second.handle(request("/api/v1/auth/me", { cookie }))).status, 200);
  assert.equal(
    (
      await second.handle(
        request("/api/v1/auth/logout", { method: "POST", cookie, csrf, body: "{}" }),
      )
    ).status,
    200,
  );
  assert.equal((await first.handle(request("/api/v1/auth/me", { cookie }))).status, 401);
});

test("an OIDC transaction is one-time and can complete on a different BFF handler", async () => {
  const sessionStore = createMemoryBffSessionStore();
  const oidc = fakeOidcClient();
  const options = {
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    sessionStore,
  };
  const first = createBffSessionHandler(options);
  const second = createBffSessionHandler(options);

  const start = await first.handle(request("/api/v1/auth/oidc/login"));
  const transactionCookie = start.headers.get("set-cookie").split(";", 1)[0];
  const callbackPath = `/api/v1/auth/oidc/callback?code=code&state=${oidc.authorization.state}`;
  const accepted = await second.handle(request(callbackPath, { cookie: transactionCookie }));
  assert.equal(accepted.status, 303);
  assert.ok(
    accepted.headers.getSetCookie().some((value) => value.startsWith("__Host-hexdns_session=")),
  );

  const replay = await first.handle(request(callbackPath, { cookie: transactionCookie }));
  assert.equal(replay.status, 400);
  assert.equal((await replay.json()).errors[0].code, "OIDC_STATE_INVALID");
  assert.equal(oidc.exchangeCalls, 1);
});

test("shared session locking serializes OIDC refresh-token rotation across handlers", async () => {
  managerRequests.length = 0;
  let now = Date.parse("2026-07-17T00:00:00Z");
  const sessionStore = createMemoryBffSessionStore();
  const oidc = fakeOidcClient({ now: () => now });
  const options = {
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    authMode: "oidc",
    oidcClient: oidc,
    now: () => now,
    oidcRefreshSkewMs: 5_000,
    sessionStore,
  };
  const first = createBffSessionHandler(options);
  const second = createBffSessionHandler(options);
  const { cookie } = await completeOidcLogin(first, oidc);

  now += 56_000;
  const [firstResponse, secondResponse] = await Promise.all([
    first.handle(request("/api/v1/auth/me", { cookie })),
    second.handle(request("/api/v1/auth/me", { cookie })),
  ]);

  assert.equal(firstResponse.status, 200);
  assert.equal(secondResponse.status, 200);
  assert.equal(oidc.refreshCalls, 1);
  assert.equal(
    managerRequests
      .slice(-2)
      .every(
        ({ authorization }) =>
          authorization === ["Bearer", "rotated-keycloak-access-token"].join(" "),
      ),
    true,
  );
});

test("session-store failure is fail closed and never forwards a retained bearer", async () => {
  managerRequests.length = 0;
  const shared = createMemoryBffSessionStore();
  const healthy = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    sessionStore: shared,
  });
  const login = await healthy.handle(
    request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "a-valid-password" }),
    }),
  );
  const cookie = login.headers.get("set-cookie").split(";", 1)[0];
  const managerCount = managerRequests.length;
  const unavailable = createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    sessionStore: {
      ...shared,
      async resolveSession() {
        throw new Error("database detail must not be returned");
      },
    },
  });

  const response = await unavailable.handle(request("/api/v1/auth/me", { cookie }));
  assert.equal(response.status, 503);
  assert.equal((await response.json()).errors[0].code, "SESSION_STORE_UNAVAILABLE");
  assert.equal(managerRequests.length, managerCount);
});

function request(
  path,
  { method = "GET", cookie, csrf, origin = consoleOrigin, authorization, body } = {},
) {
  const headers = new Headers({ origin, "sec-fetch-site": "same-origin" });
  if (cookie) headers.set("cookie", cookie);
  if (csrf) headers.set("x-hexdns-csrf-token", csrf);
  if (authorization) headers.set("authorization", authorization);
  if (body !== undefined) headers.set("content-type", "application/json");
  return new Request(`${consoleOrigin}${path}`, { method, headers, body });
}

function actor() {
  return {
    id: "user-1",
    type: "user",
    displayName: "Admin",
    roles: ["Platform Admin"],
    scopes: [],
    permissions: ["*"],
  };
}

function managerLoginEnvelope() {
  return {
    data: {
      token: managerToken,
      tokenType: "Bearer",
      accessToken: "future-keycloak-access-token-must-not-leak",
      refreshToken: "future-keycloak-refresh-token-must-not-leak",
      idToken: "future-keycloak-id-token-must-not-leak",
      expiresAt: "2030-01-01T00:00:00Z",
      actor: actor(),
      user: { id: "user-1", username: "admin", roles: ["Platform Admin"] },
    },
  };
}

function managerLoginResponse() {
  return Response.json(managerLoginEnvelope());
}

function localLoginResponse(token, { id = "user-1", username = "admin" } = {}) {
  return Response.json({
    data: {
      token,
      tokenType: "Bearer",
      expiresAt: "2030-01-01T00:00:00Z",
      actor: {
        ...actor(),
        id,
      },
      user: {
        id,
        username,
        displayName: username,
        roles: ["Platform Admin"],
      },
    },
  });
}

async function completeOidcLogin(bff, oidc) {
  const start = await bff.handle(request("/api/v1/auth/oidc/login"));
  const transactionCookie = start.headers.get("set-cookie").split(";", 1)[0];
  const callback = await bff.handle(
    request(`/api/v1/auth/oidc/callback?code=code&state=${oidc.authorization.state}`, {
      cookie: transactionCookie,
    }),
  );
  const sessionCookie = callback.headers
    .getSetCookie()
    .find((value) => value.startsWith("__Host-hexdns_session="));
  return { callback, cookie: sessionCookie.split(";", 1)[0] };
}

function fakeOidcClient({ now = Date.now } = {}) {
  return {
    issuer: "https://keycloak.test/realms/hexdns",
    accessToken: "keycloak-access-token",
    refreshToken: "keycloak-refresh-token",
    idToken: "keycloak-id-token",
    subject: "subject-1",
    exchangeCalls: 0,
    authorizationCalls: 0,
    refreshCalls: 0,
    failRefresh: false,
    rejectRefreshToken: false,
    revocations: [],
    async authorizationURL(values) {
      this.authorizationCalls += 1;
      this.authorization = values;
      return new URL("https://keycloak.test/authorize");
    },
    async exchangeAuthorizationCode(values) {
      this.exchangeCalls += 1;
      this.exchange = values;
      return {
        accessToken: this.accessToken,
        refreshToken: this.refreshToken,
        idToken: this.idToken,
        subject: this.subject,
        acr: this.acr,
        amr: this.amr,
        authenticatedAt: this.authenticatedAt,
        assuranceExpiresAt: this.assuranceExpiresAt,
        accessExpiresAt: now() + 60_000,
        refreshExpiresAt: now() + 300_000,
      };
    },
    async refreshTokens(values) {
      this.refreshCalls += 1;
      this.refresh = values;
      if (this.rejectRefreshToken) throw new OidcRefreshTokenRejectedError();
      if (this.failRefresh) throw new Error("invalid_grant");
      return {
        accessToken: "rotated-keycloak-access-token",
        refreshToken: "rotated-keycloak-refresh-token",
        idToken: "rotated-keycloak-id-token",
        subject: this.subject,
        acr: this.acr,
        amr: this.amr,
        authenticatedAt: this.authenticatedAt,
        assuranceExpiresAt: this.assuranceExpiresAt,
        accessExpiresAt: now() + 60_000,
        refreshExpiresAt: now() + 300_000,
      };
    },
    async revokeTokens(values) {
      this.revoked = values;
      this.revocations.push(values);
    },
  };
}

async function managerTransport(request, accessToken) {
  const url = new URL(request.url);
  const body = await request.text();
  managerRequests.push({
    method: request.method,
    url: `${url.pathname}${url.search}`,
    authorization: accessToken ? `Bearer ${accessToken}` : undefined,
    body,
  });

  if (url.pathname === "/api/v1/auth/login") {
    return managerLoginResponse();
  }
  if (accessToken !== managerToken && !accessToken?.includes("keycloak-access-token")) {
    return Response.json({ errors: [{ code: "UNAUTHORIZED" }] }, { status: 401 });
  }
  if (url.pathname === "/api/v1/auth/me") return Response.json({ data: actor() });
  return Response.json({ data: { status: "ok" } });
}
