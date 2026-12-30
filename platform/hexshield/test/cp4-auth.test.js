import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { generateKeyPairSync, sign } from "node:crypto";

import {
  buildSessionCookies,
  createBffSession,
  effectiveAuthorizationRoles,
  evaluateAccessPolicy,
  getBffSession,
  hashToken,
  normalizeAuthorizationContext,
  parseCookies,
  publicSession,
  requireBffSession,
  revokeBffSession,
  revokeBffSessionsForSubject,
} from "../internal/identity/bff-session.js";
import {
  buildAuthorizationRequest,
  normalizeKeycloakOidcConfig,
  validateClientSecretRotationRefs,
  validateRealmKeyRotation,
} from "../internal/identity/oidc-config.js";
import { authorizeProtectedRoute, createServer, protectedRouteContext } from "../services/api/server.js";

test("BFF session cookies are secure and do not expose server-side state", () => {
  const cookies = buildSessionCookies({
    sessionId: "01234567-89ab-4def-8123-456789abcdef",
    csrfToken: "csrf-token-fixture",
    maxAgeSeconds: 60,
  });

  assert.equal(cookies.length, 2);
  assert.match(cookies[0], /__Host-hexshield-bff=/);
  assert.match(cookies[0], /HttpOnly/);
  assert.match(cookies[0], /Secure/);
  assert.match(cookies[0], /SameSite=Lax/);
  assert.match(cookies[1], /__Host-hexshield-csrf=/);
  assert.doesNotMatch(cookies.join("\n"), /PRIVATE KEY|Authorization|Bearer/i);
});

test("BFF auth and dashboard responses apply browser hardening headers", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "step_up",
      step_up_expires_at: "2099-01-01T00:00:00.000Z",
    });
    assert.equal(login.statusCode, 201);
    assertBrowserSecurityHeaders(login.headers, "application/json");

    const session = await httpJson(port, "GET", "/api/v1/auth/session", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(session.statusCode, 200);
    assertBrowserSecurityHeaders(session.headers, "application/json");

    const dashboard = await httpText(port, "GET", "/dashboard", {
      cookie: cookieHeader(login),
    });
    assert.equal(dashboard.statusCode, 200);
    assertBrowserSecurityHeaders(dashboard.headers, "text/html; charset=utf-8");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("BFF sessions expire revoke and fail closed for missing CSRF", async () => {
  const pool = createAuthFakePool();
  const now = new Date("2026-07-24T00:00:00.000Z");
  const created = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    ttl_seconds: 60,
  }, { now });

  assert.equal(created.ok, true);
  assert.equal(created.session.state, "ACTIVE");
  const creationEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_CREATED");
  assert.equal(creationEvents.length, 1);
  assert.deepEqual(creationEvents[0].details.identity_types, ["user_id", "oidc_subject"]);
  assert.equal(creationEvents[0].details.identity_hashes.user_id, hashToken("operator@example.test"));
  assert.equal(creationEvents[0].details.identity_hashes.oidc_subject, hashToken("keycloak:operator"));
  assert.equal(creationEvents[0].details.user_id, undefined);
  assert.doesNotMatch(JSON.stringify(creationEvents), /operator@example\.test|keycloak:operator/i);

  const active = await getBffSession(pool, created.session.id, { now: new Date("2026-07-24T00:00:30.000Z") });
  assert.equal(active.ok, true);
  assert.equal(active.public_session.user_id, "operator@example.test");

  const expired = await getBffSession(pool, created.session.id, { now: new Date("2026-07-24T00:02:00.000Z") });
  assert.equal(expired.ok, false);
  assert.equal(expired.error, "session expired");

  const request = {
    method: "POST",
    headers: { cookie: created.cookies.map((cookie) => cookie.split(";")[0]).join("; ") },
  };
  const csrfFailure = await requireBffSession(pool, request, { now: new Date("2026-07-24T00:00:30.000Z") });
  assert.equal(csrfFailure.ok, false);
  assert.equal(csrfFailure.statusCode, 403);

  const revoked = await revokeBffSession(pool, created.session.id);
  assert.equal(revoked.ok, true);
  const revokeEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_REVOKED");
  assert.equal(revokeEvents.length, 1);
  assert.deepEqual(revokeEvents[0].details, { actor: "user" });
  const afterRevoke = await getBffSession(pool, created.session.id, { now: new Date("2026-07-24T00:00:30.000Z") });
  assert.equal(afterRevoke.ok, false);
  assert.equal(afterRevoke.error, "session revoked");
});

test("BFF session creation rejects unsafe identity and role values", async () => {
  const pool = createAuthFakePool();
  assert.deepEqual(await createBffSession(pool, {
    user_id: "operator\n@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
  }), { ok: false, statusCode: 400, error: "user_id and oidc_subject are required" });
  assert.deepEqual(await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: { nested: "subject" },
    roles: ["operator"],
  }), { ok: false, statusCode: 400, error: "user_id and oidc_subject are required" });
  const sanitized = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    oidc_sid: "realm-session\n001",
    device_id: "device\n001",
    roles: ["operator"],
  });
  assert.equal(sanitized.ok, true);
  const created = [...pool.sessions.values()][0];
  assert.equal(created.oidc_sid, null);
  assert.equal(created.device_id, null);
  assert.deepEqual(await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator", { nested: "admin" }],
  }), { ok: false, statusCode: 400, error: "roles must be an array of strings" });
});

test("BFF sessions enforce idle timeout and refresh only after CSRF passes", async () => {
  const pool = createAuthFakePool();
  const now = new Date("2026-07-24T00:00:00.000Z");
  const created = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    ttl_seconds: 3600,
    idle_timeout_seconds: 60,
  }, { now });

  const stale = await getBffSession(pool, created.session.id, { now: new Date("2026-07-24T00:01:01.000Z") });
  assert.equal(stale.ok, false);
  assert.equal(stale.error, "session idle timeout");

  const freshPool = createAuthFakePool();
  const fresh = await createBffSession(freshPool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    ttl_seconds: 3600,
    idle_timeout_seconds: 60,
  }, { now });
  const freshCookies = fresh.cookies.map((cookie) => cookie.split(";")[0]).join("; ");
  const csrfFailure = await requireBffSession(freshPool, {
    method: "POST",
    headers: { cookie: freshCookies, "x-csrf-token": "wrong-token" },
  }, { now: new Date("2026-07-24T00:00:30.000Z") });
  assert.equal(csrfFailure.ok, false);
  assert.equal(freshPool.sessions.get(fresh.session.id).last_seen_at, now.toISOString());
  const rejectedEvents = freshPool.sessionEvents.filter((event) => event.event_type === "SESSION_CSRF_REJECTED");
  assert.equal(rejectedEvents.length, 1);
  assert.deepEqual(rejectedEvents[0].details, {
    reason: "csrf_validation_failed",
    method: "POST",
    csrf_header_present: true,
    csrf_cookie_present: true,
  });
  assert.doesNotMatch(JSON.stringify(rejectedEvents), /wrong-token/);

  const csrfSuccess = await requireBffSession(freshPool, {
    method: "POST",
    headers: { cookie: freshCookies, "x-csrf-token": fresh.csrf_token },
  }, { now: new Date("2026-07-24T00:00:45.000Z") });
  assert.equal(csrfSuccess.ok, true);
  assert.equal(freshPool.sessions.get(fresh.session.id).last_seen_at, "2026-07-24T00:00:45.000Z");
  assert.equal(csrfSuccess.public_session.state, "ACTIVE");
});

test("BFF session CSRF rejection fails closed when audit persistence fails", async () => {
  const pool = createAuthFakePool();
  const created = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
  });
  pool.failSessionEvents = true;

  await assert.rejects(
    () => requireBffSession(pool, {
      method: "POST",
      headers: {
        cookie: created.cookies.map((cookie) => cookie.split(";")[0]).join("; "),
        "x-csrf-token": "wrong-token",
      },
    }),
    { code: "session_audit_persistence_failed" },
  );
});

test("BFF inactive known-session rejection is audited and fails closed if audit persistence fails", async () => {
  const pool = createAuthFakePool();
  const now = new Date("2026-07-24T00:00:00.000Z");
  const created = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    ttl_seconds: 1,
  }, { now });
  const row = pool.sessions.get(created.session.id);
  row.expires_at = "2026-07-24T00:00:00.000Z";

  const expired = await requireBffSession(pool, {
    method: "GET",
    headers: { cookie: created.cookies.map((cookie) => cookie.split(";")[0]).join("; ") },
  }, { now: new Date("2026-07-24T00:00:02.000Z"), csrfRequired: false });
  assert.equal(expired.ok, false);
  assert.equal(expired.statusCode, 401);
  assert.equal(expired.body.error, "session expired");
  assert.match(expired.cookies.join("\n"), /Max-Age=0/);

  const inactiveEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_INACTIVE_REJECTED");
  assert.equal(inactiveEvents.length, 1);
  assert.equal(inactiveEvents[0].session_id, created.session.id);
  assert.deepEqual(inactiveEvents[0].details, {
    reason: "session expired",
    method: "GET",
    csrf_required: false,
  });
  assert.doesNotMatch(JSON.stringify(inactiveEvents), /__Host-hexshield|operator@example\.test|wrong-token/i);

  const failingPool = createAuthFakePool();
  const failing = await createBffSession(failingPool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    ttl_seconds: 1,
  }, { now });
  failingPool.sessions.get(failing.session.id).expires_at = "2026-07-24T00:00:00.000Z";
  failingPool.failSessionEvents = true;
  await assert.rejects(
    () => requireBffSession(failingPool, {
      method: "GET",
      headers: { cookie: failing.cookies.map((cookie) => cookie.split(";")[0]).join("; ") },
    }, { now: new Date("2026-07-24T00:00:02.000Z"), csrfRequired: false }),
    { code: "session_audit_persistence_failed" },
  );
});

test("BFF sessions reject disabled account state without refreshing activity", async () => {
  const pool = createAuthFakePool();
  const now = new Date("2026-07-24T00:00:00.000Z");
  const created = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    ttl_seconds: 3600,
    idle_timeout_seconds: 300,
  }, { now });
  assert.equal(created.ok, true);

  const row = pool.sessions.get(created.session.id);
  row.authorization_context = {
    ...row.authorization_context,
    account_disabled: true,
  };

  const disabled = await getBffSession(pool, created.session.id, { now: new Date("2026-07-24T00:00:30.000Z") });
  assert.equal(disabled.ok, false);
  assert.equal(disabled.error, "account disabled");

  const cookies = created.cookies.map((cookie) => cookie.split(";")[0]).join("; ");
  const refresh = await requireBffSession(pool, {
    method: "POST",
    headers: { cookie: cookies, "x-csrf-token": created.csrf_token },
  }, { now: new Date("2026-07-24T00:00:45.000Z") });
  assert.equal(refresh.ok, false);
  assert.equal(refresh.statusCode, 401);
  assert.equal(refresh.body.error, "account disabled");
  assert.equal(row.last_seen_at, now.toISOString());
  assert.ok(row.revoked_at);
  assert.equal(pool.sessionEvents.some((event) => {
    return event.session_id === created.session.id &&
      event.event_type === "SESSION_REVOKED" &&
      event.details.actor === "system" &&
      event.details.reason === "account_disabled";
  }), true);

  const currentPool = createAuthFakePool();
  const current = await createBffSession(currentPool, {
    user_id: "current-disabled@example.test",
    oidc_subject: "keycloak:current-disabled",
    roles: ["operator"],
    mfa_level: "mfa",
    ttl_seconds: 3600,
    idle_timeout_seconds: 300,
  }, { now });
  const currentRow = currentPool.sessions.get(current.session.id);
  const currentCookies = current.cookies.map((cookie) => cookie.split(";")[0]).join("; ");
  const currentRejected = await requireBffSession(currentPool, {
    method: "POST",
    headers: { cookie: currentCookies, "x-csrf-token": current.csrf_token },
  }, {
    now: new Date("2026-07-24T00:00:45.000Z"),
    accountStateChecker: async (session) => {
      assert.equal(session.user_id, "current-disabled@example.test");
      assert.equal(session.csrf_token_hash, undefined);
      return { account_status: "disabled" };
    },
  });
  assert.equal(currentRejected.ok, false);
  assert.equal(currentRejected.statusCode, 401);
  assert.equal(currentRejected.body.error, "account disabled");
  assert.match(currentRejected.cookies.join("\n"), /Max-Age=0/);
  assert.equal(currentRow.last_seen_at, now.toISOString());
  assert.ok(currentRow.revoked_at);
  const currentEvents = currentPool.sessionEvents.filter((event) => event.event_type === "SESSION_ACCOUNT_STATE_REJECTED");
  assert.equal(currentEvents.length, 1);
  assert.deepEqual(currentEvents[0].details, {
    reason: "account_disabled",
    method: "POST",
    csrf_required: true,
    source: "account_state_checker",
    account_status: "disabled",
  });
  assert.doesNotMatch(JSON.stringify(currentEvents), /current-disabled@example\.test|keycloak:current-disabled/i);
  assert.equal(JSON.stringify(currentEvents).includes(current.csrf_token), false);
  const currentRevokeEvents = currentPool.sessionEvents.filter((event) => event.event_type === "SESSION_REVOKED");
  assert.equal(currentRevokeEvents.length, 1);
  assert.deepEqual(currentRevokeEvents[0].details, { actor: "system", reason: "account_disabled" });

  const unavailablePool = createAuthFakePool();
  const unavailable = await createBffSession(unavailablePool, {
    user_id: "unavailable@example.test",
    oidc_subject: "keycloak:unavailable",
    roles: ["operator"],
    mfa_level: "mfa",
    ttl_seconds: 3600,
    idle_timeout_seconds: 300,
  }, { now });
  const unavailableRow = unavailablePool.sessions.get(unavailable.session.id);
  const unavailableCookies = unavailable.cookies.map((cookie) => cookie.split(";")[0]).join("; ");
  const unavailableRejected = await requireBffSession(unavailablePool, {
    method: "GET",
    headers: { cookie: unavailableCookies },
  }, {
    now: new Date("2026-07-24T00:00:45.000Z"),
    csrfRequired: false,
    accountStateChecker: async () => {
      throw new Error("identity provider unavailable");
    },
  });
  assert.equal(unavailableRejected.ok, false);
  assert.equal(unavailableRejected.statusCode, 503);
  assert.equal(unavailableRejected.body.error, "account state unavailable");
  assert.match(unavailableRejected.cookies.join("\n"), /Max-Age=0/);
  assert.equal(unavailableRow.last_seen_at, now.toISOString());
  assert.equal(unavailableRow.revoked_at, null);
  const unavailableEvents = unavailablePool.sessionEvents.filter((event) => event.event_type === "SESSION_ACCOUNT_STATE_UNAVAILABLE");
  assert.equal(unavailableEvents.length, 1);
  assert.deepEqual(unavailableEvents[0].details, {
    reason: "account_state_unavailable",
    method: "GET",
    csrf_required: false,
    source: "account_state_checker",
    account_status: "unknown",
  });
  assert.doesNotMatch(JSON.stringify(unavailableEvents), /unavailable@example\.test|keycloak:unavailable|identity provider unavailable/i);

  const disabledCreate = await createBffSession(pool, {
    user_id: "disabled@example.test",
    oidc_subject: "keycloak:disabled",
    roles: ["operator"],
    mfa_level: "mfa",
    account_status: "disabled",
  }, { now });
  assert.equal(disabledCreate.ok, false);
  assert.equal(disabledCreate.statusCode, 403);
  assert.equal(disabledCreate.error, "account disabled");
});

test("BFF sessions reject changed device state without refreshing activity", async () => {
  const pool = createAuthFakePool();
  const now = new Date("2026-07-24T00:00:00.000Z");
  const created = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    device_id: "device-001",
    device_managed: true,
    ttl_seconds: 3600,
    idle_timeout_seconds: 300,
  }, { now });
  const row = pool.sessions.get(created.session.id);
  const cookies = created.cookies.map((cookie) => cookie.split(";")[0]).join("; ");

  const revoked = await requireBffSession(pool, {
    method: "POST",
    headers: { cookie: cookies, "x-csrf-token": created.csrf_token },
  }, {
    now: new Date("2026-07-24T00:00:45.000Z"),
    deviceStateChecker: async (session) => {
      assert.equal(session.device_id, "device-001");
      assert.equal(session.csrf_token_hash, undefined);
      return { device_status: "revoked", device_revoked: true };
    },
  });
  assert.equal(revoked.ok, false);
  assert.equal(revoked.statusCode, 401);
  assert.equal(revoked.body.error, "device revoked");
  assert.match(revoked.cookies.join("\n"), /Max-Age=0/);
  assert.equal(row.last_seen_at, now.toISOString());
  assert.ok(row.revoked_at);
  const revokedEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_DEVICE_STATE_REJECTED");
  assert.equal(revokedEvents.length, 1);
  assert.deepEqual(revokedEvents[0].details, {
    reason: "device_revoked",
    method: "POST",
    csrf_required: true,
    source: "device_state_checker",
    device_status: "revoked",
  });
  assert.doesNotMatch(JSON.stringify(revokedEvents), /operator@example\.test|keycloak:operator|device-001/i);
  assert.equal(JSON.stringify(revokedEvents).includes(created.csrf_token), false);
  const revokedSessionEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_REVOKED");
  assert.equal(revokedSessionEvents.length, 1);
  assert.deepEqual(revokedSessionEvents[0].details, { actor: "system", reason: "device_revoked" });

  const unmanagedPool = createAuthFakePool();
  const unmanaged = await createBffSession(unmanagedPool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    device_id: "device-002",
    device_managed: true,
    ttl_seconds: 3600,
    idle_timeout_seconds: 300,
  }, { now });
  const unmanagedRow = unmanagedPool.sessions.get(unmanaged.session.id);
  const unmanagedRejected = await requireBffSession(unmanagedPool, {
    method: "GET",
    headers: { cookie: unmanaged.cookies.map((cookie) => cookie.split(";")[0]).join("; ") },
  }, {
    now: new Date("2026-07-24T00:00:45.000Z"),
    csrfRequired: false,
    deviceStateChecker: async () => ({ device_status: "active", device_managed: false }),
  });
  assert.equal(unmanagedRejected.ok, false);
  assert.equal(unmanagedRejected.statusCode, 403);
  assert.equal(unmanagedRejected.body.error, "managed device required");
  assert.equal(unmanagedRow.last_seen_at, now.toISOString());
  assert.ok(unmanagedRow.revoked_at);
  const unmanagedRevokeEvents = unmanagedPool.sessionEvents.filter((event) => event.event_type === "SESSION_REVOKED");
  assert.equal(unmanagedRevokeEvents.length, 1);
  assert.deepEqual(unmanagedRevokeEvents[0].details, { actor: "system", reason: "managed_device_required" });

  const unavailablePool = createAuthFakePool();
  const unavailable = await createBffSession(unavailablePool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    device_id: "device-003",
    device_managed: true,
    ttl_seconds: 3600,
    idle_timeout_seconds: 300,
  }, { now });
  const unavailableRow = unavailablePool.sessions.get(unavailable.session.id);
  const unavailableRejected = await requireBffSession(unavailablePool, {
    method: "GET",
    headers: { cookie: unavailable.cookies.map((cookie) => cookie.split(";")[0]).join("; ") },
  }, {
    now: new Date("2026-07-24T00:00:45.000Z"),
    csrfRequired: false,
    deviceStateChecker: async () => {
      throw new Error("device service down");
    },
  });
  assert.equal(unavailableRejected.ok, false);
  assert.equal(unavailableRejected.statusCode, 503);
  assert.equal(unavailableRejected.body.error, "device state unavailable");
  assert.equal(unavailableRow.last_seen_at, now.toISOString());
  assert.equal(unavailableRow.revoked_at, null);
  const unavailableEvents = unavailablePool.sessionEvents.filter((event) => event.event_type === "SESSION_DEVICE_STATE_UNAVAILABLE");
  assert.equal(unavailableEvents.length, 1);
  assert.deepEqual(unavailableEvents[0].details, {
    reason: "device_state_unavailable",
    method: "GET",
    csrf_required: false,
    source: "device_state_checker",
    device_status: "unknown",
  });
  assert.doesNotMatch(JSON.stringify(unavailableEvents), /operator@example\.test|keycloak:operator|device-003|device service down/i);
});

test("BFF sessions reject missing denied or unavailable workload state without refreshing activity", async () => {
  const pool = createAuthFakePool();
  const now = new Date("2026-07-24T00:00:00.000Z");
  const created = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    workload_identity: "spiffe://hexshield.test/ns/platform/sa/operator",
    ttl_seconds: 3600,
    idle_timeout_seconds: 300,
  }, { now });
  const row = pool.sessions.get(created.session.id);
  const cookies = created.cookies.map((cookie) => cookie.split(";")[0]).join("; ");

  const allowed = await requireBffSession(pool, {
    method: "GET",
    headers: { cookie: cookies },
  }, {
    now: new Date("2026-07-24T00:00:45.000Z"),
    csrfRequired: false,
    workloadStateChecker: async (session) => {
      assert.equal(session.access_scope.workload_identity, "spiffe://hexshield.test/ns/platform/sa/operator");
      assert.equal(session.csrf_token_hash, undefined);
      return { workload_status: "active", authorized: true };
    },
  });
  assert.equal(allowed.ok, true);
  assert.equal(row.last_seen_at, "2026-07-24T00:00:45.000Z");

  const denied = await requireBffSession(pool, {
    method: "POST",
    headers: { cookie: cookies, "x-csrf-token": created.csrf_token },
  }, {
    now: new Date("2026-07-24T00:01:00.000Z"),
    workloadStateChecker: async () => ({ workload_status: "denied", authorized: false }),
  });
  assert.equal(denied.ok, false);
  assert.equal(denied.statusCode, 403);
  assert.equal(denied.body.error, "workload identity denied");
  assert.match(denied.cookies.join("\n"), /Max-Age=0/);
  assert.equal(row.last_seen_at, "2026-07-24T00:00:45.000Z");
  assert.ok(row.revoked_at);
  const deniedEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_WORKLOAD_STATE_REJECTED");
  assert.equal(deniedEvents.length, 1);
  assert.deepEqual(deniedEvents[0].details, {
    reason: "workload_identity_denied",
    method: "POST",
    csrf_required: true,
    source: "workload_state_checker",
    workload_status: "denied",
  });
  assert.doesNotMatch(JSON.stringify(deniedEvents), /operator@example\.test|keycloak:operator|spiffe:\/\/hexshield\.test\/ns\/platform\/sa\/operator/i);
  assert.equal(JSON.stringify(deniedEvents).includes(created.csrf_token), false);
  const deniedRevokeEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_REVOKED");
  assert.equal(deniedRevokeEvents.length, 1);
  assert.deepEqual(deniedRevokeEvents[0].details, { actor: "system", reason: "workload_identity_denied" });

  const missingPool = createAuthFakePool();
  const missing = await createBffSession(missingPool, {
    user_id: "missing-workload@example.test",
    oidc_subject: "keycloak:missing-workload",
    roles: ["operator"],
    mfa_level: "mfa",
    ttl_seconds: 3600,
    idle_timeout_seconds: 300,
  }, { now });
  const missingRow = missingPool.sessions.get(missing.session.id);
  const missingRejected = await requireBffSession(missingPool, {
    method: "GET",
    headers: { cookie: missing.cookies.map((cookie) => cookie.split(";")[0]).join("; ") },
  }, {
    now: new Date("2026-07-24T00:00:45.000Z"),
    csrfRequired: false,
    workloadStateChecker: async () => ({ workload_status: "active" }),
  });
  assert.equal(missingRejected.ok, false);
  assert.equal(missingRejected.statusCode, 403);
  assert.equal(missingRejected.body.error, "workload identity required");
  assert.equal(missingRow.last_seen_at, now.toISOString());
  assert.ok(missingRow.revoked_at);
  const missingRevokeEvents = missingPool.sessionEvents.filter((event) => event.event_type === "SESSION_REVOKED");
  assert.equal(missingRevokeEvents.length, 1);
  assert.deepEqual(missingRevokeEvents[0].details, { actor: "system", reason: "workload_identity_required" });

  const unavailablePool = createAuthFakePool();
  const unavailable = await createBffSession(unavailablePool, {
    user_id: "unavailable-workload@example.test",
    oidc_subject: "keycloak:unavailable-workload",
    roles: ["operator"],
    mfa_level: "mfa",
    workload_identity: "spiffe://hexshield.test/ns/platform/sa/unavailable",
    ttl_seconds: 3600,
    idle_timeout_seconds: 300,
  }, { now });
  const unavailableRow = unavailablePool.sessions.get(unavailable.session.id);
  const unavailableRejected = await requireBffSession(unavailablePool, {
    method: "GET",
    headers: { cookie: unavailable.cookies.map((cookie) => cookie.split(";")[0]).join("; ") },
  }, {
    now: new Date("2026-07-24T00:00:45.000Z"),
    csrfRequired: false,
    workloadStateChecker: async () => {
      throw new Error("workload service down");
    },
  });
  assert.equal(unavailableRejected.ok, false);
  assert.equal(unavailableRejected.statusCode, 503);
  assert.equal(unavailableRejected.body.error, "workload state unavailable");
  assert.equal(unavailableRow.last_seen_at, now.toISOString());
  assert.equal(unavailableRow.revoked_at, null);
  const unavailableEvents = unavailablePool.sessionEvents.filter((event) => event.event_type === "SESSION_WORKLOAD_STATE_UNAVAILABLE");
  assert.equal(unavailableEvents.length, 1);
  assert.deepEqual(unavailableEvents[0].details, {
    reason: "workload_state_unavailable",
    method: "GET",
    csrf_required: false,
    source: "workload_state_checker",
    workload_status: "unknown",
  });
  assert.doesNotMatch(JSON.stringify(unavailableEvents), /unavailable-workload@example\.test|keycloak:unavailable-workload|spiffe:\/\/hexshield\.test\/ns\/platform\/sa\/unavailable|workload service down/i);
});

test("BFF sessions support audited IdP subject revoke-all", async () => {
  const pool = createAuthFakePool();
  const now = new Date("2026-07-24T00:00:00.000Z");
  const first = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
  }, { now });
  const second = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["auditor"],
    mfa_level: "mfa",
  }, { now });
  const other = await createBffSession(pool, {
    user_id: "other@example.test",
    oidc_subject: "keycloak:other",
    roles: ["operator"],
    mfa_level: "mfa",
  }, { now });

  const revoked = await revokeBffSessionsForSubject(pool, {
    oidc_subject: "keycloak:operator",
    actor: "keycloak",
    reason: "backchannel_logout",
  });
  assert.equal(revoked.ok, true);
  assert.equal(revoked.revoked_sessions, 2);
  assert.equal((await getBffSession(pool, first.session.id, { now })).error, "session revoked");
  assert.equal((await getBffSession(pool, second.session.id, { now })).error, "session revoked");
  assert.equal((await getBffSession(pool, other.session.id, { now })).ok, true);

  const revokeEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_REVOKED");
  assert.equal(revokeEvents.length, 2);
  assert.equal(revokeEvents.every((event) => event.details.reason === "backchannel_logout"), true);
  assert.equal(revokeEvents.every((event) => event.details.target_types.includes("oidc_subject")), true);
  assert.equal(revokeEvents.every((event) => event.details.target_hashes.oidc_subject === hashToken("keycloak:operator")), true);
  assert.doesNotMatch(JSON.stringify(revokeEvents), /keycloak:operator|operator@example\.test|other@example\.test/i);
});

test("BFF session creation fails closed when session audit persistence fails", async () => {
  const pool = createAuthFakePool({ failSessionEvents: true });
  await assert.rejects(
    () => createBffSession(pool, {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
    }),
    { code: "session_audit_persistence_failed" },
  );
});

test("BFF session revocation fails closed when session audit persistence fails", async () => {
  const pool = createAuthFakePool();
  const created = await createBffSession(pool, {
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
  });
  pool.failSessionEvents = true;

  await assert.rejects(
    () => revokeBffSession(pool, created.session.id, { actor: "operator@example.test" }),
    { code: "session_audit_persistence_failed" },
  );
});

test("API fixture login returns a safe error when session audit persistence fails", async () => {
  const server = await createServer({
    pool: createAuthFakePool({ failSessionEvents: true }),
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const response = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    assert.equal(response.statusCode, 503);
    assert.equal(response.body.code, "session_audit_persistence_failed");
    assert.equal(response.headers["set-cookie"], undefined);
    assert.doesNotMatch(JSON.stringify(response.body), /PRIVATE KEY|Authorization|Bearer/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("access policy requires active session role MFA step-up and managed device", () => {
  const now = new Date("2026-07-24T00:00:00.000Z");
  const session = {
    id: "01234567-89ab-4def-8123-456789abcdef",
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: ["operator"],
    mfa_level: "mfa",
    expires_at: "2026-07-24T01:00:00.000Z",
    revoked_at: null,
    step_up_expires_at: "2026-07-24T00:05:00.000Z",
  };

  assert.equal(evaluateAccessPolicy(session, { required_roles: ["operator"], mfa_required: true }, { now }).ok, true);
  assert.equal(evaluateAccessPolicy(session, { required_roles: ["admin"] }, { now }).reason, "ROLE_MISSING");
  assert.deepEqual(effectiveAuthorizationRoles(["admin"]), ["admin", "auditor", "operator", "security_reviewer", "viewer"]);
  assert.equal(evaluateAccessPolicy({
    ...session,
    roles: ["admin"],
  }, {
    required_roles: ["operator", "viewer", "security_reviewer", "auditor"],
    mfa_required: true,
  }, { now }).ok, true);
  assert.equal(evaluateAccessPolicy({ ...session, mfa_level: "none" }, { mfa_required: true }, { now }).reason, "MFA_REQUIRED");
  assert.equal(evaluateAccessPolicy(session, { step_up_required: true }, { now: new Date("2026-07-24T00:10:00.000Z") }).reason, "STEP_UP_REQUIRED");
  assert.equal(evaluateAccessPolicy(session, { device_revoked: true }, { now }).reason, "DEVICE_REVOKED");
});

test("authorization context normalizes only safe bounded scope strings", () => {
  const context = normalizeAuthorizationContext({
    applications: ["APP-1", { nested: "app" }, "bad value", "x".repeat(241), "*"],
    application_domains: ["Secure.HexShield.Test", "bad<domain>", 42],
    environments: ["Prod", "dev\nops"],
    sites: ["HQ", "branch/1"],
    approval_subjects: ["Security@Example.Test", "bad\"subject"],
    workload_identity: "spiffe://hexshield.test/ns/platform/sa/operator",
  });
  assert.deepEqual(context.applications, ["*", "app-1"]);
  assert.deepEqual(context.application_domains, ["secure.hexshield.test"]);
  assert.deepEqual(context.environments, ["prod"]);
  assert.deepEqual(context.sites, ["branch/1", "hq"]);
  assert.deepEqual(context.approval_subjects, ["security@example.test"]);
  assert.equal(context.workload_identity, "spiffe://hexshield.test/ns/platform/sa/operator");
});

test("Keycloak OIDC config validates HTTPS issuer secret references and PKCE auth request", () => {
  assert.equal(normalizeKeycloakOidcConfig({
    issuer: "http://sso.example.test/realms/hexshield",
    client_id: "hexshield",
    client_secret_ref: "docker-secret:keycloak-client",
  }).ok, false);
  assert.equal(normalizeKeycloakOidcConfig({
    issuer: "https://sso.example.test/realms/hexshield",
    client_id: "hexshield",
    clientSecret: "inline-secret",
    client_secret_ref: "docker-secret:keycloak-client",
  }).ok, false);
  assert.equal(normalizeKeycloakOidcConfig({
    issuer: "https://user:pass@sso.example.test/realms/hexshield",
    client_id: "hexshield",
    client_secret_ref: "docker-secret:keycloak-client",
  }).error, "OIDC issuer must not include credentials");
  assert.equal(normalizeKeycloakOidcConfig({
    issuer: "https://sso.example.test/realms/hexshield?token=opaque",
    client_id: "hexshield",
    client_secret_ref: "docker-secret:keycloak-client",
  }).error, "OIDC issuer must not include query or fragment");
  assert.equal(normalizeKeycloakOidcConfig({
    issuer: "https://sso.example.test/realms/hexshield#key",
    client_id: "hexshield",
    client_secret_ref: "docker-secret:keycloak-client",
  }).error, "OIDC issuer must not include query or fragment");
  assert.equal(normalizeKeycloakOidcConfig({
    issuer: "https://sso.example.test/auth",
    client_id: "hexshield",
    client_secret_ref: "docker-secret:keycloak-client",
  }).error, "OIDC issuer must include /realms/{realm}");
  assert.equal(normalizeKeycloakOidcConfig({
    issuer: "https://sso.example.test/auth/realms/hexshield/extra",
    client_id: "hexshield",
    client_secret_ref: "docker-secret:keycloak-client",
  }).error, "OIDC issuer must include /realms/{realm}");
  assert.equal(normalizeKeycloakOidcConfig({
    issuer: "https://sso.example.test/realms/hexshield",
    client_id: "hexshield admin",
    client_secret_ref: "docker-secret:keycloak-client",
  }).error, "client_id is invalid");
  assert.equal(normalizeKeycloakOidcConfig({
    issuer: "https://sso.example.test/realms/hexshield",
    client_id: "hexshield",
    client_secret_ref: "env:HEXSHIELD_TEST_SECRET=inline",
  }).error, "client_secret_ref must identify a stored secret reference");
  assert.equal(normalizeKeycloakOidcConfig({
    issuer: "https://sso.example.test/realms/hexshield",
    client_id: "hexshield",
    client_secret_ref: "env:HEXSHIELD_TEST_SECRET\nNEXT=bad",
  }).error, "client_secret_ref must identify a stored secret reference");

  const config = normalizeKeycloakOidcConfig({
    issuer: "https://sso.example.test/realms/hexshield",
    client_id: "hexshield",
    client_secret_ref: "docker-secret:keycloak-client",
  });
  assert.equal(config.ok, true);
  assert.equal(config.realm, "hexshield");
  assert.equal(config.endpoints.jwks, "https://sso.example.test/realms/hexshield/protocol/openid-connect/certs");

  const request = buildAuthorizationRequest({
    config,
    redirectUri: "https://hexshield.example.test/api/v1/auth/callback",
    state: "state-fixture",
    nonce: "nonce-fixture",
    codeVerifier: "verifier-fixture",
  });
  assert.equal(request.ok, true);
  assert.match(request.authorization_url, /code_challenge_method=S256/);
  assert.match(request.code_verifier_ref, /^memory:/);
  assert.doesNotMatch(request.authorization_url, /verifier-fixture/);
});

test("Keycloak rotation validation accepts references and rejects duplicate realm keys", () => {
  assert.equal(validateRealmKeyRotation({ current_kids: ["kid-2", "kid-1"], previous_kids: ["kid-0"] }).ok, true);
  assert.equal(validateRealmKeyRotation({ current_kids: ["kid-1", "kid-1"] }).reason, "DUPLICATE_OR_EMPTY_KEY_ID");
  assert.equal(validateClientSecretRotationRefs({
    current_ref: "docker-secret:keycloak-client-v1",
    next_ref: "docker-secret:keycloak-client-v2",
  }).ok, true);
  assert.equal(validateClientSecretRotationRefs({
    current_ref: "docker-secret:keycloak-client-v1",
    next_ref: "docker-secret:keycloak-client-v1",
  }).reason, "NEXT_SECRET_REF_MUST_DIFFER");
});

test("API auth gate supports fixture login secure cookies CSRF and logout", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const blocked = await httpJson(port, "GET", "/api/v1/applications");
    assert.equal(blocked.statusCode, 401);

    const attackerSessionId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
    }, {
      cookie: `__Host-hexshield-bff=${attackerSessionId}`,
    });
    assert.equal(login.statusCode, 201);
    assert.equal(login.body.session.state, "ACTIVE");
    assert.match(login.headers["set-cookie"].join("\n"), /HttpOnly/);
    assert.match(login.headers["set-cookie"].join("\n"), /Secure/);
    assert.doesNotMatch(login.headers["set-cookie"].join("\n"), new RegExp(attackerSessionId));
    assert.ok(login.headers["set-cookie"].join("\n").indexOf("__Host-hexshield-bff=; Path=/; Max-Age=0") < login.headers["set-cookie"].join("\n").lastIndexOf("__Host-hexshield-bff="));
    assert.ok(login.headers["set-cookie"].join("\n").indexOf("__Host-hexshield-csrf=; Path=/; Max-Age=0") < login.headers["set-cookie"].join("\n").lastIndexOf("__Host-hexshield-csrf="));
    assert.equal(pool.sessions.has(attackerSessionId), false);

    const cookieHeader = login.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    const allowed = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader });
    assert.equal(allowed.statusCode, 200);
    assert.deepEqual(allowed.body.applications, []);
    assert.equal(allowed.body.pagination.has_more, false);

    const csrfBlocked = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/manual-request", {}, { cookie: cookieHeader });
    assert.equal(csrfBlocked.statusCode, 403);
    assert.equal(csrfBlocked.body.error, "csrf validation failed");

    const loggedOut = await httpJson(port, "POST", "/api/v1/auth/logout", {}, {
      cookie: cookieHeader,
      "x-csrf-token": login.body.csrf_token,
    });
    assert.equal(loggedOut.statusCode, 200);
    assert.match(loggedOut.headers["set-cookie"].join("\n"), /Max-Age=0/);
    const revokeEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_REVOKED");
    assert.equal(revokeEvents.length, 1);
    assert.equal(revokeEvents[0].details.actor_hash, hashToken("operator@example.test"));
    assert.equal(revokeEvents[0].details.actor_type, "external_subject");
    assert.equal(revokeEvents[0].details.actor, undefined);
    assert.doesNotMatch(JSON.stringify(revokeEvents), /operator@example\.test|keycloak:operator/i);

    const afterLogout = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader });
    assert.equal(afterLogout.statusCode, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API fixture login rotates an existing BFF session before issuing replacement cookies", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const first = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "prior@example.test",
      oidc_subject: "keycloak:prior",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    assert.equal(first.statusCode, 201);
    const firstCookie = cookieHeader(first);

    const rotated = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
    }, {
      cookie: firstCookie,
    });
    assert.equal(rotated.statusCode, 201);
    assert.notEqual(rotated.body.session.id, first.body.session.id);
    assert.ok(pool.sessions.get(first.body.session.id).revoked_at);
    assert.equal(pool.sessions.get(rotated.body.session.id).revoked_at, null);
    const rotatedSetCookies = rotated.headers["set-cookie"].join("\n");
    assert.match(rotatedSetCookies, /__Host-hexshield-bff=; Path=\/; Max-Age=0/);
    assert.match(rotatedSetCookies, /__Host-hexshield-csrf=; Path=\/; Max-Age=0/);
    assert.doesNotMatch(rotatedSetCookies, new RegExp(first.body.session.id));

    const revokeEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_REVOKED");
    assert.equal(revokeEvents.some((event) => {
      return event.session_id === first.body.session.id &&
        event.details.actor === "fixture_login_rotation" &&
        event.details.reason === "session_rotation";
    }), true);
    assert.doesNotMatch(JSON.stringify(revokeEvents), /prior@example\.test|keycloak:prior|operator@example\.test|keycloak:operator|Authorization|Bearer|PRIVATE KEY/i);

    const oldCookieDenied = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie: firstCookie });
    assert.equal(oldCookieDenied.statusCode, 401);
    assert.equal(oldCookieDenied.body.error, "session revoked");

    const newCookieAllowed = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(rotated),
    });
    assert.equal(newCookieAllowed.statusCode, 200);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API fixture login rejects unsafe identity and role input without cookies", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const unsafeIdentity = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator\nadmin",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    assert.equal(unsafeIdentity.statusCode, 400);
    assert.equal(unsafeIdentity.body.error, "user_id and oidc_subject are required");
    assert.equal(unsafeIdentity.headers["set-cookie"], undefined);

    const unsafeRole = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator", { role: "admin" }],
      mfa_level: "mfa",
    });
    assert.equal(unsafeRole.statusCode, 400);
    assert.equal(unsafeRole.body.error, "roles must be an array of strings");
    assert.equal(unsafeRole.headers["set-cookie"], undefined);
    assert.equal(pool.sessions.size, 0);
    assert.doesNotMatch(JSON.stringify([unsafeIdentity.body, unsafeRole.body]), /keycloak:operator|operator@example\.test|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API fixture login rotation fails closed when prior-session audit persistence fails", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const first = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "prior@example.test",
      oidc_subject: "keycloak:prior",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    assert.equal(first.statusCode, 201);
    pool.failSessionEvents = true;
    const blocked = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "replacement@example.test",
      oidc_subject: "keycloak:replacement",
      roles: ["operator"],
      mfa_level: "mfa",
    }, {
      cookie: cookieHeader(first),
    });
    pool.failSessionEvents = false;
    assert.equal(blocked.statusCode, 503);
    assert.equal(blocked.body.code, "session_audit_persistence_failed");
    assert.equal(blocked.body.error, "session rotation audit persistence failed");
    assert.match(blocked.headers["set-cookie"].join("\n"), /__Host-hexshield-bff=; Path=\/; Max-Age=0/);
    assert.match(blocked.headers["set-cookie"].join("\n"), /__Host-hexshield-csrf=; Path=\/; Max-Age=0/);
    assert.equal([...pool.sessions.values()].some((session) => session.user_id === "replacement@example.test"), false);
    assert.doesNotMatch(JSON.stringify(blocked.body) + blocked.headers["set-cookie"].join("\n"), /replacement@example\.test|keycloak:replacement|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API fixture login rejects disabled account state without setting cookies", async () => {
  const server = await createServer({
    pool: createAuthFakePool(),
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const disabled = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "disabled@example.test",
      oidc_subject: "keycloak:disabled",
      roles: ["operator"],
      mfa_level: "mfa",
      account_enabled: false,
    });
    assert.equal(disabled.statusCode, 403);
    assert.equal(disabled.body.error, "account disabled");
    assert.equal(disabled.headers["set-cookie"], undefined);
    assert.doesNotMatch(JSON.stringify(disabled.body), /Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  const checkedPool = createAuthFakePool();
  const checkedServer = await createServer({
    pool: checkedPool,
    migrate: false,
    env: fixtureAuthEnv(),
    accountStateChecker: async () => ({ account_status: "disabled" }),
  });
  await new Promise((resolve) => checkedServer.listen(0, resolve));
  try {
    const checked = await httpJson(checkedServer.address().port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "disabled-external@example.test",
      oidc_subject: "keycloak:disabled-external",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    assert.equal(checked.statusCode, 401);
    assert.equal(checked.body.error, "account disabled");
    assert.match(checked.headers["set-cookie"].join("\n"), /__Host-hexshield-bff=; Path=\/; Max-Age=0/);
    assert.equal(checkedPool.sessions.size, 0);
    const rejectionEvents = checkedPool.auditEvents.filter((event) => event.action === "identity.session_creation_rejected");
    assert.equal(rejectionEvents.length, 1);
    assert.equal(rejectionEvents[0].actor, "fixture");
    assert.equal(rejectionEvents[0].details.source, "account_state_checker");
    assert.equal(rejectionEvents[0].details.reason, "account_disabled");
    assert.equal(rejectionEvents[0].details.route, "POST /api/v1/auth/fixture-login");
    assert.match(rejectionEvents[0].details.identity.user_id_hash, /^[a-f0-9]{64}$/);
    assert.match(rejectionEvents[0].details.identity.oidc_subject_hash, /^[a-f0-9]{64}$/);
    assert.doesNotMatch(JSON.stringify([...checkedPool.auditEvents, checked.body]) + checked.headers["set-cookie"].join("\n"), /disabled-external@example\.test|keycloak:disabled-external|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => checkedServer.close(resolve));
  }

  const failClosedPool = createAuthFakePool({ failAuditActions: ["identity.session_creation_rejected"] });
  const failClosedServer = await createServer({
    pool: failClosedPool,
    migrate: false,
    env: fixtureAuthEnv(),
    accountStateChecker: async () => ({ account_status: "disabled" }),
  });
  await new Promise((resolve) => failClosedServer.listen(0, resolve));
  try {
    const rejected = await httpJson(failClosedServer.address().port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "audit-failure@example.test",
      oidc_subject: "keycloak:audit-failure",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    assert.equal(rejected.statusCode, 503);
    assert.equal(rejected.body.code, "session_creation_rejection_audit_persistence_failed");
    assert.equal(failClosedPool.sessions.size, 0);
    assert.match(rejected.headers["set-cookie"].join("\n"), /__Host-hexshield-bff=; Path=\/; Max-Age=0/);
    assert.doesNotMatch(JSON.stringify(rejected.body) + rejected.headers["set-cookie"].join("\n"), /audit-failure@example\.test|keycloak:audit-failure|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => failClosedServer.close(resolve));
  }
});

test("API protected routes fail closed when current account state is disabled", async () => {
  const pool = createAuthFakePool();
  let accountDisabled = false;
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
    accountStateChecker: async (session) => {
      assert.equal(session.csrf_token_hash, undefined);
      return accountDisabled && session.user_id === "externally-disabled@example.test"
        ? { account_status: "disabled" }
        : { account_status: "enabled" };
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "externally-disabled@example.test",
      oidc_subject: "keycloak:externally-disabled",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    assert.equal(login.statusCode, 201);
    const beforeLastSeen = pool.sessions.get(login.body.session.id).last_seen_at;
    accountDisabled = true;

    const protectedRoute = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(protectedRoute.statusCode, 401);
    assert.equal(protectedRoute.body.error, "account disabled");
    assert.match(protectedRoute.headers["set-cookie"].join("\n"), /__Host-hexshield-bff=; Path=\/; Max-Age=0/);
    assert.match(protectedRoute.headers["set-cookie"].join("\n"), /__Host-hexshield-csrf=; Path=\/; Max-Age=0/);
    assert.equal(pool.sessions.get(login.body.session.id).last_seen_at, beforeLastSeen);

    const rejectedEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_ACCOUNT_STATE_REJECTED");
    assert.equal(rejectedEvents.length, 1);
    assert.equal(rejectedEvents[0].session_id, login.body.session.id);
    assert.deepEqual(rejectedEvents[0].details, {
      reason: "account_disabled",
      method: "GET",
      csrf_required: true,
      source: "account_state_checker",
      account_status: "disabled",
    });
    assert.doesNotMatch(JSON.stringify(rejectedEvents), /externally-disabled@example\.test|keycloak:externally-disabled|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API keycloak account-state mode checks the current subject before protected access", async () => {
  const users = new Map([
    ["keycloak-user-enabled", { enabled: true }],
  ]);
  const requests = [];
  const adminServer = http.createServer(async (request, response) => {
    if (request.method === "POST" && request.url === "/realms/hexshield/protocol/openid-connect/token") {
      const body = await readRequestBody(request);
      requests.push({ kind: "token", clientId: body.get("client_id"), grantType: body.get("grant_type") });
      assert.equal(body.get("client_secret"), "local-account-state-material");
      return sendFixtureJson(response, 200, {
        access_token: "opaque-fixture-admin",
        expires_in: 60,
      });
    }
    if (request.method === "GET" && request.url.startsWith("/admin/realms/hexshield/users/")) {
      requests.push({
        kind: "user",
        url: request.url,
        authorization: request.headers.authorization,
      });
      const subject = decodeURIComponent(request.url.slice("/admin/realms/hexshield/users/".length));
      const user = users.get(subject);
      if (!user) {
        return sendFixtureJson(response, 404, { error: "not found" });
      }
      return sendFixtureJson(response, 200, user);
    }
    return sendFixtureJson(response, 404, { error: "not found" });
  });
  await new Promise((resolve) => adminServer.listen(0, "127.0.0.1", resolve));
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_ACCOUNT_STATE_MODE: "keycloak-admin",
      HEXSHIELD_ACCOUNT_STATE_ISSUER: `http://127.0.0.1:${adminServer.address().port}/realms/hexshield`,
      HEXSHIELD_ACCOUNT_STATE_ALLOW_HTTP_FOR_LAB: "true",
      HEXSHIELD_ACCOUNT_STATE_CLIENT_ID: "hexshield-admin",
      HEXSHIELD_ACCOUNT_STATE_CLIENT_SECRET_REF: "env:HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL",
      HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL: "local-account-state-material",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const config = await httpJson(port, "GET", "/api/v1/auth/config");
    assert.equal(config.statusCode, 200);
    assert.equal(config.body.auth.account_state_mode, "keycloak-admin");
    assert.equal(config.body.auth.account_state_configured, true);
    assert.doesNotMatch(JSON.stringify(config.body), /local-account-state-material|opaque-fixture-admin|Authorization|Bearer|PRIVATE KEY/i);

    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak-user-enabled",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    assert.equal(login.statusCode, 201);
    const allowed = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(allowed.statusCode, 200);
    assert.equal(requests.some((entry) => entry.kind === "token" && entry.clientId === "hexshield-admin" && entry.grantType === "client_credentials"), true);
    assert.equal(requests.some((entry) => entry.kind === "user" && entry.authorization === "Bearer opaque-fixture-admin"), true);

    const beforeDisabledCheck = pool.sessions.get(login.body.session.id).last_seen_at;
    users.set("keycloak-user-enabled", { enabled: false });
    const denied = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(denied.statusCode, 401);
    assert.equal(denied.body.error, "account disabled");
    assert.match(denied.headers["set-cookie"].join("\n"), /__Host-hexshield-bff=; Path=\/; Max-Age=0/);
    assert.equal(pool.sessions.get(login.body.session.id).last_seen_at, beforeDisabledCheck);
    assert.doesNotMatch(JSON.stringify(denied.body) + denied.headers["set-cookie"].join("\n"), /local-account-state-material|opaque-fixture-admin|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => adminServer.close(resolve));
  }
});

test("API keycloak account-state mode fails closed when admin lookup is unavailable", async () => {
  let unavailable = false;
  const adminServer = http.createServer(async (request, response) => {
    if (request.method === "POST" && request.url === "/realms/hexshield/protocol/openid-connect/token") {
      return sendFixtureJson(response, 200, {
        access_token: "opaque-fixture-admin",
        expires_in: 60,
      });
    }
    if (!unavailable && request.method === "GET" && request.url.startsWith("/admin/realms/hexshield/users/")) {
      return sendFixtureJson(response, 200, { enabled: true });
    }
    return sendFixtureJson(response, 503, { error: "temporarily unavailable" });
  });
  await new Promise((resolve) => adminServer.listen(0, "127.0.0.1", resolve));
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_ACCOUNT_STATE_MODE: "keycloak-admin",
      HEXSHIELD_ACCOUNT_STATE_ISSUER: `http://127.0.0.1:${adminServer.address().port}/realms/hexshield`,
      HEXSHIELD_ACCOUNT_STATE_ALLOW_HTTP_FOR_LAB: "true",
      HEXSHIELD_ACCOUNT_STATE_CLIENT_ID: "hexshield-admin",
      HEXSHIELD_ACCOUNT_STATE_CLIENT_SECRET_REF: "env:HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL",
      HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL: "local-account-state-material",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak-user-unavailable",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    assert.equal(login.statusCode, 201);
    const beforeCheck = pool.sessions.get(login.body.session.id).last_seen_at;
    unavailable = true;
    const denied = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(denied.statusCode, 503);
    assert.equal(denied.body.error, "account state unavailable");
    assert.match(denied.headers["set-cookie"].join("\n"), /Max-Age=0/);
    assert.equal(pool.sessions.get(login.body.session.id).last_seen_at, beforeCheck);
    assert.doesNotMatch(JSON.stringify(denied.body) + denied.headers["set-cookie"].join("\n"), /local-account-state-material|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => adminServer.close(resolve));
  }
});

test("API keycloak account-state mode fails closed on incomplete admin user decisions", async () => {
  let incomplete = false;
  const adminServer = http.createServer(async (request, response) => {
    if (request.method === "POST" && request.url === "/realms/hexshield/protocol/openid-connect/token") {
      return sendFixtureJson(response, 200, {
        access_token: "opaque-fixture-admin",
        expires_in: 60,
      });
    }
    if (request.method === "GET" && request.url.startsWith("/admin/realms/hexshield/users/")) {
      return sendFixtureJson(response, 200, incomplete ? {} : { enabled: true });
    }
    return sendFixtureJson(response, 404, { error: "not found" });
  });
  await new Promise((resolve) => adminServer.listen(0, "127.0.0.1", resolve));
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_ACCOUNT_STATE_MODE: "keycloak-admin",
      HEXSHIELD_ACCOUNT_STATE_ISSUER: `http://127.0.0.1:${adminServer.address().port}/realms/hexshield`,
      HEXSHIELD_ACCOUNT_STATE_ALLOW_HTTP_FOR_LAB: "true",
      HEXSHIELD_ACCOUNT_STATE_CLIENT_ID: "hexshield-admin",
      HEXSHIELD_ACCOUNT_STATE_CLIENT_SECRET_REF: "env:HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL",
      HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL: "local-account-state-material",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak-user-incomplete",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    assert.equal(login.statusCode, 201);
    const beforeCheck = pool.sessions.get(login.body.session.id).last_seen_at;
    incomplete = true;
    const denied = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(denied.statusCode, 503);
    assert.equal(denied.body.error, "account state unavailable");
    assert.match(denied.headers["set-cookie"].join("\n"), /Max-Age=0/);
    assert.equal(pool.sessions.get(login.body.session.id).last_seen_at, beforeCheck);
    assert.doesNotMatch(JSON.stringify(denied.body) + denied.headers["set-cookie"].join("\n"), /local-account-state-material|opaque-fixture-admin|operator@example\.test|keycloak-user-incomplete|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => adminServer.close(resolve));
  }
});

test("API device-state mode checks current device posture before protected access", async () => {
  const devices = new Map([
    ["device-001", { managed: true, revoked: false, status: "active" }],
  ]);
  const requests = [];
  const deviceServer = http.createServer(async (request, response) => {
    if (request.method === "POST" && request.url === "/device-state") {
      const body = JSON.parse((await readRequestBodyRaw(request)).toString("utf8"));
      requests.push(body.input);
      const device = devices.get(body.input.device_id);
      if (!device) {
        return sendFixtureJson(response, 404, { error: "not found" });
      }
      return sendFixtureJson(response, 200, device);
    }
    return sendFixtureJson(response, 404, { error: "not found" });
  });
  await new Promise((resolve) => deviceServer.listen(0, "127.0.0.1", resolve));
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_DEVICE_STATE_MODE: "http",
      HEXSHIELD_DEVICE_STATE_URL: `http://127.0.0.1:${deviceServer.address().port}/device-state`,
      HEXSHIELD_DEVICE_STATE_ALLOW_HTTP_FOR_LAB: "true",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const config = await httpJson(port, "GET", "/api/v1/auth/config");
    assert.equal(config.statusCode, 200);
    assert.equal(config.body.auth.device_state_mode, "http");
    assert.equal(config.body.auth.device_state_configured, true);
    assert.doesNotMatch(JSON.stringify(config.body), /device-001|Authorization|Bearer|PRIVATE KEY/i);

    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
      device_id: "device-001",
      device_managed: true,
    });
    assert.equal(login.statusCode, 201);
    const allowed = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(allowed.statusCode, 200);
    assert.equal(requests.length, 2);
    assert.equal(requests.every((entry) => entry.device_id === "device-001"), true);
    assert.equal(requests.every((entry) => /^[a-f0-9]{64}$/.test(entry.session_id_hash)), true);
    assert.equal(requests.every((entry) => /^[a-f0-9]{64}$/.test(entry.oidc_subject_hash)), true);
    assert.doesNotMatch(JSON.stringify(requests), /operator@example\.test|keycloak:operator/i);

    const beforeRevokedCheck = pool.sessions.get(login.body.session.id).last_seen_at;
    devices.set("device-001", { managed: true, revoked: true, status: "revoked" });
    const revoked = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(revoked.statusCode, 401);
    assert.equal(revoked.body.error, "device revoked");
    assert.match(revoked.headers["set-cookie"].join("\n"), /Max-Age=0/);
    assert.equal(pool.sessions.get(login.body.session.id).last_seen_at, beforeRevokedCheck);
    assert.doesNotMatch(JSON.stringify(revoked.body) + revoked.headers["set-cookie"].join("\n"), /device-001|operator@example\.test|keycloak:operator|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => deviceServer.close(resolve));
  }
});

test("API device-state mode fails closed when posture provider is unavailable", async () => {
  let unavailable = false;
  const deviceServer = http.createServer(async (_request, response) => {
    if (!unavailable) {
      return sendFixtureJson(response, 200, { managed: true, revoked: false, status: "active" });
    }
    return sendFixtureJson(response, 503, { error: "temporarily unavailable" });
  });
  await new Promise((resolve) => deviceServer.listen(0, "127.0.0.1", resolve));
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_DEVICE_STATE_MODE: "http",
      HEXSHIELD_DEVICE_STATE_URL: `http://127.0.0.1:${deviceServer.address().port}/device-state`,
      HEXSHIELD_DEVICE_STATE_ALLOW_HTTP_FOR_LAB: "true",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
      device_id: "device-unavailable",
      device_managed: true,
    });
    assert.equal(login.statusCode, 201);
    const beforeCheck = pool.sessions.get(login.body.session.id).last_seen_at;
    unavailable = true;
    const denied = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(denied.statusCode, 503);
    assert.equal(denied.body.error, "device state unavailable");
    assert.match(denied.headers["set-cookie"].join("\n"), /Max-Age=0/);
    assert.equal(pool.sessions.get(login.body.session.id).last_seen_at, beforeCheck);
    assert.doesNotMatch(JSON.stringify(denied.body) + denied.headers["set-cookie"].join("\n"), /device-unavailable|operator@example\.test|keycloak:operator|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => deviceServer.close(resolve));
  }
});

test("API device-state mode fails closed on incomplete provider decisions", async () => {
  let incomplete = false;
  const deviceServer = http.createServer(async (_request, response) => {
    return sendFixtureJson(response, 200, incomplete ? { status: "active" } : { status: "active", managed: true });
  });
  await new Promise((resolve) => deviceServer.listen(0, "127.0.0.1", resolve));
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_DEVICE_STATE_MODE: "http",
      HEXSHIELD_DEVICE_STATE_URL: `http://127.0.0.1:${deviceServer.address().port}/device-state`,
      HEXSHIELD_DEVICE_STATE_ALLOW_HTTP_FOR_LAB: "true",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
      device_id: "device-001",
      device_managed: true,
    });
    assert.equal(login.statusCode, 201);
    const beforeCheck = pool.sessions.get(login.body.session.id).last_seen_at;
    incomplete = true;
    const denied = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(denied.statusCode, 503);
    assert.equal(denied.body.error, "device state unavailable");
    assert.match(denied.headers["set-cookie"].join("\n"), /Max-Age=0/);
    assert.equal(pool.sessions.get(login.body.session.id).last_seen_at, beforeCheck);
    assert.doesNotMatch(JSON.stringify(denied.body) + denied.headers["set-cookie"].join("\n"), /device-001|operator@example\.test|keycloak:operator|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => deviceServer.close(resolve));
  }
});

test("API workload-state mode checks current workload identity before protected access", async () => {
  const workloads = new Map([
    ["spiffe://hexshield.test/ns/platform/sa/operator", { authorized: true, status: "active" }],
  ]);
  const requests = [];
  const workloadServer = http.createServer(async (request, response) => {
    if (request.method === "POST" && request.url === "/workload-state") {
      const body = JSON.parse((await readRequestBodyRaw(request)).toString("utf8"));
      requests.push(body.input);
      const workload = workloads.get(body.input.workload_identity);
      if (!workload) {
        return sendFixtureJson(response, 404, { error: "not found" });
      }
      return sendFixtureJson(response, 200, workload);
    }
    return sendFixtureJson(response, 404, { error: "not found" });
  });
  await new Promise((resolve) => workloadServer.listen(0, "127.0.0.1", resolve));
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_WORKLOAD_STATE_MODE: "http",
      HEXSHIELD_WORKLOAD_STATE_URL: `http://127.0.0.1:${workloadServer.address().port}/workload-state`,
      HEXSHIELD_WORKLOAD_STATE_ALLOW_HTTP_FOR_LAB: "true",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const config = await httpJson(port, "GET", "/api/v1/auth/config");
    assert.equal(config.statusCode, 200);
    assert.equal(config.body.auth.workload_state_mode, "http");
    assert.equal(config.body.auth.workload_state_configured, true);
    assert.doesNotMatch(JSON.stringify(config.body), /spiffe:\/\/hexshield\.test|Authorization|Bearer|PRIVATE KEY/i);

    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
      workload_identity: "spiffe://hexshield.test/ns/platform/sa/operator",
    });
    assert.equal(login.statusCode, 201);
    const allowed = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(allowed.statusCode, 200);
    assert.equal(requests.length, 2);
    assert.equal(requests.every((entry) => entry.workload_identity === "spiffe://hexshield.test/ns/platform/sa/operator"), true);
    assert.equal(requests.every((entry) => /^[a-f0-9]{64}$/.test(entry.session_id_hash)), true);
    assert.equal(requests.every((entry) => /^[a-f0-9]{64}$/.test(entry.oidc_subject_hash)), true);
    assert.equal(requests.every((entry) => /^[a-f0-9]{64}$/.test(entry.user_id_hash)), true);
    assert.equal(requests.every((entry) => entry.device_id_hash === null), true);
    assert.doesNotMatch(JSON.stringify(requests), /operator@example\.test|keycloak:operator/i);

    const beforeDeniedCheck = pool.sessions.get(login.body.session.id).last_seen_at;
    workloads.set("spiffe://hexshield.test/ns/platform/sa/operator", { authorized: false, status: "denied" });
    const denied = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(denied.statusCode, 403);
    assert.equal(denied.body.error, "workload identity denied");
    assert.match(denied.headers["set-cookie"].join("\n"), /Max-Age=0/);
    assert.equal(pool.sessions.get(login.body.session.id).last_seen_at, beforeDeniedCheck);
    assert.doesNotMatch(JSON.stringify(denied.body) + denied.headers["set-cookie"].join("\n"), /spiffe:\/\/hexshield\.test|operator@example\.test|keycloak:operator|Authorization|Bearer|PRIVATE KEY/i);

    const missing = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "missing-workload@example.test",
      oidc_subject: "keycloak:missing-workload",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    assert.equal(missing.statusCode, 403);
    assert.equal(missing.body.error, "workload identity required");
    assert.match(missing.headers["set-cookie"].join("\n"), /Max-Age=0/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => workloadServer.close(resolve));
  }
});

test("API workload-state mode fails closed on incomplete provider decisions", async () => {
  let incomplete = false;
  const workloadServer = http.createServer(async (_request, response) => {
    return sendFixtureJson(response, 200, incomplete ? { status: "active" } : { status: "active", authorized: true });
  });
  await new Promise((resolve) => workloadServer.listen(0, "127.0.0.1", resolve));
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_WORKLOAD_STATE_MODE: "http",
      HEXSHIELD_WORKLOAD_STATE_URL: `http://127.0.0.1:${workloadServer.address().port}/workload-state`,
      HEXSHIELD_WORKLOAD_STATE_ALLOW_HTTP_FOR_LAB: "true",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
      workload_identity: "spiffe://hexshield.test/ns/platform/sa/operator",
    });
    assert.equal(login.statusCode, 201);
    const beforeCheck = pool.sessions.get(login.body.session.id).last_seen_at;
    incomplete = true;
    const denied = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(denied.statusCode, 503);
    assert.equal(denied.body.error, "workload state unavailable");
    assert.match(denied.headers["set-cookie"].join("\n"), /Max-Age=0/);
    assert.equal(pool.sessions.get(login.body.session.id).last_seen_at, beforeCheck);
    assert.doesNotMatch(JSON.stringify(denied.body) + denied.headers["set-cookie"].join("\n"), /spiffe:\/\/hexshield\.test|operator@example\.test|keycloak:operator|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => workloadServer.close(resolve));
  }
});

test("API workload-state mode fails closed when identity provider is unavailable", async () => {
  let unavailable = false;
  const workloadServer = http.createServer(async (_request, response) => {
    if (!unavailable) {
      return sendFixtureJson(response, 200, { status: "active", authorized: true });
    }
    return sendFixtureJson(response, 503, { error: "temporarily unavailable" });
  });
  await new Promise((resolve) => workloadServer.listen(0, "127.0.0.1", resolve));
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_WORKLOAD_STATE_MODE: "http",
      HEXSHIELD_WORKLOAD_STATE_URL: `http://127.0.0.1:${workloadServer.address().port}/workload-state`,
      HEXSHIELD_WORKLOAD_STATE_ALLOW_HTTP_FOR_LAB: "true",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
      workload_identity: "spiffe://hexshield.test/ns/platform/sa/unavailable",
    });
    assert.equal(login.statusCode, 201);
    const beforeCheck = pool.sessions.get(login.body.session.id).last_seen_at;
    unavailable = true;
    const denied = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: cookieHeader(login),
    });
    assert.equal(denied.statusCode, 503);
    assert.equal(denied.body.error, "workload state unavailable");
    assert.match(denied.headers["set-cookie"].join("\n"), /Max-Age=0/);
    assert.equal(pool.sessions.get(login.body.session.id).last_seen_at, beforeCheck);
    assert.doesNotMatch(JSON.stringify(denied.body) + denied.headers["set-cookie"].join("\n"), /spiffe:\/\/hexshield\.test|operator@example\.test|keycloak:operator|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => workloadServer.close(resolve));
  }
});

test("API session lifecycle failures clear stale cookies without clearing CSRF failures", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const expiring = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "expiring@example.test",
      oidc_subject: "keycloak:expiring",
      roles: ["operator"],
      mfa_level: "mfa",
      ttl_seconds: 1,
    });
    const expiredCookie = expiring.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    pool.sessions.get(expiring.body.session.id).expires_at = "2026-07-24T00:00:00.000Z";

    const expired = await httpJson(port, "GET", "/api/v1/auth/session", undefined, {
      cookie: expiredCookie,
    });
    assert.equal(expired.statusCode, 401);
    assert.equal(expired.body.error, "session expired");
    assert.match(expired.headers["set-cookie"].join("\n"), /__Host-hexshield-bff=; Path=\/; Max-Age=0/);
    assert.match(expired.headers["set-cookie"].join("\n"), /__Host-hexshield-csrf=; Path=\/; Max-Age=0/);
    const expiredEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_INACTIVE_REJECTED");
    assert.equal(expiredEvents.length, 1);
    assert.equal(expiredEvents[0].session_id, expiring.body.session.id);
    assert.equal(expiredEvents[0].details.reason, "session expired");

    const disabled = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "disabled-later@example.test",
      oidc_subject: "keycloak:disabled-later",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const disabledCookie = disabled.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    pool.sessions.get(disabled.body.session.id).authorization_context.account_disabled = true;
    const disabledSession = await httpJson(port, "GET", "/api/v1/auth/session", undefined, {
      cookie: disabledCookie,
    });
    assert.equal(disabledSession.statusCode, 401);
    assert.equal(disabledSession.body.error, "account disabled");
    assert.match(disabledSession.headers["set-cookie"].join("\n"), /Max-Age=0/);

    const active = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "active@example.test",
      oidc_subject: "keycloak:active",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const activeCookie = active.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    const csrfFailure = await httpJson(port, "POST", "/api/v1/applications/app-1/dns/manual-request", {}, {
      cookie: activeCookie,
      "x-csrf-token": "wrong-token",
    });
    assert.equal(csrfFailure.statusCode, 403);
    assert.equal(csrfFailure.body.error, "csrf validation failed");
    assert.equal(csrfFailure.headers["set-cookie"], undefined);
    const csrfEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_CSRF_REJECTED");
    assert.equal(csrfEvents.length, 1);
    assert.equal(csrfEvents[0].session_id, active.body.session.id);
    assert.deepEqual(csrfEvents[0].details, {
      reason: "csrf_validation_failed",
      method: "POST",
      csrf_header_present: true,
      csrf_cookie_present: true,
    });
    assert.doesNotMatch(JSON.stringify(csrfEvents), /wrong-token/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API route authorization denies viewer mutations before persistence", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "viewer@example.test",
      oidc_subject: "keycloak:viewer",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    assert.equal(login.statusCode, 201);
    const cookieHeader = login.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");

    const readAllowed = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader });
    assert.equal(readAllowed.statusCode, 200);

    const mutationDenied = await httpJson(port, "POST", "/api/v1/applications", {
      domain: "viewer.hexshield.test",
      environment: "dev",
      site: "lab",
      gateway_cluster: "gateway-a",
      backend_identity: "backend.hexshield.test",
      backend_url: "https://backend.hexshield.test/",
    }, {
      cookie: cookieHeader,
      "x-csrf-token": login.body.csrf_token,
      "idempotency-key": "viewer-register-001",
    });
    assert.equal(mutationDenied.statusCode, 403);
    assert.equal(mutationDenied.body.code, "route_authorization_denied");
    assert.equal(mutationDenied.body.action, "applications.register");
    const denialEvents = pool.auditEvents.filter((event) => event.action === "route.authorization.denied");
    assert.equal(denialEvents.length, 1);
    assert.equal(denialEvents[0].actor, "viewer@example.test");
    assert.equal(denialEvents[0].details.outcome, "denied");
    assert.equal(denialEvents[0].details.reason, "ROLE_NOT_ALLOWED_FOR_ACTION");
    assert.equal(denialEvents[0].details.action, "applications.register");
    assert.equal(denialEvents[0].details.route, "POST /api/v1/applications");
    assert.deepEqual(denialEvents[0].details.required_roles, ["operator"]);
    assert.doesNotMatch(JSON.stringify(denialEvents), /viewer-register-001|backend_url|https:\/\/backend\.hexshield\.test|__Host-hexshield|Bearer|authorization:/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API route authorization treats admin as the privileged operator and audit role", () => {
  const adminSession = {
    roles: ["admin"],
    mfa_level: "step_up",
    step_up_expires_at: "2099-01-01T00:00:00.000Z",
  };
  const applicationCreate = protectedRouteContext("POST", "/api/v1/applications");
  const auditExport = protectedRouteContext("GET", "/api/v1/audit/events/export");
  const revokeSessions = protectedRouteContext("POST", "/api/v1/identity/sessions/revoke");

  assert.equal(authorizeProtectedRoute(adminSession, applicationCreate).ok, true);
  assert.equal(authorizeProtectedRoute(adminSession, auditExport).ok, true);
  assert.equal(authorizeProtectedRoute(adminSession, revokeSessions).ok, true);
  assert.equal(authorizeProtectedRoute({ ...adminSession, roles: ["viewer"] }, applicationCreate).reason, "ROLE_NOT_ALLOWED_FOR_ACTION");
});

test("API route authorization denial fails closed when audit persistence fails", async () => {
  const pool = createAuthFakePool({ failAuditEvents: true });
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "viewer@example.test",
      oidc_subject: "keycloak:viewer",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    assert.equal(login.statusCode, 201);
    const cookieHeader = login.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");

    const mutationDenied = await httpJson(port, "POST", "/api/v1/applications", {
      domain: "viewer.hexshield.test",
      environment: "dev",
      site: "lab",
      gateway_cluster: "gateway-a",
      backend_identity: "backend.hexshield.test",
      backend_url: "https://backend.hexshield.test/",
    }, {
      cookie: cookieHeader,
      "x-csrf-token": login.body.csrf_token,
      "idempotency-key": "viewer-register-001",
    });
    assert.equal(mutationDenied.statusCode, 503);
    assert.equal(mutationDenied.body.code, "route_authorization_audit_persistence_failed");
    assert.doesNotMatch(JSON.stringify(mutationDenied.body), /viewer-register-001|backend_url|https:\/\/backend\.hexshield\.test|__Host-hexshield|Bearer|authorization:/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API BFF malformed cookie role and route inputs fail closed with stable errors", async () => {
  assert.deepEqual(parseCookies("__Host-hexshield-bff=%E0%A4%A; safe=value"), { safe: "value" });
  assert.deepEqual(publicSession({
    id: "01234567-89ab-4def-8123-456789abcdef",
    user_id: "operator@example.test",
    oidc_subject: "keycloak:operator",
    roles: "{",
    mfa_level: "mfa",
    created_at: "2026-07-24T00:00:00.000Z",
    expires_at: "2026-07-24T01:00:00.000Z",
  }).roles, []);

  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try {
    const malformedCookie = await httpJson(port, "GET", "/api/v1/applications", undefined, {
      cookie: "__Host-hexshield-bff=%E0%A4%A",
    });
    assert.equal(malformedCookie.statusCode, 401);
    assert.equal(malformedCookie.body.error, "session required");
    assert.doesNotMatch(JSON.stringify(malformedCookie.body), /URIError|decodeURIComponent|%E0/);

    const malformedRoles = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "badroles@example.test",
      oidc_subject: "keycloak:badroles",
      roles: "{",
      mfa_level: "mfa",
    });
    assert.equal(malformedRoles.statusCode, 400);
    assert.equal(malformedRoles.body.error, "roles must be an array of strings");
    assert.equal(malformedRoles.headers["set-cookie"], undefined);

    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const cookieHeader = login.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    pool.sessions.get(login.body.session.id).roles = "{";
    const malformedStoredRole = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader });
    assert.equal(malformedStoredRole.statusCode, 403);
    assert.equal(malformedStoredRole.body.code, "route_authorization_denied");
    assert.doesNotMatch(JSON.stringify(malformedStoredRole.body), /SyntaxError|JSON/);

    const malformedRoute = await rawHttpRequest(port, "GET http://[ HTTP/1.1");
    assert.equal(malformedRoute.statusCode, 400);
    assert.notEqual(malformedRoute.statusCode, 500);
    assert.doesNotMatch(malformedRoute.body, /TypeError|Invalid URL|stack/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API administrator can revoke all BFF sessions for one identity target", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const targetOne = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "target@example.test",
      oidc_subject: "keycloak:target",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    const targetTwo = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "target@example.test",
      oidc_subject: "keycloak:target",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const other = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "other@example.test",
      oidc_subject: "keycloak:other",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const admin = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "admin@example.test",
      oidc_subject: "keycloak:admin",
      roles: ["operator"],
      mfa_level: "step_up",
      step_up_expires_at: "2099-01-01T00:00:00.000Z",
    });
    const noMfaOperator = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "nomfa-admin@example.test",
      oidc_subject: "keycloak:nomfa-admin",
      roles: ["operator"],
      mfa_level: "none",
    });
    const mfaOnlyOperator = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "mfa-admin@example.test",
      oidc_subject: "keycloak:mfa-admin",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const viewerCookie = targetOne.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    const adminCookie = admin.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    const noMfaCookie = noMfaOperator.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    const mfaOnlyCookie = mfaOnlyOperator.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    const revokeReason = "incident response session cleanup";

    const viewerDenied = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:other",
    }, {
      cookie: viewerCookie,
      "x-csrf-token": targetOne.body.csrf_token,
      "idempotency-key": "viewer-revoke-denied-001",
    });
    assert.equal(viewerDenied.statusCode, 403);
    assert.equal(viewerDenied.body.action, "identity.sessions.revoke");

    const noMfaDenied = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
    }, {
      cookie: noMfaCookie,
      "x-csrf-token": noMfaOperator.body.csrf_token,
      "idempotency-key": "nomfa-revoke-denied-001",
    });
    assert.equal(noMfaDenied.statusCode, 403);
    assert.equal(noMfaDenied.body.reason, "MFA_REQUIRED_FOR_ACTION");
    assert.equal(noMfaDenied.body.action, "identity.sessions.revoke");

    const mfaOnlyDenied = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
    }, {
      cookie: mfaOnlyCookie,
      "x-csrf-token": mfaOnlyOperator.body.csrf_token,
      "idempotency-key": "mfa-only-revoke-denied-001",
    });
    assert.equal(mfaOnlyDenied.statusCode, 403);
    assert.equal(mfaOnlyDenied.body.reason, "STEP_UP_REQUIRED_FOR_ACTION");
    assert.equal(mfaOnlyDenied.body.action, "identity.sessions.revoke");

    const missingIdempotency = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
    });
    assert.equal(missingIdempotency.statusCode, 400);
    assert.equal(missingIdempotency.body.code, "idempotency_key_required");

    const invalidIdempotency = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
      reason: revokeReason,
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "Bearer-secret-session-revoke",
    });
    assert.equal(invalidIdempotency.statusCode, 400);
    assert.equal(invalidIdempotency.body.code, "idempotency_key_sensitive");
    assert.doesNotMatch(JSON.stringify(invalidIdempotency.body), /Bearer-secret-session-revoke|keycloak:target|Authorization|Bearer/i);
    assert.equal(pool.idempotency.size, 0);

    const missingTarget = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      reason: revokeReason,
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-missing-target-001",
    });
    assert.equal(missingTarget.statusCode, 400);
    assert.equal(missingTarget.body.code, "session_revoke_target_required");

    const unsafeTarget = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target\nadmin",
      reason: revokeReason,
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-unsafe-target-001",
    });
    assert.equal(unsafeTarget.statusCode, 400);
    assert.equal(unsafeTarget.body.code, "session_revoke_target_required");
    assert.doesNotMatch(JSON.stringify(unsafeTarget.body), /keycloak:target|admin-revoke-unsafe-target|Authorization|Bearer/i);
    assert.equal(pool.idempotency.size, 0);

    const objectTarget = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      user_id: { nested: "target@example.test" },
      reason: revokeReason,
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-object-target-001",
    });
    assert.equal(objectTarget.statusCode, 400);
    assert.equal(objectTarget.body.code, "session_revoke_target_required");
    assert.doesNotMatch(JSON.stringify(objectTarget.body), /target@example\.test|admin-revoke-object-target|Authorization|Bearer/i);
    assert.equal(pool.idempotency.size, 0);

    const missingReason = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-missing-reason-001",
    });
    assert.equal(missingReason.statusCode, 400);
    assert.equal(missingReason.body.code, "session_revoke_reason_required");

    const unknownField = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
      reason: revokeReason,
      access_token: "not accepted",
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-unknown-field-001",
    });
    assert.equal(unknownField.statusCode, 400);
    assert.equal(unknownField.body.code, "unknown_request_field");
    assert.equal(unknownField.body.field_count, 1);
    assert.doesNotMatch(JSON.stringify(unknownField.body), /access_token|not accepted|keycloak:target|Bearer|Authorization/i);

    const sensitiveReason = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
      reason: "Bearer token copied into reason",
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-sensitive-reason-001",
      "x-correlation-id": "admin-revoke-sensitive-reason-correlation",
    });
    assert.equal(sensitiveReason.statusCode, 400);
    assert.equal(sensitiveReason.body.code, "session_revoke_reason_sensitive");

    const rejectedRevokeAudits = pool.auditEvents.filter((event) => event.action === "identity.sessions.revoke_rejected");
    assert.ok(rejectedRevokeAudits.length >= 7);
    assert.equal(rejectedRevokeAudits.some((event) => event.details.code === "idempotency_key_required"), true);
    assert.equal(rejectedRevokeAudits.some((event) => event.details.code === "idempotency_key_sensitive"), true);
    assert.equal(rejectedRevokeAudits.some((event) => event.details.code === "session_revoke_target_required"), true);
    assert.equal(rejectedRevokeAudits.some((event) => event.details.code === "session_revoke_reason_required"), true);
    assert.equal(rejectedRevokeAudits.some((event) => event.details.code === "unknown_request_field" && event.details.field_count === 1), true);
    assert.equal(rejectedRevokeAudits.some((event) => event.details.code === "session_revoke_reason_sensitive"), true);
    assert.equal(
      rejectedRevokeAudits.find((event) => event.details.code === "session_revoke_reason_sensitive")?.correlation_id,
      "admin-revoke-sensitive-reason-correlation",
    );
    assert.doesNotMatch(JSON.stringify(rejectedRevokeAudits), /keycloak:target|target@example\.test|Bearer-secret-session-revoke|Bearer token copied|Authorization|access_token|not accepted|__Host-hexshield|private_key/i);

    const revoked = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
      reason: revokeReason,
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-target-001",
    });
    assert.equal(revoked.statusCode, 200);
    assert.deepEqual(revoked.body, {
      ok: true,
      revoked_sessions: 2,
      target_type: "oidc_subject",
      current_session_revoked: false,
    });
    assert.doesNotMatch(JSON.stringify(revoked.body), /target@example\.test|keycloak:target/i);

    const replayed = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
      reason: revokeReason,
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-target-001",
    });
    assert.equal(replayed.statusCode, 200);
    assert.deepEqual(replayed.body, revoked.body);

    const conflict = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:other",
      reason: revokeReason,
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-target-001",
      "x-correlation-id": "admin-revoke-conflict",
    });
    assert.equal(conflict.statusCode, 409);
    assert.equal(conflict.body.code, "idempotency_key_conflict");
    assert.doesNotMatch(JSON.stringify(conflict.body), /admin-revoke-target-001|keycloak:target|keycloak:other|__Host-hexshield|Bearer|Authorization/i);

    const targetOneAfter = await httpJson(port, "GET", "/api/v1/auth/session", undefined, {
      cookie: viewerCookie,
    });
    const targetTwoAfter = await httpJson(port, "GET", "/api/v1/auth/session", undefined, {
      cookie: targetTwo.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; "),
    });
    const otherAfter = await httpJson(port, "GET", "/api/v1/auth/session", undefined, {
      cookie: other.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; "),
    });
    const adminAfter = await httpJson(port, "GET", "/api/v1/auth/session", undefined, {
      cookie: adminCookie,
    });

    assert.equal(targetOneAfter.statusCode, 401);
    assert.equal(targetTwoAfter.statusCode, 401);
    assert.equal(otherAfter.statusCode, 200);
    assert.equal(adminAfter.statusCode, 200);
    const revokeEvents = pool.sessionEvents.filter((event) => event.event_type === "SESSION_REVOKED");
    assert.equal(revokeEvents.filter((event) => event.details.reason === revokeReason).length, 2);
    assert.equal(revokeEvents.filter((event) => event.details.target_hashes?.oidc_subject === hashToken("keycloak:target")).length, 2);
    assert.doesNotMatch(JSON.stringify(revokeEvents), /keycloak:target|target@example\.test|keycloak:other|other@example\.test/i);
    assert.equal(pool.idempotency.size, 1);
    assert.equal([...pool.idempotency.values()][0].status_code, 200);
    assert.doesNotMatch(JSON.stringify([...pool.idempotency]), /admin-revoke-target-001|keycloak:target|target@example\.test|__Host-hexshield|Bearer|Authorization/i);

    const revokeAuditEvents = pool.auditEvents.filter((event) => event.action === "identity.sessions.revoke");
    assert.equal(revokeAuditEvents.length, 1);
    assert.equal(revokeAuditEvents[0].actor, "admin@example.test");
    assert.deepEqual(revokeAuditEvents[0].details, {
      outcome: "succeeded",
      status_code: 200,
      route: "POST /api/v1/identity/sessions/revoke",
      action: "identity.sessions.revoke",
      resource: "identity:sessions:revoke",
      target_type: "oidc_subject",
      target_hash: hashToken("keycloak:target"),
      reason_hash: hashToken(revokeReason),
      reason_length: revokeReason.length,
      revoked_sessions: 2,
      current_session_revoked: false,
    });
    const revokeRejectedEvents = pool.auditEvents.filter((event) => event.action === "identity.sessions.revoke_rejected");
    assert.equal(revokeRejectedEvents.length, 8);
    assert.equal(revokeRejectedEvents.every((event) => event.actor === "admin@example.test"), true);
    assert.equal(revokeRejectedEvents.some((event) => event.details.code === "idempotency_key_required"), true);
    assert.equal(revokeRejectedEvents.some((event) => event.details.code === "idempotency_key_sensitive"), true);
    assert.equal(revokeRejectedEvents.some((event) => event.details.code === "session_revoke_reason_sensitive"), true);
    assert.equal(revokeRejectedEvents.every((event) => event.details.route === "POST /api/v1/identity/sessions/revoke"), true);
    assert.doesNotMatch(JSON.stringify([...revokeAuditEvents, ...revokeRejectedEvents]), /admin-revoke-target-001|admin-revoke-sensitive-reason-001|keycloak:target|target@example\.test|incident response session cleanup|Bearer|Authorization|__Host-hexshield/i);

    const conflictEvents = pool.auditEvents.filter((event) => event.action === "identity.idempotency_conflict");
    assert.equal(conflictEvents.length, 1);
    assert.equal(conflictEvents[0].actor, "admin@example.test");
    assert.equal(conflictEvents[0].correlation_id, "admin-revoke-conflict");
    assert.deepEqual(conflictEvents[0].details, {
      outcome: "conflict",
      code: "idempotency_key_conflict",
      reason: "IDEMPOTENCY_KEY_CONFLICT",
      action: "identity.sessions.revoke",
      resource: "identity:sessions:revoke",
      target_type: "oidc_subject",
    });
    assert.doesNotMatch(JSON.stringify(conflictEvents), /admin-revoke-target-001|keycloak:target|keycloak:other|target@example\.test|incident response session cleanup|__Host-hexshield|Bearer|Authorization/i);
    const routeDenials = pool.auditEvents.filter((event) => event.action === "route.authorization.denied");
    assert.equal(routeDenials.some((event) => event.details.reason === "MFA_REQUIRED_FOR_ACTION"), true);
    assert.equal(routeDenials.some((event) => event.details.reason === "STEP_UP_REQUIRED_FOR_ACTION"), true);
    assert.equal(routeDenials.every((event) => event.details.required_step_up === true), true);
    assert.doesNotMatch(JSON.stringify(routeDenials), /nomfa-revoke-denied-001|mfa-only-revoke-denied-001|keycloak:target|__Host-hexshield|Bearer|authorization:/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API session revoke validation fails closed when rejection audit persistence fails", async () => {
  const pool = createAuthFakePool({ failAuditActions: ["identity.sessions.revoke_rejected"] });
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const admin = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "admin@example.test",
      oidc_subject: "keycloak:admin",
      roles: ["operator"],
      mfa_level: "step_up",
      step_up_expires_at: "2099-01-01T00:00:00.000Z",
    });
    assert.equal(admin.statusCode, 201);
    const blocked = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
      reason: "incident response session cleanup",
    }, {
      cookie: cookieHeader(admin),
      "x-csrf-token": admin.body.csrf_token,
    });
    assert.equal(blocked.statusCode, 503);
    assert.equal(blocked.body.code, "identity_session_revoke_audit_persistence_failed");
    assert.equal(blocked.body.error, "identity session revoke audit persistence failed");
    assert.equal(pool.idempotency.size, 0);
    assert.doesNotMatch(JSON.stringify(blocked.body), /keycloak:target|admin@example\.test|Authorization|Bearer|PRIVATE KEY/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API administrator session revoke success fails closed when audit persistence fails", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "target@example.test",
      oidc_subject: "keycloak:target",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    const admin = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "admin@example.test",
      oidc_subject: "keycloak:admin",
      roles: ["operator"],
      mfa_level: "step_up",
      step_up_expires_at: "2099-01-01T00:00:00.000Z",
    });
    const adminCookie = admin.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    pool.failAuditEvents = true;

    const failed = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
      reason: "incident response audit fail closed",
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-audit-failure-001",
    });
    assert.equal(failed.statusCode, 503);
    assert.equal(failed.body.code, "identity_session_revoke_audit_persistence_failed");
    assert.doesNotMatch(JSON.stringify(failed.body), /admin-revoke-audit-failure-001|keycloak:target|target@example\.test|incident response audit fail closed|Bearer|Authorization|cookie/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("dashboard session revoke form requires CSRF step-up and sanitizes result output", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try {
    const targetOne = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "target@example.test",
      oidc_subject: "keycloak:target",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    const targetTwo = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "target@example.test",
      oidc_subject: "keycloak:target",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const mfaOnlyOperator = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "mfa-admin@example.test",
      oidc_subject: "keycloak:mfa-admin",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const admin = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "admin@example.test",
      oidc_subject: "keycloak:admin",
      roles: ["operator"],
      mfa_level: "step_up",
      step_up_expires_at: "2099-01-01T00:00:00.000Z",
    });
    const adminCookie = cookieHeader(admin);
    const mfaOnlyCookie = cookieHeader(mfaOnlyOperator);
    const dashboard = await httpText(port, "GET", "/dashboard", { cookie: adminCookie });
    assert.equal(dashboard.statusCode, 200);
    assert.match(dashboard.body, /action="\/dashboard\/identity\/sessions\/revoke"/);
    assert.match(dashboard.body, /name="csrf_token"/);
    assert.match(dashboard.body, /name="idempotency_key"/);
    assert.match(dashboard.body, /name="confirm_revoke"/);
    assert.doesNotMatch(dashboard.body, /PRIVATE KEY|Authorization|Bearer|client_secret/i);

    const idempotencyKey = hiddenInputValue(dashboard.body, "idempotency_key");
    const csrfDenied = await httpFormText(port, "POST", "/dashboard/identity/sessions/revoke", {
      csrf_token: "",
      idempotency_key: "dashboard-csrf-denied-001",
      target_type: "oidc_subject",
      target: "keycloak:target",
      reason: "dashboard incident cleanup",
      confirm_revoke: "yes",
    }, {
      cookie: adminCookie,
      "x-correlation-id": "Bearer secret-correlation",
    });
    assert.equal(csrfDenied.statusCode, 403);
    assert.match(csrfDenied.body, /csrf validation failed/);
    assert.match(csrfDenied.body, /correlation_id<\/dt><dd>dashboard-[0-9a-f-]{36}<\/dd>/);
    assert.doesNotMatch(csrfDenied.body, /keycloak:target|target@example\.test|dashboard-csrf-denied-001|secret-correlation|Bearer|Authorization/i);

    const stepUpDenied = await httpFormText(port, "POST", "/dashboard/identity/sessions/revoke", {
      csrf_token: mfaOnlyOperator.body.csrf_token,
      idempotency_key: "dashboard-stepup-denied-001",
      target_type: "oidc_subject",
      target: "keycloak:target",
      reason: "dashboard incident cleanup",
      confirm_revoke: "yes",
    }, {
      cookie: mfaOnlyCookie,
      "x-correlation-id": "dashboard-stepup-denied-correlation",
    });
    assert.equal(stepUpDenied.statusCode, 403);
    assert.match(stepUpDenied.body, /STEP_UP_REQUIRED_FOR_ACTION/);
    assert.match(stepUpDenied.body, /correlation_id<\/dt><dd>dashboard-stepup-denied-correlation<\/dd>/);
    assert.doesNotMatch(stepUpDenied.body, /keycloak:target|target@example\.test|dashboard-stepup-denied-001|Bearer|Authorization/i);

    const confirmationDenied = await httpFormText(port, "POST", "/dashboard/identity/sessions/revoke", {
      csrf_token: admin.body.csrf_token,
      idempotency_key: "dashboard-confirmation-denied-001",
      target_type: "oidc_subject",
      target: "keycloak:target",
      reason: "dashboard incident cleanup",
    }, {
      cookie: adminCookie,
      "x-correlation-id": "dashboard-confirmation-denied",
    });
    assert.equal(confirmationDenied.statusCode, 400);
    assert.match(confirmationDenied.body, /confirmation is required/);
    assert.match(confirmationDenied.body, /code<\/dt><dd>session_revoke_confirmation_required<\/dd>/);
    assert.match(confirmationDenied.body, /user_impact<\/dt><dd>No session revocation was applied by this request\.<\/dd>/);
    assert.match(confirmationDenied.body, /existing_traffic<\/dt><dd>Existing application traffic is unchanged\.<\/dd>/);
    assert.match(confirmationDenied.body, /next_safe_action<\/dt><dd>Review the message, keep the same browser session, and retry with a fresh dashboard form if the action is still required\.<\/dd>/);
    assert.match(confirmationDenied.body, /correlation_id<\/dt><dd>dashboard-confirmation-denied<\/dd>/);
    assert.match(confirmationDenied.body, /<dt>runbook<\/dt><dd><a href="docs\/runbooks\/IDENTITY_AND_POLICY\.md">Identity and policy runbook<\/a><\/dd>/);
    assert.doesNotMatch(confirmationDenied.body, /keycloak:target|target@example\.test|dashboard-confirmation-denied-001|dashboard incident cleanup|Bearer|Authorization/i);

    const invalidIdempotency = await httpFormText(port, "POST", "/dashboard/identity/sessions/revoke", {
      csrf_token: admin.body.csrf_token,
      idempotency_key: "x".repeat(129),
      target_type: "oidc_subject",
      target: "keycloak:target",
      reason: "dashboard incident cleanup",
      confirm_revoke: "yes",
    }, {
      cookie: adminCookie,
      "x-correlation-id": "dashboard-invalid-idempotency",
    });
    assert.equal(invalidIdempotency.statusCode, 400);
    assert.match(invalidIdempotency.body, /idempotency key must be 1-128 characters/);
    assert.match(invalidIdempotency.body, /code<\/dt><dd>idempotency_key_invalid<\/dd>/);
    assert.match(invalidIdempotency.body, /correlation_id<\/dt><dd>dashboard-invalid-idempotency<\/dd>/);
    assert.doesNotMatch(invalidIdempotency.body, /keycloak:target|target@example\.test|dashboard incident cleanup|Bearer|Authorization|xxxxxxxxxxxxxxxx/i);
    assert.equal(pool.idempotency.size, 0);

    const revoked = await httpFormText(port, "POST", "/dashboard/identity/sessions/revoke", {
      csrf_token: admin.body.csrf_token,
      idempotency_key: idempotencyKey,
      target_type: "oidc_subject",
      target: "keycloak:target",
      reason: "dashboard incident cleanup",
      confirm_revoke: "yes",
    }, { cookie: adminCookie });
    assert.equal(revoked.statusCode, 200);
    assert.match(revoked.body, /revoked_sessions<\/dt><dd>2<\/dd>/);
    assert.match(revoked.body, /target_type<\/dt><dd>oidc_subject<\/dd>/);
    assert.doesNotMatch(revoked.body, /keycloak:target|target@example\.test|dashboard incident cleanup|Bearer|Authorization|__Host-hexshield/i);

    const conflict = await httpFormText(port, "POST", "/dashboard/identity/sessions/revoke", {
      csrf_token: admin.body.csrf_token,
      idempotency_key: idempotencyKey,
      target_type: "user_id",
      target: "other@example.test",
      reason: "dashboard conflicting cleanup",
      confirm_revoke: "yes",
    }, {
      cookie: adminCookie,
      "x-correlation-id": "dashboard-revoke-conflict",
    });
    assert.equal(conflict.statusCode, 409);
    assert.match(conflict.body, /Session revoke was not applied/);
    assert.match(conflict.body, /code<\/dt><dd>idempotency_key_conflict<\/dd>/);
    assert.match(conflict.body, /existing_traffic<\/dt><dd>Existing application traffic is unchanged\.<\/dd>/);
    assert.match(conflict.body, /next_safe_action<\/dt><dd>Review the message, keep the same browser session, and retry with a fresh dashboard form if the action is still required\.<\/dd>/);
    assert.match(conflict.body, /correlation_id<\/dt><dd>dashboard-revoke-conflict<\/dd>/);
    assert.match(conflict.body, /Identity and policy runbook/);
    assert.doesNotMatch(conflict.body, /Matching sessions were revoked|other@example\.test|keycloak:target|target@example\.test|dashboard conflicting cleanup|Bearer|Authorization|__Host-hexshield/i);

    const targetOneAfter = await httpJson(port, "GET", "/api/v1/auth/session", undefined, {
      cookie: cookieHeader(targetOne),
    });
    const targetTwoAfter = await httpJson(port, "GET", "/api/v1/auth/session", undefined, {
      cookie: cookieHeader(targetTwo),
    });
    const adminAfter = await httpJson(port, "GET", "/api/v1/auth/session", undefined, {
      cookie: adminCookie,
    });
    assert.equal(targetOneAfter.statusCode, 401);
    assert.equal(targetTwoAfter.statusCode, 401);
    assert.equal(adminAfter.statusCode, 200);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API administrator session revoke conflicts fail closed when audit persistence fails", async () => {
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "target@example.test",
      oidc_subject: "keycloak:target",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "other@example.test",
      oidc_subject: "keycloak:other",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    const admin = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "admin@example.test",
      oidc_subject: "keycloak:admin",
      roles: ["operator"],
      mfa_level: "step_up",
      step_up_expires_at: "2099-01-01T00:00:00.000Z",
    });
    const adminCookie = admin.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");

    const revoked = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:target",
      reason: "incident response conflict audit check",
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-conflict-audit-001",
    });
    assert.equal(revoked.statusCode, 200);

    pool.failAuditEvents = true;
    const conflict = await httpJson(port, "POST", "/api/v1/identity/sessions/revoke", {
      oidc_subject: "keycloak:other",
      reason: "incident response conflict audit check",
    }, {
      cookie: adminCookie,
      "x-csrf-token": admin.body.csrf_token,
      "idempotency-key": "admin-revoke-conflict-audit-001",
    });
    assert.equal(conflict.statusCode, 503);
    assert.equal(conflict.body.code, "idempotency_conflict_audit_persistence_failed");
    assert.doesNotMatch(JSON.stringify(conflict.body), /admin-revoke-conflict-audit-001|keycloak:target|keycloak:other|target@example\.test|incident response conflict audit check|Bearer|Authorization|cookie/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API audit export requires privileged role and returns bounded redacted events", async () => {
  const pool = createAuthFakePool({
    auditEvents: [
      {
        id: "11111111-1111-4111-8111-111111111111",
        action: "application.registered",
        actor: "operator@example.test",
        correlation_id: "corr-001",
        application_id: "22222222-2222-4222-8222-222222222222",
        details: {
          outcome: "allowed",
          access_token: "secret-access-token",
        },
        created_at: "2026-08-05T01:00:00.000Z",
      },
    ],
    sessionEvents: [
      {
        id: "33333333-3333-4333-8333-333333333333",
        session_id: "44444444-4444-4444-8444-444444444444",
        event_type: "SESSION_CREATED",
        actor: "system",
        details: {
          browser_token: "secret-browser-token",
        },
        created_at: "2026-08-05T01:00:01.000Z",
      },
    ],
  });
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_AUDIT_EXPORT_RETENTION_DAYS: "30",
      HEXSHIELD_AUDIT_EXPORT_MAX_EVENTS: "10",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const viewerLogin = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "viewer@example.test",
      oidc_subject: "keycloak:viewer",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    const viewerCookie = viewerLogin.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    const viewerDenied = await httpJson(port, "GET", "/api/v1/audit/events/export?since=2026-08-05T00:00:00.000Z&until=2026-08-05T02:00:00.000Z&limit=2", undefined, {
      cookie: viewerCookie,
    });
    assert.equal(viewerDenied.statusCode, 403);
    assert.equal(viewerDenied.body.action, "audit.export.read");

    const auditorLogin = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "auditor@example.test",
      oidc_subject: "keycloak:auditor",
      roles: ["auditor"],
      mfa_level: "mfa",
    });
    const auditorCookie = auditorLogin.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    const exported = await httpJson(port, "GET", "/api/v1/audit/events/export?since=2026-08-05T00:00:00.000Z&until=2026-08-05T02:00:00.000Z&limit=3", undefined, {
      cookie: auditorCookie,
    });
    assert.equal(exported.statusCode, 200);
    assert.equal(exported.body.audit_export.event_count, 3);
    assert.equal(exported.body.audit_export.raw_event_details_included, false);
    assert.equal(exported.body.audit_export.audit_events[0].details.access_token, "[REDACTED]");
    assert.equal(exported.body.audit_export.audit_events[1].action, "route.authorization.denied");
    assert.equal(exported.body.audit_export.bff_session_events[0].details.browser_token, "[REDACTED]");
    assert.doesNotMatch(JSON.stringify(exported.body), /secret-access-token|secret-browser-token/);

    const tooBroad = await httpJson(port, "GET", "/api/v1/audit/events/export?since=2026-01-01T00:00:00.000Z", undefined, {
      cookie: auditorCookie,
      "x-correlation-id": "audit-export-too-broad",
    });
    assert.equal(tooBroad.statusCode, 400);
    assert.equal(tooBroad.body.code, "audit_export_since_outside_retention");

    const exportAuditEvents = pool.auditEvents.filter((event) => event.action.startsWith("audit.export."));
    assert.deepEqual(exportAuditEvents.map((event) => event.action), ["audit.export.succeeded", "audit.export.rejected"]);
    assert.equal(exportAuditEvents[0].actor, "auditor@example.test");
    assert.equal(exportAuditEvents[0].details.outcome, "succeeded");
    assert.equal(exportAuditEvents[0].details.status_code, 200);
    assert.equal(exportAuditEvents[0].details.event_count, 3);
    assert.deepEqual(exportAuditEvents[0].details.source_counts, { audit_events: 2, bff_session_events: 1 });
    assert.equal(exportAuditEvents[1].actor, "auditor@example.test");
    assert.equal(exportAuditEvents[1].correlation_id, "audit-export-too-broad");
    assert.equal(exportAuditEvents[1].details.outcome, "rejected");
    assert.equal(exportAuditEvents[1].details.status_code, 400);
    assert.equal(exportAuditEvents[1].details.code, "audit_export_since_outside_retention");
    assert.doesNotMatch(JSON.stringify(exportAuditEvents), /secret-access-token|secret-browser-token|2026-01-01|cookie|Bearer|Authorization/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API audit export fails closed when export audit persistence fails", async () => {
  const pool = createAuthFakePool({
    failAuditEvents: true,
    auditEvents: [
      {
        id: "11111111-1111-4111-8111-111111111111",
        action: "application.registered",
        actor: "operator@example.test",
        correlation_id: "corr-001",
        application_id: "22222222-2222-4222-8222-222222222222",
        details: {
          access_token: "secret-access-token",
        },
        created_at: "2026-08-05T01:00:00.000Z",
      },
    ],
  });
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv({
      HEXSHIELD_AUDIT_EXPORT_RETENTION_DAYS: "30",
      HEXSHIELD_AUDIT_EXPORT_MAX_EVENTS: "10",
    }),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const auditorLogin = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "auditor@example.test",
      oidc_subject: "keycloak:auditor",
      roles: ["auditor"],
      mfa_level: "mfa",
    });
    const auditorCookie = auditorLogin.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    const exported = await httpJson(port, "GET", "/api/v1/audit/events/export?since=2026-08-05T00:00:00.000Z&until=2026-08-05T02:00:00.000Z", undefined, {
      cookie: auditorCookie,
    });
    assert.equal(exported.statusCode, 503);
    assert.equal(exported.body.code, "audit_export_audit_persistence_failed");
    assert.doesNotMatch(JSON.stringify(exported.body), /secret-access-token|Authorization|Bearer|cookie/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API application reads are constrained by session application scope", async () => {
  const allowedApp = {
    id: "11111111-1111-4111-8111-111111111111",
    domain: "allowed.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test/",
    status: "VALIDATED",
    current_generation: 1,
    created_at: "2026-08-06T00:00:00.000Z",
    updated_at: "2026-08-06T00:00:00.000Z",
  };
  const deniedApp = {
    ...allowedApp,
    id: "22222222-2222-4222-8222-222222222222",
    domain: "denied.hexshield.test",
  };
  const pool = createAuthFakePool({ applications: [allowedApp, deniedApp] });
  const server = await createServer({
    pool,
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const login = await httpJson(port, "POST", "/api/v1/auth/fixture-login", {
      user_id: "operator@example.test",
      oidc_subject: "keycloak:operator",
      roles: ["operator"],
      mfa_level: "mfa",
      authorization_context: {
        applications: [allowedApp.id],
        application_domains: [allowedApp.domain],
        environments: ["dev"],
        sites: ["lab"],
        approval_subjects: ["security@example.test"],
      },
    });
    assert.equal(login.statusCode, 201);
    assert.deepEqual(login.body.session.access_scope.applications, [allowedApp.id]);
    assert.doesNotMatch(JSON.stringify(login.body), /Authorization|Bearer|PRIVATE KEY/i);
    const cookieHeader = login.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");

    const list = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader });
    assert.equal(list.statusCode, 200);
    assert.deepEqual(list.body.applications.map((app) => app.id), [allowedApp.id]);

    const allowedDetail = await httpJson(port, "GET", `/api/v1/applications/${allowedApp.id}`, undefined, { cookie: cookieHeader });
    assert.equal(allowedDetail.statusCode, 200);
    assert.equal(allowedDetail.body.application.domain, allowedApp.domain);

    const deniedDetail = await httpJson(port, "GET", `/api/v1/applications/${deniedApp.id}`, undefined, { cookie: cookieHeader });
    assert.equal(deniedDetail.statusCode, 403);
    assert.equal(deniedDetail.body.code, "route_authorization_denied");
    assert.equal(deniedDetail.body.reason, "APPLICATION_SCOPE_DENIED");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("OIDC authorization code callback validates signed ID token and creates BFF session", async () => {
  const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const publicJwk = keys.publicKey.export({ format: "jwk" });
  publicJwk.kid = "fixture-realm-key-v1";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";
  let expectedNonce = null;
  const secretEnvName = "HEXSHIELD_TEST_OIDC_CLIENT_" + "SECRET";
  const issuerServer = http.createServer(async (request, response) => {
    if (request.method === "POST" && request.url === "/realms/hexshield/protocol/openid-connect/token") {
      const body = await readRequestBody(request);
      assert.equal(body.get("grant_type"), "authorization_code");
      assert.equal(body.get("client_id"), "hexshield");
      assert.equal(body.get("client_secret"), process.env[secretEnvName]);
      assert.ok(["fixture-code", "disabled-code"].includes(body.get("code")));
      assert.ok(body.get("code_verifier"));
      const disabledCode = body.get("code") === "disabled-code";
      const idToken = signFixtureJwt({
        key: keys.privateKey,
        kid: publicJwk.kid,
        claims: {
          iss: issuer,
          sub: disabledCode ? "keycloak:disabled" : "keycloak:operator",
          aud: "hexshield",
          exp: Math.floor(Date.now() / 1000) + 3600,
          iat: Math.floor(Date.now() / 1000) - 60,
          nonce: expectedNonce,
          email: disabledCode ? "disabled@example.test" : "operator@example.test",
          acr: "mfa",
          realm_access: { roles: ["operator"] },
          device_id: "player-001",
          device_managed: true,
          hexshield_authorization: {
            workload_identity: "spiffe://hexshield.test/ns/platform/sa/operator",
          },
          ...(disabledCode ? { hexshield_account_status: "disabled" } : {}),
        },
      });
      return sendFixtureJson(response, 200, {
        token_type: "Bearer",
        expires_in: 300,
        id_token: idToken,
      });
    }
    if (request.method === "GET" && request.url === "/realms/hexshield/protocol/openid-connect/certs") {
      return sendFixtureJson(response, 200, { keys: [publicJwk] });
    }
    return sendFixtureJson(response, 404, { error: "not found" });
  });
  await new Promise((resolve) => issuerServer.listen(0, "127.0.0.1", resolve));
  const issuer = `http://127.0.0.1:${issuerServer.address().port}/realms/hexshield`;
  const previousSecret = process.env[secretEnvName];
  process.env[secretEnvName] = "local-oidc-fixture-material";
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: {
      HEXSHIELD_AUTH_MODE: "oidc",
      HEXSHIELD_AUTH_REQUIRED: "true",
      HEXSHIELD_OIDC_ISSUER: issuer,
      HEXSHIELD_OIDC_CLIENT_ID: "hexshield",
      HEXSHIELD_OIDC_CLIENT_SECRET_REF: `env:${secretEnvName}`,
      HEXSHIELD_OIDC_REDIRECT_URI: "https://hexshield.example.test/api/v1/auth/callback",
      HEXSHIELD_OIDC_ALLOW_HTTP_FOR_LAB: "true",
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const blocked = await httpJson(port, "GET", "/api/v1/applications");
    assert.equal(blocked.statusCode, 401);

    const login = await httpJson(port, "GET", "/api/v1/auth/oidc/login");
    assert.equal(login.statusCode, 200);
    assert.match(login.headers["set-cookie"].join("\n"), /__Host-hexshield-oidc-txn=/);
    const authorizationUrl = new URL(login.body.authorization_url);
    assert.equal(authorizationUrl.searchParams.get("client_id"), "hexshield");
    assert.equal(authorizationUrl.searchParams.get("code_challenge_method"), "S256");
    expectedNonce = authorizationUrl.searchParams.get("nonce");
    const invalidState = await httpJson(port, "GET", `/api/v1/auth/callback?state=${"A".repeat(43)}&code=fixture-code`, undefined, {
      "x-correlation-id": "oidc-reject-correlation",
    });
    assert.equal(invalidState.statusCode, 400);

    const invalidStateShape = await httpJson(port, "GET", "/api/v1/auth/callback?state=invalid%20state&code=fixture-code", undefined, {
      "x-correlation-id": `${"Bearer"} oidc-state-secret`,
    });
    assert.equal(invalidStateShape.statusCode, 400);
    assert.equal(invalidStateShape.body.error, "OIDC callback state is invalid");
    assert.doesNotMatch(JSON.stringify(invalidStateShape.body), /invalid state|fixture-code|oidc-state-secret|Authorization|Bearer/i);

    const invalidCodeShape = await httpJson(port, "GET", `/api/v1/auth/callback?state=${authorizationUrl.searchParams.get("state")}&code=fixture%20code`, undefined, {
      "x-correlation-id": `${"Bearer"} oidc-code-secret`,
      cookie: oidcCookieHeader(login),
    });
    assert.equal(invalidCodeShape.statusCode, 400);
    assert.equal(invalidCodeShape.body.error, "OIDC callback code is invalid");
    assert.doesNotMatch(JSON.stringify(invalidCodeShape.body), /fixture code|oidc-code-secret|Authorization|Bearer/i);

    const secondLogin = await httpJson(port, "GET", "/api/v1/auth/oidc/login");
    assert.equal(secondLogin.statusCode, 200);
    const callbackPath = `/api/v1/auth/callback?state=${authorizationUrl.searchParams.get("state")}&code=fixture-code`;
    const swappedBrowser = await httpJson(port, "GET", callbackPath, undefined, {
      cookie: oidcCookieHeader(secondLogin),
    });
    assert.equal(swappedBrowser.statusCode, 400);
    assert.equal(swappedBrowser.body.error, "OIDC state not found or already used");

    const noCookieCallback = await httpJson(port, "GET", callbackPath);
    assert.equal(noCookieCallback.statusCode, 400);
    assert.equal(noCookieCallback.body.error, "OIDC state not found or already used");

    const rotationFailureLogin = await httpJson(port, "GET", "/api/v1/auth/oidc/login");
    assert.equal(rotationFailureLogin.statusCode, 200);
    const rotationFailureUrl = new URL(rotationFailureLogin.body.authorization_url);
    expectedNonce = rotationFailureUrl.searchParams.get("nonce");
    const rotationFailurePrior = await createBffSession(pool, {
      user_id: "rotation-failure-prior@example.test",
      oidc_subject: "keycloak:rotation-failure-prior",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    pool.failSessionEvents = true;
    const rotationFailure = await httpJson(
      port,
      "GET",
      `/api/v1/auth/callback?state=${rotationFailureUrl.searchParams.get("state")}&code=fixture-code`,
      undefined,
      {
        cookie: `${oidcCookieHeader(rotationFailureLogin)}; ${rotationFailurePrior.cookies[0].split(";")[0]}`,
      },
    );
    pool.failSessionEvents = false;
    assert.equal(rotationFailure.statusCode, 503);
    assert.equal(rotationFailure.body.code, "session_audit_persistence_failed");
    assert.match(rotationFailure.headers["set-cookie"].join("\n"), /__Host-hexshield-oidc-txn=; Path=\/api\/v1\/auth; Max-Age=0/);
    assert.match(rotationFailure.headers["set-cookie"].join("\n"), /__Host-hexshield-bff=; Path=\/; Max-Age=0/);
    assert.equal([...pool.sessions.values()].some((session) => session.user_id === "operator@example.test"), false);

    const disabledLogin = await httpJson(port, "GET", "/api/v1/auth/oidc/login");
    assert.equal(disabledLogin.statusCode, 200);
    const disabledUrl = new URL(disabledLogin.body.authorization_url);
    expectedNonce = disabledUrl.searchParams.get("nonce");
    const disabledPrior = await createBffSession(pool, {
      user_id: "disabled-prior@example.test",
      oidc_subject: "keycloak:disabled-prior",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    const disabledCallback = await httpJson(
      port,
      "GET",
      `/api/v1/auth/callback?state=${disabledUrl.searchParams.get("state")}&code=disabled-code`,
      undefined,
      {
        cookie: `${oidcCookieHeader(disabledLogin)}; ${disabledPrior.cookies[0].split(";")[0]}`,
      },
    );
    const disabledSetCookies = disabledCallback.headers["set-cookie"].join("\n");
    assert.equal(disabledCallback.statusCode, 403);
    assert.equal(disabledCallback.body.error, "account disabled");
    assert.match(disabledSetCookies, /__Host-hexshield-oidc-txn=; Path=\/api\/v1\/auth; Max-Age=0/);
    assert.match(disabledSetCookies, /__Host-hexshield-bff=; Path=\/; Max-Age=0/);
    assert.match(disabledSetCookies, /__Host-hexshield-csrf=; Path=\/; Max-Age=0/);
    assert.equal([...pool.sessions.values()].some((session) => session.user_id === "disabled@example.test"), false);
    assert.ok(pool.sessions.get(disabledPrior.session.id).revoked_at);
    assert.doesNotMatch(JSON.stringify(disabledCallback.body) + disabledSetCookies, /disabled-code|local-oidc-fixture-material|PRIVATE KEY|Authorization|Bearer/i);

    expectedNonce = authorizationUrl.searchParams.get("nonce");
    const priorSession = await createBffSession(pool, {
      user_id: "prior@example.test",
      oidc_subject: "keycloak:prior",
      roles: ["viewer"],
      mfa_level: "mfa",
    });
    const priorSessionCookie = priorSession.cookies[0].split(";")[0];
    const callback = await httpJson(port, "GET", callbackPath, undefined, {
      cookie: `${oidcCookieHeader(login)}; ${priorSessionCookie}`,
    });
    assert.equal(callback.statusCode, 201);
    assert.equal(callback.body.session.user_id, "operator@example.test");
    assert.equal(callback.body.session.oidc_subject, "keycloak:operator");
    assert.equal(callback.body.session.mfa_level, "mfa");
    assert.equal(callback.body.session.device_managed, true);
    assert.equal(callback.body.session.access_scope.workload_identity, "spiffe://hexshield.test/ns/platform/sa/operator");
    assert.equal(callback.body.contains_live_keycloak_evidence, false);
    assert.equal(callback.body.contains_production_keycloak_evidence, false);
    assert.equal(callback.body.contains_local_keycloak_runtime_evidence, false);
    assert.equal(callback.body.oidc.key_id, "fixture-realm-key-v1");
    assert.doesNotMatch(JSON.stringify(callback.body), /id_token|access_token|local-oidc-fixture-material|PRIVATE KEY|Authorization|Bearer/i);
    const callbackSetCookies = callback.headers["set-cookie"].join("\n");
    assert.match(callbackSetCookies, /__Host-hexshield-oidc-txn=; Path=\/api\/v1\/auth; Max-Age=0/);
    assert.match(callbackSetCookies, /__Host-hexshield-bff=; Path=\/; Max-Age=0/);
    assert.match(callbackSetCookies, /__Host-hexshield-csrf=; Path=\/; Max-Age=0/);
    assert.ok(callbackSetCookies.indexOf("__Host-hexshield-bff=; Path=/; Max-Age=0") < callbackSetCookies.lastIndexOf("__Host-hexshield-bff="));
    assert.ok(callbackSetCookies.indexOf("__Host-hexshield-csrf=; Path=/; Max-Age=0") < callbackSetCookies.lastIndexOf("__Host-hexshield-csrf="));
    assert.notEqual(callback.body.session.id, priorSession.session.id);
    assert.doesNotMatch(callbackSetCookies, new RegExp(priorSession.session.id));
    assert.ok(pool.sessions.get(priorSession.session.id).revoked_at);
    assert.equal(pool.sessionEvents.some((event) => {
      return event.session_id === priorSession.session.id &&
        event.event_type === "SESSION_REVOKED" &&
        event.details.actor === "oidc_callback_rotation" &&
        event.details.reason === "session_rotation";
    }), true);

    const cookieHeader = callback.headers["set-cookie"].map((cookie) => cookie.split(";")[0]).join("; ");
    const allowed = await httpJson(port, "GET", "/api/v1/applications", undefined, { cookie: cookieHeader });
    assert.equal(allowed.statusCode, 200);

    const replayedCallback = await httpJson(port, "GET", callbackPath);
    assert.equal(replayedCallback.statusCode, 400);

    const callbackRejectEvents = pool.auditEvents.filter((event) => event.action === "identity.oidc_callback_rejected");
    assert.equal(callbackRejectEvents.length, 6);
    assert.deepEqual(callbackRejectEvents[0].details, {
      outcome: "rejected",
      status_code: 400,
      route: "GET /api/v1/auth/callback",
      code: "oidc_state_not_found_or_already_used",
    });
    assert.equal(callbackRejectEvents[0].actor, "oidc");
    assert.equal(callbackRejectEvents[0].correlation_id, "oidc-reject-correlation");
    assert.doesNotMatch(JSON.stringify(callbackRejectEvents), /fixture-code|fixture code|oidc-state-secret|oidc-code-secret|__Host-hexshield|id_token|access_token|local-oidc-fixture-material|PRIVATE KEY|Authorization|Bearer/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => issuerServer.close(resolve));
    if (previousSecret === undefined) {
      delete process.env[secretEnvName];
    } else {
      process.env[secretEnvName] = previousSecret;
    }
  }
});

test("OIDC callback rejection fails closed when audit persistence fails", async () => {
  const secretEnvName = "HEXSHIELD_TEST_OIDC_REJECT_" + "SECRET";
  const previousSecret = process.env[secretEnvName];
  process.env[secretEnvName] = "local-oidc-reject-fixture-material";
  const server = await createServer({
    pool: createAuthFakePool({ failAuditEvents: true }),
    migrate: false,
    env: {
      HEXSHIELD_AUTH_MODE: "oidc",
      HEXSHIELD_AUTH_REQUIRED: "true",
      HEXSHIELD_OIDC_ISSUER: "http://127.0.0.1:9/realms/hexshield",
      HEXSHIELD_OIDC_CLIENT_ID: "hexshield",
      HEXSHIELD_OIDC_CLIENT_SECRET_REF: `env:${secretEnvName}`,
      HEXSHIELD_OIDC_REDIRECT_URI: "https://hexshield.example.test/api/v1/auth/callback",
      HEXSHIELD_OIDC_ALLOW_HTTP_FOR_LAB: "true",
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const rejected = await httpJson(port, "GET", "/api/v1/auth/callback?state=invalid-state&code=fixture-code");
    assert.equal(rejected.statusCode, 503);
    assert.equal(rejected.body.code, "oidc_callback_audit_persistence_failed");
    assert.match(rejected.headers["set-cookie"].join("\n"), /__Host-hexshield-oidc-txn=; Path=\/api\/v1\/auth; Max-Age=0/);
    assert.doesNotMatch(JSON.stringify(rejected.body), /fixture-code|invalid-state|local-oidc-reject-fixture-material|PRIVATE KEY|Authorization|Bearer|cookie/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    if (previousSecret === undefined) {
      delete process.env[secretEnvName];
    } else {
      process.env[secretEnvName] = previousSecret;
    }
  }
});

test("OIDC back-channel logout verifies signed token and revokes matching sessions", async () => {
  const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const publicJwk = keys.publicKey.export({ format: "jwk" });
  publicJwk.kid = "fixture-realm-key-v1";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";
  const issuerServer = http.createServer(async (request, response) => {
    if (request.method === "GET" && request.url === "/realms/hexshield/protocol/openid-connect/certs") {
      return sendFixtureJson(response, 200, { keys: [publicJwk] });
    }
    return sendFixtureJson(response, 404, { error: "not found" });
  });
  await new Promise((resolve) => issuerServer.listen(0, "127.0.0.1", resolve));
  const issuer = `http://127.0.0.1:${issuerServer.address().port}/realms/hexshield`;
  const secretEnvName = "HEXSHIELD_TEST_OIDC_BACKCHANNEL_" + "SECRET";
  const previousSecret = process.env[secretEnvName];
  process.env[secretEnvName] = "local-oidc-backchannel-fixture-material";
  const pool = createAuthFakePool();
  const server = await createServer({
    pool,
    migrate: false,
    env: {
      HEXSHIELD_AUTH_MODE: "oidc",
      HEXSHIELD_AUTH_REQUIRED: "true",
      HEXSHIELD_OIDC_ISSUER: issuer,
      HEXSHIELD_OIDC_CLIENT_ID: "hexshield",
      HEXSHIELD_OIDC_CLIENT_SECRET_REF: `env:${secretEnvName}`,
      HEXSHIELD_OIDC_REDIRECT_URI: "https://hexshield.example.test/api/v1/auth/callback",
      HEXSHIELD_OIDC_ALLOW_HTTP_FOR_LAB: "true",
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const targetOne = await createBffSession(pool, {
      user_id: "target@example.test",
      oidc_subject: "keycloak:target",
      oidc_sid: "realm-session-001",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const targetTwo = await createBffSession(pool, {
      user_id: "target2@example.test",
      oidc_subject: "keycloak:target",
      oidc_sid: "realm-session-001",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const other = await createBffSession(pool, {
      user_id: "other@example.test",
      oidc_subject: "keycloak:target",
      oidc_sid: "realm-session-002",
      roles: ["operator"],
      mfa_level: "mfa",
    });
    const logoutToken = signFixtureJwt({
      key: keys.privateKey,
      kid: publicJwk.kid,
      claims: {
        iss: issuer,
        aud: "hexshield",
        iat: Math.floor(Date.now() / 1000),
        jti: "logout-jti-001",
        sub: "keycloak:target",
        sid: "realm-session-001",
        events: {
          "http://schemas.openid.net/event/backchannel-logout": {},
        },
      },
    });

    const loggedOut = await httpForm(port, "POST", "/api/v1/auth/oidc/backchannel-logout", {
      logout_token: logoutToken,
    }, {
      "x-correlation-id": "oidc-backchannel-logout",
    });
    assert.equal(loggedOut.statusCode, 200);
    assert.deepEqual(loggedOut.body, {
      ok: true,
      revoked_sessions: 2,
      target_type: "oidc_sid",
      contains_live_keycloak_evidence: false,
      contains_production_keycloak_evidence: false,
    });
    assert.equal((await getBffSession(pool, targetOne.session.id)).error, "session revoked");
    assert.equal((await getBffSession(pool, targetTwo.session.id)).error, "session revoked");
    assert.equal((await getBffSession(pool, other.session.id)).ok, true);

    const replayed = await httpForm(port, "POST", "/api/v1/auth/oidc/backchannel-logout", {
      logout_token: logoutToken,
    });
    assert.equal(replayed.statusCode, 200);
    assert.deepEqual(replayed.body, loggedOut.body);

    const unknownJsonField = await httpJson(port, "POST", "/api/v1/auth/oidc/backchannel-logout", {
      logout_token: "malformed.logout.token",
      client_secret: "not accepted",
    });
    assert.equal(unknownJsonField.statusCode, 400);
    assert.equal(unknownJsonField.body.code, "unknown_request_field");
    assert.doesNotMatch(JSON.stringify(unknownJsonField.body), /client_secret|not accepted|malformed\.logout\.token|Bearer|Authorization/i);

    const unknownFormField = await httpForm(port, "POST", "/api/v1/auth/oidc/backchannel-logout", {
      logout_token: "malformed.logout.token",
      client_secret: "not accepted",
    });
    assert.equal(unknownFormField.statusCode, 400);
    assert.equal(unknownFormField.body.code, "unknown_request_field");
    assert.doesNotMatch(JSON.stringify(unknownFormField.body), /client_secret|not accepted|malformed\.logout\.token|Bearer|Authorization/i);

    const duplicateFormField = await httpFormBody(
      port,
      "POST",
      "/api/v1/auth/oidc/backchannel-logout",
      "client_secret=one&client_secret=two",
    );
    assert.equal(duplicateFormField.statusCode, 400);
    assert.equal(duplicateFormField.body.code, "duplicate_request_field");
    assert.doesNotMatch(JSON.stringify(duplicateFormField.body), /client_secret|one|two|Bearer|Authorization/i);

    const idempotencyRowsBeforeBoundaryRejects = pool.idempotency.size;
    const auditEventsBeforeBoundaryRejects = pool.auditEvents.length;
    const missingLogoutToken = await httpJson(port, "POST", "/api/v1/auth/oidc/backchannel-logout", {});
    assert.equal(missingLogoutToken.statusCode, 400);
    assert.equal(missingLogoutToken.body.code, "oidc_logout_token_required");
    assert.doesNotMatch(JSON.stringify(missingLogoutToken.body), /Authorization|Bearer|cookie/i);

    const objectLogoutToken = await httpJson(port, "POST", "/api/v1/auth/oidc/backchannel-logout", {
      logout_token: { nested: "malformed.logout.token" },
    });
    assert.equal(objectLogoutToken.statusCode, 400);
    assert.equal(objectLogoutToken.body.code, "oidc_logout_token_required");
    assert.doesNotMatch(JSON.stringify(objectLogoutToken.body), /malformed\.logout\.token|Authorization|Bearer|cookie/i);

    const whitespaceLogoutToken = await httpForm(port, "POST", "/api/v1/auth/oidc/backchannel-logout", {
      logout_token: "fixture logout token",
    });
    assert.equal(whitespaceLogoutToken.statusCode, 400);
    assert.equal(whitespaceLogoutToken.body.code, "oidc_logout_token_invalid");
    assert.doesNotMatch(JSON.stringify(whitespaceLogoutToken.body), /fixture logout token|Authorization|Bearer|cookie/i);

    const oversizedLogoutToken = await httpForm(port, "POST", "/api/v1/auth/oidc/backchannel-logout", {
      logout_token: `${"x".repeat(8193)}.payload.signature`,
    });
    assert.equal(oversizedLogoutToken.statusCode, 400);
    assert.equal(oversizedLogoutToken.body.code, "oidc_logout_token_invalid");
    assert.doesNotMatch(JSON.stringify(oversizedLogoutToken.body), /xxxxxxxx|payload|signature|Authorization|Bearer|cookie/i);
    assert.equal(pool.idempotency.size, idempotencyRowsBeforeBoundaryRejects);
    assert.equal(pool.auditEvents.length, auditEventsBeforeBoundaryRejects);

    const rejected = await httpForm(port, "POST", "/api/v1/auth/oidc/backchannel-logout", {
      logout_token: "malformed.logout.token",
    }, {
      "x-correlation-id": `${"Bearer"} backchannel-correlation-secret`,
    });
    assert.equal(rejected.statusCode, 401);
    assert.equal(rejected.body.error, "OIDC_LOGOUT_TOKEN_MALFORMED");

    const acceptedEvents = pool.auditEvents.filter((event) => event.action === "identity.oidc_backchannel_logout");
    assert.equal(acceptedEvents.length, 1);
    assert.deepEqual(acceptedEvents[0].details, {
      outcome: "succeeded",
      status_code: 200,
      route: "POST /api/v1/auth/oidc/backchannel-logout",
      target_type: "oidc_sid",
      revoked_sessions: 2,
      key_id: "fixture-realm-key-v1",
    });
    assert.equal(acceptedEvents[0].actor, "oidc");
    assert.equal(acceptedEvents[0].correlation_id, "oidc-backchannel-logout");

    const rejectedEvents = pool.auditEvents.filter((event) => event.action === "identity.oidc_backchannel_logout_rejected");
    assert.equal(rejectedEvents.length, 1);
    assert.equal(rejectedEvents[0].details.code, "oidc_logout_token_malformed");
    assert.match(rejectedEvents[0].correlation_id, /^[0-9a-f-]{36}$/);
    assert.notEqual(rejectedEvents[0].correlation_id, `${"Bearer"} backchannel-correlation-secret`);
    assert.doesNotMatch(JSON.stringify([...pool.auditEvents, ...pool.idempotency]), /logout-jti-001|realm-session-001|realm-session-002|keycloak:target|target@example\.test|malformed\.logout\.token|local-oidc-backchannel-fixture-material|PRIVATE KEY|Authorization|Bearer|cookie/i);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => issuerServer.close(resolve));
    if (previousSecret === undefined) {
      delete process.env[secretEnvName];
    } else {
      process.env[secretEnvName] = previousSecret;
    }
  }
});

test("API auth gate fails closed by default while health remains public", async () => {
  const server = await createServer({ pool: createAuthFakePool(), migrate: false, env: {} });
  await new Promise((resolve) => server.listen(0, resolve));
  const port = server.address().port;
  try {
    const response = await httpJson(port, "GET", "/api/v1/applications");
    const health = await httpJson(port, "GET", "/healthz");
    const ready = await httpJson(port, "GET", "/readyz");
    assert.equal(response.statusCode, 401);
    assert.equal(health.statusCode, 200);
    assert.equal(ready.statusCode, 200);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API auth can only be disabled with explicit lab opt-out", async () => {
  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: { HEXSHIELD_AUTH_MODE: "disabled", HEXSHIELD_AUTH_REQUIRED: "false" },
    }),
    /HEXSHIELD_AUTH_LAB_OPT_OUT=true/,
  );

  const server = await createServer({
    pool: createAuthFakePool(),
    migrate: false,
    env: {
      HEXSHIELD_AUTH_MODE: "disabled",
      HEXSHIELD_AUTH_REQUIRED: "false",
      HEXSHIELD_AUTH_LAB_OPT_OUT: "true",
    },
  });
  await new Promise((resolve) => server.listen(0, resolve));
  try {
    const response = await httpJson(server.address().port, "GET", "/api/v1/applications");
    assert.equal(response.statusCode, 200);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API fixture auth requires explicit lab profile and loopback bind", async () => {
  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: {
        HEXSHIELD_AUTH_MODE: "fixture",
        HEXSHIELD_AUTH_REQUIRED: "true",
        HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
        HEXSHIELD_API_BIND_HOST: "127.0.0.1",
      },
    }),
    /HEXSHIELD_AUTH_FIXTURE_LAB=true/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({ HEXSHIELD_DEPLOYMENT_PROFILE: "prod" }),
    }),
    /explicit local lab profile/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({ HEXSHIELD_API_BIND_HOST: "0.0.0.0" }),
    }),
    /HEXSHIELD_API_BIND_HOST to be loopback/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({
        HEXSHIELD_ACCOUNT_STATE_MODE: "keycloak-admin",
        HEXSHIELD_ACCOUNT_STATE_ISSUER: "http://keycloak.example.test/realms/hexshield",
        HEXSHIELD_ACCOUNT_STATE_CLIENT_ID: "hexshield-admin",
        HEXSHIELD_ACCOUNT_STATE_CLIENT_SECRET_REF: "env:HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL",
        HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL: "local-account-state-material",
      }),
    }),
    /account-state issuer must use HTTPS/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({
        HEXSHIELD_ACCOUNT_STATE_MODE: "keycloak-admin",
        HEXSHIELD_ACCOUNT_STATE_ISSUER: "https://keycloak.example.test/realms/hexshield?token=opaque",
        HEXSHIELD_ACCOUNT_STATE_CLIENT_ID: "hexshield-admin",
        HEXSHIELD_ACCOUNT_STATE_CLIENT_SECRET_REF: "env:HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL",
        HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL: "local-account-state-material",
      }),
    }),
    /account-state issuer must not include query or fragment/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({
        HEXSHIELD_ACCOUNT_STATE_MODE: "keycloak-admin",
        HEXSHIELD_ACCOUNT_STATE_ISSUER: "https://keycloak.example.test/realms/hexshield/extra",
        HEXSHIELD_ACCOUNT_STATE_CLIENT_ID: "hexshield-admin",
        HEXSHIELD_ACCOUNT_STATE_CLIENT_SECRET_REF: "env:HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL",
        HEXSHIELD_TEST_ACCOUNT_STATE_MATERIAL: "local-account-state-material",
      }),
    }),
    /account-state issuer must include \/realms\/{realm}/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({
        HEXSHIELD_DEVICE_STATE_MODE: "http",
        HEXSHIELD_DEVICE_STATE_URL: "http://device-state.example.test/check",
      }),
    }),
    /device-state URL must use HTTPS/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({
        HEXSHIELD_DEVICE_STATE_MODE: "http",
        HEXSHIELD_DEVICE_STATE_URL: "https://device-state.example.test/check?token=opaque",
      }),
    }),
    /device-state URL must not include query or fragment/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({
        HEXSHIELD_DEVICE_STATE_MODE: "http",
        HEXSHIELD_DEVICE_STATE_URL: "https://device-state.example.test/check",
      }),
    }),
    /device-state HTTPS mode requires mTLS files/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({
        HEXSHIELD_WORKLOAD_STATE_MODE: "http",
        HEXSHIELD_WORKLOAD_STATE_URL: "http://workload-state.example.test/check",
      }),
    }),
    /workload-state URL must use HTTPS/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({
        HEXSHIELD_WORKLOAD_STATE_MODE: "http",
        HEXSHIELD_WORKLOAD_STATE_URL: "https://workload-state.example.test/check#token",
      }),
    }),
    /workload-state URL must not include query or fragment/,
  );

  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: fixtureAuthEnv({
        HEXSHIELD_WORKLOAD_STATE_MODE: "http",
        HEXSHIELD_WORKLOAD_STATE_URL: "https://workload-state.example.test/check",
      }),
    }),
    /workload-state HTTPS mode requires mTLS files/,
  );

  const server = await createServer({
    pool: createAuthFakePool(),
    migrate: false,
    env: fixtureAuthEnv(),
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const config = await httpJson(server.address().port, "GET", "/api/v1/auth/config");
    assert.equal(config.statusCode, 200);
    assert.equal(config.body.auth.mode, "fixture");
    assert.equal(config.body.auth.fixture_lab, true);
    assert.equal(config.body.auth.deployment_profile, "lab");
    assert.equal(config.body.auth.api_bind_host, "127.0.0.1");
    assert.equal(config.body.auth.account_state_mode, "disabled");
    assert.equal(config.body.auth.account_state_configured, false);
    assert.equal(config.body.auth.device_state_mode, "disabled");
    assert.equal(config.body.auth.device_state_configured, false);
    assert.equal(config.body.auth.workload_state_mode, "disabled");
    assert.equal(config.body.auth.workload_state_configured, false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("API fails closed when a required external policy runtime mode is unavailable", async () => {
  await assert.rejects(
    () => createServer({
      pool: createAuthFakePool(),
      migrate: false,
      env: {
        ...fixtureAuthEnv(),
        HEXSHIELD_POLICY_MODE: "opa",
        HEXSHIELD_POLICY_REQUIRED: "true",
      },
    }),
    /external OPA decision URL is required/,
  );
});

function fixtureAuthEnv(overrides = {}) {
  return {
    HEXSHIELD_AUTH_MODE: "fixture",
    HEXSHIELD_AUTH_REQUIRED: "true",
    HEXSHIELD_AUTH_FIXTURE_LAB: "true",
    HEXSHIELD_DEPLOYMENT_PROFILE: "lab",
    HEXSHIELD_API_BIND_HOST: "127.0.0.1",
    ...overrides,
  };
}

function createAuthFakePool({
  applications = [],
  auditEvents = [],
  sessionEvents: initialSessionEvents = [],
  failSessionEvents = false,
  failAuditEvents = false,
  failAuditActions = [],
} = {}) {
  const sessions = new Map();
  const idempotency = new Map();
  const sessionEvents = [...initialSessionEvents];
  return {
    sessions,
    idempotency,
    auditEvents,
    sessionEvents,
    failSessionEvents,
    failAuditEvents,
    async query(sql, params = []) {
      if (sql.includes("INSERT INTO bff_sessions")) {
        const row = {
          id: params[0],
          user_id: params[1],
          oidc_subject: params[2],
          roles: JSON.parse(params[3]),
          mfa_level: params[4],
          csrf_token_hash: params[5],
          expires_at: params[6],
          step_up_expires_at: params[7],
          device_id: params[8],
          device_managed: params[9],
          device_revoked: params[10],
          authorization_context: JSON.parse(params[11]),
          last_seen_at: params[12],
          idle_timeout_seconds: params[13],
          oidc_sid: params[14] ?? null,
          created_at: new Date("2026-07-24T00:00:00.000Z").toISOString(),
          revoked_at: null,
        };
        sessions.set(row.id, row);
        return { rowCount: 1, rows: [row] };
      }
      if (sql.includes("FROM bff_sessions") && sql.includes("WHERE id = $1")) {
        const row = sessions.get(params[0]);
        return row ? { rowCount: 1, rows: [row] } : { rowCount: 0, rows: [] };
      }
      if (sql.includes("total_sessions") && sql.includes("FROM bff_sessions")) {
        const rows = [...sessions.values()];
        const now = new Date();
        return {
          rowCount: 1,
          rows: [{
            total_sessions: rows.length,
            active_sessions: rows.filter((row) => !row.revoked_at && new Date(row.expires_at) > now).length,
            revoked_sessions: rows.filter((row) => row.revoked_at).length,
            expired_sessions: rows.filter((row) => !row.revoked_at && new Date(row.expires_at) <= now).length,
            managed_device_sessions: rows.filter((row) => row.device_managed === true).length,
            revoked_device_sessions: rows.filter((row) => row.device_revoked === true).length,
          }],
        };
      }
      if (sql.includes("UPDATE bff_sessions")) {
        if (sql.includes("SET last_seen_at")) {
          const row = sessions.get(params[0]);
          const now = new Date(params[1]);
          if (row && !row.revoked_at && new Date(row.expires_at) > now) {
            const lastSeen = new Date(row.last_seen_at ?? row.created_at);
            if (new Date(lastSeen.getTime() + row.idle_timeout_seconds * 1000) > now) {
              row.last_seen_at = now.toISOString();
              return { rowCount: 1, rows: [{ id: row.id, last_seen_at: row.last_seen_at }] };
            }
          }
          return { rowCount: 0, rows: [] };
        }
        if (sql.includes("oidc_subject = $1") || sql.includes("user_id = $2") || sql.includes("oidc_sid = $3")) {
          const rows = [...sessions.values()].filter((row) => {
            return !row.revoked_at &&
              ((params[0] && row.oidc_subject === params[0]) ||
                (params[1] && row.user_id === params[1]) ||
                (params[2] && row.oidc_sid === params[2]));
          });
          for (const row of rows) {
            row.revoked_at = row.revoked_at ?? new Date("2026-07-24T00:01:00.000Z").toISOString();
          }
          return { rowCount: rows.length, rows: rows.map((row) => ({ id: row.id })) };
        }
        const row = sessions.get(params[0]);
        if (row) {
          row.revoked_at = row.revoked_at ?? new Date("2026-07-24T00:01:00.000Z").toISOString();
          return { rowCount: 1, rows: [{ id: row.id }] };
        }
        return { rowCount: 0, rows: [] };
      }
      if (sql.includes("INSERT INTO bff_session_events")) {
        if (this.failSessionEvents) {
          throw new Error("fixture session event insert failure");
        }
        sessionEvents.push({
          session_id: params[0],
          event_type: params[1],
          details: JSON.parse(params[2]),
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.startsWith("SELECT request_hash, response_body, status_code FROM idempotency_keys")) {
        const row = idempotency.get(params[0]);
        return row ? { rowCount: 1, rows: [row] } : { rowCount: 0, rows: [] };
      }
      if (sql.startsWith("INSERT INTO idempotency_keys")) {
        idempotency.set(params[0], {
          request_hash: params[1],
          response_body: params[2],
          status_code: params[3],
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("INSERT INTO audit_events")) {
        if (this.failAuditEvents || failAuditActions.includes(params[0])) {
          throw new Error("fixture audit event insert failure");
        }
        auditEvents.push({
          id: `${String(auditEvents.length + 1).padStart(12, "0")}-0000-4000-8000-000000000000`,
          action: params[0],
          actor: params[1],
          correlation_id: params[2],
          application_id: null,
          details: JSON.parse(params[3]),
          created_at: new Date("2026-08-05T01:59:00.000Z").toISOString(),
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("FROM audit_events")) {
        return {
          rowCount: auditEvents.length,
          rows: filterAuditRows(auditEvents, params[0], params[1]).slice(0, params[2]),
        };
      }
      if (sql.includes("FROM bff_session_events")) {
        return {
          rowCount: sessionEvents.length,
          rows: filterAuditRows(sessionEvents, params[0], params[1]).slice(0, params[2]),
        };
      }
      if (sql.includes("SELECT *") && sql.includes("FROM applications") && sql.includes("ORDER BY created_at DESC")) {
        return { rowCount: applications.length, rows: applications };
      }
      if (sql.includes("SELECT * FROM applications WHERE id = $1")) {
        const application = applications.find((app) => app.id === params[0]);
        return application ? { rowCount: 1, rows: [application] } : { rowCount: 0, rows: [] };
      }
      return { rowCount: 0, rows: [] };
    },
  };
}

function filterAuditRows(rows, since, until) {
  return rows
    .filter((row) => row.created_at && row.created_at >= since && row.created_at <= until)
    .sort((left, right) => {
      const timeComparison = left.created_at.localeCompare(right.created_at);
      return timeComparison !== 0 ? timeComparison : String(left.id).localeCompare(String(right.id));
    });
}

function signFixtureJwt({ key, kid, claims }) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = sign("RSA-SHA256", Buffer.from(`${header}.${payload}`), key).toString("base64url");
  return `${header}.${payload}.${signature}`;
}

function sendFixtureJson(response, statusCode, body) {
  response.writeHead(statusCode, { "content-type": "application/json" });
  response.end(`${JSON.stringify(body)}\n`);
}

function oidcCookieHeader(response) {
  return response.headers["set-cookie"]
    .filter((cookie) => cookie.startsWith("__Host-hexshield-oidc-txn="))
    .map((cookie) => cookie.split(";", 1)[0])
    .join("; ");
}

function cookieHeader(response) {
  return response.headers["set-cookie"].map((cookie) => cookie.split(";", 1)[0]).join("; ");
}

function assertBrowserSecurityHeaders(headers, contentType) {
  assert.equal(headers["cache-control"], "no-store");
  assert.equal(headers["pragma"], "no-cache");
  assert.equal(headers["expires"], "0");
  assert.equal(headers["content-type"], contentType);
  assert.equal(headers["x-content-type-options"], "nosniff");
  assert.equal(headers["x-frame-options"], "DENY");
  assert.equal(headers["referrer-policy"], "no-referrer");
  assert.equal(headers["cross-origin-resource-policy"], "same-origin");
  assert.equal(headers["permissions-policy"], "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  assert.match(headers["content-security-policy"], /default-src 'none'/);
  assert.match(headers["content-security-policy"], /frame-ancestors 'none'/);
  assert.match(headers["strict-transport-security"], /max-age=31536000/);
}

function hiddenInputValue(html, name) {
  const escapedName = name.replaceAll(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = html.match(new RegExp(`<input[^>]+name="${escapedName}"[^>]+value="([^"]+)"`));
  assert.ok(match, `hidden input ${name} is rendered`);
  return match[1].replaceAll("&quot;", "\"").replaceAll("&#39;", "'").replaceAll("&gt;", ">").replaceAll("&lt;", "<").replaceAll("&amp;", "&");
}

async function readRequestBody(request) {
  return new URLSearchParams((await readRequestBodyRaw(request)).toString("utf8"));
}

async function readRequestBodyRaw(request) {
  const chunks = [];
  for await (const chunk of request) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function httpJson(port, method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers: {
        "content-type": "application/json",
        "content-length": payload?.length ?? 0,
        ...headers,
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
    });
    request.on("error", reject);
    if (payload) {
      request.write(payload);
    }
    request.end();
  });
}

function httpText(port, method, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers,
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      });
    });
    request.on("error", reject);
    request.end();
  });
}

function httpForm(port, method, path, fields, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(new URLSearchParams(fields).toString());
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "content-length": payload.length,
        ...headers,
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
    });
    request.on("error", reject);
    request.end(payload);
  });
}

function httpFormText(port, method, path, fields, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(new URLSearchParams(fields).toString());
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "content-length": payload.length,
        ...headers,
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      });
    });
    request.on("error", reject);
    request.end(payload);
  });
}

function httpFormBody(port, method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(body);
    const request = http.request({
      method,
      hostname: "127.0.0.1",
      port,
      path,
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "content-length": payload.length,
        ...headers,
      },
    }, async (response) => {
      const chunks = [];
      for await (const chunk of response) {
        chunks.push(chunk);
      }
      resolve({
        statusCode: response.statusCode,
        headers: response.headers,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
    });
    request.on("error", reject);
    request.end(payload);
  });
}

function rawHttpRequest(port, requestLine) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port }, () => {
      socket.write(`${requestLine}\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`);
    });
    const chunks = [];
    socket.on("data", (chunk) => chunks.push(chunk));
    socket.on("error", reject);
    socket.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const [head, body = ""] = raw.split("\r\n\r\n");
      const statusCode = Number(head.match(/^HTTP\/\d(?:\.\d)?\s+(\d+)/)?.[1]);
      resolve({ statusCode, body });
    });
  });
}
