import { createHash, randomUUID, timingSafeEqual } from "node:crypto";

const SESSION_COOKIE = "__Host-hexshield-bff";
const CSRF_COOKIE = "__Host-hexshield-csrf";
const DEFAULT_TTL_SECONDS = 3600;
const MAX_TTL_SECONDS = 8 * 3600;
const DEFAULT_IDLE_TIMEOUT_SECONDS = 30 * 60;
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export function bffSessionCookieName() {
  return SESSION_COOKIE;
}

export function bffCsrfCookieName() {
  return CSRF_COOKIE;
}

export function normalizeAuthConfig(env = process.env) {
  const mode = env.HEXSHIELD_AUTH_MODE ?? "disabled";
  if (!["disabled", "fixture", "local", "oidc"].includes(mode)) {
    return { ok: false, statusCode: 500, error: "unsupported auth mode" };
  }
  const authRequired = String(env.HEXSHIELD_AUTH_REQUIRED ?? "false").toLowerCase() === "true";
  return {
    ok: true,
    mode,
    auth_required: authRequired,
    csrf_required: authRequired,
    cookie_secure: true,
  };
}

export function buildSessionCookies({ sessionId, csrfToken, maxAgeSeconds = DEFAULT_TTL_SECONDS }) {
  assertCookieValue(sessionId, "session id");
  assertCookieValue(csrfToken, "csrf token");
  const maxAge = Math.max(1, Math.min(Number(maxAgeSeconds) || DEFAULT_TTL_SECONDS, MAX_TTL_SECONDS));
  return [
    `${SESSION_COOKIE}=${sessionId}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`,
    `${CSRF_COOKIE}=${csrfToken}; Path=/; Max-Age=${maxAge}; Secure; SameSite=Lax`,
  ];
}

export function clearSessionCookies() {
  return [
    `${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`,
    `${CSRF_COOKIE}=; Path=/; Max-Age=0; Secure; SameSite=Lax`,
  ];
}

export function parseCookies(cookieHeader = "") {
  return String(cookieHeader)
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .reduce((cookies, part) => {
      const separator = part.indexOf("=");
      if (separator > 0) {
        const parsed = safeDecodeCookieValue(part.slice(separator + 1));
        if (parsed.ok) {
          cookies[part.slice(0, separator)] = parsed.value;
        }
      }
      return cookies;
    }, {});
}

export async function createBffSession(pool, input, { now = new Date() } = {}) {
  const normalized = normalizeSessionInput(input);
  if (!normalized.ok) {
    return normalized;
  }
  if (normalized.authorization_context.account_disabled) {
    return { ok: false, statusCode: 403, error: "account disabled" };
  }
  const sessionId = randomUUID();
  const csrfToken = randomUUID();
  const ttlSeconds = normalized.ttl_seconds;
  const idleTimeoutSeconds = normalized.idle_timeout_seconds;
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);
  const result = await withOptionalTransaction(pool, async (client) => {
    const insertResult = await client.query(
      `INSERT INTO bff_sessions (
         id, user_id, oidc_subject, roles, mfa_level, csrf_token_hash, expires_at,
         step_up_expires_at, device_id, device_managed, device_revoked,
         authorization_context, last_seen_at, idle_timeout_seconds, oidc_sid
       )
       VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13, $14, $15)
       RETURNING id, user_id, oidc_subject, roles, mfa_level, created_at, expires_at,
         revoked_at, step_up_expires_at, device_id, device_managed, device_revoked,
         authorization_context, last_seen_at, idle_timeout_seconds, oidc_sid`,
      [
        sessionId,
        normalized.user_id,
        normalized.oidc_subject,
        JSON.stringify(normalized.roles),
        normalized.mfa_level,
        hashToken(csrfToken),
        expiresAt.toISOString(),
        normalized.step_up_expires_at,
        normalized.device_id,
        normalized.device_managed,
        normalized.device_revoked,
        JSON.stringify(normalized.authorization_context),
        now.toISOString(),
        idleTimeoutSeconds,
        normalized.oidc_sid,
      ],
    );
    await recordSessionEvent(client, sessionId, "SESSION_CREATED", {
      ...sessionCreationIdentityEvidence(normalized),
      roles: normalized.roles,
      authorization_scope_counts: authorizationScopeCounts(normalized.authorization_context),
    });
    return insertResult;
  });
  return {
    ok: true,
    session: publicSession(result.rows[0], now),
    cookies: buildSessionCookies({ sessionId, csrfToken, maxAgeSeconds: ttlSeconds }),
    csrf_token: csrfToken,
  };
}

export async function evaluateBffSessionCreationState(input, {
  now = new Date(),
  accountStateChecker = null,
  deviceStateChecker = null,
  workloadStateChecker = null,
} = {}) {
  const normalized = normalizeSessionInput(input);
  if (!normalized.ok) {
    return normalized;
  }
  if (normalized.authorization_context.account_disabled) {
    return { ok: false, statusCode: 403, error: "account disabled" };
  }
  const createdAt = now.toISOString();
  const candidate = {
    id: "00000000-0000-4000-8000-000000000000",
    user_id: normalized.user_id,
    oidc_subject: normalized.oidc_subject,
    oidc_sid: normalized.oidc_sid,
    roles: normalized.roles,
    mfa_level: normalized.mfa_level,
    created_at: createdAt,
    expires_at: new Date(now.getTime() + normalized.ttl_seconds * 1000).toISOString(),
    revoked_at: null,
    step_up_expires_at: normalized.step_up_expires_at,
    device_id: normalized.device_id,
    device_managed: normalized.device_managed,
    device_revoked: normalized.device_revoked,
    authorization_context: normalized.authorization_context,
    last_seen_at: createdAt,
    idle_timeout_seconds: normalized.idle_timeout_seconds,
  };
  const accountState = await evaluateCurrentAccountState(candidate, accountStateChecker, now);
  if (!accountState.ok) {
    return {
      ok: false,
      statusCode: accountState.statusCode,
      error: accountState.error,
      reason: accountState.reason,
      source: "account_state_checker",
    };
  }
  const deviceState = await evaluateCurrentDeviceState(candidate, deviceStateChecker);
  if (!deviceState.ok) {
    return {
      ok: false,
      statusCode: deviceState.statusCode,
      error: deviceState.error,
      reason: deviceState.reason,
      source: "device_state_checker",
    };
  }
  const workloadState = await evaluateCurrentWorkloadState(candidate, workloadStateChecker);
  if (!workloadState.ok) {
    return {
      ok: false,
      statusCode: workloadState.statusCode,
      error: workloadState.error,
      reason: workloadState.reason,
      source: "workload_state_checker",
    };
  }
  return { ok: true };
}

export async function getBffSession(pool, sessionId, { now = new Date() } = {}) {
  if (!isUuid(sessionId)) {
    return { ok: false, statusCode: 401, error: "session required" };
  }
  const result = await pool.query(
     `SELECT id, user_id, oidc_subject, roles, mfa_level, csrf_token_hash, created_at,
            expires_at, revoked_at, step_up_expires_at, device_id, device_managed,
            device_revoked, authorization_context, last_seen_at, idle_timeout_seconds, oidc_sid
     FROM bff_sessions
     WHERE id = $1`,
    [sessionId],
  );
  if (result.rowCount === 0) {
    return { ok: false, statusCode: 401, error: "session not found" };
  }
  const session = result.rows[0];
  const state = sessionState(session, now);
  if (state !== "ACTIVE") {
    return { ok: false, statusCode: 401, error: sessionStateError(state), session_id: session.id };
  }
  return { ok: true, session, public_session: publicSession(session, now) };
}

export async function revokeBffSession(pool, sessionId, { actor = "user", reason = null } = {}) {
  if (!isUuid(sessionId)) {
    return { ok: false, statusCode: 401, error: "session required", cookies: clearSessionCookies() };
  }
  await withOptionalTransaction(pool, async (client) => {
    const result = await client.query(
      `UPDATE bff_sessions
       SET revoked_at = COALESCE(revoked_at, now())
       WHERE id = $1
       RETURNING id`,
      [sessionId],
    );
    if (result.rowCount > 0) {
      await recordSessionEvent(client, sessionId, "SESSION_REVOKED", {
        ...sessionActorEvidence(actor),
        ...(normalizeOptionalString(reason) ? { reason: normalizeOptionalString(reason) } : {}),
      });
    }
    return result;
  });
  return { ok: true, cookies: clearSessionCookies() };
}

export async function revokeBffSessionsForSubject(pool, input = {}) {
  const oidcSubject = normalizeOptionalString(input.oidc_subject);
  const oidcSid = normalizeOptionalString(input.oidc_sid);
  const userId = normalizeOptionalString(input.user_id);
  const actor = normalizeOptionalString(input.actor) ?? "system";
  const reason = normalizeOptionalString(input.reason) ?? "identity_lifecycle_revocation";
  if (!oidcSubject && !oidcSid && !userId) {
    return { ok: false, statusCode: 400, error: "oidc_subject, oidc_sid, or user_id is required" };
  }
  const result = await withOptionalTransaction(pool, async (client) => {
    const revokeResult = await client.query(
      `UPDATE bff_sessions
       SET revoked_at = COALESCE(revoked_at, now())
       WHERE revoked_at IS NULL
         AND (($1::text IS NOT NULL AND oidc_subject = $1)
           OR ($2::text IS NOT NULL AND user_id = $2)
           OR ($3::text IS NOT NULL AND oidc_sid = $3))
       RETURNING id`,
      [oidcSubject, userId, oidcSid],
    );
    for (const row of revokeResult.rows) {
      await recordSessionEvent(client, row.id, "SESSION_REVOKED", {
        ...sessionActorEvidence(actor),
        reason,
        ...sessionRevokeTargetEvidence({ oidcSubject, oidcSid, userId }),
      });
    }
    return revokeResult;
  });
  return { ok: true, revoked_sessions: result.rowCount };
}

export async function requireBffSession(pool, request, {
  now = new Date(),
  csrfRequired = true,
  csrfToken = null,
  accountStateChecker = null,
  deviceStateChecker = null,
  workloadStateChecker = null,
} = {}) {
  const cookies = parseCookies(request.headers.cookie);
  const sessionId = cookies[SESSION_COOKIE];
  const sessionResult = await getBffSession(pool, sessionId, { now });
  if (!sessionResult.ok) {
    if (sessionResult.session_id) {
      await recordSessionEvent(pool, sessionResult.session_id, "SESSION_INACTIVE_REJECTED", {
        reason: sessionResult.error,
        method: String(request.method ?? "").toUpperCase(),
        csrf_required: csrfRequired === true,
      });
      if (sessionResult.error === "account disabled") {
        await revokeBffSession(pool, sessionResult.session_id, {
          actor: "system",
          reason: "account_disabled",
        });
      }
    }
    return {
      ok: false,
      statusCode: sessionResult.statusCode,
      body: { error: sessionResult.error },
      cookies: clearSessionCookies(),
    };
  }
  const accountState = await evaluateCurrentAccountState(sessionResult.session, accountStateChecker, now);
  if (!accountState.ok) {
    await recordSessionEvent(pool, sessionResult.session.id, accountState.event_type, {
      reason: accountState.reason,
      method: String(request.method ?? "").toUpperCase(),
      csrf_required: csrfRequired === true,
      source: "account_state_checker",
      account_status: accountState.account_status,
    });
    await revokeTerminalStateRejection(pool, sessionResult.session.id, accountState);
    return {
      ok: false,
      statusCode: accountState.statusCode,
      body: { error: accountState.error },
      cookies: clearSessionCookies(),
    };
  }
  const deviceState = await evaluateCurrentDeviceState(sessionResult.session, deviceStateChecker);
  if (!deviceState.ok) {
    await recordSessionEvent(pool, sessionResult.session.id, deviceState.event_type, {
      reason: deviceState.reason,
      method: String(request.method ?? "").toUpperCase(),
      csrf_required: csrfRequired === true,
      source: "device_state_checker",
      device_status: deviceState.device_status,
    });
    await revokeTerminalStateRejection(pool, sessionResult.session.id, deviceState);
    return {
      ok: false,
      statusCode: deviceState.statusCode,
      body: { error: deviceState.error },
      cookies: clearSessionCookies(),
    };
  }
  const workloadState = await evaluateCurrentWorkloadState(sessionResult.session, workloadStateChecker);
  if (!workloadState.ok) {
    await recordSessionEvent(pool, sessionResult.session.id, workloadState.event_type, {
      reason: workloadState.reason,
      method: String(request.method ?? "").toUpperCase(),
      csrf_required: csrfRequired === true,
      source: "workload_state_checker",
      workload_status: workloadState.workload_status,
    });
    await revokeTerminalStateRejection(pool, sessionResult.session.id, workloadState);
    return {
      ok: false,
      statusCode: workloadState.statusCode,
      body: { error: workloadState.error },
      cookies: clearSessionCookies(),
    };
  }
  if (csrfRequired && !SAFE_METHODS.has(request.method)) {
    const headerToken = request.headers["x-csrf-token"];
    const submittedToken = typeof headerToken === "string" ? headerToken : csrfToken;
    const cookieToken = cookies[CSRF_COOKIE];
    if (!submittedToken || !cookieToken || submittedToken !== cookieToken || !matchesTokenHash(submittedToken, sessionResult.session.csrf_token_hash)) {
      await recordSessionEvent(pool, sessionResult.session.id, "SESSION_CSRF_REJECTED", {
        reason: "csrf_validation_failed",
        method: String(request.method ?? "").toUpperCase(),
        csrf_header_present: Boolean(headerToken),
        csrf_cookie_present: Boolean(cookieToken),
      });
      return { ok: false, statusCode: 403, body: { error: "csrf validation failed" } };
    }
  }
  const touched = await touchBffSession(pool, sessionResult.session.id, { now });
  if (!touched.ok) {
    return {
      ok: false,
      statusCode: touched.statusCode,
      body: { error: touched.error },
      cookies: clearSessionCookies(),
    };
  }
  sessionResult.session.last_seen_at = now.toISOString();
  sessionResult.public_session = publicSession(sessionResult.session, now);
  return { ok: true, session: sessionResult.session, public_session: sessionResult.public_session };
}

export function evaluateAccessPolicy(session, policy = {}, { now = new Date() } = {}) {
  if (!session || sessionState(session, now) !== "ACTIVE") {
    return { ok: false, reason: "SESSION_INACTIVE" };
  }
  const roles = new Set(effectiveAuthorizationRoles(session.roles));
  const requiredRoles = normalizeRoles(policy.required_roles ?? []);
  for (const role of requiredRoles) {
    if (!roles.has(role)) {
      return { ok: false, reason: "ROLE_MISSING" };
    }
  }
  if (policy.mfa_required === true && !["mfa", "step_up"].includes(session.mfa_level)) {
    return { ok: false, reason: "MFA_REQUIRED" };
  }
  if (policy.step_up_required === true) {
    const stepUpExpiresAt = session.step_up_expires_at ? new Date(session.step_up_expires_at) : null;
    if (!stepUpExpiresAt || stepUpExpiresAt <= now) {
      return { ok: false, reason: "STEP_UP_REQUIRED" };
    }
  }
  if (policy.device_revoked === true) {
    return { ok: false, reason: "DEVICE_REVOKED" };
  }
  return { ok: true, reason: "AUTHORIZED" };
}

export function effectiveAuthorizationRoles(roles) {
  const normalized = new Set(normalizeRoles(roles));
  if (normalized.has("admin")) {
    normalized.add("operator");
    normalized.add("viewer");
    normalized.add("security_reviewer");
    normalized.add("auditor");
  }
  if (normalized.has("operator") || normalized.has("security_reviewer") || normalized.has("auditor")) {
    normalized.add("viewer");
  }
  return [...normalized].sort();
}

export function publicSession(session, now = new Date()) {
  return {
    id: session.id,
    user_id: session.user_id,
    oidc_subject: session.oidc_subject,
    oidc_sid: session.oidc_sid ?? null,
    roles: normalizeRoles(session.roles),
    mfa_level: session.mfa_level,
    device_id: session.device_id ?? null,
    device_managed: session.device_managed === true,
    device_revoked: session.device_revoked === true,
    access_scope: normalizeAuthorizationContext(session.authorization_context),
    state: sessionState(session, now),
    created_at: session.created_at,
    last_seen_at: session.last_seen_at ?? session.created_at,
    idle_timeout_seconds: normalizeIdleTimeoutSeconds(session.idle_timeout_seconds),
    expires_at: session.expires_at,
    step_up_expires_at: session.step_up_expires_at ?? null,
  };
}

export function hashToken(token) {
  return createHash("sha256").update(String(token)).digest("hex");
}

function matchesTokenHash(token, expectedHash) {
  const actual = Buffer.from(hashToken(token), "hex");
  const expected = Buffer.from(String(expectedHash), "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function normalizeSessionInput(input = {}) {
  const userId = normalizeIdentityString(input.user_id);
  const oidcSubject = normalizeIdentityString(input.oidc_subject ?? userId);
  const oidcSid = normalizeOptionalIdentityString(input.oidc_sid, 180);
  const parsedRoles = parseRoleList(input.roles ?? ["operator"]);
  const mfaLevel = String(input.mfa_level ?? "none").trim();
  const ttlSeconds = Math.max(1, Math.min(Number(input.ttl_seconds ?? DEFAULT_TTL_SECONDS), MAX_TTL_SECONDS));
  const idleTimeoutSeconds = normalizeIdleTimeoutSeconds(input.idle_timeout_seconds, ttlSeconds);
  const deviceId = normalizeOptionalIdentityString(input.device_id, 180);
  const deviceManaged = input.device_managed === true;
  const deviceRevoked = input.device_revoked === true;
  const authorizationContext = normalizeAuthorizationContext(input.authorization_context ?? {
    applications: input.authorized_applications,
    application_domains: input.authorized_application_domains,
    environments: input.authorized_environments,
    sites: input.authorized_sites,
    approval_subjects: input.approval_subjects,
    account_disabled: input.account_disabled,
    account_enabled: input.account_enabled,
    account_status: input.account_status,
    workload_identity: input.workload_identity,
  });
  if (input.account_disabled !== undefined || input.account_enabled !== undefined || input.account_status !== undefined) {
    authorizationContext.account_disabled = normalizeAccountDisabled(input);
  }
  if (!userId || !oidcSubject) {
    return { ok: false, statusCode: 400, error: "user_id and oidc_subject are required" };
  }
  if (!["none", "mfa", "step_up"].includes(mfaLevel)) {
    return { ok: false, statusCode: 400, error: "mfa_level must be none, mfa, or step_up" };
  }
  if (!parsedRoles.ok) {
    return { ok: false, statusCode: 400, error: "roles must be an array of strings" };
  }
  return {
    ok: true,
    user_id: userId,
    oidc_subject: oidcSubject,
    oidc_sid: oidcSid,
    roles: parsedRoles.roles,
    mfa_level: mfaLevel,
    ttl_seconds: ttlSeconds,
    idle_timeout_seconds: idleTimeoutSeconds,
    step_up_expires_at: input.step_up_expires_at ?? null,
    device_id: deviceId,
    device_managed: deviceManaged,
    device_revoked: deviceRevoked,
    authorization_context: authorizationContext,
  };
}

export function normalizeAuthorizationContext(input = {}) {
  const value = typeof input === "string" ? safeParseJson(input) : input;
  return {
    applications: normalizeScopeList(value?.applications),
    application_domains: normalizeScopeList(value?.application_domains),
    environments: normalizeScopeList(value?.environments),
    sites: normalizeScopeList(value?.sites),
    approval_subjects: normalizeScopeList(value?.approval_subjects),
    workload_identity: normalizeWorkloadIdentity(value?.workload_identity),
    account_disabled: normalizeAccountDisabled(value),
  };
}

function normalizeRoles(roles) {
  const parsed = parseRoleList(roles);
  return parsed.ok ? parsed.roles : [];
}

function parseRoleList(roles) {
  const value = typeof roles === "string" ? safeParseJson(roles, null) : roles;
  if (!Array.isArray(value)) {
    return { ok: false, roles: [] };
  }
  const normalized = value.map((role) => normalizeRoleName(role));
  if (!normalized.every(Boolean)) {
    return { ok: false, roles: [] };
  }
  return { ok: true, roles: [...new Set(normalized)].sort() };
}

function normalizeOptionalString(value) {
  if (value === undefined || value === null || value === "") {
    return null;
  }
  return String(value).trim();
}

function normalizeIdentityString(value, maxLength = 320) {
  if (typeof value !== "string") {
    return null;
  }
  const text = value.trim();
  if (!text || text.length > maxLength || /[\s"'<>\\]/.test(text)) {
    return null;
  }
  return /^[A-Za-z0-9._:@/-]+$/.test(text) ? text : null;
}

function normalizeOptionalIdentityString(value, maxLength = 320) {
  if (value === undefined || value === null || value === "") {
    return null;
  }
  return normalizeIdentityString(value, maxLength);
}

function normalizeRoleName(value) {
  if (typeof value !== "string") {
    return null;
  }
  const text = value.trim().toLowerCase();
  if (!text || text.length > 64 || /[\s"'<>\\]/.test(text)) {
    return null;
  }
  return /^[a-z0-9._:-]+$/.test(text) ? text : null;
}

function sessionCreationIdentityEvidence(session) {
  const identityTypes = ["user_id", "oidc_subject"];
  const identityHashes = {
    user_id: hashToken(session.user_id),
    oidc_subject: hashToken(session.oidc_subject),
  };
  if (session.oidc_sid) {
    identityTypes.push("oidc_sid");
    identityHashes.oidc_sid = hashToken(session.oidc_sid);
  }
  if (session.authorization_context?.workload_identity) {
    identityTypes.push("workload_identity");
    identityHashes.workload_identity = hashToken(session.authorization_context.workload_identity);
  }
  return {
    identity_types: identityTypes,
    identity_hashes: identityHashes,
  };
}

function sessionActorEvidence(actor) {
  const normalizedActor = normalizeOptionalString(actor) ?? "system";
  if (["system", "user", "keycloak", "oidc", "oidc_callback_rotation", "fixture_login_rotation"].includes(normalizedActor)) {
    return { actor: normalizedActor };
  }
  return {
    actor_type: "external_subject",
    actor_hash: hashToken(normalizedActor),
  };
}

function sessionRevokeTargetEvidence({ oidcSubject = null, oidcSid = null, userId = null } = {}) {
  const targetTypes = [];
  const targetHashes = {};
  if (oidcSubject) {
    targetTypes.push("oidc_subject");
    targetHashes.oidc_subject = hashToken(oidcSubject);
  }
  if (oidcSid) {
    targetTypes.push("oidc_sid");
    targetHashes.oidc_sid = hashToken(oidcSid);
  }
  if (userId) {
    targetTypes.push("user_id");
    targetHashes.user_id = hashToken(userId);
  }
  return {
    target_types: targetTypes,
    target_hashes: targetHashes,
  };
}

function normalizeScopeList(value) {
  if (value === undefined || value === null) {
    return [];
  }
  const list = Array.isArray(value) ? value : [value];
  return [...new Set(list.map((item) => normalizeScopeItem(item)).filter(Boolean))].sort();
}

function normalizeScopeItem(value) {
  if (typeof value !== "string") {
    return null;
  }
  const text = value.trim().toLowerCase();
  if (!text || text.length > 240 || /[\s"'<>\\]/.test(text)) {
    return null;
  }
  return /^[a-z0-9._:@/*-]+$/.test(text) ? text : null;
}

function normalizeWorkloadIdentity(value) {
  const text = normalizeOptionalString(value);
  if (!text) {
    return null;
  }
  if (text.length > 240 || /[\s"'<>\\]/.test(text)) {
    return null;
  }
  if (text.startsWith("spiffe://")) {
    try {
      const url = new URL(text);
      return url.protocol === "spiffe:" && url.hostname && url.pathname.length > 1 ? text : null;
    } catch {
      return null;
    }
  }
  return /^[A-Za-z0-9._:@/-]{1,240}$/.test(text) ? text : null;
}

function safeParseJson(value, fallback = {}) {
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function safeDecodeCookieValue(value) {
  try {
    return { ok: true, value: decodeURIComponent(value) };
  } catch {
    return { ok: false, value: "" };
  }
}

function authorizationScopeCounts(context) {
  return {
    applications: context.applications.length,
    application_domains: context.application_domains.length,
    environments: context.environments.length,
    sites: context.sites.length,
    approval_subjects: context.approval_subjects.length,
    workload_identity: context.workload_identity ? 1 : 0,
    account_disabled: context.account_disabled ? 1 : 0,
  };
}

function sessionState(session, now) {
  if (session.revoked_at) {
    return "REVOKED";
  }
  if (normalizeAuthorizationContext(session.authorization_context).account_disabled) {
    return "ACCOUNT_DISABLED";
  }
  if (new Date(session.expires_at) <= now) {
    return "EXPIRED";
  }
  const lastSeenAt = new Date(session.last_seen_at ?? session.created_at ?? session.expires_at);
  const idleTimeoutSeconds = normalizeIdleTimeoutSeconds(session.idle_timeout_seconds);
  if (new Date(lastSeenAt.getTime() + idleTimeoutSeconds * 1000) <= now) {
    return "IDLE_EXPIRED";
  }
  return "ACTIVE";
}

function sessionStateError(state) {
  if (state === "ACCOUNT_DISABLED") {
    return "account disabled";
  }
  if (state === "EXPIRED") {
    return "session expired";
  }
  if (state === "IDLE_EXPIRED") {
    return "session idle timeout";
  }
  return "session revoked";
}

function normalizeIdleTimeoutSeconds(value, ttlSeconds = DEFAULT_TTL_SECONDS) {
  const requested = Number(value ?? DEFAULT_IDLE_TIMEOUT_SECONDS);
  const bounded = Math.max(1, Math.min(Number.isFinite(requested) ? requested : DEFAULT_IDLE_TIMEOUT_SECONDS, DEFAULT_IDLE_TIMEOUT_SECONDS));
  return Math.min(bounded, Math.max(1, Number(ttlSeconds) || DEFAULT_TTL_SECONDS));
}

function normalizeAccountDisabled(input = {}) {
  const status = String(input?.account_status ?? "").trim().toLowerCase();
  if (["disabled", "locked", "suspended", "deprovisioned"].includes(status)) {
    return true;
  }
  if (input?.account_disabled === true || String(input?.account_disabled).trim().toLowerCase() === "true") {
    return true;
  }
  if (input?.account_enabled === false || String(input?.account_enabled).trim().toLowerCase() === "false") {
    return true;
  }
  return false;
}

async function evaluateCurrentAccountState(session, checker, now = new Date()) {
  if (typeof checker !== "function") {
    return { ok: true };
  }
  let result;
  try {
    result = await checker(publicSession(session, now));
  } catch {
    return {
      ok: false,
      statusCode: 503,
      error: "account state unavailable",
      event_type: "SESSION_ACCOUNT_STATE_UNAVAILABLE",
      reason: "account_state_unavailable",
      account_status: "unknown",
    };
  }
  if (!result || result.ok === false) {
    return {
      ok: false,
      statusCode: 503,
      error: "account state unavailable",
      event_type: "SESSION_ACCOUNT_STATE_UNAVAILABLE",
      reason: "account_state_unavailable",
      account_status: safeAccountStatus(result?.account_status ?? result?.status ?? "unknown"),
    };
  }
  if (normalizeAccountDisabled(result)) {
    return {
      ok: false,
      statusCode: 401,
      error: "account disabled",
      event_type: "SESSION_ACCOUNT_STATE_REJECTED",
      reason: "account_disabled",
      account_status: safeAccountStatus(result.account_status ?? result.status ?? "disabled"),
    };
  }
  return { ok: true };
}

function safeAccountStatus(value) {
  const text = String(value ?? "unknown").trim().toLowerCase();
  const normalized = text.replaceAll(/[^a-z0-9_-]+/g, "_").replaceAll(/^_+|_+$/g, "").slice(0, 48);
  return normalized || "unknown";
}

async function revokeTerminalStateRejection(pool, sessionId, state) {
  if (!String(state?.event_type ?? "").endsWith("_REJECTED")) {
    return;
  }
  await revokeBffSession(pool, sessionId, {
    actor: "system",
    reason: state.reason ?? "identity_state_rejected",
  });
}

async function evaluateCurrentDeviceState(session, checker) {
  if (typeof checker !== "function") {
    return { ok: true };
  }
  let result;
  try {
    result = await checker(publicSession(session));
  } catch {
    return deviceStateUnavailable("device_state_unavailable", "unknown");
  }
  if (!result || result.ok === false) {
    return deviceStateUnavailable("device_state_unavailable", safeDeviceStatus(result?.device_status ?? result?.status ?? "unknown"));
  }
  const status = safeDeviceStatus(result.device_status ?? result.status ?? (result.device_revoked === true ? "revoked" : "active"));
  if (result.device_revoked === true || ["revoked", "quarantined", "lost", "stolen", "denied"].includes(status)) {
    return {
      ok: false,
      statusCode: 401,
      error: "device revoked",
      event_type: "SESSION_DEVICE_STATE_REJECTED",
      reason: "device_revoked",
      device_status: status,
    };
  }
  if (result.device_managed === false || result.managed === false) {
    return {
      ok: false,
      statusCode: 403,
      error: "managed device required",
      event_type: "SESSION_DEVICE_STATE_REJECTED",
      reason: "managed_device_required",
      device_status: status,
    };
  }
  return { ok: true };
}

async function evaluateCurrentWorkloadState(session, checker) {
  if (typeof checker !== "function") {
    return { ok: true };
  }
  const workloadIdentity = normalizeAuthorizationContext(session.authorization_context).workload_identity;
  if (!workloadIdentity) {
    return {
      ok: false,
      statusCode: 403,
      error: "workload identity required",
      event_type: "SESSION_WORKLOAD_STATE_REJECTED",
      reason: "workload_identity_required",
      workload_status: "missing",
    };
  }
  let result;
  try {
    result = await checker(publicSession(session));
  } catch {
    return workloadStateUnavailable("workload_state_unavailable", "unknown");
  }
  if (!result || result.ok === false) {
    return workloadStateUnavailable("workload_state_unavailable", safeWorkloadStatus(result?.workload_status ?? result?.status ?? "unknown"));
  }
  const status = safeWorkloadStatus(result.workload_status ?? result.status ?? (result.workload_revoked === true ? "revoked" : "active"));
  if (result.workload_revoked === true || result.authorized === false || ["revoked", "quarantined", "denied", "disabled", "unknown_workload"].includes(status)) {
    return {
      ok: false,
      statusCode: 403,
      error: "workload identity denied",
      event_type: "SESSION_WORKLOAD_STATE_REJECTED",
      reason: "workload_identity_denied",
      workload_status: status,
    };
  }
  return { ok: true };
}

function deviceStateUnavailable(reason, status) {
  return {
    ok: false,
    statusCode: 503,
    error: "device state unavailable",
    event_type: "SESSION_DEVICE_STATE_UNAVAILABLE",
    reason,
    device_status: status,
  };
}

function safeDeviceStatus(value) {
  const text = String(value ?? "unknown").trim().toLowerCase();
  const normalized = text.replaceAll(/[^a-z0-9_-]+/g, "_").replaceAll(/^_+|_+$/g, "").slice(0, 48);
  return normalized || "unknown";
}

function workloadStateUnavailable(reason, status) {
  return {
    ok: false,
    statusCode: 503,
    error: "workload state unavailable",
    event_type: "SESSION_WORKLOAD_STATE_UNAVAILABLE",
    reason,
    workload_status: status,
  };
}

function safeWorkloadStatus(value) {
  const text = String(value ?? "unknown").trim().toLowerCase();
  const normalized = text.replaceAll(/[^a-z0-9_-]+/g, "_").replaceAll(/^_+|_+$/g, "").slice(0, 48);
  return normalized || "unknown";
}

async function touchBffSession(pool, sessionId, { now = new Date() } = {}) {
  const result = await pool.query(
    `UPDATE bff_sessions
     SET last_seen_at = $2
     WHERE id = $1
       AND revoked_at IS NULL
       AND expires_at > $2
       AND COALESCE(last_seen_at, created_at) + (idle_timeout_seconds * interval '1 second') > $2
     RETURNING id, last_seen_at`,
    [sessionId, now.toISOString()],
  );
  if (result.rowCount === 0) {
    return { ok: false, statusCode: 401, error: "session inactive" };
  }
  return { ok: true };
}

async function recordSessionEvent(pool, sessionId, eventType, details) {
  try {
    await pool.query(
      "INSERT INTO bff_session_events (session_id, event_type, details) VALUES ($1, $2, $3::jsonb)",
      [sessionId, eventType, JSON.stringify(details)],
    );
  } catch {
    throw new SessionAuditPersistenceError();
  }
}

class SessionAuditPersistenceError extends Error {
  constructor() {
    super("session audit persistence failed");
    this.name = "SessionAuditPersistenceError";
    this.code = "session_audit_persistence_failed";
    this.statusCode = 503;
  }
}

async function withOptionalTransaction(pool, callback) {
  if (typeof pool.connect !== "function") {
    return callback(pool);
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await callback(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

function assertCookieValue(value, label) {
  if (!/^[A-Za-z0-9._-]+$/.test(String(value))) {
    throw new Error(`invalid ${label}`);
  }
}

function isUuid(value) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(String(value));
}
