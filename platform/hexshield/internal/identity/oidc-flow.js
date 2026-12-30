import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify } from "node:crypto";

import { buildAuthorizationRequest, normalizeKeycloakOidcConfig } from "./oidc-config.js";
import { createClientSecretResolver } from "./secret-reference.js";

const TRANSACTION_COOKIE = "__Host-hexshield-oidc-txn";
const DEFAULT_STATE_TTL_SECONDS = 300;
const DEFAULT_STATE_CAPACITY = 1024;
const DEFAULT_CLOCK_SKEW_SECONDS = 60;
const DEFAULT_FETCH_TIMEOUT_MS = 5000;
const DEFAULT_TOKEN_RESPONSE_MAX_BYTES = 32 * 1024;
const DEFAULT_JWKS_RESPONSE_MAX_BYTES = 64 * 1024;
const OIDC_ROLE_MAPPING = Object.freeze({
  admin: "admin",
  operator: "operator",
  viewer: "viewer",
});

export function createOidcRuntime(
  env = process.env,
  {
    fetcher = fetch,
    now = () => new Date(),
    stateTtlSeconds,
    stateCapacity,
  } = {},
) {
  const config = normalizeKeycloakOidcConfig({
    issuer: env.HEXSHIELD_OIDC_ISSUER,
    client_id: env.HEXSHIELD_OIDC_CLIENT_ID,
    client_secret_ref: env.HEXSHIELD_OIDC_CLIENT_SECRET_REF,
    allow_http_for_lab: String(env.HEXSHIELD_OIDC_ALLOW_HTTP_FOR_LAB ?? "false").toLowerCase() === "true",
  });
  if (!config.ok) {
    return config;
  }
  const redirectUri = normalizeOidcRedirectUri(
    env.HEXSHIELD_OIDC_REDIRECT_URI,
    String(env.HEXSHIELD_OIDC_ALLOW_HTTP_FOR_LAB ?? "false").toLowerCase() === "true",
  );
  if (!redirectUri.ok) {
    return { ok: false, statusCode: 400, error: redirectUri.error };
  }
  const stateLimits = normalizeStateLimits({
    ttlSeconds: stateTtlSeconds ?? env.HEXSHIELD_OIDC_STATE_TTL_SECONDS,
    capacity: stateCapacity ?? env.HEXSHIELD_OIDC_STATE_CAPACITY,
  });
  if (!stateLimits.ok) {
    return { ok: false, statusCode: 400, error: stateLimits.error };
  }
  const transportLimits = normalizeTransportLimits(env);
  if (!transportLimits.ok) {
    return { ok: false, statusCode: 400, error: transportLimits.error };
  }
  const stateStore = new Map();
  const removeExpiredStates = () => {
    const nowMs = now().getTime();
    for (const [stateHash, stored] of stateStore) {
      if (stored.expires_at_ms <= nowMs) {
        stateStore.delete(stateHash);
      }
    }
  };
  return {
    ok: true,
    config,
    redirect_uri: redirectUri.value,
    fetcher,
    now,
    transport: transportLimits,
    beginLogin() {
      removeExpiredStates();
      while (stateStore.size >= stateLimits.capacity) {
        stateStore.delete(stateStore.keys().next().value);
      }
      const browserBinding = randomToken(32);
      const codeVerifier = randomToken(48);
      const request = buildAuthorizationRequest({
        config,
        redirectUri: redirectUri.value,
        state: randomToken(32),
        nonce: randomToken(32),
        codeVerifier,
      });
      const stateHash = hashReference(request.state);
      const createdAt = now();
      stateStore.set(stateHash, {
        state_hash: stateHash,
        nonce: request.nonce,
        code_verifier: codeVerifier,
        browser_binding_hash: hashReference(browserBinding),
        created_at: createdAt.toISOString(),
        expires_at_ms: createdAt.getTime() + stateLimits.ttl_seconds * 1000,
      });
      return {
        ok: true,
        authorization_url: request.authorization_url,
        state_ref: `memory:${hashReference(request.state)}`,
        code_challenge_method: request.code_challenge_method,
        cookies: buildOidcTransactionCookies({ browserBinding, maxAgeSeconds: stateLimits.ttl_seconds }),
      };
    },
    takeState(state, browserBinding) {
      removeExpiredStates();
      const stateHash = hashReference(state);
      const stored = stateStore.get(stateHash);
      if (!stored) {
        return null;
      }
      if (!browserBinding || !timingSafeStringEqual(stored.browser_binding_hash, hashReference(browserBinding))) {
        return null;
      }
      stateStore.delete(stateHash);
      return stored;
    },
  };
}

function normalizeOidcRedirectUri(value, allowHttpForLab = false) {
  const redirectUri = String(value ?? "").trim();
  if (!redirectUri) {
    return { ok: false, error: "HEXSHIELD_OIDC_REDIRECT_URI is required" };
  }
  let url;
  try {
    url = new URL(redirectUri);
  } catch {
    return { ok: false, error: "HEXSHIELD_OIDC_REDIRECT_URI must be a valid absolute URL" };
  }
  if (url.protocol !== "https:" && !(allowHttpForLab && isLoopback(url.hostname))) {
    return { ok: false, error: "HEXSHIELD_OIDC_REDIRECT_URI must use HTTPS outside explicit loopback lab mode" };
  }
  if (url.username || url.password) {
    return { ok: false, error: "HEXSHIELD_OIDC_REDIRECT_URI must not include credentials" };
  }
  if (url.search || url.hash) {
    return { ok: false, error: "HEXSHIELD_OIDC_REDIRECT_URI must not include query or fragment" };
  }
  return { ok: true, value: url.toString() };
}

export async function completeOidcCallback({ runtime, code, state, browserBinding, clientSecretResolver = resolveClientSecretRef }) {
  if (!runtime?.ok) {
    return { ok: false, statusCode: 500, error: "OIDC runtime is not configured" };
  }
  const callback = normalizeOidcCallbackParameters({ code, state });
  if (!callback.ok) {
    return { ok: false, statusCode: 400, error: callback.error };
  }
  if (!callback.code || !callback.state) {
    return { ok: false, statusCode: 400, error: "code and state are required" };
  }
  const stored = runtime.takeState(callback.state, browserBinding);
  if (!stored) {
    return { ok: false, statusCode: 400, error: "OIDC state not found or already used" };
  }
  const tokenResponse = await exchangeAuthorizationCode({
    config: runtime.config,
    code: callback.code,
    redirectUri: runtime.redirect_uri,
    codeVerifier: stored.code_verifier,
    clientSecretResolver,
    fetcher: runtime.fetcher,
    transport: runtime.transport,
  });
  if (!tokenResponse.ok) {
    return tokenResponse;
  }
  const jwks = await fetchJwks(runtime.config, runtime.fetcher, runtime.transport);
  if (!jwks.ok) {
    return jwks;
  }
  const verified = verifyOidcIdToken({
    idToken: tokenResponse.tokens.id_token,
    jwks: jwks.jwks,
    issuer: runtime.config.issuer,
    clientId: runtime.config.client_id,
    nonce: stored.nonce,
    now: runtime.now(),
  });
  if (!verified.ok) {
    return { ok: false, statusCode: 401, error: verified.reason };
  }
  const sessionInput = oidcClaimsToSessionInput(verified.claims);
  if (!sessionInput.ok) {
    return { ok: false, statusCode: 403, error: sessionInput.reason };
  }
  return {
    ok: true,
    session_input: sessionInput.session_input,
    token_metadata: {
      issuer: verified.claims.iss,
      subject: verified.claims.sub,
      audience: normalizeTokenAudience(verified.claims.aud),
      key_id: verified.header.kid,
      expires_at: new Date(verified.claims.exp * 1000).toISOString(),
    },
  };
}

export async function completeOidcBackchannelLogout({ runtime, logoutToken }) {
  if (!runtime?.ok) {
    return { ok: false, statusCode: 500, error: "OIDC runtime is not configured" };
  }
  if (!logoutToken) {
    return { ok: false, statusCode: 400, error: "OIDC logout_token is required" };
  }
  const jwks = await fetchJwks(runtime.config, runtime.fetcher, runtime.transport);
  if (!jwks.ok) {
    return jwks;
  }
  const verified = verifyOidcLogoutToken({
    logoutToken,
    jwks: jwks.jwks,
    issuer: runtime.config.issuer,
    clientId: runtime.config.client_id,
    now: runtime.now(),
  });
  if (!verified.ok) {
    return { ok: false, statusCode: 401, error: verified.reason };
  }
  return {
    ok: true,
    logout: {
      issuer: verified.claims.iss,
      subject: verified.claims.sub ?? null,
      sid: verified.claims.sid ?? null,
      jti: verified.claims.jti,
      key_id: verified.header.kid,
      issued_at: new Date(verified.claims.iat * 1000).toISOString(),
    },
  };
}

function normalizeOidcCallbackParameters({ code, state } = {}) {
  const normalizedCode = typeof code === "string" ? code.trim() : "";
  const normalizedState = typeof state === "string" ? state.trim() : "";
  if (!normalizedCode || !normalizedState) {
    return { ok: true, code: normalizedCode, state: normalizedState };
  }
  if (normalizedCode.length > 1024 || /[^A-Za-z0-9._~-]/.test(normalizedCode)) {
    return { ok: false, error: "OIDC callback code is invalid" };
  }
  if (normalizedState.length < 32 || normalizedState.length > 256 || /[^A-Za-z0-9_-]/.test(normalizedState)) {
    return { ok: false, error: "OIDC callback state is invalid" };
  }
  return { ok: true, code: normalizedCode, state: normalizedState };
}

export async function exchangeAuthorizationCode({ config, code, redirectUri, codeVerifier, clientSecretResolver, fetcher = fetch, transport = {} }) {
  const clientSecret = clientSecretResolver(config.client_secret_ref);
  if (!clientSecret) {
    return { ok: false, statusCode: 500, error: "OIDC client secret reference could not be resolved" };
  }
  const body = new URLSearchParams();
  body.set("grant_type", "authorization_code");
  body.set("client_id", config.client_id);
  body.set("client_secret", clientSecret);
  body.set("code", code);
  body.set("redirect_uri", redirectUri);
  body.set("code_verifier", codeVerifier);
  const response = await boundedJsonFetch(config.endpoints.token, {
    fetcher,
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
    timeoutMs: transport.fetch_timeout_ms ?? DEFAULT_FETCH_TIMEOUT_MS,
    maxBytes: transport.token_response_max_bytes ?? DEFAULT_TOKEN_RESPONSE_MAX_BYTES,
    responseLabel: "OIDC token exchange",
  });
  if (!response.ok) {
    return { ok: false, statusCode: response.statusCode ?? 401, error: response.error ?? "OIDC token exchange failed" };
  }
  if (!response.json.id_token) {
    return { ok: false, statusCode: 401, error: "OIDC id_token missing" };
  }
  return { ok: true, tokens: response.json };
}

export async function fetchJwks(config, fetcher = fetch, transport = {}) {
  const response = await boundedJsonFetch(config.endpoints.jwks, {
    fetcher,
    method: "GET",
    timeoutMs: transport.fetch_timeout_ms ?? DEFAULT_FETCH_TIMEOUT_MS,
    maxBytes: transport.jwks_response_max_bytes ?? DEFAULT_JWKS_RESPONSE_MAX_BYTES,
    responseLabel: "OIDC JWKS fetch",
  });
  if (!response.ok) {
    return { ok: false, statusCode: response.statusCode ?? 401, error: response.error ?? "OIDC JWKS fetch failed" };
  }
  const jwks = response.json;
  if (!Array.isArray(jwks.keys)) {
    return { ok: false, statusCode: 401, error: "OIDC JWKS keys missing" };
  }
  return { ok: true, jwks };
}

export function verifyOidcIdToken({
  idToken,
  jwks,
  issuer,
  clientId,
  nonce,
  now = new Date(),
  clockSkewSeconds = DEFAULT_CLOCK_SKEW_SECONDS,
}) {
  const parts = String(idToken).split(".");
  if (parts.length !== 3) {
    return { ok: false, reason: "OIDC_ID_TOKEN_MALFORMED" };
  }
  const header = parseBase64UrlJson(parts[0]);
  const claims = parseBase64UrlJson(parts[1]);
  if (!header || !claims) {
    return { ok: false, reason: "OIDC_ID_TOKEN_MALFORMED" };
  }
  if (header.alg !== "RS256") {
    return { ok: false, reason: "OIDC_ID_TOKEN_ALG_UNSUPPORTED" };
  }
  const realmKey = selectRealmVerificationKey(jwks, header.kid);
  if (!realmKey.ok) {
    return { ok: false, reason: realmKey.reason };
  }
  if (!verifyJwtSignature(parts, realmKey.public_key)) {
    return { ok: false, reason: "OIDC_ID_TOKEN_SIGNATURE_INVALID" };
  }
  if (claims.iss !== issuer) {
    return { ok: false, reason: "OIDC_ISSUER_MISMATCH" };
  }
  const audience = normalizeTokenAudience(claims.aud);
  if (audience.length === 0 || !audience.includes(clientId)) {
    return { ok: false, reason: "OIDC_AUDIENCE_MISMATCH" };
  }
  if ((claims.azp !== undefined && claims.azp !== clientId) ||
      (audience.length > 1 && claims.azp !== clientId)) {
    return { ok: false, reason: "OIDC_AUTHORIZED_PARTY_MISMATCH" };
  }
  if (claims.nonce !== nonce) {
    return { ok: false, reason: "OIDC_NONCE_MISMATCH" };
  }
  const nowSeconds = Math.floor(now.getTime() / 1000);
  if (!Number.isInteger(claims.exp) || claims.exp <= nowSeconds) {
    return { ok: false, reason: "OIDC_ID_TOKEN_EXPIRED" };
  }
  if (!Number.isInteger(claims.iat)) {
    return { ok: false, reason: "OIDC_ISSUED_AT_REQUIRED" };
  }
  if (claims.iat > nowSeconds + clockSkewSeconds) {
    return { ok: false, reason: "OIDC_ID_TOKEN_ISSUED_IN_FUTURE" };
  }
  if (claims.iat >= claims.exp) {
    return { ok: false, reason: "OIDC_ID_TOKEN_TIME_INVALID" };
  }
  if (claims.nbf !== undefined && !Number.isInteger(claims.nbf)) {
    return { ok: false, reason: "OIDC_NOT_BEFORE_INVALID" };
  }
  if (claims.nbf > nowSeconds + clockSkewSeconds) {
    return { ok: false, reason: "OIDC_ID_TOKEN_NOT_YET_VALID" };
  }
  if (!safeOidcIdentityClaim(claims.sub)) {
    return { ok: false, reason: "OIDC_SUBJECT_REQUIRED" };
  }
  return { ok: true, header, claims };
}

export function verifyOidcLogoutToken({
  logoutToken,
  jwks,
  issuer,
  clientId,
  now = new Date(),
  clockSkewSeconds = DEFAULT_CLOCK_SKEW_SECONDS,
}) {
  const parsed = parseJwt(logoutToken);
  if (!parsed) {
    return { ok: false, reason: "OIDC_LOGOUT_TOKEN_MALFORMED" };
  }
  const { parts, header, claims } = parsed;
  if (header.alg !== "RS256") {
    return { ok: false, reason: "OIDC_LOGOUT_TOKEN_ALG_UNSUPPORTED" };
  }
  const realmKey = selectRealmVerificationKey(jwks, header.kid);
  if (!realmKey.ok) {
    return { ok: false, reason: realmKey.reason };
  }
  if (!verifyJwtSignature(parts, realmKey.public_key)) {
    return { ok: false, reason: "OIDC_LOGOUT_TOKEN_SIGNATURE_INVALID" };
  }
  if (claims.iss !== issuer) {
    return { ok: false, reason: "OIDC_ISSUER_MISMATCH" };
  }
  const audience = normalizeTokenAudience(claims.aud);
  if (audience.length === 0 || !audience.includes(clientId)) {
    return { ok: false, reason: "OIDC_AUDIENCE_MISMATCH" };
  }
  if ((claims.azp !== undefined && claims.azp !== clientId) ||
      (audience.length > 1 && claims.azp !== clientId)) {
    return { ok: false, reason: "OIDC_AUTHORIZED_PARTY_MISMATCH" };
  }
  const nowSeconds = Math.floor(now.getTime() / 1000);
  if (!Number.isInteger(claims.iat)) {
    return { ok: false, reason: "OIDC_ISSUED_AT_REQUIRED" };
  }
  if (claims.iat > nowSeconds + clockSkewSeconds) {
    return { ok: false, reason: "OIDC_LOGOUT_TOKEN_ISSUED_IN_FUTURE" };
  }
  if (claims.exp !== undefined && (!Number.isInteger(claims.exp) || claims.exp <= nowSeconds)) {
    return { ok: false, reason: "OIDC_LOGOUT_TOKEN_EXPIRED" };
  }
  if (claims.nonce !== undefined) {
    return { ok: false, reason: "OIDC_LOGOUT_TOKEN_NONCE_FORBIDDEN" };
  }
  const eventClaim = claims.events?.["http://schemas.openid.net/event/backchannel-logout"];
  if (!eventClaim || typeof eventClaim !== "object" || Array.isArray(eventClaim)) {
    return { ok: false, reason: "OIDC_BACKCHANNEL_LOGOUT_EVENT_REQUIRED" };
  }
  if (!safeOidcIdentityClaim(claims.jti, 180)) {
    return { ok: false, reason: "OIDC_LOGOUT_TOKEN_JTI_REQUIRED" };
  }
  if (!safeOidcIdentityClaim(claims.sub) && !safeOidcIdentityClaim(claims.sid, 180)) {
    return { ok: false, reason: "OIDC_LOGOUT_TARGET_REQUIRED" };
  }
  return { ok: true, header, claims };
}

export function oidcClaimsToSessionInput(claims) {
  const subject = safeOidcIdentityClaim(claims.sub);
  if (!subject) {
    return { ok: false, reason: "OIDC_SUBJECT_REQUIRED" };
  }
  const userId = safeOidcIdentityClaim(claims.email) ??
    safeOidcIdentityClaim(claims.preferred_username) ??
    subject;
  const roles = normalizeRoles(claims.realm_access?.roles ?? claims.roles ?? [])
    .map((role) => OIDC_ROLE_MAPPING[role])
    .filter(Boolean);
  if (roles.length === 0) {
    return { ok: false, reason: "OIDC_ROLE_MAPPING_REQUIRED" };
  }
  return {
    ok: true,
    session_input: {
      user_id: userId,
      oidc_subject: subject,
      oidc_sid: safeOidcIdentityClaim(claims.sid, 180) ?? null,
      roles: [...new Set(roles)].sort(),
      mfa_level: oidcMfaLevel(claims),
      device_id: safeOidcIdentityClaim(claims.device_id, 180) ?? null,
      device_managed: claims.device_managed === true,
      device_revoked: claims.device_revoked === true,
      authorization_context: {
        applications: safeOidcScopeList(claims.hexshield_authorization?.applications ?? claims.hexshield_applications),
        application_domains: safeOidcScopeList(claims.hexshield_authorization?.application_domains ?? claims.hexshield_application_domains),
        environments: safeOidcScopeList(claims.hexshield_authorization?.environments ?? claims.hexshield_environments),
        sites: safeOidcScopeList(claims.hexshield_authorization?.sites ?? claims.hexshield_sites),
        approval_subjects: safeOidcScopeList(claims.hexshield_authorization?.approval_subjects ?? claims.hexshield_approval_subjects),
        workload_identity: claims.hexshield_authorization?.workload_identity ??
          claims.hexshield_workload_identity ??
          claims.workload_identity ??
          claims.spiffe_id,
        account_disabled: oidcAccountDisabled(claims),
        account_enabled: claims.hexshield_account_enabled,
        account_status: claims.hexshield_account_status,
      },
    },
  };
}

export const resolveClientSecretRef = createClientSecretResolver();

export function oidcTransactionCookieName() {
  return TRANSACTION_COOKIE;
}

export function buildOidcTransactionCookies({ browserBinding, maxAgeSeconds = DEFAULT_STATE_TTL_SECONDS }) {
  assertCookieValue(browserBinding, "OIDC transaction binding");
  const maxAge = Math.max(1, Math.min(Number(maxAgeSeconds) || DEFAULT_STATE_TTL_SECONDS, 900));
  return [`${TRANSACTION_COOKIE}=${browserBinding}; Path=/api/v1/auth; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`];
}

export function clearOidcTransactionCookies() {
  return [`${TRANSACTION_COOKIE}=; Path=/api/v1/auth; Max-Age=0; HttpOnly; Secure; SameSite=Lax`];
}

function parseBase64UrlJson(value) {
  try {
    return JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

function parseJwt(value) {
  const parts = String(value).split(".");
  if (parts.length !== 3) {
    return null;
  }
  const header = parseBase64UrlJson(parts[0]);
  const claims = parseBase64UrlJson(parts[1]);
  return header && claims ? { parts, header, claims } : null;
}

function safeJwtString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function safeOidcIdentityClaim(value, maxLength = 320) {
  if (typeof value !== "string") {
    return null;
  }
  const text = value.trim();
  if (!text || text.length > maxLength || /[\u0000-\u001f\u007f"'<>\n\r\t\\]/.test(text)) {
    return null;
  }
  return text;
}

function normalizeTokenAudience(value) {
  const audience = Array.isArray(value) ? value : [value];
  const normalized = audience.map((item) => safeOidcIdentityClaim(item, 180));
  return normalized.every(Boolean) ? [...new Set(normalized)].sort() : [];
}

function safeOidcScopeList(value) {
  if (value === undefined || value === null) {
    return [];
  }
  const list = Array.isArray(value) ? value : [value];
  return [...new Set(list.map((item) => safeOidcScopeItem(item)).filter(Boolean))].sort();
}

function safeOidcScopeItem(value) {
  if (typeof value !== "string") {
    return null;
  }
  const text = value.trim().toLowerCase();
  if (!text || text.length > 240 || /[\s"'<>\\]/.test(text)) {
    return null;
  }
  return /^[a-z0-9._:@/*-]+$/.test(text) ? text : null;
}

function selectRealmVerificationKey(jwks, kid) {
  if (!safeOidcIdentityClaim(kid, 180)) {
    return { ok: false, reason: "OIDC_REALM_KEY_NOT_FOUND" };
  }
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const matches = keys.filter((key) => key && typeof key === "object" && key.kid === kid && key.kty === "RSA");
  if (matches.length === 0) {
    return { ok: false, reason: "OIDC_REALM_KEY_NOT_FOUND" };
  }
  if (matches.length > 1) {
    return { ok: false, reason: "OIDC_REALM_KEY_AMBIGUOUS" };
  }
  const jwk = matches[0];
  if ((jwk.use && jwk.use !== "sig") || (jwk.alg && jwk.alg !== "RS256")) {
    return { ok: false, reason: "OIDC_REALM_KEY_INVALID" };
  }
  try {
    return {
      ok: true,
      public_key: createPublicKey({ key: jwk, format: "jwk" }),
    };
  } catch {
    return { ok: false, reason: "OIDC_REALM_KEY_INVALID" };
  }
}

function verifyJwtSignature(parts, publicKey) {
  try {
    return verify(
      "RSA-SHA256",
      Buffer.from(`${parts[0]}.${parts[1]}`),
      publicKey,
      Buffer.from(parts[2], "base64url"),
    );
  } catch {
    return false;
  }
}

function normalizeRoles(value = []) {
  if (!Array.isArray(value)) {
    return [];
  }
  return [...new Set(value.map((role) => String(role).trim()).filter(Boolean))].sort();
}

function oidcAccountDisabled(claims = {}) {
  const status = String(claims.hexshield_account_status ?? "").trim().toLowerCase();
  return claims.hexshield_account_disabled === true ||
    claims.hexshield_account_enabled === false ||
    ["disabled", "locked", "suspended", "deprovisioned"].includes(status);
}

function oidcMfaLevel(claims = {}) {
  if (claims.acr === "mfa") {
    return "mfa";
  }
  return Array.isArray(claims.amr) && claims.amr.includes("mfa") ? "mfa" : "none";
}

function normalizeStateLimits({ ttlSeconds, capacity }) {
  const ttl = parseBoundedInteger(ttlSeconds, DEFAULT_STATE_TTL_SECONDS, 30, 900);
  if (!ttl) {
    return { ok: false, error: "HEXSHIELD_OIDC_STATE_TTL_SECONDS must be an integer from 30 to 900" };
  }
  const maxStates = parseBoundedInteger(capacity, DEFAULT_STATE_CAPACITY, 1, 10000);
  if (!maxStates) {
    return { ok: false, error: "HEXSHIELD_OIDC_STATE_CAPACITY must be an integer from 1 to 10000" };
  }
  return { ok: true, ttl_seconds: ttl, capacity: maxStates };
}

function normalizeTransportLimits(env) {
  const fetchTimeoutMs = parseBoundedInteger(env.HEXSHIELD_OIDC_FETCH_TIMEOUT_MS, DEFAULT_FETCH_TIMEOUT_MS, 100, 30_000);
  if (!fetchTimeoutMs) {
    return { ok: false, error: "HEXSHIELD_OIDC_FETCH_TIMEOUT_MS must be an integer from 100 to 30000" };
  }
  const tokenMaxBytes = parseBoundedInteger(env.HEXSHIELD_OIDC_TOKEN_RESPONSE_MAX_BYTES, DEFAULT_TOKEN_RESPONSE_MAX_BYTES, 1024, 256 * 1024);
  if (!tokenMaxBytes) {
    return { ok: false, error: "HEXSHIELD_OIDC_TOKEN_RESPONSE_MAX_BYTES must be an integer from 1024 to 262144" };
  }
  const jwksMaxBytes = parseBoundedInteger(env.HEXSHIELD_OIDC_JWKS_RESPONSE_MAX_BYTES, DEFAULT_JWKS_RESPONSE_MAX_BYTES, 1024, 512 * 1024);
  if (!jwksMaxBytes) {
    return { ok: false, error: "HEXSHIELD_OIDC_JWKS_RESPONSE_MAX_BYTES must be an integer from 1024 to 524288" };
  }
  return {
    ok: true,
    fetch_timeout_ms: fetchTimeoutMs,
    token_response_max_bytes: tokenMaxBytes,
    jwks_response_max_bytes: jwksMaxBytes,
  };
}

function parseBoundedInteger(value, defaultValue, minimum, maximum) {
  if (value === undefined || value === null || value === "") {
    return defaultValue;
  }
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed >= minimum && parsed <= maximum ? parsed : null;
}

function randomToken(bytes) {
  return randomBytes(bytes).toString("base64url");
}

function hashReference(value) {
  return createHash("sha256").update(String(value)).digest("hex");
}

export function timingSafeStringEqual(left, right) {
  const leftBuffer = Buffer.from(String(left));
  const rightBuffer = Buffer.from(String(right));
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

async function boundedJsonFetch(url, {
  fetcher,
  method,
  headers,
  body,
  timeoutMs,
  maxBytes,
  responseLabel,
}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetcher(url, {
      method,
      headers,
      body,
      redirect: "manual",
      signal: controller.signal,
    });
    if (isRedirect(response.status)) {
      return { ok: false, statusCode: 502, error: `${responseLabel} rejected redirect` };
    }
    if (!response.ok) {
      return { ok: false, statusCode: 401, error: `${responseLabel} failed` };
    }
    const raw = await readResponseTextBounded(response, maxBytes, controller);
    let json;
    try {
      json = JSON.parse(raw);
    } catch {
      return { ok: false, statusCode: 401, error: `${responseLabel} returned invalid JSON` };
    }
    return { ok: true, json };
  } catch (error) {
    if (error?.name === "AbortError") {
      return { ok: false, statusCode: 504, error: `${responseLabel} timed out` };
    }
    if (error?.code === "OIDC_RESPONSE_TOO_LARGE") {
      return { ok: false, statusCode: 502, error: `${responseLabel} exceeded response size limit` };
    }
    return { ok: false, statusCode: 502, error: `${responseLabel} transport failed` };
  } finally {
    clearTimeout(timer);
  }
}

async function readResponseTextBounded(response, maxBytes, controller) {
  const declaredLength = Number(response.headers?.get?.("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    controller.abort();
    throw responseTooLarge();
  }
  if (response.body?.getReader) {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      const chunk = Buffer.from(value);
      total += chunk.length;
      if (total > maxBytes) {
        controller.abort();
        throw responseTooLarge();
      }
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString("utf8");
  }
  const raw = await response.text();
  if (Buffer.byteLength(raw, "utf8") > maxBytes) {
    controller.abort();
    throw responseTooLarge();
  }
  return raw;
}

function responseTooLarge() {
  const error = new Error("OIDC response too large");
  error.code = "OIDC_RESPONSE_TOO_LARGE";
  return error;
}

function isRedirect(status) {
  return status >= 300 && status < 400;
}

function isLoopback(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1";
}

function assertCookieValue(value, label) {
  if (!/^[A-Za-z0-9._-]+$/.test(String(value))) {
    throw new Error(`invalid ${label}`);
  }
}
