import { createClientSecretResolver } from "./secret-reference.js";

const DEFAULT_TIMEOUT_MS = 500;
const MAX_TIMEOUT_MS = 5000;
const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024;
const MAX_RESPONSE_BYTES = 128 * 1024;

export function createAccountStateRuntime(env = process.env, {
  fetcher = fetch,
  clientSecretResolver = createClientSecretResolver({ env }),
} = {}) {
  const mode = String(env.HEXSHIELD_ACCOUNT_STATE_MODE ?? "disabled").trim().toLowerCase();
  if (!["disabled", "keycloak-admin"].includes(mode)) {
    throw new Error("unsupported account state mode");
  }
  if (mode === "disabled") {
    return { mode, checker: null, configured: false };
  }
  const config = normalizeKeycloakAccountStateConfig(env);
  if (!config.ok) {
    throw new Error(config.error);
  }
  return {
    mode,
    configured: true,
    public_config: publicAccountStateConfig(config),
    checker: createKeycloakAccountStateChecker({ config, fetcher, clientSecretResolver }),
  };
}

export function normalizeKeycloakAccountStateConfig(env = process.env) {
  const issuer = String(env.HEXSHIELD_ACCOUNT_STATE_ISSUER ?? env.HEXSHIELD_OIDC_ISSUER ?? "").trim().replace(/\/+$/, "");
  const clientId = String(env.HEXSHIELD_ACCOUNT_STATE_CLIENT_ID ?? env.HEXSHIELD_KEYCLOAK_ADMIN_CLIENT_ID ?? "").trim();
  const clientSecretRef = String(env.HEXSHIELD_ACCOUNT_STATE_CLIENT_SECRET_REF ?? env.HEXSHIELD_KEYCLOAK_ADMIN_CLIENT_SECRET_REF ?? "").trim();
  const allowHttpForLab = String(env.HEXSHIELD_ACCOUNT_STATE_ALLOW_HTTP_FOR_LAB ?? env.HEXSHIELD_OIDC_ALLOW_HTTP_FOR_LAB ?? "false").toLowerCase() === "true";
  if (!issuer || !clientId || !clientSecretRef) {
    return { ok: false, error: "account-state issuer, client id, and client secret reference are required" };
  }
  let issuerUrl;
  try {
    issuerUrl = new URL(issuer);
  } catch {
    return { ok: false, error: "account-state issuer must be a valid URL" };
  }
  if (issuerUrl.protocol !== "https:" && !(allowHttpForLab && isLoopback(issuerUrl.hostname))) {
    return { ok: false, error: "account-state issuer must use HTTPS outside explicit loopback lab mode" };
  }
  if (issuerUrl.username || issuerUrl.password) {
    return { ok: false, error: "account-state issuer must not include credentials" };
  }
  if (issuerUrl.search || issuerUrl.hash) {
    return { ok: false, error: "account-state issuer must not include query or fragment" };
  }
  const realm = keycloakRealmFromIssuer(issuerUrl);
  if (!realm) {
    return { ok: false, error: "account-state issuer must include /realms/{realm}" };
  }
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(clientId)) {
    return { ok: false, error: "account-state client id is invalid" };
  }
  if (!/^[a-z0-9][a-z0-9:/._-]{5,}$/i.test(clientSecretRef) || /[= \n\r\t]/.test(clientSecretRef)) {
    return { ok: false, error: "account-state client secret reference must identify a stored secret reference" };
  }
  const timeoutMs = boundedInteger(env.HEXSHIELD_ACCOUNT_STATE_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, 1, MAX_TIMEOUT_MS);
  if (!timeoutMs) {
    return { ok: false, error: "HEXSHIELD_ACCOUNT_STATE_TIMEOUT_MS must be an integer from 1 to 5000" };
  }
  const maxResponseBytes = boundedInteger(
    env.HEXSHIELD_ACCOUNT_STATE_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES,
    512,
    MAX_RESPONSE_BYTES,
  );
  if (!maxResponseBytes) {
    return { ok: false, error: "HEXSHIELD_ACCOUNT_STATE_MAX_RESPONSE_BYTES must be an integer from 512 to 131072" };
  }
  return {
    ok: true,
    issuer,
    issuer_url: issuerUrl,
    realm,
    client_id: clientId,
    client_secret_ref: clientSecretRef,
    token_endpoint: new URL(`${issuerUrl.pathname}/protocol/openid-connect/token`, issuerUrl.origin).toString(),
    admin_user_endpoint_base: new URL(`/admin/realms/${encodeURIComponent(realm)}/users/`, issuerUrl.origin).toString(),
    timeout_ms: timeoutMs,
    max_response_bytes: maxResponseBytes,
  };
}

export function createKeycloakAccountStateChecker({ config, fetcher = fetch, clientSecretResolver = createClientSecretResolver() }) {
  let cachedToken = null;
  return async function checkKeycloakAccountState(session = {}) {
    const subject = safeSubject(session.oidc_subject);
    if (!subject) {
      return unavailable("missing_subject");
    }
    const token = await getAdminToken({ config, fetcher, clientSecretResolver, cachedToken });
    if (!token.ok) {
      cachedToken = null;
      return unavailable(token.reason);
    }
    cachedToken = token.cache;
    const user = await getKeycloakUser({ config, fetcher, token: token.value, subject });
    if (user.reason === "account_not_found") {
      return { ok: true, account_status: "deprovisioned" };
    }
    if (!user.ok) {
      return unavailable(user.reason);
    }
    return {
      ok: true,
      account_status: user.enabled === false ? "disabled" : "enabled",
    };
  };
}

async function getAdminToken({ config, fetcher, clientSecretResolver, cachedToken }) {
  if (cachedToken && cachedToken.expires_at_ms > Date.now() + 5000) {
    return { ok: true, value: cachedToken.value, cache: cachedToken };
  }
  const clientSecret = clientSecretResolver(config.client_secret_ref);
  if (!clientSecret) {
    return { ok: false, reason: "admin_secret_unresolved" };
  }
  const body = new URLSearchParams();
  body.set("grant_type", "client_credentials");
  body.set("client_id", config.client_id);
  body.set("client_secret", clientSecret);
  const response = await boundedJsonFetch(config.token_endpoint, {
    fetcher,
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
    timeoutMs: config.timeout_ms,
    maxBytes: config.max_response_bytes,
  });
  if (!response.ok || typeof response.json?.access_token !== "string" || !response.json.access_token.trim()) {
    return { ok: false, reason: response.reason ?? "admin_token_unavailable" };
  }
  const ttlSeconds = boundedInteger(response.json.expires_in, 60, 1, 3600) ?? 60;
  const cache = {
    value: response.json.access_token,
    expires_at_ms: Date.now() + ttlSeconds * 1000,
  };
  return { ok: true, value: cache.value, cache };
}

async function getKeycloakUser({ config, fetcher, token, subject }) {
  const url = new URL(encodeURIComponent(subject), config.admin_user_endpoint_base).toString();
  const response = await boundedJsonFetch(url, {
    fetcher,
    method: "GET",
    headers: {
      accept: "application/json",
      authorization: `Bearer ${token}`,
    },
    timeoutMs: config.timeout_ms,
    maxBytes: config.max_response_bytes,
  });
  if (response.statusCode === 404) {
    return { ok: false, reason: "account_not_found" };
  }
  if (!response.ok || typeof response.json !== "object" || Array.isArray(response.json)) {
    return { ok: false, reason: response.reason ?? "admin_user_unavailable" };
  }
  if (typeof response.json.enabled !== "boolean") {
    return { ok: false, reason: "admin_user_incomplete" };
  }
  return { ok: true, enabled: response.json.enabled !== false };
}

async function boundedJsonFetch(url, {
  fetcher,
  method,
  headers = {},
  body = undefined,
  timeoutMs,
  maxBytes,
}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetcher(url, {
      method,
      headers,
      body,
      signal: controller.signal,
      redirect: "error",
    });
    const chunks = [];
    let size = 0;
    for await (const chunk of response.body ?? []) {
      const buffer = Buffer.from(chunk);
      size += buffer.length;
      if (size > maxBytes) {
        return { ok: false, statusCode: response.status, reason: "response_oversize" };
      }
      chunks.push(buffer);
    }
    if (!response.ok) {
      return { ok: false, statusCode: response.status, reason: "response_unavailable" };
    }
    try {
      return { ok: true, statusCode: response.status, json: JSON.parse(Buffer.concat(chunks).toString("utf8")) };
    } catch {
      return { ok: false, statusCode: response.status, reason: "response_malformed" };
    }
  } catch {
    return { ok: false, reason: "request_failed" };
  } finally {
    clearTimeout(timeout);
  }
}

function keycloakRealmFromIssuer(issuerUrl) {
  const parts = issuerUrl.pathname.split("/").filter(Boolean);
  const marker = parts.lastIndexOf("realms");
  return marker >= 0 && parts[marker + 1] && marker + 2 === parts.length ? decodeURIComponent(parts[marker + 1]) : null;
}

function publicAccountStateConfig(config) {
  return {
    issuer: config.issuer,
    realm: config.realm,
    client_id: config.client_id,
    timeout_ms: config.timeout_ms,
    max_response_bytes: config.max_response_bytes,
    secret_ref_type: config.client_secret_ref.split(":", 1)[0],
  };
}

function unavailable(reason) {
  return { ok: false, account_status: "unknown", reason };
}

function safeSubject(value) {
  const subject = String(value ?? "").trim();
  return subject && /^[A-Za-z0-9._:@-]{1,180}$/.test(subject) ? subject : null;
}

function boundedInteger(value, defaultValue, minimum, maximum) {
  if (value === undefined || value === null || value === "") {
    return defaultValue;
  }
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed >= minimum && parsed <= maximum ? parsed : null;
}

function isLoopback(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1";
}
