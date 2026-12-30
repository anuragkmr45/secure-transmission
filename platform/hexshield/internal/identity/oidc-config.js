import { createHash, randomBytes } from "node:crypto";

export function normalizeKeycloakOidcConfig(input = {}) {
  if (input.clientSecret || input.client_secret) {
    return { ok: false, statusCode: 400, error: "client secret must be supplied by reference, not inline" };
  }
  const issuer = String(input.issuer ?? "").trim().replace(/\/+$/, "");
  const clientId = String(input.client_id ?? input.clientId ?? "").trim();
  const clientSecretRef = String(input.client_secret_ref ?? input.clientSecretRef ?? "").trim();
  const allowHttpForLab = input.allow_http_for_lab === true;
  if (!issuer || !clientId || !clientSecretRef) {
    return { ok: false, statusCode: 400, error: "issuer, client_id, and client_secret_ref are required" };
  }
  let url;
  try {
    url = new URL(issuer);
  } catch {
    return { ok: false, statusCode: 400, error: "issuer must be a valid URL" };
  }
  if (url.username || url.password) {
    return { ok: false, statusCode: 400, error: "OIDC issuer must not include credentials" };
  }
  if (url.search || url.hash) {
    return { ok: false, statusCode: 400, error: "OIDC issuer must not include query or fragment" };
  }
  const realm = keycloakRealmFromIssuer(url);
  if (!realm) {
    return { ok: false, statusCode: 400, error: "OIDC issuer must include /realms/{realm}" };
  }
  if (url.protocol !== "https:" && !(allowHttpForLab && isLoopback(url.hostname))) {
    return { ok: false, statusCode: 400, error: "OIDC issuer must use HTTPS outside explicit loopback lab mode" };
  }
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(clientId)) {
    return { ok: false, statusCode: 400, error: "client_id is invalid" };
  }
  if (!isSecretRef(clientSecretRef)) {
    return { ok: false, statusCode: 400, error: "client_secret_ref must identify a stored secret reference" };
  }
  return {
    ok: true,
    issuer,
    realm,
    client_id: clientId,
    client_secret_ref: clientSecretRef,
    endpoints: {
      authorization: `${issuer}/protocol/openid-connect/auth`,
      token: `${issuer}/protocol/openid-connect/token`,
      jwks: `${issuer}/protocol/openid-connect/certs`,
      end_session: `${issuer}/protocol/openid-connect/logout`,
    },
  };
}

export function buildAuthorizationRequest({ config, redirectUri, state = randomToken(), nonce = randomToken(), codeVerifier = randomToken(48) }) {
  if (!config?.ok) {
    return { ok: false, statusCode: 400, error: "normalized OIDC config is required" };
  }
  const challenge = createHash("sha256").update(codeVerifier).digest("base64url");
  const authorizationUrl = new URL(config.endpoints.authorization);
  authorizationUrl.searchParams.set("client_id", config.client_id);
  authorizationUrl.searchParams.set("redirect_uri", redirectUri);
  authorizationUrl.searchParams.set("response_type", "code");
  authorizationUrl.searchParams.set("scope", "openid profile email");
  authorizationUrl.searchParams.set("state", state);
  authorizationUrl.searchParams.set("nonce", nonce);
  authorizationUrl.searchParams.set("code_challenge", challenge);
  authorizationUrl.searchParams.set("code_challenge_method", "S256");
  return {
    ok: true,
    authorization_url: authorizationUrl.toString(),
    state,
    nonce,
    code_verifier_ref: `memory:${hashReference(codeVerifier)}`,
    code_challenge_method: "S256",
  };
}

export function validateRealmKeyRotation({ current_kids = [], previous_kids = [] } = {}) {
  const current = normalizeKidSet(current_kids);
  const previous = normalizeKidSet(previous_kids);
  if (current.length === 0) {
    return { ok: false, reason: "CURRENT_REALM_KEY_REQUIRED" };
  }
  if (current.length !== current_kids.length || previous.length !== previous_kids.length) {
    return { ok: false, reason: "DUPLICATE_OR_EMPTY_KEY_ID" };
  }
  return {
    ok: true,
    current_kids: current,
    previous_kids: previous,
    overlap_kids: current.filter((kid) => previous.includes(kid)),
  };
}

export function validateClientSecretRotationRefs({ current_ref, next_ref } = {}) {
  if (!isSecretRef(current_ref)) {
    return { ok: false, reason: "CURRENT_SECRET_REF_REQUIRED" };
  }
  if (next_ref && !isSecretRef(next_ref)) {
    return { ok: false, reason: "NEXT_SECRET_REF_INVALID" };
  }
  if (next_ref && next_ref === current_ref) {
    return { ok: false, reason: "NEXT_SECRET_REF_MUST_DIFFER" };
  }
  return { ok: true, current_ref, next_ref: next_ref ?? null };
}

function randomToken(bytes = 32) {
  return randomBytes(bytes).toString("base64url");
}

function hashReference(value) {
  return createHash("sha256").update(String(value)).digest("hex").slice(0, 16);
}

function normalizeKidSet(values) {
  const normalized = values.map((value) => String(value).trim()).filter(Boolean);
  return [...new Set(normalized)].sort();
}

function isSecretRef(value) {
  return typeof value === "string" && /^[a-z0-9][a-z0-9:/._-]{5,}$/i.test(value) && !/[= \n\r\t]/.test(value);
}

function keycloakRealmFromIssuer(issuerUrl) {
  const parts = issuerUrl.pathname.split("/").filter(Boolean);
  const marker = parts.lastIndexOf("realms");
  return marker >= 0 && parts[marker + 1] && marker + 2 === parts.length ? decodeURIComponent(parts[marker + 1]) : null;
}

function isLoopback(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1";
}
