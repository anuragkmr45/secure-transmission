import {
  createHash,
  createPublicKey,
  timingSafeEqual,
  verify as verifySignature,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";

const DEFAULT_CLOCK_SKEW_MS = 60_000;
const DEFAULT_HTTP_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
const DEFAULT_JWKS_TTL_MS = 5 * 60 * 1000;
const MAX_ID_TOKEN_BYTES = 32 * 1024;
const MAX_PROVIDER_TOKEN_BYTES = 32 * 1024;
const MAX_ASSURANCE_POLICY_VALUES = 16;
const MAX_ASSURANCE_CLAIM_VALUES = 32;
const MAX_ASSURANCE_VALUE_BYTES = 256;
const MAX_AUTHENTICATION_AGE_SECONDS = 24 * 60 * 60;

export class OidcRefreshTokenRejectedError extends Error {
  constructor() {
    super("OIDC refresh token was rejected");
    this.name = "OidcRefreshTokenRejectedError";
  }
}

export function createOidcClient(options) {
  const issuer = validatedIssuer(options.issuer, options.allowInsecureHTTP === true);
  const clientId = requiredString(options.clientId, "clientId");
  const clientSecret = optionalString(options.clientSecret);
  const clientSecretProvider = options.clientSecretProvider;
  if (clientSecretProvider !== undefined && typeof clientSecretProvider !== "function") {
    throw new Error("clientSecretProvider must be a function");
  }
  const redirectUri = validatedRedirectUri(options.redirectUri, options.allowInsecureHTTP === true);
  const now = options.now ?? Date.now;
  const clockSkewMs = positiveInteger(options.clockSkewMs, DEFAULT_CLOCK_SKEW_MS, "clockSkewMs");
  const jwksTtlMs = positiveInteger(options.jwksTtlMs, DEFAULT_JWKS_TTL_MS, "jwksTtlMs");
  const requiredAcrValues = exactAssuranceValues(
    options.requiredAcrValues,
    "requiredAcrValues",
    MAX_ASSURANCE_POLICY_VALUES,
  );
  const requiredAmrValues = exactAssuranceValues(
    options.requiredAmrValues,
    "requiredAmrValues",
    MAX_ASSURANCE_POLICY_VALUES,
  );
  const requiredAcrSet = new Set(requiredAcrValues);
  const requiredAmrSet = new Set(requiredAmrValues);
  const maxAuthenticationAgeSeconds = optionalAuthenticationAge(
    options.maxAuthenticationAgeSeconds,
  );
  const requireAuthenticationAssurance = optionalBoolean(
    options.requireAuthenticationAssurance,
    "requireAuthenticationAssurance",
  );
  if (
    requireAuthenticationAssurance &&
    (maxAuthenticationAgeSeconds == null ||
      (requiredAcrValues.length === 0 && requiredAmrValues.length === 0))
  ) {
    throw new Error("OIDC authentication assurance policy is required");
  }
  const transport =
    options.transport ??
    createOidcHttpTransport({
      caFile: options.caFile,
      timeoutMs: options.timeoutMs,
      maxResponseBytes: options.maxResponseBytes,
    });
  let metadataPromise;
  let jwks = { expiresAt: 0, keys: new Map() };

  async function metadata() {
    if (!metadataPromise) {
      metadataPromise = loadMetadata().catch((error) => {
        metadataPromise = undefined;
        throw error;
      });
    }
    return metadataPromise;
  }

  async function loadMetadata() {
    const discoveryURL = new URL(`${issuer.replace(/\/+$/, "")}/.well-known/openid-configuration`);
    const response = await transport(discoveryURL, {
      method: "GET",
      headers: { accept: "application/json" },
    });
    const document = await responseObject(response, "OIDC discovery failed");
    if (document.issuer !== issuer) throw new Error("OIDC discovery issuer is invalid");
    const result = {
      issuer,
      authorizationEndpoint: validatedProviderEndpoint(
        document.authorization_endpoint,
        issuer,
        "authorization_endpoint",
      ),
      tokenEndpoint: validatedProviderEndpoint(document.token_endpoint, issuer, "token_endpoint"),
      jwksUri: validatedProviderEndpoint(document.jwks_uri, issuer, "jwks_uri"),
      endSessionEndpoint: document.end_session_endpoint
        ? validatedProviderEndpoint(document.end_session_endpoint, issuer, "end_session_endpoint")
        : undefined,
      revocationEndpoint: document.revocation_endpoint
        ? validatedProviderEndpoint(document.revocation_endpoint, issuer, "revocation_endpoint")
        : undefined,
    };
    if (
      Array.isArray(document.code_challenge_methods_supported) &&
      !document.code_challenge_methods_supported.includes("S256")
    ) {
      throw new Error("OIDC provider does not advertise PKCE S256");
    }
    return result;
  }

  async function authorizationURL({ state, nonce, codeChallenge, forceReauthentication = false }) {
    if (typeof forceReauthentication !== "boolean") {
      throw new Error("forceReauthentication must be a boolean");
    }
    const provider = await metadata();
    const url = new URL(provider.authorizationEndpoint);
    url.searchParams.set("client_id", clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("scope", "openid profile email");
    url.searchParams.set("state", requiredString(state, "state"));
    url.searchParams.set("nonce", requiredString(nonce, "nonce"));
    url.searchParams.set("code_challenge", requiredString(codeChallenge, "codeChallenge"));
    url.searchParams.set("code_challenge_method", "S256");
    if (requiredAcrValues.length > 0) {
      url.searchParams.set("acr_values", requiredAcrValues.join(" "));
    }
    if (forceReauthentication) {
      url.searchParams.set("prompt", "login");
      url.searchParams.set("max_age", "0");
    } else if (maxAuthenticationAgeSeconds != null) {
      url.searchParams.set("max_age", String(maxAuthenticationAgeSeconds));
    }
    return url;
  }

  async function exchangeAuthorizationCode({ code, codeVerifier, nonce }) {
    const values = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: clientId,
      code: requiredString(code, "code"),
      code_verifier: requiredString(codeVerifier, "codeVerifier"),
      redirect_uri: redirectUri,
    });
    const response = await tokenRequest(values);
    return normalizeTokenResponse(response, { nonce: requiredString(nonce, "nonce") });
  }

  async function refreshTokens({ refreshToken, subject }) {
    const values = new URLSearchParams({
      grant_type: "refresh_token",
      client_id: clientId,
      refresh_token: requiredTokenString(refreshToken, "refreshToken"),
    });
    const response = await tokenRequest(values, { detectRejectedRefreshToken: true });
    return normalizeTokenResponse(response, {
      subject: requiredString(subject, "subject"),
      fallbackRefreshToken: refreshToken,
    });
  }

  async function tokenRequest(values, { detectRejectedRefreshToken = false } = {}) {
    const provider = await metadata();
    const headers = {
      accept: "application/json",
      "content-type": "application/x-www-form-urlencoded",
    };
    const activeClientSecret = resolveClientSecret();
    if (activeClientSecret) {
      headers.authorization = `Basic ${Buffer.from(`${clientId}:${activeClientSecret}`, "utf8").toString("base64")}`;
    }
    const response = await transport(provider.tokenEndpoint, {
      method: "POST",
      headers,
      body: values.toString(),
    });
    if (!response.ok) {
      if (
        detectRejectedRefreshToken &&
        response.status === 400 &&
        (await responseHasExactOAuthError(response, "invalid_grant"))
      ) {
        throw new OidcRefreshTokenRejectedError();
      }
      throw new Error("OIDC token request failed");
    }
    return responseObject(response, "OIDC token request failed");
  }

  async function normalizeTokenResponse(document, expectations) {
    const accessToken = requiredTokenString(document.access_token, "access_token");
    if (String(document.token_type ?? "").toLowerCase() !== "bearer") {
      throw new Error("OIDC token response is invalid");
    }
    const expiresIn = boundedSeconds(document.expires_in, "expires_in");
    const refreshToken =
      optionalTokenString(document.refresh_token, "refresh_token") ??
      optionalTokenString(expectations.fallbackRefreshToken, "refreshToken");
    const refreshExpiresIn = optionalBoundedSeconds(document.refresh_expires_in);
    const idToken = optionalTokenString(document.id_token, "id_token");
    if (!idToken && !expectations.subject) throw new Error("OIDC token response is invalid");
    const identity = idToken
      ? await validateIDToken(idToken, { ...expectations, accessToken })
      : { subject: expectations.subject };
    return {
      accessToken,
      refreshToken,
      idToken,
      subject: identity.subject,
      acr: identity.acr,
      amr: identity.amr,
      authenticatedAt: identity.authenticatedAt,
      assuranceExpiresAt: identity.assuranceExpiresAt,
      accessExpiresAt: now() + expiresIn * 1000,
      refreshExpiresAt: refreshExpiresIn == null ? undefined : now() + refreshExpiresIn * 1000,
    };
  }

  async function validateIDToken(token, { nonce, subject, accessToken } = {}) {
    try {
      if (Buffer.byteLength(token, "utf8") > MAX_ID_TOKEN_BYTES) throw new Error("oversized");
      const parts = token.split(".");
      if (parts.length !== 3 || parts.some((part) => !/^[A-Za-z0-9_-]+$/.test(part))) {
        throw new Error("shape");
      }
      const header = decodeObject(parts[0]);
      const claims = decodeObject(parts[1]);
      if (header.alg !== "RS256" || !requiredString(header.kid, "kid")) throw new Error("alg");
      const key = await signingKey(header.kid);
      const valid = verifySignature(
        "RSA-SHA256",
        Buffer.from(`${parts[0]}.${parts[1]}`, "ascii"),
        key,
        Buffer.from(parts[2], "base64url"),
      );
      if (!valid) throw new Error("signature");
      if (claims.iss !== issuer) throw new Error("issuer");
      const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
      if (!audiences.includes(clientId)) throw new Error("audience");
      if ((audiences.length > 1 || claims.azp != null) && claims.azp !== clientId) {
        throw new Error("authorized party");
      }
      const currentSeconds = Math.floor(now() / 1000);
      const skewSeconds = Math.ceil(clockSkewMs / 1000);
      if (!Number.isInteger(claims.exp) || claims.exp <= currentSeconds - skewSeconds) {
        throw new Error("expiration");
      }
      if (
        claims.nbf != null &&
        (!Number.isInteger(claims.nbf) || claims.nbf > currentSeconds + skewSeconds)
      ) {
        throw new Error("not before");
      }
      if (!Number.isInteger(claims.iat) || claims.iat > currentSeconds + skewSeconds) {
        throw new Error("issued at");
      }
      if (claims.at_hash != null && !matchesAccessTokenHash(claims.at_hash, accessToken)) {
        throw new Error("access token hash");
      }
      const actualSubject = requiredString(claims.sub, "sub");
      if (subject && actualSubject !== subject) throw new Error("subject");
      if (nonce && claims.nonce !== nonce) throw new Error("nonce");
      const assurance = validateAuthenticationAssurance(claims, currentSeconds, skewSeconds);
      return { subject: actualSubject, ...assurance };
    } catch {
      throw new Error("OIDC ID token is invalid");
    }
  }

  function validateAuthenticationAssurance(claims, currentSeconds, skewSeconds) {
    const acr = claims.acr == null ? undefined : exactAssuranceValue(claims.acr, "acr", "claim");
    if (requiredAcrSet.size > 0 && (!acr || !requiredAcrSet.has(acr))) {
      throw new Error("authentication context");
    }

    const amr =
      claims.amr == null
        ? undefined
        : exactAssuranceValues(claims.amr, "amr", MAX_ASSURANCE_CLAIM_VALUES, "claim");
    if (requiredAmrSet.size > 0) {
      if (!amr || [...requiredAmrSet].some((value) => !amr.includes(value))) {
        throw new Error("authentication methods");
      }
    }

    let authenticatedAt;
    let assuranceExpiresAt;
    if (claims.auth_time != null || maxAuthenticationAgeSeconds != null) {
      if (
        !Number.isSafeInteger(claims.auth_time) ||
        claims.auth_time < 0 ||
        claims.auth_time > currentSeconds + skewSeconds
      ) {
        throw new Error("authentication time");
      }
      authenticatedAt = claims.auth_time * 1000;
    }
    if (maxAuthenticationAgeSeconds != null) {
      const expiresAtSeconds = claims.auth_time + maxAuthenticationAgeSeconds;
      if (expiresAtSeconds < currentSeconds - skewSeconds) {
        throw new Error("authentication age");
      }
      assuranceExpiresAt = expiresAtSeconds * 1000 + clockSkewMs;
      if (!Number.isSafeInteger(assuranceExpiresAt)) throw new Error("authentication age");
    }

    return { acr, amr, authenticatedAt, assuranceExpiresAt };
  }

  async function signingKey(kid) {
    if (jwks.expiresAt <= now()) await reloadJWKS();
    let key = jwks.keys.get(kid);
    if (!key) {
      await reloadJWKS();
      key = jwks.keys.get(kid);
    }
    if (!key) throw new Error("OIDC signing key is unavailable");
    return key;
  }

  async function reloadJWKS() {
    const provider = await metadata();
    const response = await transport(provider.jwksUri, {
      method: "GET",
      headers: { accept: "application/json" },
    });
    const document = await responseObject(response, "OIDC signing keys are unavailable");
    if (!Array.isArray(document.keys)) throw new Error("OIDC signing keys are invalid");
    const keys = new Map();
    for (const jwk of document.keys) {
      if (
        !jwk ||
        typeof jwk !== "object" ||
        jwk.kty !== "RSA" ||
        (jwk.use != null && jwk.use !== "sig") ||
        (jwk.alg != null && jwk.alg !== "RS256") ||
        typeof jwk.kid !== "string" ||
        jwk.kid === ""
      ) {
        continue;
      }
      try {
        keys.set(jwk.kid, createPublicKey({ key: jwk, format: "jwk" }));
      } catch {
        // Ignore malformed or unsupported keys; an empty usable set fails closed below.
      }
    }
    if (keys.size === 0) throw new Error("OIDC signing keys are invalid");
    jwks = { expiresAt: now() + jwksTtlMs, keys };
  }

  async function revokeTokens({ refreshToken, accessToken }) {
    const boundedRefreshToken = optionalTokenString(refreshToken, "refreshToken");
    const boundedAccessToken = optionalTokenString(accessToken, "accessToken");
    if (!boundedRefreshToken && !boundedAccessToken) return;
    const provider = await metadata();
    const headers = {
      accept: "application/json",
      "content-type": "application/x-www-form-urlencoded",
    };
    const activeClientSecret = resolveClientSecret();
    if (activeClientSecret) {
      headers.authorization = `Basic ${Buffer.from(`${clientId}:${activeClientSecret}`, "utf8").toString("base64")}`;
    }

    if (provider.revocationEndpoint) {
      const candidates = [];
      if (boundedRefreshToken) {
        candidates.push({ token: boundedRefreshToken, tokenTypeHint: "refresh_token" });
      }
      if (boundedAccessToken && boundedAccessToken !== boundedRefreshToken) {
        candidates.push({ token: boundedAccessToken, tokenTypeHint: "access_token" });
      }
      let rejected = false;
      for (const { token, tokenTypeHint } of candidates) {
        try {
          const values = new URLSearchParams({
            client_id: clientId,
            token,
            token_type_hint: tokenTypeHint,
          });
          const response = await transport(provider.revocationEndpoint, {
            method: "POST",
            headers,
            body: values.toString(),
          });
          if (!response.ok) throw new Error("revocation rejected");
        } catch {
          rejected = true;
        }
      }
      if (rejected) {
        throw new Error("OIDC token revocation failed");
      }
      return;
    }

    if (!boundedRefreshToken || !provider.endSessionEndpoint) return;
    const values = new URLSearchParams({
      client_id: clientId,
      refresh_token: boundedRefreshToken,
    });
    const response = await transport(provider.endSessionEndpoint, {
      method: "POST",
      headers,
      body: values.toString(),
    });
    if (!response.ok) throw new Error("OIDC logout failed");
  }

  return { issuer, authorizationURL, exchangeAuthorizationCode, refreshTokens, revokeTokens };

  function resolveClientSecret() {
    const value = clientSecretProvider ? clientSecretProvider() : clientSecret;
    return value == null ? undefined : optionalString(value);
  }
}

export function createOidcHttpTransport({
  caFile,
  timeoutMs = DEFAULT_HTTP_TIMEOUT_MS,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
} = {}) {
  const ca = caFile ? readFileSync(caFile) : undefined;
  const boundedTimeout = positiveInteger(timeoutMs, DEFAULT_HTTP_TIMEOUT_MS, "timeoutMs");
  const boundedMaximum = positiveInteger(
    maxResponseBytes,
    DEFAULT_MAX_RESPONSE_BYTES,
    "maxResponseBytes",
  );
  return async function oidcHttpTransport(url, options = {}) {
    const target = new URL(url);
    const requester = target.protocol === "https:" ? httpsRequest : httpRequest;
    return new Promise((resolve, reject) => {
      const request = requester(
        target,
        { method: options.method ?? "GET", headers: options.headers, ca },
        (incoming) => {
          const chunks = [];
          let total = 0;
          incoming.on("data", (chunk) => {
            total += chunk.length;
            if (total > boundedMaximum) {
              incoming.destroy(new Error("OIDC response exceeds configured limit"));
              return;
            }
            chunks.push(chunk);
          });
          incoming.on("end", () => {
            const headers = new Headers();
            for (const [name, value] of Object.entries(incoming.headers)) {
              if (Array.isArray(value)) value.forEach((item) => headers.append(name, item));
              else if (value != null) headers.set(name, value);
            }
            resolve(
              new Response(Buffer.concat(chunks), {
                status: incoming.statusCode ?? 502,
                headers,
              }),
            );
          });
          incoming.on("error", reject);
        },
      );
      request.setTimeout(boundedTimeout, () =>
        request.destroy(new Error("OIDC request timed out")),
      );
      request.on("error", reject);
      if (options.body) request.write(options.body);
      request.end();
    });
  };
}

async function responseObject(response, failureMessage) {
  if (!response.ok) throw new Error(failureMessage);
  const text = await response.text();
  try {
    const value = JSON.parse(text);
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("shape");
    return value;
  } catch {
    throw new Error(failureMessage);
  }
}

async function responseHasExactOAuthError(response, expected) {
  try {
    const value = JSON.parse(await response.text());
    return value && typeof value === "object" && !Array.isArray(value) && value.error === expected;
  } catch {
    return false;
  }
}

function decodeObject(value) {
  const decoded = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
  if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) throw new Error("shape");
  return decoded;
}

function matchesAccessTokenHash(claim, accessToken) {
  if (
    typeof claim !== "string" ||
    !/^[A-Za-z0-9_-]+$/.test(claim) ||
    typeof accessToken !== "string"
  ) {
    return false;
  }
  const expected = createHash("sha256")
    .update(Buffer.from(accessToken, "ascii"))
    .digest()
    .subarray(0, 16)
    .toString("base64url");
  const actualBytes = Buffer.from(claim, "ascii");
  const expectedBytes = Buffer.from(expected, "ascii");
  return actualBytes.length === expectedBytes.length && timingSafeEqual(actualBytes, expectedBytes);
}

function validatedIssuer(value, allowInsecureHTTP) {
  const issuer = requiredString(value, "issuer");
  const url = new URL(issuer);
  if (url.username || url.password || url.search || url.hash || url.toString() !== issuer) {
    throw new Error("issuer must be an exact canonical URL");
  }
  if (url.protocol !== "https:" && !(allowInsecureHTTP && url.protocol === "http:")) {
    throw new Error("issuer must use https");
  }
  return issuer;
}

function validatedRedirectUri(value, allowInsecureHTTP) {
  const redirectUri = requiredString(value, "redirectUri");
  const url = new URL(redirectUri);
  if (url.username || url.password || url.search || url.hash || url.toString() !== redirectUri) {
    throw new Error("redirectUri must be an exact canonical URL");
  }
  if (url.protocol !== "https:" && !(allowInsecureHTTP && url.protocol === "http:")) {
    throw new Error("redirectUri must use https");
  }
  return redirectUri;
}

function validatedProviderEndpoint(value, issuer, name) {
  const url = new URL(requiredString(value, name));
  const issuerURL = new URL(issuer);
  if (
    url.protocol !== issuerURL.protocol ||
    url.origin !== issuerURL.origin ||
    url.username ||
    url.password ||
    url.hash
  ) {
    throw new Error(`OIDC ${name} is invalid`);
  }
  return url.toString();
}

function requiredString(value, name) {
  if (typeof value !== "string" || value.trim() === "") throw new Error(`${name} is required`);
  return value;
}

function optionalString(value) {
  return typeof value === "string" && value.trim() !== "" ? value : undefined;
}

function requiredTokenString(value, name) {
  const token = requiredString(value, name);
  if (Buffer.byteLength(token, "utf8") > MAX_PROVIDER_TOKEN_BYTES) {
    throw new Error(`OIDC ${name} is oversized`);
  }
  return token;
}

function optionalTokenString(value, name) {
  return optionalString(value) == null ? undefined : requiredTokenString(value, name);
}

function exactAssuranceValues(value, name, maximumValues, source = "policy") {
  if (value == null) return Object.freeze([]);
  if (
    !Array.isArray(value) ||
    (source === "claim" && value.length === 0) ||
    value.length > maximumValues
  ) {
    throw new Error(`OIDC ${name} ${source} is invalid`);
  }
  const values = value.map((entry) => exactAssuranceValue(entry, name, source));
  if (new Set(values).size !== values.length) {
    throw new Error(`OIDC ${name} ${source} is invalid`);
  }
  return Object.freeze(values);
}

function exactAssuranceValue(value, name, source) {
  if (
    typeof value !== "string" ||
    !/^[\x21-\x7e]+$/.test(value) ||
    Buffer.byteLength(value, "utf8") > MAX_ASSURANCE_VALUE_BYTES
  ) {
    throw new Error(`OIDC ${name} ${source} is invalid`);
  }
  return value;
}

function optionalAuthenticationAge(value) {
  if (value == null) return undefined;
  if (!Number.isSafeInteger(value) || value <= 0 || value > MAX_AUTHENTICATION_AGE_SECONDS) {
    throw new Error("maxAuthenticationAgeSeconds must be between 1 and 86400");
  }
  return value;
}

function optionalBoolean(value, name) {
  if (value == null) return false;
  if (typeof value !== "boolean") throw new Error(`${name} must be a boolean`);
  return value;
}

function positiveInteger(value, fallback, name) {
  if (value == null) return fallback;
  if (!Number.isSafeInteger(value) || value <= 0)
    throw new Error(`${name} must be a positive integer`);
  return value;
}

function boundedSeconds(value, name) {
  if (!Number.isSafeInteger(value) || value <= 0 || value > 24 * 60 * 60) {
    throw new Error(`OIDC ${name} is invalid`);
  }
  return value;
}

function optionalBoundedSeconds(value) {
  if (value == null) return undefined;
  if (!Number.isSafeInteger(value) || value <= 0 || value > 30 * 24 * 60 * 60) {
    throw new Error("OIDC refresh_expires_in is invalid");
  }
  return value;
}
