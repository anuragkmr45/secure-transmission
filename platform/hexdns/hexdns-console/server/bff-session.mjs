import {
  createHash,
  createHmac,
  createPrivateKey,
  randomBytes,
  timingSafeEqual,
  X509Certificate,
} from "node:crypto";
import { closeSync, constants as fsConstants, fstatSync, openSync, readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";
import { performance } from "node:perf_hooks";
import { Readable } from "node:stream";
import { createSecureContext } from "node:tls";

import { createMemoryBffSessionStore } from "./bff-session-store.mjs";
import { OidcRefreshTokenRejectedError } from "./oidc-client.mjs";

const DEFAULT_ABSOLUTE_TTL_MS = 15 * 60 * 1000;
const DEFAULT_IDLE_TTL_MS = 5 * 60 * 1000;
const DEFAULT_MAX_BODY_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_SESSIONS = 10_000;
const DEFAULT_OIDC_TRANSACTION_TTL_MS = 5 * 60 * 1000;
const DEFAULT_OIDC_REFRESH_SKEW_MS = 30 * 1000;
const DEFAULT_LOCAL_STEP_UP_MAX_AGE_MS = 5 * 60 * 1000;
const DEFAULT_LOGIN_RESERVATION_TTL_MS = 30 * 1000;
const DEFAULT_LOGIN_RATE_LIMIT_WINDOW_MS = 60 * 1000;
const DEFAULT_LOGIN_RATE_LIMIT_MAX_ATTEMPTS = 10;
const DEFAULT_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS = 5 * 60 * 1000;
const DEFAULT_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS = 10;
const DEFAULT_API_RATE_LIMIT_WINDOW_MS = 60 * 1000;
const DEFAULT_API_RATE_LIMIT_MAX_REQUESTS = 600;
const DEFAULT_RATE_LIMIT_MAX_KEYS_PER_LIMITER = 20_000;
const MAX_CONCURRENT_OIDC_REVOCATIONS = 4;
const MAX_MANAGER_CLIENT_KEY_BYTES = 64 * 1024;
const MAX_MANAGER_CLIENT_CERTIFICATE_BYTES = 256 * 1024;
const MAX_MANAGER_CA_BYTES = 256 * 1024;
const MAX_MANAGER_BEARER_BYTES = 32 * 1024;
const MAX_LOCAL_STEP_UP_AGE_MS = 24 * 60 * 60 * 1000;
const MAX_OIDC_STEP_UP_AGE_MS = 24 * 60 * 60 * 1000;
const OIDC_STEP_UP_CALLBACK_CLOCK_SKEW_MS = 60 * 1000;
const TLS_CLIENT_AUTH_EKU_OID = "1.3.6.1.5.5.7.3.2";
const MAX_TRUSTED_PROXY_ADDRESSES = 16;
const MAX_FORWARDED_CLIENT_ADDRESS_BYTES = 64;
const CSRF_HEADER = "x-hexdns-csrf-token";
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const FORWARDED_REQUEST_HEADERS = new Set([
  "accept",
  "content-type",
  "idempotency-key",
  "if-match",
  "if-none-match",
  "x-request-id",
]);

export function createBffSessionHandler(options) {
  const managerBaseUrl = validatedManagerBaseUrl(options.managerBaseUrl);
  const allowedOrigin = validatedOrigin(options.allowedOrigin);
  const secureCookies = options.secureCookies !== false;
  if (!secureCookies && !allowedOrigin.startsWith("http://")) {
    throw new Error("secureCookies=false requires an http allowedOrigin");
  }
  const cookieName = secureCookies ? "__Host-hexdns_session" : "hexdns_dev_session";
  const oidcTransactionCookieName = secureCookies ? "__Host-hexdns_oidc" : "hexdns_dev_oidc";
  const authMode = options.authMode ?? "local";
  if (!new Set(["local", "oidc"]).has(authMode)) {
    throw new Error("authMode must be local or oidc");
  }
  const oidcClient = options.oidcClient;
  if (authMode === "oidc" && !oidcClient) {
    throw new Error("oidcClient is required when authMode is oidc");
  }
  const oidcIssuer = authMode === "oidc" ? validatedOidcIssuer(oidcClient.issuer) : undefined;
  const onSecurityEvent = options.onSecurityEvent ?? (() => undefined);
  if (typeof onSecurityEvent !== "function") {
    throw new Error("onSecurityEvent must be a function");
  }
  const absoluteTtlMs = positiveInteger(
    options.sessionAbsoluteTtlMs,
    DEFAULT_ABSOLUTE_TTL_MS,
    "sessionAbsoluteTtlMs",
  );
  const idleTtlMs = Math.min(
    positiveInteger(options.sessionIdleTtlMs, DEFAULT_IDLE_TTL_MS, "sessionIdleTtlMs"),
    absoluteTtlMs,
  );
  const configuredLocalStepUpMaxAgeMs =
    options.localStepUpMaxAgeMs == null
      ? undefined
      : positiveInteger(options.localStepUpMaxAgeMs, undefined, "localStepUpMaxAgeMs");
  if (
    configuredLocalStepUpMaxAgeMs != null &&
    (authMode !== "local" ||
      configuredLocalStepUpMaxAgeMs > MAX_LOCAL_STEP_UP_AGE_MS ||
      configuredLocalStepUpMaxAgeMs > absoluteTtlMs)
  ) {
    throw new Error(
      "localStepUpMaxAgeMs requires local authentication and must not exceed the session lifetime",
    );
  }
  const localStepUpMaxAgeMs =
    authMode === "local"
      ? (configuredLocalStepUpMaxAgeMs ?? Math.min(DEFAULT_LOCAL_STEP_UP_MAX_AGE_MS, absoluteTtlMs))
      : undefined;
  const oidcStepUpMaxAgeMs =
    options.oidcStepUpMaxAgeMs == null
      ? undefined
      : positiveInteger(options.oidcStepUpMaxAgeMs, undefined, "oidcStepUpMaxAgeMs");
  if (
    oidcStepUpMaxAgeMs != null &&
    (authMode !== "oidc" ||
      oidcStepUpMaxAgeMs > MAX_OIDC_STEP_UP_AGE_MS ||
      oidcStepUpMaxAgeMs > absoluteTtlMs)
  ) {
    throw new Error("oidcStepUpMaxAgeMs requires OIDC and must not exceed the session lifetime");
  }
  const maxSessions = positiveInteger(options.maxSessions, DEFAULT_MAX_SESSIONS, "maxSessions");
  const oidcTransactionTtlMs = positiveInteger(
    options.oidcTransactionTtlMs,
    DEFAULT_OIDC_TRANSACTION_TTL_MS,
    "oidcTransactionTtlMs",
  );
  const oidcRefreshSkewMs = positiveInteger(
    options.oidcRefreshSkewMs,
    DEFAULT_OIDC_REFRESH_SKEW_MS,
    "oidcRefreshSkewMs",
  );
  const loginReservationTtlMs = positiveInteger(
    options.loginReservationTtlMs,
    DEFAULT_LOGIN_RESERVATION_TTL_MS,
    "loginReservationTtlMs",
  );
  const maxBodyBytes = positiveInteger(
    options.maxBodyBytes,
    DEFAULT_MAX_BODY_BYTES,
    "maxBodyBytes",
  );
  const now = options.now ?? Date.now;
  const rateLimitNow = options.now ?? (() => performance.now());
  const rateLimitHashKeys = exactRateLimitHashKeys(
    options.rateLimitHashKeys,
    options.rateLimitHashKey,
  );
  const rateLimitMaxKeysPerLimiter = positiveInteger(
    options.rateLimitMaxKeysPerLimiter,
    DEFAULT_RATE_LIMIT_MAX_KEYS_PER_LIMITER,
    "rateLimitMaxKeysPerLimiter",
  );
  const loginRateLimiter = {
    scope: "login",
    windowMs: positiveInteger(
      options.loginRateLimitWindowMs,
      DEFAULT_LOGIN_RATE_LIMIT_WINDOW_MS,
      "loginRateLimitWindowMs",
    ),
    limit: positiveInteger(
      options.loginRateLimitMaxAttempts,
      DEFAULT_LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
      "loginRateLimitMaxAttempts",
    ),
    maxEntries: rateLimitMaxKeysPerLimiter,
  };
  const loginAccountRateLimiter = {
    scope: "login_account",
    windowMs: positiveInteger(
      options.loginAccountRateLimitWindowMs,
      DEFAULT_LOGIN_ACCOUNT_RATE_LIMIT_WINDOW_MS,
      "loginAccountRateLimitWindowMs",
    ),
    limit: positiveInteger(
      options.loginAccountRateLimitMaxAttempts,
      DEFAULT_LOGIN_ACCOUNT_RATE_LIMIT_MAX_ATTEMPTS,
      "loginAccountRateLimitMaxAttempts",
    ),
    maxEntries: rateLimitMaxKeysPerLimiter,
  };
  const apiRateLimiter = {
    scope: "api",
    windowMs: positiveInteger(
      options.apiRateLimitWindowMs,
      DEFAULT_API_RATE_LIMIT_WINDOW_MS,
      "apiRateLimitWindowMs",
    ),
    limit: positiveInteger(
      options.apiRateLimitMaxRequests,
      DEFAULT_API_RATE_LIMIT_MAX_REQUESTS,
      "apiRateLimitMaxRequests",
    ),
    maxEntries: rateLimitMaxKeysPerLimiter,
  };
  const sessionStore = options.sessionStore ?? createMemoryBffSessionStore();
  validateSessionStore(sessionStore);
  const transport =
    options.managerTransport ??
    createManagerTransport({
      managerBaseUrl,
      caFile: options.managerCAFile,
      clientCertificateFile: options.managerClientCertificateFile,
      clientKeyFile: options.managerClientKeyFile,
      maxBodyBytes,
      timeoutMs: options.managerTimeoutMs,
    });

  async function handle(request, context = {}) {
    try {
      return await handleRequest(request, context);
    } catch (error) {
      if (error instanceof BffSessionStoreOperationError) {
        return bffError(
          503,
          "SESSION_STORE_UNAVAILABLE",
          "the server-side session store is unavailable",
        );
      }
      throw error;
    }
  }

  async function handleRequest(request, context = {}) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return null;

    if (url.origin !== allowedOrigin) {
      return bffError(403, "ORIGIN_FORBIDDEN", "request origin is not allowed");
    }

    if (url.pathname === "/api/v1/auth/config" && request.method === "GET") {
      return Response.json(
        { data: { mode: authMode } },
        { headers: { "cache-control": "no-store" } },
      );
    }

    if (url.pathname === "/api/v1/auth/oidc/login" && request.method === "GET") {
      if (authMode !== "oidc") return bffError(404, "OIDC_DISABLED", "OIDC login is disabled");
      const limited = await consumeRateLimit(
        loginRateLimiter,
        rateLimitClientKeys(context.clientAddress, rateLimitHashKeys),
      );
      if (!limited.allowed) return rateLimitError(limited.retryAfterSeconds);
      return beginOidcLogin();
    }

    if (url.pathname === "/api/v1/auth/oidc/callback" && request.method === "GET") {
      if (authMode !== "oidc") return bffError(404, "OIDC_DISABLED", "OIDC login is disabled");
      return completeOidcLogin(request, url);
    }

    if (url.pathname === "/api/v1/auth/login" && request.method === "POST") {
      if (!validSameOriginWrite(request, allowedOrigin)) {
        return bffError(403, "ORIGIN_FORBIDDEN", "same-origin login is required");
      }
      const limited = await consumeRateLimit(
        loginRateLimiter,
        rateLimitClientKeys(context.clientAddress, rateLimitHashKeys),
      );
      if (!limited.allowed) return rateLimitError(limited.retryAfterSeconds);
      const prepared = await prepareLocalLoginRequest(request, maxBodyBytes);
      if (prepared.response) return prepared.response;
      const accountLimited = await consumeRateLimit(
        loginAccountRateLimiter,
        rateLimitLoginAccountKeys(prepared.accountIdentity, rateLimitHashKeys),
      );
      if (!accountLimited.allowed) return rateLimitError(accountLimited.retryAfterSeconds);
      return login(prepared.request);
    }

    if (isPublicManagerRequest(url.pathname, request.method)) {
      if (!SAFE_METHODS.has(request.method) && !validSameOriginWrite(request, allowedOrigin)) {
        return bffError(403, "ORIGIN_FORBIDDEN", "same-origin request is required");
      }
      if (url.pathname === "/api/v1/auth/bootstrap") {
        const limited = await consumeRateLimit(
          loginRateLimiter,
          rateLimitClientKeys(context.clientAddress, rateLimitHashKeys),
        );
        if (!limited.allowed) return rateLimitError(limited.retryAfterSeconds);
      }
      return proxyOrGatewayError(request);
    }

    const rawSession = cookieValue(request.headers.get("cookie"), cookieName);
    const sessionKey = rawSession ? hash(rawSession) : undefined;
    const resolved = sessionKey
      ? await sessionStoreOperation(() =>
          sessionStore.resolveSession({ key: sessionKey, currentTime: now() }),
        )
      : { status: "missing" };
    if (resolved.status !== "found") {
      const response = bffError(401, "SESSION_REQUIRED", "authentication required");
      if (resolved.status === "expired")
        response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
      return response;
    }
    const key = sessionKey;
    let session = resolved.session;

    if (url.pathname === "/api/v1/auth/oidc/step-up" && request.method === "GET") {
      if (
        authMode !== "oidc" ||
        oidcStepUpMaxAgeMs == null ||
        session.authMode !== "oidc" ||
        !validOidcSubject(session.subject) ||
        !nonemptyString(session.oidcIdentityHash)
      ) {
        return bffError(404, "OIDC_STEP_UP_UNAVAILABLE", "OIDC step-up is unavailable");
      }
      if (!validSameOriginNavigation(request, allowedOrigin)) {
        return bffError(403, "ORIGIN_FORBIDDEN", "same-origin OIDC step-up is required");
      }
      const returnTo = validatedStepUpReturnTo(url, allowedOrigin);
      if (!returnTo) {
        return bffError(400, "OIDC_STEP_UP_RETURN_INVALID", "OIDC step-up return path is invalid");
      }
      const limited = await consumeRateLimit(
        loginRateLimiter,
        rateLimitClientKeys(context.clientAddress, rateLimitHashKeys),
      );
      if (!limited.allowed) return rateLimitError(limited.retryAfterSeconds);
      return beginOidcLogin({
        stepUp: {
          sessionKey: key,
          subject: session.subject,
          oidcIdentityHash: session.oidcIdentityHash,
          returnTo,
        },
      });
    }

    if (!SAFE_METHODS.has(request.method)) {
      if (!validSameOriginWrite(request, allowedOrigin) || !validCsrf(request, session.csrfHash)) {
        return bffError(403, "CSRF_INVALID", "same-origin CSRF proof is required");
      }
    }

    const isLogoutRequest = url.pathname === "/api/v1/auth/logout" && request.method === "POST";
    const isLocalStepUpRequest =
      url.pathname === "/api/v1/auth/local/step-up" && request.method === "POST";

    if (!isLogoutRequest) {
      const limited = await consumeRateLimit(
        apiRateLimiter,
        rateLimitSessionKeys(key, rateLimitHashKeys),
      );
      if (!limited.allowed) return rateLimitError(limited.retryAfterSeconds);
    }

    if (isLocalStepUpRequest) {
      if (authMode !== "local" || session.authMode !== "local") {
        return bffError(
          404,
          "LOCAL_STEP_UP_UNAVAILABLE",
          "local password reauthentication is unavailable",
        );
      }
      const identity = localSessionIdentity(session);
      if (!identity) {
        const taken = await sessionStoreOperation(() =>
          sessionStore.takeSession({ key, currentTime: now() }),
        );
        if (taken.status === "found") void revokeSession(taken.session);
        const response = bffError(
          401,
          "SESSION_REAUTHENTICATION_REQUIRED",
          "sign in again to establish local session identity",
        );
        response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
        return response;
      }
      const clientLimited = await consumeRateLimit(
        loginRateLimiter,
        rateLimitClientKeys(context.clientAddress, rateLimitHashKeys),
      );
      if (!clientLimited.allowed) return rateLimitError(clientLimited.retryAfterSeconds);
      const accountLimited = await consumeRateLimit(
        loginAccountRateLimiter,
        rateLimitLoginAccountKeys(`valid:${identity.username}`, rateLimitHashKeys),
      );
      if (!accountLimited.allowed) return rateLimitError(accountLimited.retryAfterSeconds);
      const prepared = await prepareLocalStepUpRequest(request, maxBodyBytes);
      if (prepared.response) return prepared.response;
      return reauthenticateLocalSession({
        key,
        resolvedSession: session,
        identity,
        password: prepared.password,
      });
    }

    if (
      !isLogoutRequest &&
      !SAFE_METHODS.has(request.method) &&
      oidcStepUpRequired(session, now(), oidcStepUpMaxAgeMs)
    ) {
      const response = bffError(
        428,
        "OIDC_STEP_UP_REQUIRED",
        "fresh identity-provider authentication is required",
      );
      response.headers.set("location", "/api/v1/auth/oidc/step-up");
      return response;
    }

    if (
      !isLogoutRequest &&
      !SAFE_METHODS.has(request.method) &&
      localStepUpRequired(session, now(), localStepUpMaxAgeMs)
    ) {
      const response = bffError(
        428,
        "LOCAL_STEP_UP_REQUIRED",
        "fresh local authentication is required",
      );
      response.headers.set("location", "/reauthenticate");
      return response;
    }

    if (isLogoutRequest) {
      const taken = await sessionStoreOperation(() =>
        sessionStore.takeSession({ key, currentTime: now() }),
      );
      if (taken.status !== "found") {
        const response = bffError(401, "SESSION_REQUIRED", "authentication required");
        response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
        return response;
      }
      session = taken.session;
      let response;
      if (session.authMode === "oidc") {
        try {
          await Promise.all([
            transport(request, session.accessToken).catch(() => undefined),
            oidcClient.revokeTokens({
              accessToken: session.accessToken,
              refreshToken: session.refreshToken,
            }),
          ]);
          response = Response.json({ data: { status: "logged_out" } });
        } catch {
          response = bffError(
            502,
            "OIDC_LOGOUT_INCOMPLETE",
            "local session ended but identity-provider logout failed",
          );
        }
      } else {
        try {
          response = await transport(request, session.accessToken);
        } catch {
          response = bffError(502, "MANAGER_UNAVAILABLE", "Manager API is unavailable");
        }
      }
      response.headers.set("cache-control", "no-store");
      response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
      return response;
    }

    const prepared = await prepareSessionForManager(key, session);
    if (prepared.status === "deleted" && prepared.value?.refreshFailed) {
      const sessionsToRevoke =
        prepared.value.sessionsToRevoke ??
        (prepared.value.sessionToRevoke ? [prepared.value.sessionToRevoke] : []);
      if (prepared.value.sessionsToRevoke) {
        await emitSecurityEvent({
          eventType: "bff.oidc.invalid_grant_containment",
          affectedSessionCount: sessionsToRevoke.length,
        });
      }
      await revokeSessions(sessionsToRevoke);
      const response = bffError(
        401,
        "SESSION_REFRESH_FAILED",
        "session refresh failed; sign in again",
      );
      response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
      return response;
    }
    if (prepared.status !== "updated") {
      const response = bffError(401, "SESSION_REQUIRED", "authentication required");
      response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
      return response;
    }
    session = prepared.session;
    let response;
    try {
      response = await transport(request, session.accessToken);
    } catch {
      return bffError(502, "MANAGER_UNAVAILABLE", "Manager API is unavailable");
    }
    response.headers.set("cache-control", "no-store");
    if (response.status === 401) {
      await sessionStoreOperation(() => sessionStore.deleteEntry({ key }));
      response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
      return response;
    }
    response.headers.set(CSRF_HEADER, session.csrfToken);
    return response;
  }

  async function login(request) {
    const currentTime = now();
    const existingRaw = cookieValue(request.headers.get("cookie"), cookieName);
    const existingKey = existingRaw ? hash(existingRaw) : undefined;
    let replacedExisting = false;
    if (existingKey) {
      const existing = await sessionStoreOperation(() =>
        sessionStore.takeSession({ key: existingKey, currentTime }),
      );
      replacedExisting = existing.status !== "missing";
      if (existing.status === "found") void revokeSession(existing.session);
    }

    const reservationKey = hash(randomToken());
    let reservationActive = true;
    const reserved = await sessionStoreOperation(() =>
      sessionStore.reserveLogin({
        key: reservationKey,
        currentTime,
        expiresAt: currentTime + loginReservationTtlMs,
        maxEntries: maxSessions,
      }),
    );
    if (!reserved) {
      const response = bffError(
        503,
        "SESSION_CAPACITY_REACHED",
        "the session gateway is at capacity",
      );
      if (replacedExisting) {
        response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
      }
      return response;
    }

    try {
      let managerResponse;
      try {
        managerResponse = await transport(request);
      } catch {
        const response = bffError(502, "MANAGER_UNAVAILABLE", "Manager API is unavailable");
        if (replacedExisting) {
          response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
        }
        return response;
      }
      const managerText = await managerResponse.text();
      if (!managerResponse.ok) {
        const response = copyManagerResponse(managerResponse, managerText);
        if (replacedExisting) {
          response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
        }
        return response;
      }

      const contract = localManagerLoginContract(managerText);
      if (!contract) {
        const candidateToken = candidateManagerBearer(managerText);
        if (candidateToken) await revokeManagerSession(transport, managerBaseUrl, candidateToken);
        return bffError(502, "LOGIN_CONTRACT_INVALID", "Manager login response is invalid");
      }
      const { envelope, data, accessToken, identity } = contract;

      const createdAt = now();
      const managerExpiry = contract.expiresAt;
      const configuredExpiry = createdAt + absoluteTtlMs;
      const absoluteExpiresAt = Math.min(managerExpiry, configuredExpiry);
      if (absoluteExpiresAt <= createdAt) {
        await revokeManagerSession(transport, managerBaseUrl, accessToken);
        return bffError(401, "SESSION_EXPIRED", "Manager session is already expired");
      }

      const rawSession = randomToken();
      const csrfToken = randomToken();
      const session = {
        authMode: "local",
        accessToken,
        localUserId: identity.userId,
        localUsername: identity.username,
        localAuthenticatedAt: createdAt,
        csrfToken,
        csrfHash: hash(csrfToken),
        absoluteExpiresAt,
        idleExpiresAt: Math.min(absoluteExpiresAt, createdAt + idleTtlMs),
      };
      const completed = await sessionStoreOperation(() =>
        sessionStore.completeSession({
          reservationKey,
          sessionKey: hash(rawSession),
          session,
          currentTime: createdAt,
        }),
      );
      if (!completed) {
        await revokeManagerSession(transport, managerBaseUrl, accessToken);
        const response = bffError(
          503,
          "SESSION_ESTABLISHMENT_FAILED",
          "the server-side session could not be established",
        );
        if (replacedExisting) {
          response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
        }
        return response;
      }
      reservationActive = false;

      // Keep the browser contract allowlisted. Future OIDC/Keycloak access,
      // refresh, or ID-token fields must never become browser-visible merely
      // because the upstream login response grows.
      const sanitizedData = {
        expiresAt: data.expiresAt,
        actor: data.actor,
        user: data.user,
      };
      const sanitizedEnvelope = { ...envelope, data: sanitizedData };
      const response = new Response(JSON.stringify(sanitizedEnvelope), {
        status: managerResponse.status,
        headers: copiedResponseHeaders(managerResponse.headers),
      });
      response.headers.set("content-type", "application/json; charset=utf-8");
      response.headers.set("cache-control", "no-store");
      response.headers.set(CSRF_HEADER, csrfToken);
      response.headers.append(
        "set-cookie",
        sessionCookie(cookieName, rawSession, secureCookies, absoluteExpiresAt, createdAt),
      );
      return response;
    } finally {
      if (reservationActive) {
        await sessionStoreOperation(() => sessionStore.deleteEntry({ key: reservationKey }));
      }
    }
  }

  async function reauthenticateLocalSession({ key, resolvedSession, identity, password }) {
    const startedAt = now();
    let candidateToken;
    let updated;
    try {
      updated = await sessionStoreOperation(() =>
        sessionStore.mutateSession({
          key,
          currentTime: startedAt,
          mutate: async (session) => {
            const currentIdentity = localSessionIdentity(session);
            if (
              !currentIdentity ||
              currentIdentity.userId !== identity.userId ||
              currentIdentity.username !== identity.username ||
              session.accessToken !== resolvedSession.accessToken
            ) {
              return { action: "update", session, value: { kind: "conflict" } };
            }

            const managerLoginRequest = new Request(new URL("/api/v1/auth/login", managerBaseUrl), {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ username: currentIdentity.username, password }),
            });
            let managerResponse;
            try {
              managerResponse = await transport(managerLoginRequest);
            } catch {
              return { action: "update", session, value: { kind: "manager_unavailable" } };
            }
            const managerText = await managerResponse.text();
            if (!managerResponse.ok) {
              return {
                action: "update",
                session,
                value: {
                  kind: "manager_response",
                  response: snapshotManagerResponse(managerResponse, managerText),
                },
              };
            }

            const contract = localManagerLoginContract(managerText);
            if (!contract) {
              candidateToken = candidateManagerBearer(managerText);
              return { action: "update", session, value: { kind: "contract_invalid" } };
            }
            candidateToken = contract.accessToken;
            if (
              contract.identity.userId !== currentIdentity.userId ||
              contract.identity.username !== currentIdentity.username
            ) {
              return { action: "update", session, value: { kind: "identity_mismatch" } };
            }

            const completedAt = now();
            if (session.absoluteExpiresAt <= completedAt) {
              return {
                action: "delete",
                value: { kind: "session_expired", previousToken: session.accessToken },
              };
            }
            if (contract.expiresAt <= completedAt) {
              return { action: "update", session, value: { kind: "contract_invalid" } };
            }

            const previousToken = session.accessToken;
            session.accessToken = contract.accessToken;
            session.localAuthenticatedAt = completedAt;
            session.absoluteExpiresAt = Math.min(session.absoluteExpiresAt, contract.expiresAt);
            session.idleExpiresAt = Math.min(session.absoluteExpiresAt, completedAt + idleTtlMs);
            return {
              action: "update",
              session,
              value: { kind: "success", previousToken },
            };
          },
        }),
      );
    } catch (error) {
      if (candidateToken) {
        await revokeManagerSession(transport, managerBaseUrl, candidateToken);
      }
      throw error;
    }

    const value = updated.value;
    if (updated.status === "deleted" && value?.kind === "session_expired") {
      if (candidateToken) await revokeManagerSession(transport, managerBaseUrl, candidateToken);
      if (value.previousToken) {
        await revokeManagerSession(transport, managerBaseUrl, value.previousToken);
      }
      const response = bffError(401, "SESSION_REQUIRED", "authentication required");
      response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
      return response;
    }
    if (updated.status !== "updated") {
      if (candidateToken) await revokeManagerSession(transport, managerBaseUrl, candidateToken);
      const response = bffError(401, "SESSION_REQUIRED", "authentication required");
      response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
      return response;
    }

    if (value?.kind === "success") {
      candidateToken = undefined;
      await revokeManagerSession(transport, managerBaseUrl, value.previousToken);
      const response = Response.json({ data: { status: "reauthenticated" } });
      response.headers.set("cache-control", "no-store");
      response.headers.set(CSRF_HEADER, updated.session.csrfToken);
      return response;
    }
    if (candidateToken) await revokeManagerSession(transport, managerBaseUrl, candidateToken);
    if (value?.kind === "manager_response") {
      const response = responseFromManagerSnapshot(value.response);
      response.headers.set(CSRF_HEADER, updated.session.csrfToken);
      return response;
    }
    if (value?.kind === "manager_unavailable") {
      return bffError(502, "MANAGER_UNAVAILABLE", "Manager API is unavailable");
    }
    if (value?.kind === "identity_mismatch") {
      return bffError(
        403,
        "LOCAL_STEP_UP_IDENTITY_MISMATCH",
        "local reauthentication identity did not match the current session",
      );
    }
    if (value?.kind === "contract_invalid") {
      return bffError(502, "LOGIN_CONTRACT_INVALID", "Manager login response is invalid");
    }
    return bffError(
      409,
      "LOCAL_STEP_UP_CONFLICT",
      "the local session changed; retry reauthentication",
    );
  }

  async function beginOidcLogin({ stepUp } = {}) {
    const currentTime = now();
    const state = randomToken();
    const nonce = randomToken();
    const codeVerifier = randomToken();
    const codeChallenge = createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
    const rawTransaction = randomToken();
    const transactionKey = hash(rawTransaction);
    const created = await sessionStoreOperation(() =>
      sessionStore.createOidcTransaction({
        key: transactionKey,
        transaction: {
          stateHash: hash(state),
          nonce,
          codeVerifier,
          purpose: stepUp ? "step_up" : "login",
          ...(stepUp
            ? {
                sessionKey: stepUp.sessionKey,
                subject: stepUp.subject,
                oidcIdentityHash: stepUp.oidcIdentityHash,
                returnTo: stepUp.returnTo,
                startedAt: currentTime,
              }
            : {}),
        },
        currentTime,
        expiresAt: currentTime + oidcTransactionTtlMs,
        maxEntries: maxSessions,
      }),
    );
    if (!created) {
      return bffError(503, "SESSION_CAPACITY_REACHED", "the session gateway is at capacity");
    }
    let authorization;
    try {
      authorization = await oidcClient.authorizationURL({
        state,
        nonce,
        codeChallenge,
        forceReauthentication: Boolean(stepUp),
      });
    } catch {
      await sessionStoreOperation(() => sessionStore.deleteEntry({ key: transactionKey }));
      return bffError(502, "OIDC_UNAVAILABLE", "identity provider is unavailable");
    }
    const response = new Response(null, {
      status: 302,
      headers: { location: authorization.toString(), "cache-control": "no-store" },
    });
    response.headers.append(
      "set-cookie",
      oidcTransactionCookie(
        oidcTransactionCookieName,
        rawTransaction,
        secureCookies,
        oidcTransactionTtlMs,
      ),
    );
    return response;
  }

  async function completeOidcLogin(request, url) {
    const rawTransaction = cookieValue(request.headers.get("cookie"), oidcTransactionCookieName);
    const transactionKey = rawTransaction ? hash(rawTransaction) : undefined;
    const callbackTime = now();
    const consumed = transactionKey
      ? await sessionStoreOperation(() =>
          sessionStore.consumeOidcTransaction({
            key: transactionKey,
            currentTime: callbackTime,
            reservationExpiresAt: callbackTime + loginReservationTtlMs,
          }),
        )
      : { status: "missing" };
    const transaction = consumed.status === "consumed" ? consumed.transaction : undefined;
    let reservationActive = consumed.status === "consumed";
    const responseWithClearedTransaction = async (response) => {
      if (transactionKey && reservationActive) {
        await sessionStoreOperation(() => sessionStore.deleteEntry({ key: transactionKey }));
        reservationActive = false;
      }
      response.headers.append(
        "set-cookie",
        clearOidcTransactionCookie(oidcTransactionCookieName, secureCookies),
      );
      return response;
    };
    const state = url.searchParams.get("state");
    if (
      !transaction ||
      !validOpaqueCallbackValue(state) ||
      !safeHashEqual(hash(state), transaction.stateHash)
    ) {
      return responseWithClearedTransaction(
        bffError(400, "OIDC_STATE_INVALID", "OIDC callback state is invalid or expired"),
      );
    }
    const purpose = transaction.purpose ?? "login";
    const isStepUp = purpose === "step_up";
    const cookieHeader = request.headers.get("cookie");
    const existingSessionCookiePresented = cookieNamePresent(cookieHeader, cookieName);
    const existingRaw = cookieValue(cookieHeader, cookieName);
    const existingKey = existingRaw ? hash(existingRaw) : undefined;
    if (
      !new Set(["login", "step_up"]).has(purpose) ||
      (isStepUp &&
        !validStepUpTransaction(
          transaction,
          existingKey,
          existingSessionCookiePresented,
          allowedOrigin,
          oidcIssuer,
          callbackTime,
          oidcStepUpMaxAgeMs,
        ))
    ) {
      return responseWithClearedTransaction(
        bffError(400, "OIDC_STATE_INVALID", "OIDC callback state is invalid or expired"),
      );
    }
    if (url.searchParams.has("error")) {
      return responseWithClearedTransaction(
        bffError(
          401,
          isStepUp ? "OIDC_STEP_UP_FAILED" : "OIDC_LOGIN_FAILED",
          "identity provider rejected authentication",
        ),
      );
    }
    const code = url.searchParams.get("code");
    if (!validOpaqueCallbackValue(code)) {
      return responseWithClearedTransaction(
        bffError(400, "OIDC_CODE_INVALID", "OIDC authorization code is missing or invalid"),
      );
    }
    let tokens;
    try {
      tokens = await oidcClient.exchangeAuthorizationCode({
        code,
        codeVerifier: transaction.codeVerifier,
        nonce: transaction.nonce,
      });
    } catch {
      return responseWithClearedTransaction(
        bffError(
          401,
          isStepUp ? "OIDC_STEP_UP_FAILED" : "OIDC_LOGIN_FAILED",
          "identity-provider authentication failed",
        ),
      );
    }
    const createdAt = now();
    const tokenLifetimeUpperBound = tokens.refreshToken
      ? (tokens.refreshExpiresAt ?? createdAt + absoluteTtlMs)
      : tokens.accessExpiresAt;
    const tokenUpperBound = Math.min(
      tokenLifetimeUpperBound,
      tokens.assuranceExpiresAt ?? Number.POSITIVE_INFINITY,
    );
    const absoluteExpiresAt = Math.min(createdAt + absoluteTtlMs, tokenUpperBound);
    if (
      !nonemptyString(tokens.accessToken) ||
      !validOidcSubject(tokens.subject) ||
      !Number.isSafeInteger(tokens.accessExpiresAt) ||
      !validOidcAssuranceContract(tokens, createdAt) ||
      absoluteExpiresAt <= createdAt
    ) {
      return responseWithClearedTransaction(
        bffError(
          502,
          isStepUp ? "OIDC_STEP_UP_TOKEN_INVALID" : "OIDC_TOKEN_CONTRACT_INVALID",
          "identity-provider token response is invalid",
        ),
      );
    }
    if (isStepUp) {
      return completeOidcStepUp({
        transaction,
        tokens,
        completedAt: createdAt,
        responseWithClearedTransaction,
      });
    }
    const rawSession = randomToken();
    const csrfToken = randomToken();
    const oidcIdentityHash = hashOidcIdentity(oidcIssuer, tokens.subject);
    const session = {
      authMode: "oidc",
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      idToken: tokens.idToken,
      subject: tokens.subject,
      oidcIdentityHash,
      oidcAcr: tokens.acr,
      oidcAmr: tokens.amr,
      oidcAuthenticatedAt: tokens.authenticatedAt,
      oidcAssuranceExpiresAt: tokens.assuranceExpiresAt,
      accessExpiresAt: tokens.accessExpiresAt,
      refreshExpiresAt: tokens.refreshExpiresAt,
      csrfToken,
      csrfHash: hash(csrfToken),
      absoluteExpiresAt,
      idleExpiresAt: Math.min(absoluteExpiresAt, createdAt + idleTtlMs),
    };
    let completed;
    try {
      completed = await sessionStoreOperation(() =>
        sessionStore.completeSession({
          reservationKey: transactionKey,
          sessionKey: hash(rawSession),
          session,
          currentTime: createdAt,
        }),
      );
    } catch (error) {
      await oidcClient
        .revokeTokens({ accessToken: tokens.accessToken, refreshToken: tokens.refreshToken })
        .catch(() => undefined);
      throw error;
    }
    if (!completed) {
      await oidcClient
        .revokeTokens({ accessToken: tokens.accessToken, refreshToken: tokens.refreshToken })
        .catch(() => undefined);
      return responseWithClearedTransaction(
        bffError(
          503,
          "SESSION_ESTABLISHMENT_FAILED",
          "the server-side session could not be established",
        ),
      );
    }
    reservationActive = false;
    if (existingKey) {
      const existing = await sessionStoreOperation(() =>
        sessionStore.takeSession({ key: existingKey, currentTime: createdAt }),
      );
      if (existing.status === "found") void revokeSession(existing.session);
    }
    const response = new Response(null, {
      status: 303,
      headers: { location: "/overview", "cache-control": "no-store" },
    });
    response.headers.append(
      "set-cookie",
      sessionCookie(cookieName, rawSession, secureCookies, absoluteExpiresAt, createdAt),
    );
    return responseWithClearedTransaction(response);
  }

  async function completeOidcStepUp({
    transaction,
    tokens,
    completedAt,
    responseWithClearedTransaction,
  }) {
    const receivedIdentityHash = hashOidcIdentity(oidcIssuer, tokens.subject);
    if (
      tokens.subject !== transaction.subject ||
      receivedIdentityHash !== transaction.oidcIdentityHash
    ) {
      await oidcClient
        .revokeTokens({ accessToken: tokens.accessToken, refreshToken: tokens.refreshToken })
        .catch(() => undefined);
      return responseWithClearedTransaction(
        bffError(
          403,
          "OIDC_STEP_UP_IDENTITY_MISMATCH",
          "identity-provider subject changed during step-up",
        ),
      );
    }
    if (
      !Number.isSafeInteger(tokens.authenticatedAt) ||
      tokens.authenticatedAt < completedAt - oidcStepUpMaxAgeMs ||
      tokens.authenticatedAt < transaction.startedAt - OIDC_STEP_UP_CALLBACK_CLOCK_SKEW_MS ||
      tokens.authenticatedAt > completedAt + OIDC_STEP_UP_CALLBACK_CLOCK_SKEW_MS
    ) {
      await oidcClient
        .revokeTokens({ accessToken: tokens.accessToken, refreshToken: tokens.refreshToken })
        .catch(() => undefined);
      return responseWithClearedTransaction(
        bffError(401, "OIDC_STEP_UP_FAILED", "fresh provider authentication was not established"),
      );
    }

    let updated;
    try {
      updated = await sessionStoreOperation(() =>
        sessionStore.mutateSession({
          key: transaction.sessionKey,
          currentTime: completedAt,
          oidcIdentityHash: transaction.oidcIdentityHash,
          oidcSubject: transaction.subject,
          mutate: async (session) => {
            session.accessToken = tokens.accessToken;
            session.refreshToken = tokens.refreshToken;
            session.idToken = tokens.idToken;
            session.oidcAcr = tokens.acr;
            session.oidcAmr = tokens.amr;
            session.oidcAuthenticatedAt = tokens.authenticatedAt;
            session.oidcAssuranceExpiresAt = tokens.assuranceExpiresAt;
            session.accessExpiresAt = tokens.accessExpiresAt;
            session.refreshExpiresAt = tokens.refreshExpiresAt;
            if (tokens.assuranceExpiresAt != null) {
              session.absoluteExpiresAt = Math.min(
                session.absoluteExpiresAt,
                tokens.assuranceExpiresAt,
              );
            }
            session.idleExpiresAt = Math.min(session.absoluteExpiresAt, completedAt + idleTtlMs);
            return { action: "update", session };
          },
        }),
      );
    } catch (error) {
      await oidcClient
        .revokeTokens({ accessToken: tokens.accessToken, refreshToken: tokens.refreshToken })
        .catch(() => undefined);
      throw error;
    }
    if (updated.status !== "updated") {
      await oidcClient
        .revokeTokens({ accessToken: tokens.accessToken, refreshToken: tokens.refreshToken })
        .catch(() => undefined);
      const response = bffError(401, "SESSION_REQUIRED", "authentication required");
      response.headers.append("set-cookie", clearCookie(cookieName, secureCookies));
      return responseWithClearedTransaction(response);
    }

    // RFC 7009 permits token revocation to invalidate related tokens or the
    // authorization grant. Revoking replaced credentials here can therefore
    // destroy the fresh provider session established by this in-place step-up.
    // The replacement stays in encrypted server custody; logout revokes the
    // active provider grant and the browser never receives either token set.
    const response = new Response(null, {
      status: 303,
      headers: { location: transaction.returnTo, "cache-control": "no-store" },
    });
    return responseWithClearedTransaction(response);
  }

  async function prepareSessionForManager(key, resolvedSession) {
    const currentTime = now();
    const expectedOidcSubject =
      resolvedSession.authMode === "oidc" ? validOidcSubject(resolvedSession.subject) : undefined;
    const expectedOidcIdentityHash = expectedOidcSubject
      ? hashOidcIdentity(oidcIssuer, expectedOidcSubject)
      : undefined;
    const refreshFailure = (session, tokens) => ({
      action: "delete",
      value: {
        refreshFailed: true,
        sessionToRevoke: oidcClient
          ? {
              authMode: "oidc",
              accessToken: nonemptyString(tokens?.accessToken) ?? session.accessToken,
              refreshToken: nonemptyString(tokens?.refreshToken) ?? session.refreshToken,
            }
          : undefined,
      },
    });
    return sessionStoreOperation(() =>
      sessionStore.mutateSession({
        key,
        currentTime,
        oidcIdentityHash: expectedOidcIdentityHash,
        oidcSubject: expectedOidcSubject,
        mutate: async (session) => {
          if (session.authMode === "oidc" && !oidcClient) {
            return refreshFailure(session);
          }
          if (session.authMode === "oidc") {
            if (
              !expectedOidcSubject ||
              session.subject !== expectedOidcSubject ||
              !expectedOidcIdentityHash
            ) {
              return refreshFailure(session);
            }
            session.oidcIdentityHash = expectedOidcIdentityHash;
          }
          if (session.authMode === "oidc" && session.accessExpiresAt <= now() + oidcRefreshSkewMs) {
            if (
              !session.refreshToken ||
              (session.refreshExpiresAt != null && session.refreshExpiresAt <= now())
            ) {
              return refreshFailure(session);
            }
            let tokens;
            try {
              tokens = await oidcClient.refreshTokens({
                refreshToken: session.refreshToken,
                subject: session.subject,
              });
            } catch (error) {
              if (error instanceof OidcRefreshTokenRejectedError) {
                return {
                  action: "revoke_oidc_identity",
                  oidcIdentityHash: expectedOidcIdentityHash,
                  oidcSubject: expectedOidcSubject,
                  value: { refreshFailed: true },
                };
              }
              return refreshFailure(session);
            }
            const refreshedAt = now();
            if (
              !nonemptyString(tokens.accessToken) ||
              !Number.isSafeInteger(tokens.accessExpiresAt) ||
              tokens.accessExpiresAt <= refreshedAt ||
              tokens.subject !== session.subject ||
              !validOidcAssuranceContract(tokens, refreshedAt)
            ) {
              return refreshFailure(session, tokens);
            }
            session.accessToken = tokens.accessToken;
            session.refreshToken = tokens.refreshToken ?? session.refreshToken;
            session.idToken = tokens.idToken ?? session.idToken;
            session.oidcAcr = tokens.acr ?? session.oidcAcr;
            session.oidcAmr = tokens.amr ?? session.oidcAmr;
            session.oidcAuthenticatedAt = tokens.authenticatedAt ?? session.oidcAuthenticatedAt;
            session.oidcAssuranceExpiresAt =
              tokens.assuranceExpiresAt ?? session.oidcAssuranceExpiresAt;
            if (tokens.assuranceExpiresAt != null) {
              session.absoluteExpiresAt = Math.min(
                session.absoluteExpiresAt,
                tokens.assuranceExpiresAt,
              );
            }
            session.accessExpiresAt = tokens.accessExpiresAt;
            session.refreshExpiresAt = tokens.refreshExpiresAt ?? session.refreshExpiresAt;
          }
          const touchedAt = now();
          if (session.absoluteExpiresAt <= touchedAt) {
            return { action: "delete", value: { expired: true } };
          }
          session.idleExpiresAt = Math.min(session.absoluteExpiresAt, touchedAt + idleTtlMs);
          return { action: "update", session };
        },
      }),
    );
  }

  async function consumeRateLimit(limiter, keys) {
    return sessionStoreOperation(() =>
      sessionStore.consumeRateLimit({
        ...limiter,
        keys,
        currentTime: rateLimitNow(),
      }),
    );
  }

  async function revokeSession(session) {
    if (session.authMode === "oidc") {
      if (!oidcClient) return;
      try {
        await oidcClient.revokeTokens({
          accessToken: session.accessToken,
          refreshToken: session.refreshToken,
        });
      } catch {
        // Local revocation is authoritative even when the provider is unavailable.
      }
      return;
    }
    await revokeManagerSession(transport, managerBaseUrl, session.accessToken);
  }

  async function revokeSessions(sessions) {
    let next = 0;
    const workers = Array.from(
      { length: Math.min(MAX_CONCURRENT_OIDC_REVOCATIONS, sessions.length) },
      async () => {
        while (next < sessions.length) {
          const session = sessions[next];
          next += 1;
          await revokeSession(session);
        }
      },
    );
    await Promise.all(workers);
  }

  async function emitSecurityEvent(event) {
    try {
      await onSecurityEvent(Object.freeze(event));
    } catch {
      // Session containment and provider cleanup remain authoritative if logging is unavailable.
    }
  }

  async function proxyOrGatewayError(request) {
    try {
      return await transport(request);
    } catch {
      return bffError(502, "MANAGER_UNAVAILABLE", "Manager API is unavailable");
    }
  }

  return {
    handle,
    reloadManagerTransport:
      typeof transport.reload === "function" ? transport.reload.bind(transport) : undefined,
  };
}

export function parseTrustedProxyAddresses(value) {
  if (value == null) return [];
  if (typeof value !== "string") {
    throw new Error("BFF trusted proxy addresses must be a comma-separated string");
  }
  if (value.trim() === "") return [];
  return exactTrustedProxyAddresses(value.split(","));
}

export function createNodeBffMiddleware(
  handler,
  { protocol = "http", trustedProxyAddresses = [] } = {},
) {
  const trustedProxyPolicy = createTrustedProxyPolicy(trustedProxyAddresses);
  return async function nodeBffMiddleware(request, response, next) {
    let pathname;
    try {
      pathname = new URL(request.url ?? "/", `${protocol}://${request.headers.host ?? "localhost"}`)
        .pathname;
    } catch {
      writeNodeResponse(response, bffError(400, "REQUEST_INVALID", "request URL is invalid"));
      return;
    }
    if (!pathname.startsWith("/api/")) {
      next?.();
      return;
    }

    try {
      const clientAddress = trustedRateLimitClientAddress(request, trustedProxyPolicy);
      if (clientAddress == null) {
        await writeNodeResponse(
          response,
          bffError(
            400,
            "BFF_PROXY_IDENTITY_INVALID",
            "trusted proxy client identity is missing or invalid",
          ),
        );
        return;
      }
      const webRequest = nodeRequestToWebRequest(request, protocol);
      const webResponse = await handler.handle(webRequest, {
        clientAddress,
      });
      if (webResponse == null) {
        next?.();
        return;
      }
      await writeNodeResponse(response, webResponse);
    } catch {
      await writeNodeResponse(
        response,
        bffError(500, "BFF_FAILURE", "HexDNS session gateway failed to handle the request"),
      );
    }
  };
}

function exactTrustedProxyAddresses(values) {
  if (!Array.isArray(values) || values.length > MAX_TRUSTED_PROXY_ADDRESSES) {
    throw new Error("BFF trusted proxy addresses must contain at most 16 IP literals");
  }
  const unique = new Set();
  const normalized = values.map((value) => {
    if (typeof value !== "string" || value.trim() === "") {
      throw new Error("BFF trusted proxy addresses must contain only IP literals");
    }
    const address = canonicalIpAddress(value.trim());
    if (address == null) {
      throw new Error("BFF trusted proxy addresses must contain only IP literals");
    }
    if (unique.has(address)) {
      throw new Error("BFF trusted proxy addresses must not contain duplicates");
    }
    unique.add(address);
    return address;
  });
  return Object.freeze(normalized);
}

function createTrustedProxyPolicy(values) {
  const addresses = exactTrustedProxyAddresses(values);
  const blockList = new BlockList();
  for (const address of addresses) {
    blockList.addAddress(address, isIP(address) === 4 ? "ipv4" : "ipv6");
  }
  return { addresses, blockList };
}

function trustedRateLimitClientAddress(request, policy) {
  const peer = canonicalIpAddress(request.socket?.remoteAddress);
  if (
    peer == null ||
    policy.addresses.length === 0 ||
    !policy.blockList.check(peer, isIP(peer) === 4 ? "ipv4" : "ipv6")
  ) {
    // Forwarding headers from ordinary clients or unconfigured peers are
    // untrusted input. The accepted socket peer remains the limiter identity.
    return request.socket?.remoteAddress;
  }

  const forwarded = request.headers["x-forwarded-for"];
  if (
    typeof forwarded !== "string" ||
    Buffer.byteLength(forwarded, "utf8") > MAX_FORWARDED_CLIENT_ADDRESS_BYTES ||
    forwarded.includes(",")
  ) {
    return undefined;
  }
  return canonicalIpAddress(forwarded.trim());
}

function canonicalIpAddress(value) {
  if (
    typeof value !== "string" ||
    value === "" ||
    value.includes("%") ||
    Buffer.byteLength(value, "utf8") > MAX_FORWARDED_CLIENT_ADDRESS_BYTES
  ) {
    return undefined;
  }
  const version = isIP(value);
  if (version === 4) return value;
  if (version !== 6) return undefined;
  try {
    const hostname = new URL(`http://[${value}]/`).hostname;
    if (!hostname.startsWith("[") || !hostname.endsWith("]")) return undefined;
    return hostname.slice(1, -1).toLowerCase();
  } catch {
    return undefined;
  }
}

export function createManagerTransport({
  managerBaseUrl,
  caFile,
  clientCertificateFile,
  clientKeyFile,
  maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
  timeoutMs = 15_000,
}) {
  const base = new URL(validatedManagerBaseUrl(managerBaseUrl));
  const certificateFile = nonemptyString(clientCertificateFile);
  const keyFile = nonemptyString(clientKeyFile);
  if (Boolean(certificateFile) !== Boolean(keyFile)) {
    throw new Error("Manager client certificate and key files must be configured together");
  }
  if (certificateFile && base.protocol !== "https:") {
    throw new Error("Manager client certificates require an HTTPS Manager URL");
  }
  let credentials = loadManagerTransportCredentials(caFile, certificateFile, keyFile);
  const boundedBodyBytes = positiveInteger(maxBodyBytes, DEFAULT_MAX_BODY_BYTES, "maxBodyBytes");
  const boundedTimeoutMs = positiveInteger(timeoutMs, 15_000, "timeoutMs");

  const managerTransport = async function managerTransport(request, accessToken) {
    const incoming = new URL(request.url);
    const target = new URL(`${incoming.pathname}${incoming.search}`, base);
    const headers = {};
    for (const [name, value] of request.headers) {
      const lower = name.toLowerCase();
      if (FORWARDED_REQUEST_HEADERS.has(lower)) headers[lower] = value;
    }
    if (accessToken) headers.authorization = `Bearer ${accessToken}`;

    let body;
    if (request.method !== "GET" && request.method !== "HEAD") {
      const boundedBody = await readBoundedRequestBody(request, boundedBodyBytes);
      if (boundedBody.tooLarge) {
        return bffError(413, "REQUEST_TOO_LARGE", "request body exceeds the BFF limit");
      }
      body = boundedBody.body;
      headers["content-length"] = String(body.byteLength);
    }

    return nodeHttpRequest(target, {
      method: request.method,
      headers,
      body,
      ca: credentials.ca,
      cert: credentials.cert,
      key: credentials.key,
      timeoutMs: boundedTimeoutMs,
    });
  };

  // The trust-plane owner stages a complete replacement bundle and the
  // process receives SIGHUP. Reload only after the CA and client certificate
  // pair parse and validate together; a bad replacement leaves the last valid
  // bundle in use for future requests.
  managerTransport.reload = () => {
    const next = loadManagerTransportCredentials(caFile, certificateFile, keyFile);
    credentials = next;
  };
  return managerTransport;
}

class ManagerClientKeyFileError extends Error {}

class ManagerClientCredentialError extends Error {
  constructor() {
    super("Manager client certificate and key must be a valid current pair");
    this.name = "ManagerClientCredentialError";
  }
}

function validateManagerClientCredentials(certificateBytes, privateKeyBytes) {
  try {
    const certificate = new X509Certificate(certificateBytes);
    const privateKey = createPrivateKey(privateKeyBytes);
    if (!certificate.checkPrivateKey(privateKey)) {
      throw new ManagerClientCredentialError();
    }
    if (
      certificate.ca !== false ||
      !Array.isArray(certificate.keyUsage) ||
      !certificate.keyUsage.includes(TLS_CLIENT_AUTH_EKU_OID)
    ) {
      throw new ManagerClientCredentialError();
    }
    const validFrom = Date.parse(certificate.validFrom);
    const validTo = Date.parse(certificate.validTo);
    const currentTime = Date.now();
    if (
      !Number.isFinite(validFrom) ||
      !Number.isFinite(validTo) ||
      validFrom >= validTo ||
      currentTime < validFrom ||
      currentTime > validTo
    ) {
      throw new ManagerClientCredentialError();
    }
  } catch (error) {
    if (error instanceof ManagerClientCredentialError) throw error;
    throw new ManagerClientCredentialError();
  }
}

function loadManagerTransportCredentials(caFile, certificateFile, keyFile) {
  const ca = caFile
    ? readManagerBoundedFile(caFile, "Manager CA", MAX_MANAGER_CA_BYTES)
    : undefined;
  const cert = certificateFile
    ? readManagerBoundedFile(
        certificateFile,
        "Manager client certificate",
        MAX_MANAGER_CLIENT_CERTIFICATE_BYTES,
      )
    : undefined;
  const key = keyFile ? readManagerClientKeyFile(keyFile) : undefined;
  if (cert && key) validateManagerClientCredentials(cert, key);
  try {
    if (ca || cert || key) createSecureContext({ ca, cert, key });
  } catch {
    throw new ManagerClientCredentialError();
  }
  return { ca, cert, key };
}

function readManagerBoundedFile(path, label, maximumBytes) {
  let descriptor;
  try {
    descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    const metadata = fstatSync(descriptor);
    if (!metadata.isFile() || metadata.size <= 0 || metadata.size > maximumBytes) {
      throw new Error(`${label} file must be a bounded regular non-symlink file`);
    }
    const value = readFileSync(descriptor);
    if (value.byteLength !== metadata.size || value.byteLength > maximumBytes) {
      throw new Error(`${label} file must be a bounded regular non-symlink file`);
    }
    return value;
  } catch (error) {
    if (error instanceof Error && error.message.startsWith(`${label} file must be`)) {
      throw error;
    }
    throw new Error(`${label} file must be a bounded regular non-symlink file`);
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

function readManagerClientKeyFile(path) {
  let descriptor;
  try {
    descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    const metadata = fstatSync(descriptor);
    if (!metadata.isFile() || metadata.size <= 0 || metadata.size > MAX_MANAGER_CLIENT_KEY_BYTES) {
      throw new ManagerClientKeyFileError(
        "Manager client key file must be a bounded regular non-symlink file",
      );
    }
    if ((metadata.mode & 0o077) !== 0) {
      throw new ManagerClientKeyFileError(
        "Manager client key file must not be accessible to group or other users",
      );
    }
    const key = readFileSync(descriptor);
    if (key.byteLength !== metadata.size || key.byteLength > MAX_MANAGER_CLIENT_KEY_BYTES) {
      throw new ManagerClientKeyFileError(
        "Manager client key file must be a bounded regular non-symlink file",
      );
    }
    return key;
  } catch (error) {
    if (error instanceof ManagerClientKeyFileError) throw error;
    throw new ManagerClientKeyFileError(
      "Manager client key file must be a bounded regular non-symlink file",
    );
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

class BffSessionStoreOperationError extends Error {}

async function sessionStoreOperation(operation) {
  try {
    return await operation();
  } catch (error) {
    if (error instanceof BffSessionStoreOperationError) throw error;
    throw new BffSessionStoreOperationError();
  }
}

function validateSessionStore(store) {
  for (const method of [
    "reserveLogin",
    "createOidcTransaction",
    "consumeOidcTransaction",
    "completeSession",
    "resolveSession",
    "mutateSession",
    "takeSession",
    "deleteEntry",
    "consumeRateLimit",
  ]) {
    if (typeof store?.[method] !== "function") {
      throw new Error(`sessionStore.${method} is required`);
    }
  }
}

async function readBoundedRequestBody(request, maxBytes) {
  const declaredLength = request.headers.get("content-length");
  if (/^\d+$/.test(declaredLength ?? "") && Number(declaredLength) > maxBytes) {
    return { tooLarge: true };
  }
  if (!request.body) return { tooLarge: false, body: Buffer.alloc(0) };

  const chunks = [];
  let total = 0;
  const reader = request.body.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("request body exceeds the BFF limit");
        return { tooLarge: true };
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return { tooLarge: false, body: Buffer.concat(chunks, total) };
}

function validSameOriginWrite(request, allowedOrigin) {
  const origin = request.headers.get("origin");
  const fetchSite = request.headers.get("sec-fetch-site");
  return origin === allowedOrigin && (fetchSite == null || fetchSite === "same-origin");
}

function validSameOriginNavigation(request, allowedOrigin) {
  const origin = request.headers.get("origin");
  const fetchSite = request.headers.get("sec-fetch-site");
  return (
    (origin == null || origin === allowedOrigin) &&
    (fetchSite == null || fetchSite === "same-origin")
  );
}

function validCsrf(request, expectedHash) {
  const token = request.headers.get(CSRF_HEADER);
  if (!nonemptyString(token)) return false;
  const actual = Buffer.from(hash(token), "hex");
  const expected = Buffer.from(expectedHash, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function isPublicManagerRequest(pathname, method) {
  return (
    (method === "GET" && pathname === "/api/v1/version") ||
    (method === "POST" && pathname === "/api/v1/auth/bootstrap")
  );
}

async function revokeManagerSession(transport, managerBaseUrl, accessToken) {
  const request = new Request(new URL("/api/v1/auth/logout", managerBaseUrl), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
  try {
    await transport(request, accessToken);
  } catch {
    // The old BFF session is deleted regardless; Manager expiry remains the upper bound.
  }
}

function sessionCookie(name, value, secure, expiresAt, createdAt) {
  const maxAge = Math.max(1, Math.ceil((expiresAt - createdAt) / 1000));
  return `${name}=${value}; Path=/; HttpOnly${secure ? "; Secure" : ""}; SameSite=Strict; Max-Age=${maxAge}`;
}

function clearCookie(name, secure) {
  return `${name}=; Path=/; HttpOnly${secure ? "; Secure" : ""}; SameSite=Strict; Max-Age=0`;
}

function oidcTransactionCookie(name, value, secure, ttlMs) {
  const maxAge = Math.max(1, Math.ceil(ttlMs / 1000));
  return `${name}=${value}; Path=/; HttpOnly${secure ? "; Secure" : ""}; SameSite=Lax; Max-Age=${maxAge}`;
}

function clearOidcTransactionCookie(name, secure) {
  return `${name}=; Path=/; HttpOnly${secure ? "; Secure" : ""}; SameSite=Lax; Max-Age=0`;
}

function cookieValue(header, name) {
  if (!header || header.length > 8192) return undefined;
  let found;
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    const candidateName = part.slice(0, separator).trim();
    if (candidateName !== name) continue;
    if (found !== undefined) return undefined;
    const value = part.slice(separator + 1).trim();
    if (!/^[A-Za-z0-9_-]{32,256}$/.test(value)) return undefined;
    found = value;
  }
  return found;
}

function cookieNamePresent(header, name) {
  if (!header) return false;
  if (header.length > 8192) return true;
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) return true;
  }
  return false;
}

function randomToken() {
  return randomBytes(32).toString("base64url");
}

function hash(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function hashOidcIdentity(issuer, subject) {
  return createHash("sha256")
    .update("hexdns-bff-oidc-identity-v1\0", "utf8")
    .update(validatedOidcIssuer(issuer), "utf8")
    .update("\0", "utf8")
    .update(validOidcSubject(subject), "utf8")
    .digest("hex");
}

function safeHashEqual(actualHex, expectedHex) {
  const actual = Buffer.from(actualHex, "hex");
  const expected = Buffer.from(expectedHex, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function validOpaqueCallbackValue(value) {
  return typeof value === "string" && /^[A-Za-z0-9._~-]{1,2048}$/.test(value);
}

function oidcStepUpRequired(session, currentTime, maxAgeMs) {
  if (maxAgeMs == null || session.authMode !== "oidc") return false;
  return (
    !Number.isSafeInteger(session.oidcAuthenticatedAt) ||
    session.oidcAuthenticatedAt < 0 ||
    session.oidcAuthenticatedAt > currentTime + OIDC_STEP_UP_CALLBACK_CLOCK_SKEW_MS ||
    currentTime - session.oidcAuthenticatedAt > maxAgeMs
  );
}

function localStepUpRequired(session, currentTime, maxAgeMs) {
  if (maxAgeMs == null || session.authMode !== "local") return false;
  return (
    !localSessionIdentity(session) ||
    !Number.isSafeInteger(session.localAuthenticatedAt) ||
    session.localAuthenticatedAt <= 0 ||
    session.localAuthenticatedAt > currentTime ||
    currentTime - session.localAuthenticatedAt > maxAgeMs
  );
}

function validatedStepUpReturnTo(url, allowedOrigin) {
  const values = url.searchParams.getAll("return_to");
  if (values.length > 1) return undefined;
  return validatedStepUpReturnPath(values[0] ?? "/overview", allowedOrigin);
}

function validatedStepUpReturnPath(value, allowedOrigin) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    Buffer.byteLength(value, "utf8") > 2048 ||
    !value.startsWith("/") ||
    value.startsWith("//") ||
    value.includes("\\") ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    return undefined;
  }
  let target;
  try {
    target = new URL(value, allowedOrigin);
  } catch {
    return undefined;
  }
  if (
    target.origin !== allowedOrigin ||
    target.pathname.startsWith("/api/") ||
    target.href !== `${allowedOrigin}${value}`
  ) {
    return undefined;
  }
  return value;
}

function validStepUpTransaction(
  transaction,
  existingSessionKey,
  existingSessionCookiePresented,
  allowedOrigin,
  oidcIssuer,
  callbackTime,
  maxAgeMs,
) {
  const existingSessionMismatch =
    existingSessionCookiePresented &&
    (!validSha256Hash(existingSessionKey) ||
      !validSha256Hash(transaction.sessionKey) ||
      !safeHashEqual(existingSessionKey, transaction.sessionKey));
  if (
    maxAgeMs == null ||
    !validSha256Hash(transaction.sessionKey) ||
    existingSessionMismatch ||
    validOidcSubject(transaction.subject) === undefined ||
    !validSha256Hash(transaction.oidcIdentityHash) ||
    transaction.oidcIdentityHash !== hashOidcIdentity(oidcIssuer, transaction.subject)
  ) {
    return false;
  }
  return (
    Number.isSafeInteger(transaction.startedAt) &&
    transaction.startedAt > 0 &&
    transaction.startedAt <= callbackTime + OIDC_STEP_UP_CALLBACK_CLOCK_SKEW_MS &&
    validatedStepUpReturnPath(transaction.returnTo, allowedOrigin) === transaction.returnTo
  );
}

function validSha256Hash(value) {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

function parseObjectJSON(text) {
  try {
    const value = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

function plainObject(value) {
  return value != null && typeof value === "object" && !Array.isArray(value);
}

function localManagerLoginContract(text) {
  const envelope = parseObjectJSON(text);
  const data = envelope?.data;
  if (!plainObject(data) || !plainObject(data.actor) || !plainObject(data.user)) {
    return undefined;
  }
  const accessToken = boundedManagerBearer(data.token);
  const actorId = localIdentityValue(data.actor.id);
  const userId = localIdentityValue(data.user.id);
  const username = normalizedLocalUsername(data.user.username);
  const expiresAt = Date.parse(typeof data.expiresAt === "string" ? data.expiresAt : "");
  if (
    !accessToken ||
    !actorId ||
    !userId ||
    actorId !== userId ||
    data.actor.type !== "user" ||
    !username ||
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= 0
  ) {
    return undefined;
  }
  return {
    envelope,
    data,
    accessToken,
    expiresAt,
    identity: { userId, username },
  };
}

function candidateManagerBearer(text) {
  return boundedManagerBearer(parseObjectJSON(text)?.data?.token);
}

function boundedManagerBearer(value) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    Buffer.byteLength(value, "utf8") > MAX_MANAGER_BEARER_BYTES ||
    /[\u0000-\u0020\u007f]/.test(value)
  ) {
    return undefined;
  }
  return value;
}

function localIdentityValue(value) {
  if (
    typeof value !== "string" ||
    value.trim() !== value ||
    value.length === 0 ||
    Buffer.byteLength(value, "utf8") > 1024 ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    return undefined;
  }
  return value;
}

function normalizedLocalUsername(value) {
  const username = localIdentityValue(value);
  if (!username || username !== username.toLowerCase()) return undefined;
  return username;
}

function localSessionIdentity(session) {
  if (session?.authMode !== "local") return undefined;
  const userId = localIdentityValue(session.localUserId);
  const username = normalizedLocalUsername(session.localUsername);
  return userId && username ? { userId, username } : undefined;
}

function copiedResponseHeaders(headers) {
  const copied = new Headers();
  for (const name of ["content-type", "etag", "last-modified", "x-request-id"]) {
    const value = headers.get(name);
    if (value != null) copied.set(name, value);
  }
  return copied;
}

function copyManagerResponse(response, body) {
  const copied = new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers: copiedResponseHeaders(response.headers),
  });
  copied.headers.set("cache-control", "no-store");
  return copied;
}

function snapshotManagerResponse(response, body) {
  return {
    status: response.status,
    statusText: response.statusText,
    headers: [...copiedResponseHeaders(response.headers)],
    body,
  };
}

function responseFromManagerSnapshot(snapshot) {
  const response = new Response(snapshot.body, {
    status: snapshot.status,
    statusText: snapshot.statusText,
    headers: snapshot.headers,
  });
  response.headers.set("cache-control", "no-store");
  return response;
}

function bffError(status, code, message) {
  return new Response(JSON.stringify({ errors: [{ code, message }] }), {
    status,
    headers: {
      "cache-control": "no-store",
      "content-type": "application/json; charset=utf-8",
    },
  });
}

function rateLimitError(retryAfterSeconds) {
  const response = bffError(429, "BFF_RATE_LIMITED", "too many requests; try again later");
  response.headers.set("retry-after", String(retryAfterSeconds));
  return response;
}

function rateLimitClientKeys(value, keys) {
  let normalized = "unknown-socket-peer";
  if (typeof value === "string") {
    const candidate = value.trim().toLowerCase();
    if (candidate !== "" && candidate.length <= 256 && !/[\u0000-\u001f\u007f]/.test(candidate)) {
      normalized = candidate;
    }
  }
  return keys.map((key) => keyedRateLimitHash(key, "login", normalized));
}

function rateLimitSessionKeys(value, keys) {
  return keys.map((key) => keyedRateLimitHash(key, "api", value));
}

function rateLimitLoginAccountKeys(value, keys) {
  return keys.map((key) => keyedRateLimitHash(key, "login_account", value));
}

async function prepareLocalLoginRequest(request, maxBodyBytes) {
  let bounded;
  try {
    bounded = await readBoundedRequestBody(request, maxBodyBytes);
  } catch {
    return {
      response: bffError(400, "REQUEST_INVALID", "request body could not be read"),
    };
  }
  if (bounded.tooLarge) {
    return {
      response: bffError(413, "REQUEST_TOO_LARGE", "request body exceeds the BFF limit"),
    };
  }
  const payload = parseObjectJSON(bounded.body.toString("utf8"));
  const rawUsername = payload?.username;
  let accountIdentity = "invalid";
  if (typeof rawUsername === "string") {
    const trimmed = rawUsername.trim();
    if (trimmed !== "" && /[^\x20-\x7e]/.test(trimmed)) {
      accountIdentity = "non_ascii";
    } else {
      const normalized = trimmed.toLowerCase();
      if (
        normalized !== "" &&
        Buffer.byteLength(normalized, "utf8") <= 4096 &&
        !/[\u0000-\u001f\u007f]/.test(normalized)
      ) {
        accountIdentity = `valid:${normalized}`;
      }
    }
  }
  return {
    accountIdentity,
    request: new Request(request.url, {
      method: request.method,
      headers: request.headers,
      body: bounded.body.byteLength > 0 ? bounded.body : undefined,
    }),
  };
}

async function prepareLocalStepUpRequest(request, maxBodyBytes) {
  let bounded;
  try {
    bounded = await readBoundedRequestBody(request, maxBodyBytes);
  } catch {
    return {
      response: bffError(400, "REQUEST_INVALID", "request body could not be read"),
    };
  }
  if (bounded.tooLarge) {
    return {
      response: bffError(413, "REQUEST_TOO_LARGE", "request body exceeds the BFF limit"),
    };
  }
  const payload = parseObjectJSON(bounded.body.toString("utf8"));
  const keys = payload ? Object.keys(payload) : [];
  if (
    keys.length !== 1 ||
    keys[0] !== "password" ||
    typeof payload.password !== "string" ||
    payload.password.length === 0 ||
    Buffer.byteLength(payload.password, "utf8") > 4096
  ) {
    return {
      response: bffError(400, "REQUEST_INVALID", "password reauthentication request is invalid"),
    };
  }
  return { password: payload.password };
}

function keyedRateLimitHash(key, scope, value) {
  return createHmac("sha256", key)
    .update(`hexdns-bff-rate-limit-v1\0${scope}\0${value}`, "utf8")
    .digest("hex");
}

function exactRateLimitHashKey(value) {
  if (!Buffer.isBuffer(value) || value.length !== 32) {
    throw new Error("rateLimitHashKey must be a Buffer containing exactly 32 bytes");
  }
  return Buffer.from(value);
}

function exactRateLimitHashKeys(values, legacyValue) {
  if (values !== undefined && legacyValue !== undefined) {
    throw new Error("rateLimitHashKeys and rateLimitHashKey cannot both be configured");
  }
  if (values === undefined) {
    return [exactRateLimitHashKey(legacyValue ?? randomBytes(32))];
  }
  if (!Array.isArray(values) || values.length === 0 || values.length > 4) {
    throw new Error("rateLimitHashKeys must contain between one and four 32-byte keys");
  }
  const normalized = values.map((value) => {
    if (!Buffer.isBuffer(value) || value.length !== 32) {
      throw new Error("rateLimitHashKeys must contain only 32-byte Buffers");
    }
    return Buffer.from(value);
  });
  if (new Set(normalized.map((value) => value.toString("hex"))).size !== normalized.length) {
    throw new Error("rateLimitHashKeys must not contain duplicate key material");
  }
  return normalized;
}

function validatedManagerBaseUrl(value) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error("managerBaseUrl is required");
  }
  const url = new URL(value);
  if (!new Set(["http:", "https:"]).has(url.protocol)) {
    throw new Error("managerBaseUrl must use http or https");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error("managerBaseUrl must not contain credentials, query, or fragment");
  }
  url.pathname = url.pathname.replace(/\/+$/, "") || "/";
  return url.toString();
}

function validatedOrigin(value) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error("allowedOrigin is required");
  }
  const url = new URL(value);
  if (!new Set(["http:", "https:"]).has(url.protocol) || url.origin !== value) {
    throw new Error("allowedOrigin must be one exact http(s) origin");
  }
  return value;
}

function validatedOidcIssuer(value) {
  if (typeof value !== "string" || value.trim() === "" || Buffer.byteLength(value) > 2048) {
    throw new Error("oidcClient.issuer is required");
  }
  const url = new URL(value);
  if (
    !new Set(["http:", "https:"]).has(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.toString() !== value
  ) {
    throw new Error("oidcClient.issuer must be an exact canonical http(s) URL");
  }
  return value;
}

function validOidcSubject(value) {
  return typeof value === "string" && value.trim() !== "" && Buffer.byteLength(value) <= 1024
    ? value
    : undefined;
}

function validOidcAssuranceContract(tokens, currentTime) {
  if (tokens.acr != null && !validOidcAssuranceValue(tokens.acr)) return false;
  if (tokens.amr != null) {
    if (
      !Array.isArray(tokens.amr) ||
      tokens.amr.length === 0 ||
      tokens.amr.length > 32 ||
      tokens.amr.some((value) => !validOidcAssuranceValue(value)) ||
      new Set(tokens.amr).size !== tokens.amr.length
    ) {
      return false;
    }
  }
  if (
    tokens.authenticatedAt != null &&
    (!Number.isSafeInteger(tokens.authenticatedAt) ||
      tokens.authenticatedAt < 0 ||
      tokens.authenticatedAt > currentTime + 60_000)
  ) {
    return false;
  }
  if (tokens.assuranceExpiresAt != null) {
    if (
      !Number.isSafeInteger(tokens.assuranceExpiresAt) ||
      tokens.assuranceExpiresAt <= currentTime ||
      !Number.isSafeInteger(tokens.authenticatedAt) ||
      tokens.assuranceExpiresAt <= tokens.authenticatedAt
    ) {
      return false;
    }
  }
  return true;
}

function validOidcAssuranceValue(value) {
  return (
    typeof value === "string" &&
    /^[\x21-\x7e]+$/.test(value) &&
    Buffer.byteLength(value, "utf8") <= 256
  );
}

function nonemptyString(value) {
  return typeof value === "string" && value.trim() !== "" ? value : undefined;
}

function positiveInteger(value, fallback, name) {
  let resolved = value == null ? fallback : value;
  if (typeof resolved === "string") {
    if (!/^[0-9]+$/.test(resolved)) {
      throw new Error(`${name} must be a positive integer`);
    }
    resolved = Number(resolved);
  }
  if (!Number.isSafeInteger(resolved) || resolved <= 0) {
    throw new Error(`${name} must be a positive integer`);
  }
  return resolved;
}

function nodeHttpRequest(url, { method, headers, body, ca, cert, key, timeoutMs }) {
  const requestImpl = url.protocol === "https:" ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    const upstream = requestImpl(
      url,
      {
        method,
        headers,
        ca,
        cert,
        key,
        rejectUnauthorized: true,
      },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () => {
          const responseHeaders = new Headers();
          for (const [name, value] of Object.entries(response.headers)) {
            if (Array.isArray(value)) {
              for (const item of value) responseHeaders.append(name, item);
            } else if (value !== undefined) {
              responseHeaders.set(name, value);
            }
          }
          resolve(
            new Response(Buffer.concat(chunks), {
              status: response.statusCode ?? 502,
              statusText: response.statusMessage,
              headers: responseHeaders,
            }),
          );
        });
      },
    );
    upstream.setTimeout(timeoutMs, () => upstream.destroy(new Error("Manager request timed out")));
    upstream.on("error", reject);
    if (body) upstream.write(body);
    upstream.end();
  });
}

function nodeRequestToWebRequest(request, protocol) {
  const headers = new Headers();
  for (const [name, value] of Object.entries(request.headers)) {
    if (Array.isArray(value)) {
      for (const item of value) headers.append(name, item);
    } else if (value !== undefined) {
      headers.set(name, value);
    }
  }
  const method = request.method ?? "GET";
  const hasBody = method !== "GET" && method !== "HEAD";
  return new Request(
    new URL(request.url ?? "/", `${protocol}://${request.headers.host ?? "localhost"}`),
    {
      method,
      headers,
      body: hasBody ? request : undefined,
      duplex: hasBody ? "half" : undefined,
    },
  );
}

async function writeNodeResponse(response, webResponse) {
  response.statusCode = webResponse.status;
  for (const [name, value] of webResponse.headers) {
    if (name !== "set-cookie") response.setHeader(name, value);
  }
  const setCookies = webResponse.headers.getSetCookie?.() ?? [];
  if (setCookies.length > 0) response.setHeader("set-cookie", setCookies);
  if (!webResponse.body) {
    response.end();
    return;
  }
  await new Promise((resolve, reject) => {
    const body = Readable.fromWeb(webResponse.body);
    body.on("error", reject);
    response.on("error", reject);
    response.on("finish", resolve);
    body.pipe(response);
  });
}
