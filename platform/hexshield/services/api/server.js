#!/usr/bin/env node
import http from "node:http";
import https from "node:https";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { AuditExportRequestError, buildRuntimeAuditExport } from "../../internal/audit/export.js";
import { createPool, requestHash, runMigrations } from "../../internal/control-plane/db.js";
import { validateObjectFields } from "../../internal/control-plane/api-contract.js";
import { normalizePublicCorrelationId, normalizePublicIdempotencyKey, scopedIdempotencyStorageKey } from "../../internal/control-plane/idempotency.js";
import { assertRestoreReady } from "../../internal/control-plane/restore-reconciliation.js";
import {
  deleteApplication,
  disableApplication,
  enableApplication,
  getApplication,
  listApplications,
  reconcileApplication,
  registerApplication,
  updateApplication,
} from "../../internal/control-plane/application-registry.js";
import {
  createManualDnsObserver,
  recordManualDnsObservation,
  requestHexDnsApplicationRecord,
  requestManualApplicationDns,
} from "../../internal/control-plane/application-dns.js";
import { getApplicationActivation, listApplicationActivations, recordApplicationProbeResult } from "../../internal/control-plane/activation.js";
import { listCertificateCenter, requestApplicationCertificate } from "../../internal/control-plane/certificates.js";
import { listGatewayInventory } from "../../internal/control-plane/gateways.js";
import {
  bffCsrfCookieName,
  bffSessionCookieName,
  createBffSession,
  clearSessionCookies,
  effectiveAuthorizationRoles,
  evaluateBffSessionCreationState,
  hashToken,
  normalizeAuthorizationContext,
  normalizeAuthConfig,
  parseCookies,
  requireBffSession,
  revokeBffSession,
  revokeBffSessionsForSubject,
} from "../../internal/identity/bff-session.js";
import { createDeviceStateRuntime } from "../../internal/identity/device-state.js";
import { createWorkloadStateRuntime } from "../../internal/identity/workload-state.js";
import {
  clearOidcTransactionCookies,
  completeOidcBackchannelLogout,
  completeOidcCallback,
  createOidcRuntime,
  oidcTransactionCookieName,
} from "../../internal/identity/oidc-flow.js";
import { createAccountStateRuntime } from "../../internal/identity/account-state.js";
import { authenticateLocalUser, ensureLocalAdminBootstrap, hashLocalPassword } from "../../internal/identity/local-auth.js";
import { createPolicyBundleStore, createSignedPolicyBundle } from "../../internal/policy/opa-bundle.js";
import { createExternalOpaDecisionStore } from "../../internal/policy/opa-decision-client.js";
import { getPolicyAuditSummary, persistPolicyBundleState, recordPolicyDecision } from "../../internal/policy/persistence.js";
import { createHexDnsApplicationRecordsClient } from "../../internal/integrations/hexdns/application-records.js";
import {
  HexDnsCredentialSetupError,
  hexdnsCredentialActionDetails,
  hexdnsCredentialStatus,
  saveHexDnsCredential,
  validateHexDnsCredentialSetup,
} from "../../internal/integrations/hexdns/credential-setup.js";
import { createHexDnsDns01Provider, HexDnsDns01Error } from "../../internal/integrations/hexdns/dns01.js";
import { authenticateSnapshotReader, provisionConfiguredSnapshotReader, validateSnapshotRequest } from "../../internal/integrations/secure-transmission/auth.js";
import { createSnapshotSigner } from "../../internal/integrations/secure-transmission/signing.js";
import { buildSecureTransmissionSnapshot } from "../../internal/integrations/secure-transmission/snapshot.js";
import { REDACTED, redactObject, redactSensitive } from "../../internal/logging/redaction.js";
import { loadProbeAuthConfig, verifyProbeRequest } from "../probe/auth.js";

const SECURITY_HEADERS = Object.freeze({
  "cache-control": "no-store",
  "content-security-policy": "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; style-src 'unsafe-inline'",
  "cross-origin-resource-policy": "same-origin",
  "expires": "0",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "pragma": "no-cache",
  "referrer-policy": "no-referrer",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
});

export async function createServer({
  pool = createPool(undefined, { purpose: "api" }),
  migrate = true,
  env = process.env,
  manualDnsObserver = null,
  applicationRecordsClient = null,
  accountStateChecker = null,
  deviceStateChecker = null,
  workloadStateChecker = null,
  secureTransmissionSnapshotSigner = undefined,
} = {}) {
  if (migrate) {
    await runMigrations(pool);
  }
  await assertRestoreReady(pool);
  const authConfig = normalizeApiAuthConfig(env);
  if (!authConfig.ok) {
    throw new Error(authConfig.error);
  }
  if (authConfig.mode === "local") {
    const bootstrap = await ensureLocalAdminBootstrap(pool, env);
    if (!bootstrap.ok) {
      throw new Error(bootstrap.error);
    }
  }
  const probeAuthConfig = await loadProbeAuthConfig(env);
  const jsonLimits = normalizeJsonLimits(env);
  const oidcRuntime = authConfig.mode === "oidc" ? createOidcRuntime(env) : null;
  if (oidcRuntime && !oidcRuntime.ok) {
    throw new Error(oidcRuntime.error);
  }
  const policyRuntime = await createPolicyRuntime(env);
  if (policyRuntime.required && !authConfig.auth_required) {
    throw new Error("policy enforcement requires auth");
  }
  const accountStateRuntime = createAccountStateRuntime(env);
  const effectiveAccountStateChecker = accountStateChecker ?? accountStateRuntime.checker;
  const deviceStateRuntime = await createDeviceStateRuntime(env);
  const effectiveDeviceStateChecker = deviceStateChecker ?? deviceStateRuntime.checker;
  const workloadStateRuntime = await createWorkloadStateRuntime(env);
  const effectiveWorkloadStateChecker = workloadStateChecker ?? workloadStateRuntime.checker;
  const trustedManualDnsObserver = manualDnsObserver ?? createManualDnsObserver(env);
  const effectiveApplicationRecordsClient = applicationRecordsClient ?? createHexDnsApplicationRecordsClient({ env });
  const effectiveSnapshotSigner = secureTransmissionSnapshotSigner === undefined
    ? createSnapshotSigner(env)
    : secureTransmissionSnapshotSigner;
  if (env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_ENABLED === "true") {
    await provisionConfiguredSnapshotReader(pool, env);
  }
  const dashboardRuntimeSettings = buildDashboardRuntimeSettings(env, effectiveApplicationRecordsClient);
  const dashboardRuntimeSettingsWithReadiness = () => buildDashboardRuntimeSettingsWithReadiness(env, effectiveApplicationRecordsClient);
  await persistPolicyBundleState(pool, policyRuntime, { source: policyRuntime.mode });
  const apiMetrics = createApiMetrics();
  const requireHexDnsIntegrationDashboardSession = async (request, requestUrl, form) => {
    const routeContext = protectedRouteContext(request.method, requestUrl.pathname);
    const auth = await requireBffSession(pool, request, {
      csrfRequired: true,
      csrfToken: form.csrf_token,
      accountStateChecker: effectiveAccountStateChecker,
      deviceStateChecker: effectiveDeviceStateChecker,
      workloadStateChecker: effectiveWorkloadStateChecker,
    });
    if (!auth.ok) {
      return {
        ok: false,
        statusCode: auth.statusCode,
        headers: authFailureHeaders(auth),
        message: auth.body?.error ?? "session authorization failed",
        detailsCode: "session_auth_failed",
      };
    }
    const routeAuth = authorizeProtectedRoute(auth.session, routeContext);
    if (!routeAuth.ok) {
      await recordRouteAuthorizationDeniedEvent(pool, {
        session: auth.session,
        request,
        routeContext,
        routeAuth,
      });
      return {
        ok: false,
        statusCode: 403,
        headers: {},
        message: routeAuth.reason,
        detailsCode: routeAuth.reason,
      };
    }
    if (policyRuntime.required) {
      const decision = await policyRuntime.store.evaluate(policyDecisionInput({
        session: auth.session,
        request,
        routeContext,
        requestUrl,
      }));
      await recordPolicyDecision(pool, { decision, session: auth.session, request, routeContext });
      if (!decision.allow) {
        return {
          ok: false,
          statusCode: 403,
          headers: {},
          message: decision.reason,
          detailsCode: decision.reason,
        };
      }
    }
    return {
      ok: true,
      session: auth.session,
      routeContext,
    };
  };

  if (env.HEXSHIELD_DEPLOYMENT_PROFILE === "production"
      && env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_ENABLED === "true"
      && env.HEXSHIELD_API_TLS_ENABLED !== "true") {
    throw new Error("production Secure Transmission snapshot provider requires native API TLS and mTLS");
  }

  const handler = async (request, response) => {
    const requestStarted = process.hrtime.bigint();
    response.once("finish", () => {
      apiMetrics.observe(request.method, metricRoute(request.url), response.statusCode, requestStarted);
    });
    try {
      const requestUrl = parseRequestUrl(request.url);
      let authenticatedSession = null;
      if (request.method === "GET" && request.url === "/healthz") {
        return sendJson(response, 200, { ok: true });
      }
      if (request.method === "GET" && request.url === "/readyz") {
        await pool.query("SELECT 1");
        await assertRestoreReady(pool);
        return sendJson(response, 200, { ok: true });
      }
      await assertRestoreReady(pool);
      if (request.method === "GET" && requestUrl.pathname === "/api/v1/integrations/secure-transmission/snapshot") {
        if (env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_ENABLED !== "true" && !effectiveSnapshotSigner) {
          return sendProviderJson(response, 503, {
            code: "MAINTENANCE",
            message: "snapshot provider is disabled",
            requestId: "snapshot-request",
            retryable: true,
          });
        }
        const contract = validateSnapshotRequest(request, requestUrl, env);
        if (!contract.ok) {
          return sendProviderJson(response, contract.statusCode, contract.body);
        }
        const authentication = await authenticateSnapshotReader(pool, request, env);
        if (!authentication.ok) {
          return sendProviderJson(response, authentication.statusCode, authentication.body);
        }
        const snapshot = await buildSecureTransmissionSnapshot(pool, {
          afterGeneration: contract.afterGeneration,
          reader: authentication.reader,
          signer: effectiveSnapshotSigner,
          requestId: authentication.requestId,
          validityMs: env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_VALIDITY_MS ?? 120_000,
          maxBodyBytes: env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_MAX_BODY_BYTES ?? 1_048_576,
          schemaVersion: contract.schemaVersion,
        });
        return snapshot.ok
          ? sendProviderJson(response, 200, snapshot.body, snapshot.encoded)
          : sendProviderJson(response, snapshot.statusCode, snapshot.body);
      }
      if (request.method === "GET" && request.url === "/api/v1/auth/config") {
        return sendJson(response, 200, {
          auth: {
            mode: authConfig.mode,
            auth_required: authConfig.auth_required,
            csrf_required: authConfig.csrf_required,
            cookie_secure: authConfig.cookie_secure,
            oidc_configured: authConfig.mode === "oidc",
            lab_opt_out: authConfig.lab_opt_out,
            fixture_lab: authConfig.fixture_lab,
            deployment_profile: authConfig.deployment_profile,
            api_bind_host: authConfig.api_bind_host,
            account_state_mode: accountStateChecker ? "injected" : accountStateRuntime.mode,
            account_state_configured: Boolean(effectiveAccountStateChecker),
            device_state_mode: deviceStateChecker ? "injected" : deviceStateRuntime.mode,
            device_state_configured: Boolean(effectiveDeviceStateChecker),
            workload_state_mode: workloadStateChecker ? "injected" : workloadStateRuntime.mode,
            workload_state_configured: Boolean(effectiveWorkloadStateChecker),
          },
          probe_ingestion_configured: probeAuthConfig.configured,
        });
      }
      if (request.method === "GET" && requestUrl.pathname === "/login") {
        return sendHtml(response, loginHtml(authConfig));
      }
      if (request.method === "GET" && requestUrl.pathname === "/login/oidc") {
        if (authConfig.mode !== "oidc") {
          return sendHtml(response, loginHtml(authConfig, "OIDC login is not configured for this HexShield instance."), 404);
        }
        const login = oidcRuntime.beginLogin();
        return sendRedirect(response, login.authorization_url, { "set-cookie": login.cookies });
      }
      if (request.method === "POST" && requestUrl.pathname === "/login/local") {
        if (authConfig.mode !== "local") {
          return sendHtml(response, loginHtml(authConfig, "Local login is not configured for this HexShield instance."), 404);
        }
        const form = await readForm(request, jsonLimits.auth);
        const rotation = await revokePriorBffSessionForRotation(pool, parseCookies(request.headers.cookie), {
          actor: "local_login_rotation",
          reason: "session_rotation",
        });
        if (!rotation.ok) {
          return sendHtml(response, loginHtml(authConfig, rotation.body?.error ?? "Existing session rotation failed."), rotation.statusCode, { "set-cookie": clearSessionCookies() });
        }
        const credentials = { username: form.username };
        credentials["password"] = form.password;
        const authenticated = await authenticateLocalUser(pool, credentials);
        if (!authenticated.ok) {
          await recordLocalLoginRejectedEvent(pool, {
            request,
            route: "POST /login/local",
            username: authenticated.username ?? form.username,
            statusCode: authenticated.statusCode,
            error: authenticated.error,
          });
          return sendHtml(response, loginHtml(authConfig, authenticated.error), authenticated.statusCode, { "set-cookie": clearSessionCookies() });
        }
        const creationState = await evaluateBffSessionCreationState(authenticated.session_input, {
          accountStateChecker: effectiveAccountStateChecker,
          deviceStateChecker: effectiveDeviceStateChecker,
          workloadStateChecker: effectiveWorkloadStateChecker,
        });
        if (!creationState.ok) {
          await recordSessionCreationRejectedEvent(pool, {
            request,
            route: "POST /login/local",
            actor: "local",
            creationState,
            sessionInput: authenticated.session_input,
          });
          return sendHtml(response, loginHtml(authConfig, creationState.error), creationState.statusCode, { "set-cookie": clearSessionCookies() });
        }
        const result = await createBffSession(pool, authenticated.session_input);
        if (!result.ok) {
          return sendHtml(response, loginHtml(authConfig, result.error), result.statusCode);
        }
        await recordLocalLoginSucceededEvent(pool, {
          request,
          route: "POST /login/local",
          user: authenticated.user,
        });
        return sendRedirect(response, "/dashboard", { "set-cookie": [...clearSessionCookies(), ...result.cookies] });
      }
      if (request.method === "POST" && requestUrl.pathname === "/login/fixture") {
        if (authConfig.mode !== "fixture") {
          return sendHtml(response, loginHtml(authConfig, "Lab fixture login is not enabled for this HexShield instance."), 404);
        }
        const form = await readForm(request, jsonLimits.auth);
        const rotation = await revokePriorBffSessionForRotation(pool, parseCookies(request.headers.cookie), {
          actor: "fixture_login_rotation",
          reason: "session_rotation",
        });
        if (!rotation.ok) {
          return sendHtml(response, loginHtml(authConfig, rotation.body?.error ?? "Existing session rotation failed."), rotation.statusCode, { "set-cookie": clearSessionCookies() });
        }
        const sessionInput = normalizeFixtureLoginForm(form);
        const creationState = await evaluateBffSessionCreationState(sessionInput, {
          accountStateChecker: effectiveAccountStateChecker,
          deviceStateChecker: effectiveDeviceStateChecker,
          workloadStateChecker: effectiveWorkloadStateChecker,
        });
        if (!creationState.ok) {
          await recordSessionCreationRejectedEvent(pool, {
            request,
            route: "POST /login/fixture",
            actor: "fixture",
            creationState,
            sessionInput,
          });
          return sendHtml(response, loginHtml(authConfig, creationState.error), creationState.statusCode, { "set-cookie": clearSessionCookies() });
        }
        const result = await createBffSession(pool, sessionInput);
        if (!result.ok) {
          return sendHtml(response, loginHtml(authConfig, result.error), result.statusCode);
        }
        return sendRedirect(response, "/dashboard", { "set-cookie": [...clearSessionCookies(), ...result.cookies] });
      }
      if (request.method === "GET" && request.url === "/api/v1/auth/oidc/login") {
        if (authConfig.mode !== "oidc") {
          return sendJson(response, 404, { error: "not found" });
        }
        const login = oidcRuntime.beginLogin();
        const { cookies, ...body } = login;
        return sendJson(response, 200, body, { "set-cookie": cookies });
      }
      if (request.method === "GET" && request.url.startsWith("/api/v1/auth/callback")) {
        if (authConfig.mode !== "oidc") {
          return sendJson(response, 404, { error: "not found" });
        }
        const callbackUrl = parseRequestUrl(request.url);
        const cookies = parseCookies(request.headers.cookie);
        const completed = await completeOidcCallback({
          runtime: oidcRuntime,
          code: callbackUrl.searchParams.get("code"),
          state: callbackUrl.searchParams.get("state"),
          browserBinding: cookies[oidcTransactionCookieName()],
        });
        if (!completed.ok) {
          await recordOidcCallbackRejectedEvent(pool, {
            request,
            statusCode: completed.statusCode,
            error: completed.error,
          });
          return sendJson(response, completed.statusCode, { error: completed.error }, { "set-cookie": clearOidcTransactionCookies() });
        }
        const rotation = await revokePriorBffSessionForRotation(pool, cookies, {
          actor: "oidc_callback_rotation",
          reason: "session_rotation",
        });
        if (!rotation.ok) {
          return sendJson(response, rotation.statusCode, rotation.body, { "set-cookie": [...clearOidcTransactionCookies(), ...clearSessionCookies()] });
        }
        const creationState = await evaluateBffSessionCreationState(completed.session_input, {
          accountStateChecker: effectiveAccountStateChecker,
          deviceStateChecker: effectiveDeviceStateChecker,
          workloadStateChecker: effectiveWorkloadStateChecker,
        });
        if (!creationState.ok) {
          await recordSessionCreationRejectedEvent(pool, {
            request,
            route: "GET /api/v1/auth/callback",
            actor: "oidc",
            creationState,
            sessionInput: completed.session_input,
          });
          return sendJson(response, creationState.statusCode, { error: creationState.error }, { "set-cookie": [...clearOidcTransactionCookies(), ...clearSessionCookies()] });
        }
        const result = await createBffSession(pool, completed.session_input);
        if (!result.ok) {
          return sendJson(response, result.statusCode, { error: result.error }, { "set-cookie": [...clearOidcTransactionCookies(), ...clearSessionCookies()] });
        }
        return sendJson(response, 201, {
          session: result.session,
          csrf_token: result.csrf_token,
          oidc: completed.token_metadata,
          contains_local_keycloak_runtime_evidence: env.HEXSHIELD_OIDC_EVIDENCE_KIND === "local-keycloak-runtime",
          contains_live_keycloak_evidence: false,
          contains_production_keycloak_evidence: false,
        }, { "set-cookie": [...clearOidcTransactionCookies(), ...clearSessionCookies(), ...result.cookies] });
      }
      if (request.method === "POST" && request.url === "/api/v1/auth/oidc/backchannel-logout") {
        if (authConfig.mode !== "oidc") {
          return sendJson(response, 404, { error: "not found" });
        }
        const payload = await readOidcLogoutPayload(request, jsonLimits.auth);
        const completed = await completeOidcBackchannelLogout({
          runtime: oidcRuntime,
          logoutToken: payload.logout_token,
        });
        if (!completed.ok) {
          await recordOidcBackchannelLogoutRejectedEvent(pool, {
            request,
            statusCode: completed.statusCode,
            error: completed.error,
          });
          return sendJson(response, completed.statusCode, { error: completed.error });
        }
        const result = await revokeOidcBackchannelLogout(pool, {
          logout: completed.logout,
          correlationId: safeCorrelationHeader(request.headers["x-correlation-id"]),
        });
        return sendJson(response, result.statusCode, result.body);
      }
      if (request.method === "POST" && request.url === "/api/v1/auth/local-login") {
        if (authConfig.mode !== "local") {
          return sendJson(response, 404, { error: "not found" });
        }
        const rotation = await revokePriorBffSessionForRotation(pool, parseCookies(request.headers.cookie), {
          actor: "local_login_rotation",
          reason: "session_rotation",
        });
        if (!rotation.ok) {
          return sendJson(response, rotation.statusCode, rotation.body, { "set-cookie": clearSessionCookies() });
        }
        const body = await readJson(request, jsonLimits.auth);
        const authenticated = await authenticateLocalUser(pool, body);
        if (!authenticated.ok) {
          await recordLocalLoginRejectedEvent(pool, {
            request,
            route: "POST /api/v1/auth/local-login",
            username: authenticated.username ?? body.username ?? body.email ?? body.user_id,
            statusCode: authenticated.statusCode,
            error: authenticated.error,
          });
          return sendJson(response, authenticated.statusCode, { error: authenticated.error }, { "set-cookie": clearSessionCookies() });
        }
        const creationState = await evaluateBffSessionCreationState(authenticated.session_input, {
          accountStateChecker: effectiveAccountStateChecker,
          deviceStateChecker: effectiveDeviceStateChecker,
          workloadStateChecker: effectiveWorkloadStateChecker,
        });
        if (!creationState.ok) {
          await recordSessionCreationRejectedEvent(pool, {
            request,
            route: "POST /api/v1/auth/local-login",
            actor: "local",
            creationState,
            sessionInput: authenticated.session_input,
          });
          const headers = creationState.source ? { "set-cookie": clearSessionCookies() } : {};
          return sendJson(response, creationState.statusCode, { error: creationState.error }, headers);
        }
        const result = await createBffSession(pool, authenticated.session_input);
        if (!result.ok) {
          return sendJson(response, result.statusCode, { error: result.error });
        }
        await recordLocalLoginSucceededEvent(pool, {
          request,
          route: "POST /api/v1/auth/local-login",
          user: authenticated.user,
        });
        return sendJson(response, 201, {
          session: result.session,
          csrf_token: result.csrf_token,
          user: authenticated.user,
        }, { "set-cookie": [...clearSessionCookies(), ...result.cookies] });
      }
      if (request.method === "POST" && request.url === "/api/v1/auth/fixture-login") {
        if (authConfig.mode !== "fixture") {
          return sendJson(response, 404, { error: "not found" });
        }
        const rotation = await revokePriorBffSessionForRotation(pool, parseCookies(request.headers.cookie), {
          actor: "fixture_login_rotation",
          reason: "session_rotation",
        });
        if (!rotation.ok) {
          return sendJson(response, rotation.statusCode, rotation.body, { "set-cookie": clearSessionCookies() });
        }
        const body = await readJson(request, jsonLimits.auth);
        const creationState = await evaluateBffSessionCreationState(body, {
          accountStateChecker: effectiveAccountStateChecker,
          deviceStateChecker: effectiveDeviceStateChecker,
          workloadStateChecker: effectiveWorkloadStateChecker,
        });
        if (!creationState.ok) {
          await recordSessionCreationRejectedEvent(pool, {
            request,
            route: "POST /api/v1/auth/fixture-login",
            actor: "fixture",
            creationState,
            sessionInput: body,
          });
          const headers = creationState.source ? { "set-cookie": clearSessionCookies() } : {};
          return sendJson(response, creationState.statusCode, { error: creationState.error }, headers);
        }
        const result = await createBffSession(pool, body);
        if (!result.ok) {
          return sendJson(response, result.statusCode, { error: result.error });
        }
        return sendJson(response, 201, { session: result.session, csrf_token: result.csrf_token }, { "set-cookie": [...clearSessionCookies(), ...result.cookies] });
      }
      if (request.method === "GET" && request.url === "/api/v1/auth/session") {
        const auth = await requireBffSession(pool, request, {
          csrfRequired: false,
          accountStateChecker: effectiveAccountStateChecker,
          deviceStateChecker: effectiveDeviceStateChecker,
          workloadStateChecker: effectiveWorkloadStateChecker,
        });
        return auth.ok
          ? sendJson(response, 200, { session: auth.public_session })
          : sendJson(response, auth.statusCode, auth.body, authFailureHeaders(auth));
      }
      if (request.method === "POST" && request.url === "/api/v1/auth/logout") {
        const auth = await requireBffSession(pool, request, {
          csrfRequired: true,
          accountStateChecker: effectiveAccountStateChecker,
          deviceStateChecker: effectiveDeviceStateChecker,
          workloadStateChecker: effectiveWorkloadStateChecker,
        });
        if (!auth.ok) {
          return sendJson(response, auth.statusCode, auth.body, authFailureHeaders(auth));
        }
        const result = await revokeBffSession(pool, auth.session.id, { actor: auth.session.user_id });
        return sendJson(response, 200, { ok: true }, { "set-cookie": result.cookies });
      }

      const probeTargetUrl = requestUrl;
      if (request.method === "GET" && probeTargetUrl.pathname === "/api/v1/probe-target") {
        const authentication = verifyProbeRequest({
          config: probeAuthConfig,
          method: request.method,
          path: request.url,
          headers: request.headers,
        });
        if (!authentication.ok) {
          return sendJson(response, authentication.statusCode, { error: authentication.error });
        }
        const domain = normalizeProbeDomain(probeTargetUrl.searchParams.get("domain"));
        if (!domain) {
          return sendJson(response, 400, { error: "probe target domain is invalid" });
        }
        const target = await findProbeTarget(pool, domain);
        return target
          ? sendJson(response, 200, { probe_target: target })
          : sendJson(response, 404, { error: "probe target not found" });
      }

      const probeMatch = request.url.match(/^\/api\/v1\/applications\/([^/]+)\/probe-results$/);
      if (request.method === "POST" && probeMatch) {
        const payload = await readJsonPayload(request, jsonLimits.probe);
        const authentication = verifyProbeRequest({
          config: probeAuthConfig,
          method: request.method,
          path: request.url,
          body: payload.raw,
          headers: request.headers,
        });
        if (!authentication.ok) {
          return sendJson(response, authentication.statusCode, { error: authentication.error });
        }
        if (payload.value.correlation_id !== authentication.correlation_id) {
          return sendJson(response, 409, { error: "probe correlation does not match authenticated request" });
        }
        const result = await recordApplicationProbeResult(pool, probeMatch[1], payload.value, authentication);
        return sendJson(response, result.statusCode, result.body);
      }

	      if (request.method === "POST" && requestUrl.pathname === "/dashboard/identity/sessions/revoke") {
        const form = await readForm(request, jsonLimits.auth);
        const correlationId = dashboardCorrelationId(request);
        const auth = await requireBffSession(pool, request, {
          csrfRequired: authConfig.csrf_required,
          csrfToken: form.csrf_token,
          accountStateChecker: effectiveAccountStateChecker,
          deviceStateChecker: effectiveDeviceStateChecker,
          workloadStateChecker: effectiveWorkloadStateChecker,
        });
        if (!auth.ok) {
          return sendHtml(response, dashboardActionResultHtml({
            title: "Session Revoke",
            ok: false,
            statusCode: auth.statusCode,
            message: auth.body?.error ?? "session authorization failed",
            details: dashboardErrorDetails("session_auth_failed", correlationId),
          }), auth.statusCode, authFailureHeaders(auth));
        }
        const routeContext = protectedRouteContext(request.method, requestUrl.pathname);
        const routeAuth = authorizeProtectedRoute(auth.session, routeContext);
        if (!routeAuth.ok) {
          await recordRouteAuthorizationDeniedEvent(pool, {
            session: auth.session,
            request,
            routeContext,
            routeAuth,
          });
          return sendHtml(response, dashboardActionResultHtml({
            title: "Session Revoke",
            ok: false,
            statusCode: 403,
            message: routeAuth.reason,
            details: dashboardErrorDetails(routeAuth.reason, correlationId),
          }), 403);
        }
        if (policyRuntime.required) {
          const decision = await policyRuntime.store.evaluate(policyDecisionInput({
            session: auth.session,
            request,
            routeContext,
            requestUrl,
          }));
          await recordPolicyDecision(pool, { decision, session: auth.session, request, routeContext });
          if (!decision.allow) {
            return sendHtml(response, dashboardActionResultHtml({
              title: "Session Revoke",
              ok: false,
              statusCode: 403,
              message: decision.reason,
              details: dashboardErrorDetails(decision.reason, correlationId),
            }), 403);
          }
        }
        const formRequest = normalizeDashboardSessionRevokeForm(form);
        if (!formRequest.ok) {
          return sendHtml(response, dashboardActionResultHtml({
            title: "Session Revoke",
            ok: false,
            statusCode: formRequest.statusCode,
            message: formRequest.error,
            details: dashboardErrorDetails(formRequest.code, correlationId),
          }), formRequest.statusCode);
        }
        const result = await revokeSessionsIdempotently(pool, {
          idempotencyKey: formRequest.value.idempotency_key,
          actor: requestActor(auth.session),
          target: formRequest.value.target,
          reason: formRequest.value.reason,
          currentSessionRevoked: targetMatchesSession(auth.session, formRequest.value.target),
          correlationId,
        });
        const succeeded = result.statusCode >= 200 && result.statusCode < 300;
        const headers = succeeded && result.body.current_session_revoked ? { "set-cookie": clearSessionCookies() } : {};
        return sendHtml(response, dashboardActionResultHtml({
          title: "Session Revoke",
          ok: succeeded,
          statusCode: result.statusCode,
          message: dashboardSessionRevokeMessage(result),
          details: dashboardSessionRevokeDetails(result, correlationId),
	        }), result.statusCode, headers);
	      }

      if (request.method === "POST" && requestUrl.pathname === "/dashboard/identity/local-users") {
        const form = await readForm(request, jsonLimits.auth);
        const correlationId = dashboardCorrelationId(request);
        const auth = await requireBffSession(pool, request, {
          csrfRequired: authConfig.csrf_required,
          csrfToken: form.csrf_token,
          accountStateChecker: effectiveAccountStateChecker,
          deviceStateChecker: effectiveDeviceStateChecker,
          workloadStateChecker: effectiveWorkloadStateChecker,
        });
        if (!auth.ok) {
          return sendHtml(response, dashboardActionResultHtml({
            title: "Local User",
            ok: false,
            statusCode: auth.statusCode,
            message: auth.body?.error ?? "session authorization failed",
            details: dashboardIdentityActionDetails("session_auth_failed", correlationId),
          }), auth.statusCode, authFailureHeaders(auth));
        }
        const routeContext = protectedRouteContext(request.method, requestUrl.pathname);
        const routeAuth = authorizeProtectedRoute(auth.session, routeContext);
        if (!routeAuth.ok) {
          await recordRouteAuthorizationDeniedEvent(pool, {
            session: auth.session,
            request,
            routeContext,
            routeAuth,
          });
          return sendHtml(response, dashboardActionResultHtml({
            title: "Local User",
            ok: false,
            statusCode: 403,
            message: routeAuth.reason,
            details: dashboardIdentityActionDetails(routeAuth.reason, correlationId),
          }), 403);
        }
        if (policyRuntime.required) {
          const decision = await policyRuntime.store.evaluate(policyDecisionInput({
            session: auth.session,
            request,
            routeContext,
            requestUrl,
          }));
          await recordPolicyDecision(pool, { decision, session: auth.session, request, routeContext });
          if (!decision.allow) {
            return sendHtml(response, dashboardActionResultHtml({
              title: "Local User",
              ok: false,
              statusCode: 403,
              message: decision.reason,
              details: dashboardIdentityActionDetails(decision.reason, correlationId),
            }), 403);
          }
        }
        const formRequest = normalizeDashboardLocalUserForm(form);
        if (!formRequest.ok) {
          return sendHtml(response, dashboardActionResultHtml({
            title: "Local User",
            ok: false,
            statusCode: formRequest.statusCode,
            message: formRequest.error,
            details: dashboardIdentityActionDetails(formRequest.code, correlationId),
          }), formRequest.statusCode);
        }
        const result = await mutateLocalUserIdempotently(pool, {
          ...formRequest.value,
          actor: requestActor(auth.session),
          currentActor: requestActor(auth.session),
          correlationId,
        });
        const succeeded = result.statusCode >= 200 && result.statusCode < 300;
        return sendHtml(response, dashboardActionResultHtml({
          title: "Local User",
          ok: succeeded,
          statusCode: result.statusCode,
          message: dashboardLocalUserActionMessage(result),
          details: dashboardLocalUserActionResultDetails(result, correlationId),
        }), result.statusCode);
      }

	      if (request.method === "POST" && requestUrl.pathname === "/dashboard/applications") {
	        const form = await readForm(request, jsonLimits.application);
	        const correlationId = dashboardCorrelationId(request);
	        let formSession = null;
	        if (authConfig.auth_required) {
	          const auth = await requireBffSession(pool, request, {
	            csrfRequired: authConfig.csrf_required,
	            csrfToken: form.csrf_token,
	            accountStateChecker: effectiveAccountStateChecker,
	            deviceStateChecker: effectiveDeviceStateChecker,
	            workloadStateChecker: effectiveWorkloadStateChecker,
	          });
	          if (!auth.ok) {
	            return sendHtml(response, dashboardActionResultHtml({
	              title: "Application Create",
	              ok: false,
	              statusCode: auth.statusCode,
	              message: auth.body?.error ?? "session authorization failed",
	              details: dashboardApplicationActionDetails("session_auth_failed", correlationId),
	            }), auth.statusCode, authFailureHeaders(auth));
	          }
	          formSession = auth.session;
	          const routeContext = protectedRouteContext(request.method, requestUrl.pathname);
	          const routeAuth = authorizeProtectedRoute(formSession, routeContext);
	          if (!routeAuth.ok) {
	            await recordRouteAuthorizationDeniedEvent(pool, {
	              session: formSession,
	              request,
	              routeContext,
	              routeAuth,
	            });
	            return sendHtml(response, dashboardActionResultHtml({
	              title: "Application Create",
	              ok: false,
	              statusCode: 403,
	              message: routeAuth.reason,
	              details: dashboardApplicationActionDetails(routeAuth.reason, correlationId),
	            }), 403);
	          }
	          if (policyRuntime.required) {
	            const decision = await policyRuntime.store.evaluate(policyDecisionInput({
	              session: formSession,
	              request,
	              routeContext,
	              requestUrl,
	            }));
	            await recordPolicyDecision(pool, { decision, session: formSession, request, routeContext });
	            if (!decision.allow) {
	              return sendHtml(response, dashboardActionResultHtml({
	                title: "Application Create",
	                ok: false,
	                statusCode: 403,
	                message: decision.reason,
	                details: dashboardApplicationActionDetails(decision.reason, correlationId),
	              }), 403);
	            }
	          }
	        }
	        const formRequest = normalizeDashboardApplicationCreateForm(form);
	        if (!formRequest.ok) {
	          return sendHtml(response, dashboardActionResultHtml({
	            title: "Application Create",
	            ok: false,
	            statusCode: formRequest.statusCode,
	            message: formRequest.error,
	            details: dashboardApplicationActionDetails(formRequest.code, correlationId),
	          }), formRequest.statusCode);
	        }
	        const result = await registerApplication(pool, formRequest.value.application, {
	          "idempotency-key": formRequest.value.idempotency_key,
	          "x-correlation-id": correlationId,
	        }, {
	          actor: requestActor(formSession),
	          authorization: formSession?.authorization_context,
	        });
	        const succeeded = result.statusCode >= 200 && result.statusCode < 300;
	        return sendHtml(response, dashboardActionResultHtml({
	          title: "Application Create",
	          ok: succeeded,
	          statusCode: result.statusCode,
	          message: dashboardApplicationCreateMessage(result),
	          details: dashboardApplicationCreateDetails(result, correlationId),
	        }), result.statusCode);
	      }

	      const dashboardApplicationActionMatch = requestUrl.pathname.match(/^\/dashboard\/applications\/([^/]+)\/(update|enable|disable|delete|reconcile|certificates)$/);
	      if (request.method === "POST" && dashboardApplicationActionMatch) {
	        const [, applicationId, operation] = dashboardApplicationActionMatch;
	        const form = await readForm(request, jsonLimits.application);
	        const correlationId = dashboardCorrelationId(request);
	        let formSession = null;
	        if (authConfig.auth_required) {
	          const auth = await requireBffSession(pool, request, {
	            csrfRequired: authConfig.csrf_required,
	            csrfToken: form.csrf_token,
	            accountStateChecker: effectiveAccountStateChecker,
	            deviceStateChecker: effectiveDeviceStateChecker,
	            workloadStateChecker: effectiveWorkloadStateChecker,
	          });
	          if (!auth.ok) {
	            return sendHtml(response, dashboardActionResultHtml({
	              title: dashboardApplicationActionTitle(operation),
	              ok: false,
	              statusCode: auth.statusCode,
	              message: auth.body?.error ?? "session authorization failed",
	              details: dashboardApplicationActionDetails("session_auth_failed", correlationId),
	            }), auth.statusCode, authFailureHeaders(auth));
	          }
	          formSession = auth.session;
	          const routeContext = protectedRouteContext(request.method, requestUrl.pathname);
	          const routeAuth = authorizeProtectedRoute(formSession, routeContext);
	          if (!routeAuth.ok) {
	            await recordRouteAuthorizationDeniedEvent(pool, {
	              session: formSession,
	              request,
	              routeContext,
	              routeAuth,
	            });
	            return sendHtml(response, dashboardActionResultHtml({
	              title: dashboardApplicationActionTitle(operation),
	              ok: false,
	              statusCode: 403,
	              message: routeAuth.reason,
	              details: dashboardApplicationActionDetails(routeAuth.reason, correlationId),
	            }), 403);
	          }
	          if (policyRuntime.required) {
	            const decision = await policyRuntime.store.evaluate(policyDecisionInput({
	              session: formSession,
	              request,
	              routeContext,
	              requestUrl,
	            }));
	            await recordPolicyDecision(pool, { decision, session: formSession, request, routeContext });
	            if (!decision.allow) {
	              return sendHtml(response, dashboardActionResultHtml({
	                title: dashboardApplicationActionTitle(operation),
	                ok: false,
	                statusCode: 403,
	                message: decision.reason,
	                details: dashboardApplicationActionDetails(decision.reason, correlationId),
	              }), 403);
	            }
	          }
	        }
	        const formRequest = normalizeDashboardApplicationActionForm(form, operation);
	        if (!formRequest.ok) {
	          return sendHtml(response, dashboardActionResultHtml({
	            title: dashboardApplicationActionTitle(operation),
	            ok: false,
	            statusCode: formRequest.statusCode,
	            message: formRequest.error,
	            details: dashboardApplicationActionDetails(formRequest.code, correlationId),
	          }), formRequest.statusCode);
	        }
	        const handlers = {
	          update: updateApplication,
	          enable: enableApplication,
	          disable: disableApplication,
	          delete: deleteApplication,
	          reconcile: reconcileApplication,
	          certificates: requestApplicationCertificate,
	        };
	        const result = await handlers[operation](pool, applicationId, formRequest.value.body, {
	          "idempotency-key": formRequest.value.idempotency_key,
	          "x-correlation-id": correlationId,
	        }, {
	          actor: requestActor(formSession),
	          authorization: formSession?.authorization_context,
	        });
	        const succeeded = result.statusCode >= 200 && result.statusCode < 300;
	        return sendHtml(response, dashboardActionResultHtml({
	          title: dashboardApplicationActionTitle(operation),
	          ok: succeeded,
	          statusCode: result.statusCode,
	          message: dashboardApplicationActionMessage(operation, result),
	          details: dashboardApplicationResultDetails(result, correlationId),
	        }), result.statusCode);
	      }

      if (request.method === "POST" && requestUrl.pathname === "/dashboard/integrations/hexdns/credentials") {
        const form = await readForm(request, jsonLimits.auth);
        const correlationId = dashboardCorrelationId(request);
        const auth = await requireHexDnsIntegrationDashboardSession(request, requestUrl, form);
        if (!auth.ok) {
          return sendHtml(response, dashboardActionResultHtml({
            title: "HexDNS Integration",
            ok: false,
            statusCode: auth.statusCode,
            message: auth.message,
            details: hexdnsCredentialActionDetails(auth.detailsCode, correlationId),
            returnHref: "/dashboard/integrations/hexdns",
            returnLabel: "Return to HexDNS Integration",
          }), auth.statusCode, auth.headers);
        }
        let result;
        try {
          result = saveHexDnsCredential({
            kind: form.kind,
            token: form.token,
          }, { env });
        } catch (error) {
          if (!(error instanceof HexDnsCredentialSetupError)) {
            throw error;
          }
          await recordHexDnsIntegrationEvent(pool, {
            session: auth.session,
            request,
            routeContext: auth.routeContext,
            outcome: "rejected",
            statusCode: error.statusCode,
            code: error.code,
            kind: form.kind,
          });
          return sendHtml(response, dashboardActionResultHtml({
            title: "HexDNS Integration",
            ok: false,
            statusCode: error.statusCode,
            message: error.message,
            details: hexdnsCredentialActionDetails(error.code, correlationId, {
              credential_kind: form.kind,
            }),
            returnHref: "/dashboard/integrations/hexdns",
            returnLabel: "Return to HexDNS Integration",
          }), error.statusCode);
        }
        await recordHexDnsIntegrationEvent(pool, {
          session: auth.session,
          request,
          routeContext: auth.routeContext,
          outcome: "succeeded",
          statusCode: 200,
          code: "credential_saved",
          kind: result.kind,
        });
        return sendHtml(response, dashboardActionResultHtml({
          title: "HexDNS Integration",
          ok: true,
          statusCode: 200,
          message: "HexDNS credential saved to configured server-side custody.",
          details: hexdnsCredentialActionDetails("credential_saved", correlationId, {
            credential_kind: result.kind,
            file_mode: result.tokenFileMode,
          }),
          returnHref: "/dashboard/integrations/hexdns",
          returnLabel: "Return to HexDNS Integration",
        }), 200);
      }

      if (request.method === "POST" && requestUrl.pathname === "/dashboard/integrations/hexdns/validate") {
        const form = await readForm(request, jsonLimits.auth);
        const correlationId = dashboardCorrelationId(request);
        const auth = await requireHexDnsIntegrationDashboardSession(request, requestUrl, form);
        if (!auth.ok) {
          return sendHtml(response, dashboardActionResultHtml({
            title: "HexDNS Integration",
            ok: false,
            statusCode: auth.statusCode,
            message: auth.message,
            details: hexdnsCredentialActionDetails(auth.detailsCode, correlationId),
            returnHref: "/dashboard/integrations/hexdns",
            returnLabel: "Return to HexDNS Integration",
          }), auth.statusCode, auth.headers);
        }
        const validation = await validateHexDnsCredentialSetup({ env });
        await recordHexDnsIntegrationEvent(pool, {
          session: auth.session,
          request,
          routeContext: auth.routeContext,
          outcome: validation.ok ? "succeeded" : "failed",
          statusCode: 200,
          code: validation.ok ? "validation_ready" : "validation_not_ready",
          kind: "all",
        });
        return sendHtml(response, dashboardActionResultHtml({
          title: "HexDNS Integration",
          ok: validation.ok,
          statusCode: 200,
          message: validation.ok
            ? "HexDNS Manager credentials validated."
            : "HexDNS Manager credential validation did not pass.",
          details: hexdnsValidationDetails(validation, correlationId),
          returnHref: "/dashboard/integrations/hexdns",
          returnLabel: "Return to HexDNS Integration",
        }), 200);
      }

	      if (authConfig.auth_required) {
        const auth = await requireBffSession(pool, request, {
          csrfRequired: authConfig.csrf_required,
          accountStateChecker: effectiveAccountStateChecker,
          deviceStateChecker: effectiveDeviceStateChecker,
          workloadStateChecker: effectiveWorkloadStateChecker,
        });
        if (!auth.ok) {
          return sendJson(response, auth.statusCode, auth.body, authFailureHeaders(auth));
        }
        authenticatedSession = auth.session;
      }
      const routeContext = protectedRouteContext(request.method, requestUrl.pathname);
      if (authenticatedSession && routeContext) {
        const routeAuth = authorizeProtectedRoute(authenticatedSession, routeContext);
        if (!routeAuth.ok) {
          await recordRouteAuthorizationDeniedEvent(pool, {
            session: authenticatedSession,
            request,
            routeContext,
            routeAuth,
          });
          return sendJson(response, 403, {
            error: "route authorization denied",
            code: "route_authorization_denied",
            reason: routeAuth.reason,
            action: routeContext.action,
          });
        }
      }
      if (policyRuntime.required) {
        const decision = await policyRuntime.store.evaluate(policyDecisionInput({
          session: authenticatedSession,
          request,
          routeContext,
          requestUrl,
        }));
        await recordPolicyDecision(pool, { decision, session: authenticatedSession, request, routeContext });
        if (!decision.allow) {
          return sendJson(response, 403, {
            error: "access policy denied",
            reason: decision.reason,
            policy_digest: decision.policy_digest,
            bundle_version: decision.bundle_version,
          });
        }
      }
      if (request.method === "GET" && request.url === "/metrics") {
        return sendText(response, 200, await prometheusMetrics(pool, apiMetrics), {
          "content-type": "text/plain; version=0.0.4; charset=utf-8",
        });
      }
      const pageOptions = paginationOptions(requestUrl);
      if (request.method === "GET" && requestUrl.pathname === "/api/v1/policies/runtime") {
        return sendJson(response, 200, { policy: publicPolicyRuntime(policyRuntime) });
      }
      if (request.method === "GET" && requestUrl.pathname === "/api/v1/policies/audit") {
        return sendJson(response, 200, { policy_audit: await getPolicyAuditSummary(pool) });
      }
      if (request.method === "GET" && requestUrl.pathname === "/api/v1/audit/events/export") {
        try {
          const auditExport = await buildRuntimeAuditExport(pool, { searchParams: requestUrl.searchParams, env });
          await recordAuditExportEvent(pool, {
            session: authenticatedSession,
            request,
            outcome: "succeeded",
            statusCode: 200,
            auditExport,
          });
          return sendJson(response, 200, { audit_export: auditExport });
        } catch (error) {
          if (error instanceof AuditExportRequestError) {
            await recordAuditExportEvent(pool, {
              session: authenticatedSession,
              request,
              outcome: "rejected",
              statusCode: error.statusCode,
              code: error.code,
            });
            return sendJson(response, error.statusCode, { error: error.message, code: error.code });
          }
          throw error;
        }
      }
      if (request.method === "GET" && requestUrl.pathname === "/api/v1/identity/summary") {
        return sendJson(response, 200, { identity: await identitySummary(pool, authConfig, policyRuntime) });
      }
      if (request.method === "POST" && requestUrl.pathname === "/api/v1/identity/sessions/revoke") {
        const idempotency = requireIdempotencyKey(request.headers);
        if (!idempotency.ok) {
          await recordIdentitySessionRevokeRejectedEvent(pool, {
            session: authenticatedSession,
            request,
            statusCode: 400,
            code: idempotency.code,
          });
          return sendJson(response, 400, { error: idempotency.error, code: idempotency.code });
        }
        const body = await readJson(request, jsonLimits.auth);
        const revokeRequest = normalizeSessionRevokeRequest(body);
        if (!revokeRequest.ok) {
          await recordIdentitySessionRevokeRejectedEvent(pool, {
            session: authenticatedSession,
            request,
            statusCode: revokeRequest.statusCode,
            code: revokeRequest.code,
            fieldCount: revokeRequest.field_count,
          });
          return sendJson(response, revokeRequest.statusCode, {
            error: revokeRequest.error,
            code: revokeRequest.code,
            ...(revokeRequest.field_count ? { field_count: revokeRequest.field_count } : {}),
          });
        }
        const result = await revokeSessionsIdempotently(pool, {
          idempotencyKey: idempotency.value,
          actor: requestActor(authenticatedSession),
          target: revokeRequest.value.target,
          reason: revokeRequest.value.reason,
          currentSessionRevoked: targetMatchesSession(authenticatedSession, revokeRequest.value.target),
          correlationId: safeCorrelationHeader(request.headers["x-correlation-id"]),
        });
        const headers = result.body.current_session_revoked ? { "set-cookie": clearSessionCookies() } : {};
        return sendJson(response, result.statusCode, result.body, headers);
      }
      if (request.method === "GET" && requestUrl.pathname === "/api/v1/applications") {
        const page = await listApplications(pool, pageOptions);
        return sendJson(response, 200, filterApplicationPageForSession(page, authenticatedSession));
      }
      if (request.method === "GET" && requestUrl.pathname === "/api/v1/operations/summary") {
        return sendJson(response, 200, await operationsSummary(pool));
      }
      if (request.method === "GET" && requestUrl.pathname === "/api/v1/gateways") {
        const inventory = await listGatewayInventory(pool);
        return sendJson(response, 200, filterGatewayInventoryForSession(inventory, authenticatedSession));
      }
      if (request.method === "GET" && requestUrl.pathname === "/api/v1/certificates") {
        const center = await listCertificateCenter(pool);
        return sendJson(response, 200, filterCertificatesForSession(center, authenticatedSession));
      }
      if (request.method === "GET" && requestUrl.pathname === "/api/v1/activations") {
        const activations = await listApplicationActivations(pool, pageOptions);
        return sendJson(response, 200, filterActivationsForSession(activations, authenticatedSession));
      }
      if (request.method === "POST" && request.url === "/api/v1/applications") {
        const body = await readJson(request, jsonLimits.application);
        const result = await registerApplication(pool, body, normalizeHeaders(request.headers), {
          actor: requestActor(authenticatedSession),
          authorization: authenticatedSession?.authorization_context,
        });
        return sendJson(response, result.statusCode, result.body);
      }
      const applicationRootMatch = requestUrl.pathname.match(/^\/api\/v1\/applications\/([^/]+)$/);
      if (request.method === "PATCH" && applicationRootMatch) {
        const body = await readJson(request, jsonLimits.application);
        const result = await updateApplication(pool, applicationRootMatch[1], body, normalizeHeaders(request.headers), {
          actor: requestActor(authenticatedSession),
          authorization: authenticatedSession?.authorization_context,
        });
        return sendJson(response, result.statusCode, result.body);
      }
      if (request.method === "DELETE" && applicationRootMatch) {
        const body = await readJson(request, jsonLimits.application);
        const result = await deleteApplication(pool, applicationRootMatch[1], body, normalizeHeaders(request.headers), {
          actor: requestActor(authenticatedSession),
          authorization: authenticatedSession?.authorization_context,
        });
        return sendJson(response, result.statusCode, result.body);
      }
      const applicationLifecycleMatch = requestUrl.pathname.match(/^\/api\/v1\/applications\/([^/]+)\/(enable|disable|reconcile)$/);
      if (request.method === "POST" && applicationLifecycleMatch) {
        const body = await readJson(request, jsonLimits.application);
        const [, applicationId, operation] = applicationLifecycleMatch;
        const operationHandlers = {
          enable: enableApplication,
          disable: disableApplication,
          reconcile: reconcileApplication,
        };
        const result = await operationHandlers[operation](pool, applicationId, body, normalizeHeaders(request.headers), {
          actor: requestActor(authenticatedSession),
          authorization: authenticatedSession?.authorization_context,
        });
        return sendJson(response, result.statusCode, result.body);
      }
      const certificateMatch = request.url.match(/^\/api\/v1\/applications\/([^/]+)\/certificates$/);
      if (request.method === "POST" && certificateMatch) {
        const body = await readJson(request, jsonLimits.certificate);
        const result = await requestApplicationCertificate(pool, certificateMatch[1], body, normalizeHeaders(request.headers), {
          actor: requestActor(authenticatedSession),
          authorization: authenticatedSession?.authorization_context,
        });
        return sendJson(response, result.statusCode, result.body);
      }
      const manualDnsRequestMatch = request.url.match(/^\/api\/v1\/applications\/([^/]+)\/dns\/manual-request$/);
      if (request.method === "POST" && manualDnsRequestMatch) {
        const body = await readJson(request, jsonLimits.dns);
        const result = await requestManualApplicationDns(pool, manualDnsRequestMatch[1], body, normalizeHeaders(request.headers), {
          actor: requestActor(authenticatedSession),
          authorization: authenticatedSession?.authorization_context,
        });
        return sendJson(response, result.statusCode, result.body);
      }
      const manualDnsObservationMatch = request.url.match(/^\/api\/v1\/applications\/([^/]+)\/dns\/manual-observations$/);
      if (request.method === "POST" && manualDnsObservationMatch) {
        const body = await readJson(request, jsonLimits.dns);
        const result = await recordManualDnsObservation(pool, manualDnsObservationMatch[1], body, normalizeHeaders(request.headers), {
          observer: trustedManualDnsObserver,
          actor: requestActor(authenticatedSession),
          authorization: authenticatedSession?.authorization_context,
        });
        return sendJson(response, result.statusCode, result.body);
      }
      const hexDnsApplicationRecordMatch = request.url.match(/^\/api\/v1\/applications\/([^/]+)\/dns\/hexdns-application-records$/);
      if (request.method === "POST" && hexDnsApplicationRecordMatch) {
        const body = await readJson(request, jsonLimits.dns);
        const result = await requestHexDnsApplicationRecord(pool, hexDnsApplicationRecordMatch[1], body, normalizeHeaders(request.headers), {
          actor: requestActor(authenticatedSession),
          authorization: authenticatedSession?.authorization_context,
          applicationRecordsClient: effectiveApplicationRecordsClient,
        });
        return sendJson(response, result.statusCode, result.body);
      }
      const activationMatch = request.url.match(/^\/api\/v1\/applications\/([^/]+)\/activation$/);
      if (request.method === "GET" && activationMatch) {
        const activation = await getApplicationActivation(pool, activationMatch[1]);
        if (activation) {
          const applicationAuth = authorizeApplicationObject(authenticatedSession, activation);
          if (!applicationAuth.ok) {
            return sendJson(response, 403, authorizationDeniedBody(applicationAuth, "activation.read"));
          }
        }
        return activation ? sendJson(response, 200, { activation: sanitizeActivationForResponse(activation) }) : sendJson(response, 404, { error: "application not found" });
      }
      if (request.method === "GET" && applicationRootMatch) {
        const id = applicationRootMatch[1];
        const application = await getApplication(pool, id);
        if (application) {
          const applicationAuth = authorizeApplicationObject(authenticatedSession, application);
          if (!applicationAuth.ok) {
            return sendJson(response, 403, authorizationDeniedBody(applicationAuth, "application.read"));
          }
        }
        return application ? sendJson(response, 200, { application: sanitizeApplicationForResponse(application) }) : sendJson(response, 404, { error: "application not found" });
      }
      if (request.method === "GET" && requestUrl.pathname === "/dashboard/gateways") {
        const gatewayInventory = filterGatewayInventoryForSession(await listGatewayInventory(pool, {
          includeApplications: Boolean(authenticatedSession),
        }), authenticatedSession);
        const { applications } = filterApplicationPageForSession(await listApplications(pool, pageOptions), authenticatedSession);
        const identity = await identitySummary(pool, authConfig, policyRuntime);
        return sendHtml(response, dashboardGatewaysHtml(gatewayInventory, applications, identity));
      }
      if (request.method === "GET" && requestUrl.pathname === "/dashboard/certificates") {
        const { certificates } = filterCertificatesForSession(await listCertificateCenter(pool), authenticatedSession);
        const { activations } = filterActivationsForSession(await listApplicationActivations(pool, pageOptions), authenticatedSession);
        const identity = await identitySummary(pool, authConfig, policyRuntime);
        return sendHtml(response, dashboardCertificatesHtml(certificates, activations, identity));
      }
      if (request.method === "GET" && requestUrl.pathname === "/dashboard/dns") {
        const { applications } = filterApplicationPageForSession(await listApplications(pool, pageOptions), authenticatedSession);
        const { activations } = filterActivationsForSession(await listApplicationActivations(pool, pageOptions), authenticatedSession);
        const identity = await identitySummary(pool, authConfig, policyRuntime);
        return sendHtml(response, dashboardDnsHtml(applications, activations, identity, { runtimeSettings: await dashboardRuntimeSettingsWithReadiness() }));
      }
      if (request.method === "GET" && requestUrl.pathname === "/dashboard/integrations/hexdns") {
        if (!authenticatedSession) {
          return sendHtml(response, dashboardActionResultHtml({
            title: "HexDNS Integration",
            ok: false,
            statusCode: 401,
            message: "authenticated HexShield admin/operator session required",
            details: hexdnsCredentialActionDetails("session_auth_required", dashboardCorrelationId(request)),
            returnHref: "/dashboard",
            returnLabel: "Return to dashboard",
          }), 401);
        }
        const identity = await identitySummary(pool, authConfig, policyRuntime);
        const csrfToken = parseCookies(request.headers.cookie)[bffCsrfCookieName()] ?? "";
        return sendHtml(response, dashboardHexDnsIntegrationHtml(hexdnsCredentialStatus(env), identity, { csrfToken }));
      }
      if (request.method === "GET" && requestUrl.pathname === "/dashboard/audit") {
        const auditParams = new URLSearchParams(requestUrl.searchParams);
        if (!auditParams.has("limit")) {
          auditParams.set("limit", "50");
        }
        const auditExport = await buildRuntimeAuditExport(pool, { searchParams: auditParams, env });
        const identity = await identitySummary(pool, authConfig, policyRuntime);
        return sendHtml(response, dashboardAuditHtml(auditExport, identity));
      }
      if (request.method === "GET" && requestUrl.pathname === "/dashboard/applications") {
        const { applications } = filterApplicationPageForSession(await listApplications(pool, pageOptions), authenticatedSession);
        const { activations } = filterActivationsForSession(await listApplicationActivations(pool, pageOptions), authenticatedSession);
        const gatewayInventory = filterGatewayInventoryForSession(await listGatewayInventory(pool, {
          includeApplications: false,
        }), authenticatedSession);
        const identity = await identitySummary(pool, authConfig, policyRuntime);
        const csrfToken = parseCookies(request.headers.cookie)[bffCsrfCookieName()] ?? "";
        return sendHtml(response, dashboardApplicationsHtml(applications, activations, identity, { csrfToken, gatewayInventory }));
      }
      if (request.method === "GET" && requestUrl.pathname === "/dashboard/applications/new") {
        const identity = await identitySummary(pool, authConfig, policyRuntime);
        const gatewayInventory = filterGatewayInventoryForSession(await listGatewayInventory(pool, {
          includeApplications: false,
        }), authenticatedSession);
        const csrfToken = parseCookies(request.headers.cookie)[bffCsrfCookieName()] ?? "";
        return sendHtml(response, dashboardAddApplicationHtml(identity, {
          csrfToken,
          applicationCreateIdempotencyKey: randomUUID(),
          gatewayInventory,
        }));
      }
      if (request.method === "GET" && requestUrl.pathname === "/dashboard/access") {
        const identity = await identitySummary(pool, authConfig, policyRuntime);
        const csrfToken = parseCookies(request.headers.cookie)[bffCsrfCookieName()] ?? "";
        return sendHtml(response, dashboardAccessHtml(identity, {
          csrfToken,
          sessionRevokeIdempotencyKey: randomUUID(),
        }));
      }
      const dashboardApplicationMatch = requestUrl.pathname.match(/^\/dashboard\/applications\/([^/]+)$/);
      if (request.method === "GET" && dashboardApplicationMatch) {
        const application = await getApplication(pool, dashboardApplicationMatch[1]);
        if (!application) {
          return sendHtml(response, dashboardApplicationDetailErrorHtml("Application not found", "No application exists for this dashboard route."), 404);
        }
        const applicationAuth = authorizeApplicationObject(authenticatedSession, application);
        if (!applicationAuth.ok) {
          return sendHtml(response, dashboardApplicationDetailErrorHtml("Application access denied", applicationAuth.reason), 403);
        }
        const activation = await getApplicationActivation(pool, application.id);
        const { certificates } = filterCertificatesForSession(await listCertificateCenter(pool), authenticatedSession);
        const gatewayInventory = filterGatewayInventoryForSession(await listGatewayInventory(pool), authenticatedSession);
        const identity = await identitySummary(pool, authConfig, policyRuntime);
        const csrfToken = parseCookies(request.headers.cookie)[bffCsrfCookieName()] ?? "";
        return sendHtml(response, dashboardApplicationDetailHtml(
          sanitizeApplicationForResponse(application),
          certificates.filter((certificate) => certificate.application_id === application.id || certificate.application_domain === application.domain),
          activation ? sanitizeActivationForResponse(activation) : null,
          identity,
          {
            csrfToken,
            runtimeSettings: await dashboardRuntimeSettingsWithReadiness(),
            gatewayInventory,
          },
        ));
      }
      if (request.method === "GET" && requestUrl.pathname === "/dashboard") {
        const overviewApplicationPageOptions = dashboardOverviewPageOptions(pageOptions, 5);
        const overviewActivationPageOptions = dashboardOverviewPageOptions(pageOptions, 10);
        const { applications } = filterApplicationPageForSession(await listApplications(pool, overviewApplicationPageOptions), authenticatedSession);
        const { certificates } = filterCertificatesForSession(await listCertificateCenter(pool), authenticatedSession);
        const { activations } = filterActivationsForSession(await listApplicationActivations(pool, overviewActivationPageOptions), authenticatedSession);
        const gatewayInventory = filterGatewayInventoryForSession(await listGatewayInventory(pool, {
          includeApplications: false,
        }), authenticatedSession);
        const identity = await identitySummary(pool, authConfig, policyRuntime);
        const csrfToken = parseCookies(request.headers.cookie)[bffCsrfCookieName()] ?? "";
        return sendHtml(response, dashboardHtml(applications, certificates, activations, identity, {
          csrfToken,
          applicationCreateIdempotencyKey: randomUUID(),
          sessionRevokeIdempotencyKey: randomUUID(),
          runtimeSettings: await dashboardRuntimeSettingsWithReadiness(),
          gatewayInventory,
          compactApplicationActions: true,
        }));
      }
      return sendJson(response, 404, { error: "not found" });
    } catch (error) {
      if (error instanceof ApiRequestError) {
        if (error.closeConnection) {
          response.once("finish", () => request.destroy());
        }
        return sendJson(
          response,
          error.statusCode,
          { error: error.publicMessage, code: error.code },
          error.closeConnection ? { connection: "close" } : {},
        );
      }
      if (error?.code === "restore_reconciliation_required") {
        return sendJson(response, 503, {
          error: "restore reconciliation required",
          code: error.code,
        });
      }
      if (error?.code === "session_audit_persistence_failed") {
        return sendJson(response, 503, {
          error: "session audit persistence failed",
          code: error.code,
        });
      }
      if (error?.code === "audit_export_audit_persistence_failed") {
        return sendJson(response, 503, {
          error: "audit export event persistence failed",
          code: error.code,
        });
      }
      if (error?.code === "route_authorization_audit_persistence_failed") {
        return sendJson(response, 503, {
          error: "route authorization audit persistence failed",
          code: error.code,
        });
      }
      if (error?.code === "policy_decision_persistence_failed") {
        return sendJson(response, 503, {
          error: "policy decision persistence failed",
          code: error.code,
        });
      }
      if (error?.code === "application_mutation_denial_audit_persistence_failed") {
        return sendJson(response, 503, {
          error: "application mutation denial audit persistence failed",
          code: error.code,
        });
      }
      if (error?.code === "idempotency_conflict_audit_persistence_failed") {
        return sendJson(response, 503, {
          error: "idempotency conflict audit persistence failed",
          code: error.code,
        });
      }
      if (error?.code === "identity_session_revoke_audit_persistence_failed") {
        return sendJson(response, 503, {
          error: "identity session revoke audit persistence failed",
          code: error.code,
        });
      }
      if (error?.code === "session_creation_rejection_audit_persistence_failed") {
        return sendJson(response, 503, {
          error: "session creation rejection audit persistence failed",
          code: error.code,
        }, { "set-cookie": clearSessionCookies() });
      }
      if (error?.code === "oidc_callback_audit_persistence_failed") {
        return sendJson(response, 503, {
          error: "OIDC callback audit persistence failed",
          code: error.code,
        }, { "set-cookie": clearOidcTransactionCookies() });
      }
      if (error?.code === "oidc_backchannel_logout_audit_persistence_failed") {
        return sendJson(response, 503, {
          error: "OIDC back-channel logout audit persistence failed",
          code: error.code,
        });
      }
      if (Number.isInteger(error?.statusCode) && error.statusCode >= 400 && error.statusCode < 500) {
        return sendJson(response, error.statusCode, publicStatusErrorBody(error));
      }
      return sendJson(response, 500, { error: "internal server error", code: safeInternalErrorCode(error?.code) });
    }
  };
  return createApiTransportServer(handler, env);
}

function createApiTransportServer(handler, env) {
  if (env.HEXSHIELD_API_TLS_ENABLED !== "true") return http.createServer(handler);
  const key = readApiTlsFile(env.HEXSHIELD_API_TLS_KEY_FILE, "API TLS private key", true);
  const cert = readApiTlsFile(env.HEXSHIELD_API_TLS_CERT_FILE, "API TLS certificate", false);
  const ca = readApiTlsFile(env.HEXSHIELD_API_TLS_CLIENT_CA_FILE, "API TLS client CA", false);
  return https.createServer({
    key,
    cert,
    ca,
    requestCert: true,
    rejectUnauthorized: true,
    minVersion: "TLSv1.2",
  }, handler);
}

function readApiTlsFile(path, label, secret) {
  if (!path || !String(path).startsWith("/")) throw new Error(`${label} requires an absolute file path`);
  const link = lstatSync(path);
  if (link.isSymbolicLink()) throw new Error(`${label} must not be a symbolic link`);
  const realPath = realpathSync(path);
  const status = statSync(realPath);
  if (!status.isFile()) throw new Error(`${label} must be a regular file`);
  if (secret && process.platform !== "win32" && (status.mode & 0o077) !== 0) {
    throw new Error(`${label} permissions must be owner-only`);
  }
  if (secret && typeof process.getuid === "function" && status.uid !== process.getuid()) {
    throw new Error(`${label} must be owned by the service user`);
  }
  return readFileSync(realPath);
}

export async function listen({ port = Number(process.env.PORT ?? 8080), host = process.env.HEXSHIELD_API_BIND_HOST, pool, migrate } = {}) {
  const server = await createServer({ pool, migrate });
  await new Promise((resolve) => {
    if (host) {
      server.listen(port, host, resolve);
    } else {
      server.listen(port, resolve);
    }
  });
  return server;
}

function normalizeHeaders(headers) {
  return Object.fromEntries(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), Array.isArray(value) ? value[0] : value]));
}

function requireIdempotencyKey(headers) {
  return normalizePublicIdempotencyKey(headers["idempotency-key"]);
}

function publicStatusErrorBody(error) {
  const code = safePublicErrorCode(error?.code);
  return {
    error: safePublicStatusMessage(error, code),
    code,
  };
}

function safePublicErrorCode(value) {
  const code = String(value ?? "request_invalid").trim();
  if (!/^[a-zA-Z0-9._:-]{1,120}$/.test(code) || isSensitiveText(code)) {
    return "request_invalid";
  }
  return code;
}

function safeInternalErrorCode(value) {
  const code = String(value ?? "unexpected").trim();
  if (!/^[a-zA-Z0-9._:-]{1,120}$/.test(code) || isSensitiveText(code)) {
    return "unexpected";
  }
  return code;
}

function safeAuditCode(value) {
  const code = String(value ?? "unknown").trim().toLowerCase().replaceAll(/[^a-z0-9._:-]+/g, "_").replaceAll(/^_+|_+$/g, "");
  if (!/^[a-z0-9._:-]{1,120}$/.test(code) || isSensitiveText(code)) {
    return "unknown";
  }
  return code;
}

function safeAuditIdentity(value, maxLength = 320) {
  if (typeof value !== "string") {
    return null;
  }
  const text = value.trim();
  if (!text || text.length > maxLength || /[\s"'<>\\]/.test(text) || isSensitiveText(text)) {
    return null;
  }
  return /^[A-Za-z0-9._:@/-]+$/.test(text) ? text : null;
}

function safePublicDisplayName(value) {
  const text = typeof value === "string" ? value.trim().replaceAll(/\s+/g, " ") : "";
  if (!text || text.length > 120 || /["'<>\\]/.test(text) || isSensitiveText(text)) {
    return null;
  }
  return text;
}

function safePublicRoleList(value) {
  let raw = value;
  if (typeof value === "string") {
    try {
      raw = JSON.parse(value);
    } catch {
      raw = [];
    }
  }
  if (!Array.isArray(raw)) {
    return [];
  }
  return [...new Set(raw.map((role) => safeAuditCode(role)).filter((role) => role !== "unknown"))].sort();
}

function safeOptionalIsoLike(value) {
  if (value === null || value === undefined || value === "") {
    return null;
  }
  const text = value instanceof Date ? value.toISOString() : String(value).trim();
  return /^\d{4}-\d{2}-\d{2}T[0-9:.+-]+Z?$/.test(text) ? text : null;
}

function safePublicStatusMessage(error, code) {
  if (typeof error?.publicMessage === "string") {
    const publicMessage = error.publicMessage.trim();
    if (publicMessage && redactSensitive(publicMessage) === publicMessage && !isSensitiveText(publicMessage)) {
      return publicMessage;
    }
  }

  const knownMessage = KNOWN_PUBLIC_STATUS_MESSAGES.get(code);
  return knownMessage ?? "request could not be processed";
}

const KNOWN_PUBLIC_STATUS_MESSAGES = new Map([
  ["pagination_limit_invalid", "limit must be an integer between 1 and 200"],
  ["pagination_cursor_invalid", "cursor is invalid"],
]);

function normalizeSessionRevokeRequest(input = {}) {
  const fields = validateObjectFields(input, ["oidc_subject", "user_id", "reason"]);
  if (!fields.ok) {
    return { ok: false, statusCode: 400, error: fields.error, code: fields.code, field_count: fields.field_count };
  }
  const oidcSubject = normalizeSessionRevokeTarget(input.oidc_subject);
  const userId = normalizeSessionRevokeTarget(input.user_id);
  const reason = normalizeSessionRevokeReason(input.reason);
  if (!reason.ok) {
    return { ok: false, statusCode: 400, error: reason.error, code: reason.code };
  }
  if (!oidcSubject && !userId) {
    return { ok: false, statusCode: 400, error: "oidc_subject or user_id is required", code: "session_revoke_target_required" };
  }
  if (oidcSubject && userId) {
    return { ok: false, statusCode: 400, error: "exactly one revoke target is allowed", code: "session_revoke_target_ambiguous" };
  }
  return {
    ok: true,
    value: {
      target: oidcSubject ? { oidc_subject: oidcSubject } : { user_id: userId },
      reason: reason.value,
    },
  };
}

function normalizeDashboardSessionRevokeForm(input = {}) {
  const fields = validateObjectFields(input, ["csrf_token", "target_type", "target", "reason", "idempotency_key", "confirm_revoke"]);
  if (!fields.ok) {
    return { ok: false, statusCode: 400, error: fields.error, code: fields.code, field_count: fields.field_count };
  }
  const targetType = normalizeBodyString(input.target_type);
  const target = normalizeBodyString(input.target);
  const idempotencyKey = normalizePublicIdempotencyKey(input.idempotency_key, { label: "idempotency key" });
  if (!idempotencyKey.ok) {
    return { ok: false, statusCode: 400, error: idempotencyKey.error, code: idempotencyKey.code };
  }
  if (input.confirm_revoke !== "yes") {
    return { ok: false, statusCode: 400, error: "confirmation is required", code: "session_revoke_confirmation_required" };
  }
  if (!["oidc_subject", "user_id"].includes(targetType)) {
    return { ok: false, statusCode: 400, error: "target type is invalid", code: "session_revoke_target_type_invalid" };
  }
  const revokeRequest = normalizeSessionRevokeRequest({
    [targetType]: target,
    reason: input.reason,
  });
  if (!revokeRequest.ok) {
    return revokeRequest;
  }
  return {
    ok: true,
    value: {
      ...revokeRequest.value,
      idempotency_key: idempotencyKey.value,
    },
  };
}

function normalizeSessionRevokeReason(value) {
  const normalized = typeof value === "string" ? value.trim().replace(/\s+/g, " ") : "";
  if (!normalized) {
    return { ok: false, error: "reason is required", code: "session_revoke_reason_required" };
  }
  if (normalized.length > 160 || /[^\x20-\x7E]/.test(normalized)) {
    return { ok: false, error: "reason must be printable ASCII text up to 160 characters", code: "session_revoke_reason_invalid" };
  }
  if (/(authorization|bearer|client[_ -]?secret|password|private[_ -]?key|raw[_ -]?dns01|secret|token)/i.test(normalized)) {
    return { ok: false, error: "reason must not contain secret-like material", code: "session_revoke_reason_sensitive" };
  }
  return { ok: true, value: normalized };
}

function normalizeSessionRevokeTarget(value) {
  if (value === undefined || value === null || value === "") {
    return null;
  }
  if (typeof value !== "string") {
    return null;
  }
  const normalized = value.trim();
  if (!normalized || normalized.length > 320 || /[\s"'<>\\]/.test(normalized)) {
    return null;
  }
  return /^[A-Za-z0-9._:@/-]+$/.test(normalized) ? normalized : null;
}

function normalizeBodyString(value) {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

function safeBffSessionCookieValue(value) {
  const normalized = typeof value === "string" ? value.trim() : "";
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(normalized)
    ? normalized
    : null;
}

async function revokePriorBffSessionForRotation(pool, cookies, { actor, reason }) {
  const priorSessionId = safeBffSessionCookieValue(cookies?.[bffSessionCookieName()]);
  if (!priorSessionId) {
    return { ok: true, rotated: false };
  }
  try {
    await revokeBffSession(pool, priorSessionId, { actor, reason });
  } catch (error) {
    if (error?.code === "session_audit_persistence_failed") {
      return {
        ok: false,
        statusCode: 503,
        body: {
          error: "session rotation audit persistence failed",
          code: error.code,
        },
      };
    }
    throw error;
  }
  return { ok: true, rotated: true };
}

function targetMatchesSession(session, target) {
  if (!session) {
    return false;
  }
  return Boolean(
    (target.oidc_subject && session.oidc_subject === target.oidc_subject) ||
    (target.user_id && session.user_id === target.user_id),
  );
}

async function readJson(request, limits) {
  return (await readJsonPayload(request, limits)).value;
}

async function readOidcLogoutPayload(request, limits) {
  const contentType = request.headers["content-type"];
  if (isJsonContentType(contentType)) {
    return normalizeOidcLogoutPayload(await readJson(request, limits));
  }
  if (isFormContentType(contentType)) {
    const raw = await readTextPayload(request, limits);
    const form = new URLSearchParams(raw);
    return normalizeOidcLogoutPayload(strictFormObject(form));
  }
  throw new ApiRequestError(415, "content-type must be application/json or application/x-www-form-urlencoded", {
    code: "content_type_invalid",
  });
}

async function readForm(request, limits) {
  if (!isFormContentType(request.headers["content-type"])) {
    throw new ApiRequestError(415, "content-type must be application/x-www-form-urlencoded", {
      code: "content_type_invalid",
    });
  }
  return strictFormObject(new URLSearchParams(await readTextPayload(request, limits)));
}

function strictFormObject(form) {
  const result = {};
  const seen = new Set();
  for (const [key, value] of form.entries()) {
    if (seen.has(key)) {
      throw new ApiRequestError(400, "request contains duplicate fields", { code: "duplicate_request_field", closeConnection: false });
    }
    seen.add(key);
    result[key] = value;
  }
  return result;
}

function normalizeOidcLogoutPayload(input) {
  const fields = validateObjectFields(input, ["logout_token"]);
  if (!fields.ok) {
    throw new ApiRequestError(400, fields.error, { code: fields.code, closeConnection: false });
  }
  const logoutToken = normalizeOidcLogoutToken(input.logout_token);
  if (!logoutToken.ok) {
    throw new ApiRequestError(400, logoutToken.error, { code: logoutToken.code, closeConnection: false });
  }
  return { logout_token: logoutToken.value };
}

function normalizeOidcLogoutToken(value) {
  if (typeof value !== "string" || !value.trim()) {
    return { ok: false, error: "OIDC logout_token is required", code: "oidc_logout_token_required" };
  }
  const normalized = value.trim();
  if (normalized.length > 8192 || /[^A-Za-z0-9._-]/.test(normalized)) {
    return { ok: false, error: "OIDC logout_token must be a compact JWT", code: "oidc_logout_token_invalid" };
  }
  const parts = normalized.split(".");
  if (parts.length !== 3 || parts.some((part) => !part)) {
    return { ok: false, error: "OIDC logout_token must be a compact JWT", code: "oidc_logout_token_invalid" };
  }
  return { ok: true, value: normalized };
}

function readJsonPayload(request, { maxBytes, timeoutMs }) {
  if (!isJsonContentType(request.headers["content-type"])) {
    throw new ApiRequestError(415, "content-type must be application/json", { code: "content_type_invalid" });
  }
  const declaredLength = Number(request.headers["content-length"]);
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    throw new ApiRequestError(413, "request body exceeds the route limit", { code: "request_body_too_large" });
  }

  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;
    const timer = setTimeout(() => {
      fail(new ApiRequestError(408, "request body timed out", { code: "request_body_timeout" }));
      request.resume();
    }, timeoutMs);

    function cleanup() {
      clearTimeout(timer);
      request.off("data", onData);
      request.off("end", onEnd);
      request.off("error", onError);
      request.off("aborted", onAborted);
    }

    function fail(error) {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(error);
    }

    function onData(chunk) {
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        fail(new ApiRequestError(413, "request body exceeds the route limit", { code: "request_body_too_large" }));
        request.resume();
        return;
      }
      chunks.push(chunk);
    }

    function onEnd() {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      const raw = Buffer.concat(chunks);
      if (raw.length === 0) {
        resolve({ value: {}, raw });
        return;
      }
      try {
        resolve({ value: JSON.parse(raw.toString("utf8")), raw });
      } catch {
        reject(new ApiRequestError(400, "request body is not valid JSON", { code: "json_invalid" }));
      }
    }

    function onError() {
      fail(new ApiRequestError(400, "request body could not be read", { code: "request_body_read_failed" }));
    }

    function onAborted() {
      fail(new ApiRequestError(400, "request body was aborted", { code: "request_body_aborted" }));
    }

    request.on("data", onData);
    request.on("end", onEnd);
    request.on("error", onError);
    request.on("aborted", onAborted);
  });
}

function readTextPayload(request, { maxBytes, timeoutMs }) {
  const declaredLength = Number(request.headers["content-length"]);
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    throw new ApiRequestError(413, "request body exceeds the route limit", { code: "request_body_too_large" });
  }

  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;
    const timer = setTimeout(() => {
      fail(new ApiRequestError(408, "request body timed out", { code: "request_body_timeout" }));
      request.resume();
    }, timeoutMs);

    function cleanup() {
      clearTimeout(timer);
      request.off("data", onData);
      request.off("end", onEnd);
      request.off("error", onError);
      request.off("aborted", onAborted);
    }

    function fail(error) {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(error);
    }

    function onData(chunk) {
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        fail(new ApiRequestError(413, "request body exceeds the route limit", { code: "request_body_too_large" }));
        request.resume();
        return;
      }
      chunks.push(chunk);
    }

    function onEnd() {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks).toString("utf8"));
    }

    function onError() {
      fail(new ApiRequestError(400, "request body could not be read", { code: "request_body_read_failed" }));
    }

    function onAborted() {
      fail(new ApiRequestError(400, "request body was aborted", { code: "request_body_aborted" }));
    }

    request.on("data", onData);
    request.on("end", onEnd);
    request.on("error", onError);
    request.on("aborted", onAborted);
  });
}

function sendJson(response, statusCode, body, headers = {}) {
  response.writeHead(statusCode, responseHeaders({ "content-type": "application/json", ...headers }));
  response.end(`${JSON.stringify(body)}\n`);
}

function sendProviderJson(response, statusCode, body, encoded = null) {
  response.writeHead(statusCode, {
    "cache-control": "no-store",
    "content-type": "application/json",
    "x-content-type-options": "nosniff",
  });
  response.end(encoded ?? JSON.stringify(body));
}

function authFailureHeaders(auth) {
  return auth?.cookies ? { "set-cookie": auth.cookies } : {};
}

function sendText(response, statusCode, body, headers = {}) {
  response.writeHead(statusCode, responseHeaders({ "content-type": "text/plain; charset=utf-8", ...headers }));
  response.end(body);
}

function normalizeApiAuthConfig(env) {
  const labOptOut = String(env.HEXSHIELD_AUTH_LAB_OPT_OUT ?? "false").toLowerCase() === "true";
  const fixtureLabEnabled = String(env.HEXSHIELD_AUTH_FIXTURE_LAB ?? "false").toLowerCase() === "true";
  const deploymentProfile = normalizeDeploymentProfile(env);
  const bindHost = String(env.HEXSHIELD_API_BIND_HOST ?? "").trim();
  const effectiveEnv = {
    ...env,
    HEXSHIELD_AUTH_REQUIRED: env.HEXSHIELD_AUTH_REQUIRED ?? "true",
  };
  const config = normalizeAuthConfig(effectiveEnv);
  if (!config.ok) {
    return config;
  }
  if (!config.auth_required && !labOptOut) {
    return {
      ok: false,
      statusCode: 500,
      error: "authentication can only be disabled with HEXSHIELD_AUTH_LAB_OPT_OUT=true",
    };
  }
  if (config.mode === "fixture") {
    if (!fixtureLabEnabled) {
      return {
        ok: false,
        statusCode: 500,
        error: "fixture authentication requires HEXSHIELD_AUTH_FIXTURE_LAB=true",
      };
    }
    if (!isLabDeploymentProfile(deploymentProfile)) {
      return {
        ok: false,
        statusCode: 500,
        error: "fixture authentication requires HEXSHIELD_DEPLOYMENT_PROFILE=lab or another explicit local lab profile",
      };
    }
    if (!isLoopbackBindHost(bindHost)) {
      return {
        ok: false,
        statusCode: 500,
        error: "fixture authentication requires HEXSHIELD_API_BIND_HOST to be loopback",
      };
    }
  }
  return {
    ...config,
    lab_opt_out: labOptOut,
    fixture_lab: fixtureLabEnabled,
    deployment_profile: deploymentProfile || null,
    api_bind_host: bindHost || null,
  };
}

function normalizeDeploymentProfile(env) {
  return String(env.HEXSHIELD_DEPLOYMENT_PROFILE ?? env.HEXSHIELD_ENVIRONMENT ?? env.NODE_ENV ?? "").trim().toLowerCase();
}

function isLabDeploymentProfile(profile) {
  return new Set(["dev", "development", "dev-local", "lab", "local", "test", "ci"]).has(profile);
}

function isLoopbackBindHost(host) {
  const normalized = String(host ?? "").trim().toLowerCase();
  return normalized === "127.0.0.1" || normalized === "::1" || normalized === "localhost";
}

function normalizeJsonLimits(env) {
  const timeoutMs = boundedInteger(env.HEXSHIELD_API_JSON_TIMEOUT_MS, 5000, 25, 30_000);
  return Object.freeze({
    auth: { maxBytes: 16 * 1024, timeoutMs },
    application: { maxBytes: 32 * 1024, timeoutMs },
    certificate: { maxBytes: 16 * 1024, timeoutMs },
    dns: { maxBytes: 16 * 1024, timeoutMs },
    probe: { maxBytes: 128 * 1024, timeoutMs },
  });
}

function isJsonContentType(value) {
  if (typeof value !== "string") {
    return false;
  }
  const mediaType = value.split(";", 1)[0].trim().toLowerCase();
  return mediaType === "application/json" || (mediaType.startsWith("application/") && mediaType.endsWith("+json"));
}

function isFormContentType(value) {
  if (typeof value !== "string") {
    return false;
  }
  return value.split(";", 1)[0].trim().toLowerCase() === "application/x-www-form-urlencoded";
}

function responseHeaders(headers) {
  return { ...SECURITY_HEADERS, ...headers };
}

function boundedInteger(value, fallback, minimum, maximum) {
  const number = Number(value ?? fallback);
  return Number.isInteger(number) && number >= minimum && number <= maximum ? number : fallback;
}

function parseRequestUrl(requestUrl) {
  try {
    return new URL(String(requestUrl ?? ""), "https://hexshield.local");
  } catch {
    throw new ApiRequestError(400, "request route is invalid", { code: "route_invalid" });
  }
}

function normalizeProbeDomain(value) {
  if (typeof value !== "string") {
    return null;
  }
  const domain = value.trim().toLowerCase().replace(/\.$/, "");
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(domain)
    ? domain
    : null;
}

function paginationOptions(url) {
  const limitValue = url.searchParams.get("limit");
  return {
    limit: limitValue === null ? 100 : Number(limitValue),
    cursor: url.searchParams.get("cursor"),
  };
}

function dashboardOverviewPageOptions(options = {}, maxLimit = 10) {
  const requestedLimit = Number(options.limit);
  return {
    ...options,
    limit: Number.isFinite(requestedLimit) ? Math.min(requestedLimit, maxLimit) : maxLimit,
  };
}

async function findProbeTarget(pool, domain) {
  const result = await pool.query(
    `SELECT a.id, a.domain, a.current_generation, a.gateway_cluster, a.backend_transport_mode, a.health_check_path, g.desired_state
     FROM applications a
     LEFT JOIN application_generations g
       ON g.application_id = a.id
      AND g.generation = a.current_generation
     WHERE a.domain = $1`,
    [domain],
  );
  if (result.rowCount === 0) {
    return null;
  }
  const row = result.rows[0];
  const desiredState = row.desired_state ?? {};
  return {
    id: row.id,
    domain: row.domain,
    current_generation: row.current_generation,
    gateway_cluster: row.gateway_cluster,
    backend_transport_mode: row.backend_transport_mode,
    health_check_path: row.health_check_path ?? "/",
    expected_xds_snapshot_version:
      desiredState.gateway_runtime_ack?.xds?.expected_snapshot_version
      ?? desiredState.xds?.snapshot_version
      ?? `${row.gateway_cluster}-v${row.current_generation}`,
    expected_sds_gateway_secret_version:
      desiredState.gateway_runtime_ack?.sds?.expected_gateway_secret_version
      ?? desiredState.sds?.gateway_secret_version
      ?? `${row.gateway_cluster}-sds-v${row.current_generation}`,
  };
}

class ApiRequestError extends Error {
  constructor(statusCode, publicMessage, { code = "request_invalid", closeConnection = statusCode === 408 || statusCode === 413 } = {}) {
    super(publicMessage);
    this.statusCode = statusCode;
    this.publicMessage = publicMessage;
    this.code = code;
    this.closeConnection = closeConnection;
  }
}

async function operationsSummary(pool) {
  const result = await pool.query(`
    SELECT
      (SELECT count(*)::int FROM applications) AS applications,
      (SELECT count(*)::int FROM certificate_requests) AS certificate_requests,
      (SELECT count(*)::int FROM certificate_versions) AS certificate_versions,
      (SELECT count(*)::int FROM application_activation_events) AS activation_events,
      (SELECT count(*)::int FROM outbox_events WHERE status = 'PENDING') AS outbox_pending,
      (SELECT count(*)::int FROM outbox_events WHERE status = 'PROCESSED') AS outbox_processed,
      (SELECT count(*)::int FROM outbox_events WHERE status = 'DEAD_LETTER') AS outbox_dead_letter,
      (SELECT COALESCE(EXTRACT(EPOCH FROM (now() - min(created_at))), 0)
         FROM outbox_events WHERE status = 'PENDING') AS oldest_pending_seconds,
      (SELECT count(*)::int FROM audit_events) AS audit_events
  `);
  return { operations: result.rows[0] };
}

async function prometheusMetrics(pool, apiMetrics = createApiMetrics()) {
  const { operations } = await operationsSummary(pool);
  const metrics = [
    ["hexshield_applications_total", "Persisted HexShield applications.", operations.applications],
    ["hexshield_certificate_requests_total", "Persisted certificate requests.", operations.certificate_requests],
    ["hexshield_certificate_versions_total", "Persisted certificate versions.", operations.certificate_versions],
    ["hexshield_activation_events_total", "Persisted activation events.", operations.activation_events],
    ["hexshield_outbox_pending_total", "Pending control-plane outbox events.", operations.outbox_pending],
    ["hexshield_outbox_processed_total", "Processed control-plane outbox events.", operations.outbox_processed],
    ["hexshield_outbox_dead_letter_total", "Dead-lettered control-plane outbox events.", operations.outbox_dead_letter],
    ["hexshield_outbox_oldest_pending_seconds", "Age of the oldest pending control-plane outbox event.", operations.oldest_pending_seconds],
    ["hexshield_audit_events_total", "Persisted audit events.", operations.audit_events],
    ["hexshield_database_pool_total", "Configured PostgreSQL pool connections.", pool.totalCount],
    ["hexshield_database_pool_idle", "Idle PostgreSQL pool connections.", pool.idleCount],
    ["hexshield_database_pool_waiting", "Requests waiting for a PostgreSQL connection.", pool.waitingCount],
  ];
  const lines = [
    "# HELP hexshield_metrics_info Static evidence-gate metadata for the HexShield API metrics endpoint.",
    "# TYPE hexshield_metrics_info gauge",
    'hexshield_metrics_info{contains_live_hexdns_evidence="false",contains_human_qa_signoff="false",production_ready_claim="false"} 1',
  ];
  for (const [name, help, value] of metrics) {
    lines.push(`# HELP ${name} ${help}`);
    lines.push(`# TYPE ${name} gauge`);
    lines.push(`${name} ${safeMetricNumber(value)}`);
  }
  lines.push(...apiMetrics.renderPrometheus());
  return `${lines.join("\n")}\n`;
}

function createApiMetrics() {
  const buckets = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5];
  const series = new Map();
  return {
    observe(method, route, statusCode, started) {
      const elapsedSeconds = Number(process.hrtime.bigint() - started) / 1e9;
      const statusClass = `${Math.floor(Number(statusCode) / 100)}xx`;
      const key = `${method}|${route}|${statusClass}`;
      const current = series.get(key) ?? {
        method,
        route,
        statusClass,
        count: 0,
        sum: 0,
        bucketCounts: buckets.map(() => 0),
      };
      current.count += 1;
      current.sum += elapsedSeconds;
      buckets.forEach((upperBound, index) => {
        if (elapsedSeconds <= upperBound) {
          current.bucketCounts[index] += 1;
        }
      });
      series.set(key, current);
    },
    renderPrometheus() {
      const lines = [
        "# HELP hexshield_api_request_duration_seconds API request duration by bounded route and status class.",
        "# TYPE hexshield_api_request_duration_seconds histogram",
        "# HELP hexshield_api_requests_total API requests by bounded route and status class.",
        "# TYPE hexshield_api_requests_total counter",
      ];
      for (const current of series.values()) {
        const labels = `method="${metricLabel(current.method)}",route="${metricLabel(current.route)}",status_class="${metricLabel(current.statusClass)}"`;
        buckets.forEach((upperBound, index) => {
          lines.push(`hexshield_api_request_duration_seconds_bucket{${labels},le="${upperBound}"} ${current.bucketCounts[index]}`);
        });
        lines.push(`hexshield_api_request_duration_seconds_bucket{${labels},le="+Inf"} ${current.count}`);
        lines.push(`hexshield_api_request_duration_seconds_sum{${labels}} ${current.sum.toFixed(6)}`);
        lines.push(`hexshield_api_request_duration_seconds_count{${labels}} ${current.count}`);
        lines.push(`hexshield_api_requests_total{${labels}} ${current.count}`);
      }
      return lines;
    },
  };
}

function metricRoute(requestUrl) {
  let path = "/invalid-route";
  try {
    path = new URL(String(requestUrl ?? ""), "https://hexshield.local").pathname;
  } catch {
    // Keep metrics bounded if the HTTP parser accepted an invalid target.
  }
  return path
    .replaceAll(/[0-9a-f]{8}-[0-9a-f-]{27,}/gi, ":id")
    .replaceAll(/^\/api\/v1\/applications\/[^/]+/g, "/api/v1/applications/:id");
}

function metricLabel(value) {
  return String(value).replaceAll("\\", "\\\\").replaceAll("\"", "\\\"");
}

function safeMetricNumber(value) {
  const number = Number(value);
  return Number.isFinite(number) && number >= 0 ? number : 0;
}

async function identitySummary(pool, authConfig, policyRuntime) {
  const auth = {
    mode: authConfig.mode,
    required: authConfig.auth_required,
    csrf_required: authConfig.csrf_required,
  };
  const emptyCounts = {
    total_sessions: 0,
    active_sessions: 0,
    revoked_sessions: 0,
    expired_sessions: 0,
    managed_device_sessions: 0,
    revoked_device_sessions: 0,
  };
  try {
    const result = await pool.query(`
      SELECT
        count(*)::int AS total_sessions,
        count(*) FILTER (
          WHERE revoked_at IS NULL
            AND expires_at > now()
            AND COALESCE(last_seen_at, created_at) + (idle_timeout_seconds * interval '1 second') > now()
        )::int AS active_sessions,
        count(*) FILTER (WHERE revoked_at IS NOT NULL)::int AS revoked_sessions,
        count(*) FILTER (
          WHERE revoked_at IS NULL
            AND (expires_at <= now() OR COALESCE(last_seen_at, created_at) + (idle_timeout_seconds * interval '1 second') <= now())
        )::int AS expired_sessions,
        count(*) FILTER (WHERE device_managed = true)::int AS managed_device_sessions,
        count(*) FILTER (WHERE device_revoked = true)::int AS revoked_device_sessions
      FROM bff_sessions
    `);
    return {
      auth,
      policy: { ...publicPolicyRuntime(policyRuntime), persistence: await getPolicyAuditSummary(pool) },
      sessions: { ...emptyCounts, ...(result.rows[0] ?? {}) },
      local_users: await localAdminUserSummary(pool),
    };
  } catch {
    return {
      auth,
      policy: publicPolicyRuntime(policyRuntime),
      sessions: emptyCounts,
      local_users: await localAdminUserSummary(pool),
    };
  }
}

async function localAdminUserSummary(pool) {
  const unavailable = {
    available: false,
    total_users: 0,
    enabled_users: 0,
    disabled_users: 0,
    users: [],
  };
  try {
    const counts = await pool.query(`
      SELECT
        count(*)::int AS total_users,
        count(*) FILTER (WHERE disabled_at IS NULL)::int AS enabled_users,
        count(*) FILTER (WHERE disabled_at IS NOT NULL)::int AS disabled_users
      FROM local_admin_users
    `);
    const users = await pool.query(`
      SELECT username, display_name, roles, mfa_level,
             disabled_at IS NOT NULL AS disabled,
             last_login_at, created_at
      FROM local_admin_users
      ORDER BY created_at DESC, username ASC
      LIMIT 25
    `);
    return {
      available: true,
      total_users: counts.rows[0]?.total_users ?? 0,
      enabled_users: counts.rows[0]?.enabled_users ?? 0,
      disabled_users: counts.rows[0]?.disabled_users ?? 0,
      users: users.rows.map(publicLocalAdminUser),
    };
  } catch {
    return unavailable;
  }
}

function publicLocalAdminUser(row = {}) {
  return {
    username: safeAuditIdentity(row.username) ?? "unknown",
    display_name: safePublicDisplayName(row.display_name) ?? "HexShield user",
    roles: safePublicRoleList(row.roles),
    mfa_level: safeAuditCode(row.mfa_level) ?? "unknown",
    disabled: row.disabled === true,
    last_login_at: safeOptionalIsoLike(row.last_login_at),
    created_at: safeOptionalIsoLike(row.created_at),
  };
}

function sendHtml(response, body, statusCode = 200, headers = {}) {
  response.writeHead(statusCode, responseHeaders({ "content-type": "text/html; charset=utf-8", ...headers }));
  response.end(body);
}

function sendRedirect(response, location, headers = {}) {
  response.writeHead(303, responseHeaders({ location, ...headers }));
  response.end();
}

function loginHtml(authConfig, message = null) {
  const mode = authConfig.mode;
  const status = authConfig.auth_required
    ? `Authentication mode: ${mode}`
    : "Authentication is disabled for this explicit lab instance.";
  const action = loginActionHtml(authConfig);
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HexShield Login</title>
  <style>
    :root { color-scheme: light; --ink: #17202a; --muted: #52606d; --line: #d7dee8; --surface: #ffffff; --page: #f7f8fa; --primary: #0f766e; --bad: #9f1239; }
    body { font-family: system-ui, sans-serif; margin: 0; color: var(--ink); background: var(--page); }
    main { max-width: 460px; margin: 9vh auto; padding: 0 18px; }
    section { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 22px; }
    h1 { margin: 0 0 8px; }
    p { color: var(--muted); line-height: 1.45; }
    .error { color: var(--bad); font-weight: 700; }
    form { display: grid; gap: 10px; margin-top: 16px; }
    label { display: grid; gap: 4px; font-weight: 700; color: var(--muted); }
    input, select, button, a.button { font: inherit; min-height: 42px; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; }
    button, a.button { display: inline-grid; place-items: center; background: var(--primary); color: white; border-color: var(--primary); font-weight: 700; text-decoration: none; cursor: pointer; }
  </style>
</head>
<body>
  <main>
    <section aria-labelledby="login-heading">
      <h1 id="login-heading">HexShield Login</h1>
      <p>${escapeHtml(status)}</p>
      ${message ? `<p class="error">${escapeHtml(message)}</p>` : ""}
      ${action}
    </section>
  </main>
</body>
</html>`;
}

function loginActionHtml(authConfig) {
  if (!authConfig.auth_required) {
    return '<a class="button" href="/dashboard">Open dashboard</a>';
  }
  if (authConfig.mode === "oidc") {
    return '<a class="button" href="/login/oidc">Continue with identity provider</a>';
  }
  if (authConfig.mode === "local") {
    return `<form method="post" action="/login/local" aria-label="Local HexShield login">
      <label>Email
        <input name="username" type="email" autocomplete="username" required>
      </label>
      <label>Password
        <input name="password" type="password" autocomplete="current-password" required>
      </label>
      <button type="submit">Enter HexShield</button>
    </form>`;
  }
  if (authConfig.mode === "fixture") {
    return `<form method="post" action="/login/fixture" aria-label="Lab fixture login">
      <label>Email
        <input name="user_id" type="email" value="operator@example.test" autocomplete="username" required>
      </label>
      <label>Role
        <select name="role" required>
          <option value="operator">Operator</option>
          <option value="admin">Admin</option>
          <option value="viewer">Viewer</option>
        </select>
      </label>
      <input type="hidden" name="mfa_level" value="step_up">
      <input type="hidden" name="device_managed" value="true">
      <button type="submit">Enter HexShield</button>
    </form>`;
  }
  return '<p class="error">No browser login method is configured.</p>';
}

function normalizeFixtureLoginForm(form = {}) {
  const userId = normalizeBodyString(form.user_id) ?? "operator@example.test";
  const role = normalizeBodyString(form.role) ?? "operator";
  const mfaLevel = normalizeBodyString(form.mfa_level) ?? "step_up";
  return {
    user_id: userId,
    oidc_subject: `fixture:${userId}`,
    roles: [role],
    mfa_level: mfaLevel,
    device_managed: form.device_managed === "true",
    authorized_applications: ["*"],
    authorized_application_domains: ["*"],
    authorized_environments: ["*"],
    authorized_sites: ["*"],
    approval_subjects: [userId],
  };
}

async function createPolicyRuntime(env) {
  const mode = env.HEXSHIELD_POLICY_MODE ?? "disabled";
  const required = String(env.HEXSHIELD_POLICY_REQUIRED ?? "false").toLowerCase() === "true";
  if (!["disabled", "fixture", "opa"].includes(mode)) {
    throw new Error("unsupported policy mode");
  }
  if (mode === "disabled") {
    return { mode, required, store: null, active: null };
  }
  if (mode === "opa") {
    const store = await createExternalOpaDecisionStore(env);
    return {
      mode,
      required,
      store,
      active: null,
      contains_live_opa_evidence: false,
      contains_external_opa_runtime_evidence: true,
    };
  }
  const keys = generateKeyPairSync("ed25519");
  const issuedAt = new Date();
  const expiresAt = new Date(issuedAt.getTime() + 60 * 60 * 1000);
  const version = fixturePolicyVersion(env, issuedAt);
  const store = createPolicyBundleStore({
    trustedKeys: { "fixture-policy-key-v1": keys.publicKey },
    now: () => new Date(),
  });
  const bundle = createSignedPolicyBundle({
    keyId: "fixture-policy-key-v1",
    signingKey: keys.privateKey,
    payload: {
      bundle_type: "OPA_SIGNED_BUNDLE",
      version,
      issued_at: issuedAt.toISOString(),
      expires_at: expiresAt.toISOString(),
      policy: {
        default_allow: false,
        allowed_actions: protectedPolicyActions(),
        allowed_resources: protectedPolicyResources(),
        required_roles: ["operator"],
        mfa_required: true,
        managed_device_required: true,
      },
    },
  });
  const applied = store.applyBundle(bundle);
  if (!applied.ok) {
    throw new Error("fixture policy bundle failed verification");
  }
  return { mode, required, store, active: applied.active, contains_live_opa_evidence: false };
}

function fixturePolicyVersion(env, issuedAt) {
  const configured = String(env.HEXSHIELD_POLICY_FIXTURE_VERSION ?? "").trim();
  if (!configured) {
    return "fixture-policy-v1";
  }
  if (String(env.HEXSHIELD_POLICY_FIXTURE_VERSION_EXACT ?? "false").toLowerCase() === "true") {
    return configured;
  }
  const stamp = issuedAt.toISOString().replace(/[-:TZ.]/g, "").slice(0, 14);
  return `${configured}-${stamp}`;
}

function publicPolicyRuntime(policyRuntime) {
  return {
    mode: policyRuntime.mode,
    required: policyRuntime.required,
    active: policyRuntime.store?.state().active ?? null,
    contains_live_opa_evidence: policyRuntime.contains_live_opa_evidence === true,
    contains_external_opa_runtime_evidence: policyRuntime.contains_external_opa_runtime_evidence === true,
    external_decision: policyRuntime.store?.state().external_decision ?? null,
  };
}

function policyDecisionInput({ session, request, routeContext, requestUrl }) {
  return {
    roles: session.roles,
    effective_roles: effectiveAuthorizationRoles(session.roles),
    mfa_level: session.mfa_level,
    device_managed: session.device_managed === true,
    device_revoked: session.device_revoked === true,
    workload_identity: normalizeAuthorizationContext(session.authorization_context).workload_identity,
    action: routeContext?.action ?? null,
    method: routeContext?.method ?? request.method,
    route: requestUrl.pathname,
    resource_type: routeContext?.resource_type ?? null,
    resource_id: routeContext?.resource_id ?? null,
    resource: routeContext?.resource ?? null,
  };
}

export function protectedPolicyActions() {
  return [
    "activation.read",
    "audit.export.read",
    "activations.read",
    "application.delete",
    "application.disable",
    "application.enable",
    "application.read",
    "application.reconcile",
    "application.update",
    "applications.read",
    "applications.register",
    "certificate.request",
    "certificates.read",
    "dashboard.read",
    "gateways.read",
    "hexdns_credentials.read",
    "hexdns_credentials.validate",
    "hexdns_credentials.write",
    "hexdns_application_record.request",
    "identity.local_users.manage",
    "identity.read",
    "identity.sessions.revoke",
    "manual_dns.observe",
    "manual_dns.request",
    "metrics.read",
    "operations.read",
    "policy.audit.read",
    "policy.read",
  ];
}

export function protectedPolicyResources() {
  return [
    "activation_collection:*",
    "audit_export:*",
    "application:*",
    "application_collection:*",
    "certificate_collection:*",
    "dashboard:*",
    "gateway_collection:*",
    "hexdns_integration:*",
    "identity:*",
    "metrics:*",
    "operations:*",
    "policy:*",
    "policy_audit:*",
  ];
}

export function protectedOperationCatalog() {
  return [
    { method: "GET", path: "/metrics", action: "metrics.read", resource_type: "metrics", mutation: false, approval: false },
    { method: "GET", path: "/dashboard", action: "dashboard.read", resource_type: "dashboard", mutation: false, approval: false },
    { method: "GET", path: "/dashboard/applications", action: "applications.read", resource_type: "application_collection", mutation: false, approval: false },
    { method: "GET", path: "/dashboard/applications/new", action: "applications.register", resource_type: "application_collection", mutation: false, approval: false },
    { method: "GET", path: "/dashboard/applications/:id", action: "application.read", resource_type: "application", mutation: false, approval: false },
    { method: "GET", path: "/dashboard/gateways", action: "gateways.read", resource_type: "gateway_collection", mutation: false, approval: false },
    { method: "GET", path: "/dashboard/certificates", action: "certificates.read", resource_type: "certificate_collection", mutation: false, approval: false },
    { method: "GET", path: "/dashboard/dns", action: "activations.read", resource_type: "activation_collection", mutation: false, approval: false },
    { method: "GET", path: "/dashboard/integrations/hexdns", action: "hexdns_credentials.read", resource_type: "hexdns_integration", mutation: false, approval: false },
    { method: "GET", path: "/dashboard/audit", action: "audit.export.read", resource_type: "audit_export", mutation: false, approval: false },
    { method: "GET", path: "/dashboard/access", action: "identity.read", resource_type: "identity", mutation: false, approval: false },
    { method: "GET", path: "/api/v1/policies/runtime", action: "policy.read", resource_type: "policy", mutation: false, approval: false },
    { method: "GET", path: "/api/v1/policies/audit", action: "policy.audit.read", resource_type: "policy_audit", mutation: false, approval: false },
    { method: "GET", path: "/api/v1/audit/events/export", action: "audit.export.read", resource_type: "audit_export", mutation: false, approval: false },
    { method: "GET", path: "/api/v1/identity/summary", action: "identity.read", resource_type: "identity", mutation: false, approval: false },
    { method: "POST", path: "/api/v1/identity/sessions/revoke", action: "identity.sessions.revoke", resource_type: "identity", mutation: true, approval: "production_like" },
    { method: "POST", path: "/dashboard/identity/sessions/revoke", action: "identity.sessions.revoke", resource_type: "identity", mutation: true, approval: "production_like" },
    { method: "POST", path: "/dashboard/identity/local-users", action: "identity.local_users.manage", resource_type: "identity", mutation: true, approval: "production_like" },
    { method: "POST", path: "/dashboard/integrations/hexdns/credentials", action: "hexdns_credentials.write", resource_type: "hexdns_integration", mutation: true, approval: "production_like" },
    { method: "POST", path: "/dashboard/integrations/hexdns/validate", action: "hexdns_credentials.validate", resource_type: "hexdns_integration", mutation: false, approval: false },
    { method: "POST", path: "/dashboard/applications", action: "applications.register", resource_type: "application_collection", mutation: true, approval: "production_like" },
    { method: "POST", path: "/dashboard/applications/:id/update", action: "application.update", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/dashboard/applications/:id/enable", action: "application.enable", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/dashboard/applications/:id/disable", action: "application.disable", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/dashboard/applications/:id/delete", action: "application.delete", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/dashboard/applications/:id/reconcile", action: "application.reconcile", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/dashboard/applications/:id/certificates", action: "certificate.request", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "GET", path: "/api/v1/applications", action: "applications.read", resource_type: "application_collection", mutation: false, approval: false },
    { method: "POST", path: "/api/v1/applications", action: "applications.register", resource_type: "application_collection", mutation: true, approval: "production_like" },
    { method: "GET", path: "/api/v1/operations/summary", action: "operations.read", resource_type: "operations", mutation: false, approval: false },
    { method: "GET", path: "/api/v1/gateways", action: "gateways.read", resource_type: "gateway_collection", mutation: false, approval: false },
    { method: "GET", path: "/api/v1/certificates", action: "certificates.read", resource_type: "certificate_collection", mutation: false, approval: false },
    { method: "GET", path: "/api/v1/activations", action: "activations.read", resource_type: "activation_collection", mutation: false, approval: false },
    { method: "GET", path: "/api/v1/applications/:id", action: "application.read", resource_type: "application", mutation: false, approval: false },
    { method: "PATCH", path: "/api/v1/applications/:id", action: "application.update", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "DELETE", path: "/api/v1/applications/:id", action: "application.delete", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "GET", path: "/api/v1/applications/:id/activation", action: "activation.read", resource_type: "application", mutation: false, approval: false },
    { method: "POST", path: "/api/v1/applications/:id/enable", action: "application.enable", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/api/v1/applications/:id/disable", action: "application.disable", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/api/v1/applications/:id/reconcile", action: "application.reconcile", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/api/v1/applications/:id/certificates", action: "certificate.request", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/api/v1/applications/:id/dns/manual-request", action: "manual_dns.request", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/api/v1/applications/:id/dns/manual-observations", action: "manual_dns.observe", resource_type: "application", mutation: true, approval: "production_like" },
    { method: "POST", path: "/api/v1/applications/:id/dns/hexdns-application-records", action: "hexdns_application_record.request", resource_type: "application", mutation: true, approval: "production_like" },
  ];
}

export function protectedRouteContext(method, pathname) {
  const route = `${method.toUpperCase()} ${pathname}`;
  if (method === "GET" && pathname === "/metrics") {
    return routeContext({ method, route, action: "metrics.read", resourceType: "metrics" });
  }
  if (method === "GET" && pathname === "/dashboard") {
    return routeContext({ method, route, action: "dashboard.read", resourceType: "dashboard" });
  }
  if (method === "GET" && pathname === "/dashboard/applications") {
    return routeContext({ method, route, action: "applications.read", resourceType: "application_collection" });
  }
  if (method === "GET" && pathname === "/dashboard/applications/new") {
    return routeContext({
      method,
      route,
      action: "applications.register",
      resourceType: "application_collection",
      requiredRoles: ["operator"],
    });
  }
  if (method === "GET" && pathname === "/dashboard/gateways") {
    return routeContext({ method, route, action: "gateways.read", resourceType: "gateway_collection" });
  }
  if (method === "GET" && pathname === "/dashboard/certificates") {
    return routeContext({ method, route, action: "certificates.read", resourceType: "certificate_collection" });
  }
  if (method === "GET" && pathname === "/dashboard/dns") {
    return routeContext({ method, route, action: "activations.read", resourceType: "activation_collection" });
  }
  if (method === "GET" && pathname === "/dashboard/integrations/hexdns") {
    return routeContext({
      method,
      route,
      action: "hexdns_credentials.read",
      resourceType: "hexdns_integration",
      requiredRoles: ["admin", "operator"],
    });
  }
  if (method === "GET" && pathname === "/dashboard/audit") {
    return routeContext({
      method,
      route,
      action: "audit.export.read",
      resourceType: "audit_export",
      requiredRoles: ["operator", "security_reviewer", "auditor"],
    });
  }
  if (method === "GET" && pathname === "/dashboard/access") {
    return routeContext({ method, route, action: "identity.read", resourceType: "identity" });
  }
  const dashboardApplicationRead = pathname.match(/^\/dashboard\/applications\/([^/]+)$/);
  if (method === "GET" && dashboardApplicationRead) {
    return routeContext({
      method,
      route: "GET /dashboard/applications/:id",
      action: "application.read",
      resourceType: "application",
      resourceId: dashboardApplicationRead[1],
    });
  }
  if (method === "GET" && pathname === "/api/v1/policies/runtime") {
    return routeContext({ method, route, action: "policy.read", resourceType: "policy" });
  }
  if (method === "GET" && pathname === "/api/v1/policies/audit") {
    return routeContext({ method, route, action: "policy.audit.read", resourceType: "policy_audit" });
  }
  if (method === "GET" && pathname === "/api/v1/audit/events/export") {
    return routeContext({
      method,
      route,
      action: "audit.export.read",
      resourceType: "audit_export",
      requiredRoles: ["operator", "security_reviewer", "auditor"],
    });
  }
  if (method === "GET" && pathname === "/api/v1/identity/summary") {
    return routeContext({ method, route, action: "identity.read", resourceType: "identity" });
  }
  if (method === "POST" && pathname === "/api/v1/identity/sessions/revoke") {
    return routeContext({
      method,
      route,
      action: "identity.sessions.revoke",
      resourceType: "identity",
      mutation: true,
      requiredMfa: true,
      requiredStepUp: true,
    });
  }
  if (method === "POST" && pathname === "/dashboard/identity/sessions/revoke") {
    return routeContext({
      method,
      route,
      action: "identity.sessions.revoke",
      resourceType: "identity",
      mutation: true,
      requiredMfa: true,
      requiredStepUp: true,
    });
  }
  if (method === "POST" && pathname === "/dashboard/identity/local-users") {
    return routeContext({
      method,
      route,
      action: "identity.local_users.manage",
      resourceType: "identity",
      mutation: true,
      requiredRoles: ["admin"],
      requiredMfa: true,
      requiredStepUp: true,
    });
  }
  if (method === "POST" && pathname === "/dashboard/integrations/hexdns/credentials") {
    return routeContext({
      method,
      route,
      action: "hexdns_credentials.write",
      resourceType: "hexdns_integration",
      mutation: true,
      requiredRoles: ["admin", "operator"],
      requiredMfa: true,
      requiredStepUp: true,
    });
  }
  if (method === "POST" && pathname === "/dashboard/integrations/hexdns/validate") {
    return routeContext({
      method,
      route,
      action: "hexdns_credentials.validate",
      resourceType: "hexdns_integration",
      requiredRoles: ["admin", "operator"],
    });
  }
  if (method === "POST" && pathname === "/dashboard/applications") {
    return routeContext({ method, route, action: "applications.register", resourceType: "application_collection", mutation: true });
  }
  const dashboardApplicationAction = pathname.match(/^\/dashboard\/applications\/([^/]+)\/(update|enable|disable|delete|reconcile|certificates)$/);
  if (method === "POST" && dashboardApplicationAction) {
    const [, applicationId, operation] = dashboardApplicationAction;
    const actions = {
      update: "application.update",
      enable: "application.enable",
      disable: "application.disable",
      delete: "application.delete",
      reconcile: "application.reconcile",
      certificates: "certificate.request",
    };
    return routeContext({
      method,
      route: `POST /dashboard/applications/:id/${operation}`,
      action: actions[operation],
      resourceType: "application",
      resourceId: applicationId,
      mutation: true,
    });
  }
  if (method === "GET" && pathname === "/api/v1/applications") {
    return routeContext({ method, route, action: "applications.read", resourceType: "application_collection" });
  }
  if (method === "POST" && pathname === "/api/v1/applications") {
    return routeContext({ method, route, action: "applications.register", resourceType: "application_collection", mutation: true });
  }
  if (method === "GET" && pathname === "/api/v1/operations/summary") {
    return routeContext({ method, route, action: "operations.read", resourceType: "operations" });
  }
  if (method === "GET" && pathname === "/api/v1/gateways") {
    return routeContext({ method, route, action: "gateways.read", resourceType: "gateway_collection" });
  }
  if (method === "GET" && pathname === "/api/v1/certificates") {
    return routeContext({ method, route, action: "certificates.read", resourceType: "certificate_collection" });
  }
  if (method === "GET" && pathname === "/api/v1/activations") {
    return routeContext({ method, route, action: "activations.read", resourceType: "activation_collection" });
  }
  const applicationChild = pathname.match(/^\/api\/v1\/applications\/([^/]+)(?:\/([^/]+)(?:\/([^/]+))?)?$/);
  if (!applicationChild) {
    return null;
  }
  const applicationId = applicationChild[1];
  const child = applicationChild[2] ?? "";
  const grandchild = applicationChild[3] ?? "";
  if (method === "GET" && child === "") {
    return routeContext({ method, route, action: "application.read", resourceType: "application", resourceId: applicationId });
  }
  if (method === "PATCH" && child === "") {
    return routeContext({ method, route, action: "application.update", resourceType: "application", resourceId: applicationId, mutation: true });
  }
  if (method === "DELETE" && child === "") {
    return routeContext({ method, route, action: "application.delete", resourceType: "application", resourceId: applicationId, mutation: true });
  }
  if (method === "GET" && child === "activation" && grandchild === "") {
    return routeContext({ method, route, action: "activation.read", resourceType: "application", resourceId: applicationId });
  }
  if (method === "POST" && child === "enable" && grandchild === "") {
    return routeContext({ method, route, action: "application.enable", resourceType: "application", resourceId: applicationId, mutation: true });
  }
  if (method === "POST" && child === "disable" && grandchild === "") {
    return routeContext({ method, route, action: "application.disable", resourceType: "application", resourceId: applicationId, mutation: true });
  }
  if (method === "POST" && child === "reconcile" && grandchild === "") {
    return routeContext({ method, route, action: "application.reconcile", resourceType: "application", resourceId: applicationId, mutation: true });
  }
  if (method === "POST" && child === "certificates" && grandchild === "") {
    return routeContext({ method, route, action: "certificate.request", resourceType: "application", resourceId: applicationId, mutation: true });
  }
  if (method === "POST" && child === "dns" && grandchild === "manual-request") {
    return routeContext({ method, route, action: "manual_dns.request", resourceType: "application", resourceId: applicationId, mutation: true });
  }
  if (method === "POST" && child === "dns" && grandchild === "manual-observations") {
    return routeContext({ method, route, action: "manual_dns.observe", resourceType: "application", resourceId: applicationId, mutation: true });
  }
  if (method === "POST" && child === "dns" && grandchild === "hexdns-application-records") {
    return routeContext({ method, route, action: "hexdns_application_record.request", resourceType: "application", resourceId: applicationId, mutation: true });
  }
  return null;
}

function routeContext({
  method,
  route,
  action,
  resourceType,
  resourceId = null,
  mutation = false,
  requiredRoles = null,
  requiredMfa = false,
  requiredStepUp = false,
}) {
  return {
    method: method.toUpperCase(),
    route,
    action,
    resource_type: resourceType,
    resource_id: resourceId,
    resource: `${resourceType}:${resourceId ?? "*"}`,
    required_roles: requiredRoles ?? (mutation ? ["operator"] : ["operator", "viewer", "security_reviewer"]),
    required_mfa: requiredMfa,
    required_step_up: requiredStepUp,
  };
}

export function authorizeProtectedRoute(session, routeContext) {
  if (!routeContext) {
    return { ok: false, reason: "ROUTE_CONTEXT_REQUIRED" };
  }
  const roles = new Set(effectiveAuthorizationRoles(session.roles));
  if (!routeContext.required_roles.some((role) => roles.has(role))) {
    return { ok: false, reason: "ROLE_NOT_ALLOWED_FOR_ACTION" };
  }
  if (routeContext.required_mfa && !["mfa", "step_up"].includes(session.mfa_level)) {
    return { ok: false, reason: "MFA_REQUIRED_FOR_ACTION" };
  }
  if (routeContext.required_step_up && !hasFreshStepUp(session)) {
    return { ok: false, reason: "STEP_UP_REQUIRED_FOR_ACTION" };
  }
  if (routeContext.resource_type === "application" && routeContext.resource_id) {
    const context = normalizeAuthorizationContext(session.authorization_context);
    if (context.applications.length > 0 && !scopeAllows(context.applications, routeContext.resource_id)) {
      return { ok: false, reason: "APPLICATION_SCOPE_DENIED", resource_id: routeContext.resource_id };
    }
  }
  return { ok: true };
}

function hasFreshStepUp(session, now = new Date()) {
  if (session?.mfa_level !== "step_up") {
    return false;
  }
  const expiresAt = session.step_up_expires_at ? new Date(session.step_up_expires_at) : null;
  return Boolean(expiresAt && !Number.isNaN(expiresAt.getTime()) && expiresAt > now);
}

function requestActor(session) {
  return session?.user_id || session?.oidc_subject || "api";
}

async function revokeSessionsIdempotently(pool, {
  idempotencyKey,
  actor,
  target,
  reason,
  currentSessionRevoked,
  correlationId = null,
  route = "POST /api/v1/identity/sessions/revoke",
}) {
  const action = "identity.sessions.revoke";
  const resource = "identity:sessions:revoke";
  const targetType = target.oidc_subject ? "oidc_subject" : "user_id";
  const storageKey = scopedIdempotencyStorageKey(idempotencyKey, { actor, action, resource });
  const hash = requestHash({
    action,
    target_type: targetType,
    target_value_hash: requestHash(target),
    reason,
  });
  const execute = async (client) => {
    const existing = await client.query("SELECT request_hash, response_body, status_code FROM idempotency_keys WHERE key = $1 FOR UPDATE", [
      storageKey,
    ]);
    if (existing.rowCount > 0) {
      const row = existing.rows[0];
      if (row.request_hash !== hash) {
        return { conflict: true };
      }
      return { statusCode: row.status_code, body: row.response_body };
    }
    const revoked = await revokeBffSessionsForSubject(client, {
      ...target,
      actor,
      reason,
    });
    if (!revoked.ok) {
      return {
        statusCode: revoked.statusCode,
        body: { error: revoked.error, code: "session_revoke_target_required" },
      };
    }
    const body = {
      ok: true,
      revoked_sessions: revoked.revoked_sessions,
      target_type: targetType,
      current_session_revoked: currentSessionRevoked,
    };
    await recordIdentitySessionRevokeSucceededEvent(client, {
      actor,
      correlationId,
      route,
      target,
      targetType,
      reason,
      body,
    });
    await client.query("INSERT INTO idempotency_keys (key, request_hash, response_body, status_code) VALUES ($1, $2, $3, $4)", [
      storageKey,
      hash,
      body,
      200,
    ]);
    return { statusCode: 200, body };
  };

  if (typeof pool.connect !== "function") {
    const result = await execute(pool);
    if (result.conflict) {
      await recordIdentityIdempotencyConflict(pool, { actor, correlationId, action, resource, targetType });
      return {
        statusCode: 409,
        body: { error: "Idempotency-Key was reused for a different request", code: "idempotency_key_conflict" },
      };
    }
    return result;
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await execute(client);
    if (result.conflict) {
      await client.query("ROLLBACK");
      await recordIdentityIdempotencyConflict(pool, { actor, correlationId, action, resource, targetType });
      return {
        statusCode: 409,
        body: { error: "Idempotency-Key was reused for a different request", code: "idempotency_key_conflict" },
      };
    }
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

const LOCAL_USER_EMAIL_PATTERN = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/;
const LOCAL_USER_ROLE_PATTERN = /^[a-z][a-z0-9_:-]{0,63}$/;
const LOCAL_USER_MFA_LEVELS = new Set(["none", "mfa", "step_up"]);

async function mutateLocalUserIdempotently(pool, {
  operation,
  idempotencyKey,
  actor,
  currentActor,
  correlationId = null,
  user = null,
  username = null,
  reason = null,
} = {}) {
  const action = "identity.local_users.manage";
  const normalizedOperation = normalizeLocalUserOperation(operation);
  const targetUsername = user?.username ?? username ?? null;
  const resource = `identity:local-users:${targetUsername ?? "create"}`;
  const storageKey = scopedIdempotencyStorageKey(idempotencyKey, { actor, action, resource });
  const hash = requestHash({
    action,
    operation: normalizedOperation,
    target_hash: targetUsername ? hashToken(targetUsername) : null,
    credential_fingerprint: user?.credential ? hashToken(user.credential) : null,
    display_name: user?.display_name ?? null,
    roles: user?.roles ?? null,
    mfa_level: user?.mfa_level ?? null,
    reason_hash: reason ? hashToken(reason) : null,
  });
  const execute = async (client) => {
    const existing = await client.query("SELECT request_hash, response_body, status_code FROM idempotency_keys WHERE key = $1 FOR UPDATE", [
      storageKey,
    ]);
    if (existing.rowCount > 0) {
      const row = existing.rows[0];
      if (row.request_hash !== hash) {
        return { conflict: true };
      }
      return { statusCode: row.status_code, body: row.response_body };
    }
    let body;
    if (normalizedOperation === "create") {
      const passwordHash = hashLocalPassword(user.credential);
      const inserted = await client.query(
        `INSERT INTO local_admin_users (username, email, display_name, password_hash, roles, mfa_level)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6)
         RETURNING username, display_name, roles, mfa_level,
                   disabled_at IS NOT NULL AS disabled,
                   last_login_at, created_at`,
        [
          user.username,
          user.email,
          user.display_name,
          passwordHash,
          JSON.stringify(user.roles),
          user.mfa_level,
        ],
      );
      const publicUser = publicLocalAdminUser(inserted.rows[0]);
      body = { ok: true, operation: normalizedOperation, local_user: publicUser };
      await recordLocalUserMutationAuditEvent(client, {
        action: "identity.local_user_created",
        actor,
        correlationId,
        operation: normalizedOperation,
        username: user.username,
        roles: publicUser.roles,
        mfaLevel: publicUser.mfa_level,
        disabled: publicUser.disabled,
      });
    } else {
      if (normalizedOperation === "disable" && targetUsername === currentActor) {
        return {
          statusCode: 409,
          body: { error: "current local user cannot disable itself", code: "local_user_self_disable_forbidden" },
        };
      }
      const disabled = normalizedOperation === "disable";
      const updated = await client.query(
        `UPDATE local_admin_users
         SET disabled_at = CASE WHEN $2::boolean THEN COALESCE(disabled_at, now()) ELSE NULL END,
             updated_at = now()
         WHERE username = $1 OR email = $1
         RETURNING username, display_name, roles, mfa_level,
                   disabled_at IS NOT NULL AS disabled,
                   last_login_at, created_at`,
        [targetUsername, disabled],
      );
      if (updated.rowCount === 0) {
        return { statusCode: 404, body: { error: "local user not found", code: "local_user_not_found" } };
      }
      const publicUser = publicLocalAdminUser(updated.rows[0]);
      body = { ok: true, operation: normalizedOperation, local_user: publicUser };
      await recordLocalUserMutationAuditEvent(client, {
        action: disabled ? "identity.local_user_disabled" : "identity.local_user_enabled",
        actor,
        correlationId,
        operation: normalizedOperation,
        username: targetUsername,
        roles: publicUser.roles,
        mfaLevel: publicUser.mfa_level,
        disabled: publicUser.disabled,
        reason,
      });
    }
    await client.query("INSERT INTO idempotency_keys (key, request_hash, response_body, status_code) VALUES ($1, $2, $3, $4)", [
      storageKey,
      hash,
      body,
      200,
    ]);
    return { statusCode: 200, body };
  };

  const client = typeof pool.connect === "function" ? await pool.connect() : pool;
  const transactional = client !== pool;
  try {
    if (transactional) {
      await client.query("BEGIN");
    }
    const result = await execute(client);
    if (result.conflict) {
      if (transactional) {
        await client.query("ROLLBACK");
      }
      return { statusCode: 409, body: { error: "Idempotency-Key was reused for a different request", code: "idempotency_key_conflict" } };
    }
    if (transactional) {
      await client.query("COMMIT");
    }
    return result;
  } catch (error) {
    if (transactional) {
      await client.query("ROLLBACK").catch(() => {});
    }
    if (error.code === "23505") {
      return { statusCode: 409, body: { error: "local user already exists", code: "local_user_conflict" } };
    }
    throw error;
  } finally {
    if (transactional) {
      client.release();
    }
  }
}

async function recordLocalUserMutationAuditEvent(pool, {
  action,
  actor,
  correlationId,
  operation,
  username,
  roles,
  mfaLevel,
  disabled,
  reason = null,
}) {
  await pool.query(
    `INSERT INTO audit_events (action, actor, correlation_id, details)
     VALUES ($1, $2, $3, $4::jsonb)`,
    [
      action,
      actor,
      correlationId,
      JSON.stringify({
        outcome: "succeeded",
        action: "identity.local_users.manage",
        resource: "identity:local-users",
        operation,
        target_hash: hashToken(username),
        roles,
        mfa_level: mfaLevel,
        disabled,
        reason_hash: reason ? hashToken(reason) : null,
        reason_length: reason ? reason.length : 0,
        submitted_credential_returned: false,
        stored_credential_hash_returned: false,
      }),
    ],
  );
}

async function recordIdentitySessionRevokeSucceededEvent(pool, {
  actor,
  correlationId,
  route,
  target,
  targetType,
  reason,
  body,
}) {
  const targetValue = targetType === "oidc_subject" ? target.oidc_subject : target.user_id;
  await recordIdentitySessionRevokeAuditEvent(pool, {
    action: "identity.sessions.revoke",
    actor,
    correlationId,
    details: {
      outcome: "succeeded",
      status_code: 200,
      route,
      action: "identity.sessions.revoke",
      resource: "identity:sessions:revoke",
      target_type: targetType,
      target_hash: hashToken(targetValue),
      reason_hash: hashToken(reason),
      reason_length: String(reason ?? "").length,
      revoked_sessions: body.revoked_sessions,
      current_session_revoked: body.current_session_revoked === true,
    },
  });
}

async function recordIdentityIdempotencyConflict(pool, { actor, correlationId, action, resource, targetType }) {
  try {
    await pool.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ($1, $2, $3, $4::jsonb)`,
      [
        "identity.idempotency_conflict",
        actor,
        correlationId,
        JSON.stringify({
          outcome: "conflict",
          code: "idempotency_key_conflict",
          reason: "IDEMPOTENCY_KEY_CONFLICT",
          action,
          resource,
          target_type: targetType,
        }),
      ],
    );
  } catch (error) {
    const failure = new Error("idempotency conflict audit persistence failed");
    failure.code = "idempotency_conflict_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = error;
    throw failure;
  }
}

async function recordIdentitySessionRevokeRejectedEvent(pool, {
  session,
  request,
  statusCode,
  code,
  fieldCount = null,
}) {
  const details = {
    outcome: "rejected",
    status_code: statusCode,
    route: "POST /api/v1/identity/sessions/revoke",
    action: "identity.sessions.revoke",
    resource: "identity:sessions:revoke",
    code,
    field_count: Number.isInteger(fieldCount) ? fieldCount : null,
  };
  await recordIdentitySessionRevokeAuditEvent(pool, {
    action: "identity.sessions.revoke_rejected",
    actor: requestActor(session),
    correlationId: safeCorrelationHeader(request.headers["x-correlation-id"]),
    details,
  });
}

async function recordIdentitySessionRevokeAuditEvent(pool, { action, actor, correlationId, details }) {
  try {
    await pool.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ($1, $2, $3, $4::jsonb)`,
      [action, actor, correlationId, JSON.stringify(details)],
    );
  } catch (error) {
    const failure = new Error("identity session revoke audit persistence failed");
    failure.code = "identity_session_revoke_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = error;
    throw failure;
  }
}

async function recordLocalLoginSucceededEvent(pool, { request, route, user }) {
  await recordLocalLoginAuditEvent(pool, {
    action: "identity.local_login",
    actor: user?.email ?? "local",
    correlationId: safeCorrelationHeader(request.headers["x-correlation-id"]),
    details: {
      outcome: "succeeded",
      status_code: 201,
      route,
      user_id_hash: hashToken(user?.email ?? user?.username ?? "local"),
      role_count: Array.isArray(user?.roles) ? user.roles.length : 0,
    },
  });
}

async function recordLocalLoginRejectedEvent(pool, { request, route, username, statusCode, error }) {
  const identity = safeAuditIdentity(String(username ?? "").trim().toLowerCase());
  await recordLocalLoginAuditEvent(pool, {
    action: "identity.local_login_rejected",
    actor: "local",
    correlationId: safeCorrelationHeader(request.headers["x-correlation-id"]),
    details: {
      outcome: "rejected",
      status_code: statusCode,
      route,
      code: safeAuditCode(error),
      ...(identity ? { user_id_hash: hashToken(identity) } : {}),
    },
  });
}

async function recordLocalLoginAuditEvent(pool, { action, actor, correlationId, details }) {
  try {
    await pool.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ($1, $2, $3, $4::jsonb)`,
      [action, actor, correlationId, JSON.stringify(details)],
    );
  } catch (cause) {
    const failure = new Error("local login audit persistence failed");
    failure.code = "local_login_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = cause;
    throw failure;
  }
}

async function recordSessionCreationRejectedEvent(pool, { request, route, actor, creationState, sessionInput }) {
  const details = {
    outcome: "rejected",
    status_code: creationState.statusCode,
    route,
    code: safeAuditCode(creationState.error),
    reason: safeAuditCode(creationState.reason ?? creationState.error),
    source: safeAuditCode(creationState.source ?? "session_input"),
    identity: sessionCreationRejectedIdentityEvidence(sessionInput),
  };
  try {
    await pool.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ($1, $2, $3, $4::jsonb)`,
      [
        "identity.session_creation_rejected",
        actor,
        safeCorrelationHeader(request.headers["x-correlation-id"]),
        JSON.stringify(details),
      ],
    );
  } catch (cause) {
    const failure = new Error("session creation rejection audit persistence failed");
    failure.code = "session_creation_rejection_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = cause;
    throw failure;
  }
}

function sessionCreationRejectedIdentityEvidence(input = {}) {
  const identity = {};
  const userId = safeAuditIdentity(input.user_id);
  const oidcSubject = safeAuditIdentity(input.oidc_subject ?? input.user_id);
  const oidcSid = safeAuditIdentity(input.oidc_sid);
  const deviceId = safeAuditIdentity(input.device_id, 180);
  const workloadIdentity = safeAuditIdentity(input.workload_identity ?? input.authorization_context?.workload_identity, 240);
  if (userId) {
    identity.user_id_hash = hashToken(userId);
  }
  if (oidcSubject) {
    identity.oidc_subject_hash = hashToken(oidcSubject);
  }
  if (oidcSid) {
    identity.oidc_sid_hash = hashToken(oidcSid);
  }
  if (deviceId) {
    identity.device_id_hash = hashToken(deviceId);
  }
  if (workloadIdentity) {
    identity.workload_identity_hash = hashToken(workloadIdentity);
  }
  return identity;
}

async function revokeOidcBackchannelLogout(pool, { logout, correlationId = null }) {
  const action = "identity.oidc_backchannel_logout";
  const resource = "oidc:backchannel-logout";
  const targetType = logout.sid ? "oidc_sid" : "oidc_subject";
  const idempotencyKey = `oidc-logout:${requestHash({ issuer: logout.issuer, jti: logout.jti })}`;
  const storageKey = scopedIdempotencyStorageKey(idempotencyKey, { actor: "oidc", action, resource });
  const hash = requestHash({
    issuer: logout.issuer,
    jti_hash: requestHash(logout.jti),
    target_type: targetType,
    subject_hash: logout.subject ? requestHash(logout.subject) : null,
    sid_hash: logout.sid ? requestHash(logout.sid) : null,
  });
  const execute = async (client) => {
    const existing = await client.query("SELECT request_hash, response_body, status_code FROM idempotency_keys WHERE key = $1 FOR UPDATE", [
      storageKey,
    ]);
    if (existing.rowCount > 0) {
      const row = existing.rows[0];
      if (row.request_hash !== hash) {
        return { conflict: true };
      }
      return { statusCode: row.status_code, body: row.response_body };
    }
    const revoked = await revokeBffSessionsForSubject(client, {
      oidc_subject: logout.sid ? null : logout.subject,
      oidc_sid: logout.sid,
      actor: "oidc",
      reason: "backchannel_logout",
    });
    const body = {
      ok: true,
      revoked_sessions: revoked.revoked_sessions,
      target_type: targetType,
      contains_live_keycloak_evidence: false,
      contains_production_keycloak_evidence: false,
    };
    await recordOidcBackchannelLogoutAcceptedEvent(client, {
      correlationId,
      statusCode: 200,
      targetType,
      revokedSessions: revoked.revoked_sessions,
      keyId: logout.key_id,
    });
    await client.query("INSERT INTO idempotency_keys (key, request_hash, response_body, status_code) VALUES ($1, $2, $3, $4)", [
      storageKey,
      hash,
      body,
      200,
    ]);
    return { statusCode: 200, body };
  };

  if (typeof pool.connect !== "function") {
    const result = await execute(pool);
    if (result.conflict) {
      await recordOidcBackchannelLogoutConflictEvent(pool, { correlationId, targetType });
      return {
        statusCode: 409,
        body: { error: "OIDC logout token was replayed with conflicting claims", code: "oidc_logout_token_conflict" },
      };
    }
    return result;
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await execute(client);
    if (result.conflict) {
      await client.query("ROLLBACK");
      await recordOidcBackchannelLogoutConflictEvent(pool, { correlationId, targetType });
      return {
        statusCode: 409,
        body: { error: "OIDC logout token was replayed with conflicting claims", code: "oidc_logout_token_conflict" },
      };
    }
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function recordOidcBackchannelLogoutAcceptedEvent(pool, {
  correlationId,
  statusCode,
  targetType,
  revokedSessions,
  keyId,
}) {
  await recordOidcBackchannelLogoutAuditEvent(pool, {
    action: "identity.oidc_backchannel_logout",
    correlationId,
    details: {
      outcome: "succeeded",
      status_code: statusCode,
      route: "POST /api/v1/auth/oidc/backchannel-logout",
      target_type: targetType,
      revoked_sessions: revokedSessions,
      key_id: keyId,
    },
  });
}

async function recordOidcBackchannelLogoutRejectedEvent(pool, { request, statusCode, error }) {
  await recordOidcBackchannelLogoutAuditEvent(pool, {
    action: "identity.oidc_backchannel_logout_rejected",
    correlationId: safeCorrelationHeader(request.headers["x-correlation-id"]),
    details: {
      outcome: "rejected",
      status_code: statusCode,
      route: "POST /api/v1/auth/oidc/backchannel-logout",
      code: oidcCallbackErrorCode(error),
    },
  });
}

async function recordOidcBackchannelLogoutConflictEvent(pool, { correlationId, targetType }) {
  await recordOidcBackchannelLogoutAuditEvent(pool, {
    action: "identity.oidc_backchannel_logout_conflict",
    correlationId,
    details: {
      outcome: "conflict",
      status_code: 409,
      route: "POST /api/v1/auth/oidc/backchannel-logout",
      code: "oidc_logout_token_conflict",
      target_type: targetType,
    },
  });
}

async function recordOidcBackchannelLogoutAuditEvent(pool, { action, correlationId, details }) {
  try {
    await pool.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ($1, $2, $3, $4::jsonb)`,
      [action, "oidc", correlationId, JSON.stringify(details)],
    );
  } catch (cause) {
    const failure = new Error("OIDC back-channel logout audit persistence failed");
    failure.code = "oidc_backchannel_logout_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = cause;
    throw failure;
  }
}

async function recordOidcCallbackRejectedEvent(pool, { request, statusCode, error }) {
  const details = {
    outcome: "rejected",
    status_code: statusCode,
    route: "GET /api/v1/auth/callback",
    code: oidcCallbackErrorCode(error),
  };
  try {
    await pool.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ($1, $2, $3, $4::jsonb)`,
      [
        "identity.oidc_callback_rejected",
        "oidc",
        safeCorrelationHeader(request.headers["x-correlation-id"]),
        JSON.stringify(details),
      ],
    );
  } catch (cause) {
    const failure = new Error("OIDC callback audit persistence failed");
    failure.code = "oidc_callback_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = cause;
    throw failure;
  }
}

function oidcCallbackErrorCode(error) {
  const normalized = String(error ?? "oidc_callback_rejected")
    .toLowerCase()
    .replaceAll(/[^a-z0-9]+/g, "_")
    .replaceAll(/^_+|_+$/g, "")
    .slice(0, 96);
  return normalized || "oidc_callback_rejected";
}

async function recordRouteAuthorizationDeniedEvent(pool, { session, request, routeContext, routeAuth }) {
  const details = {
    outcome: "denied",
    status_code: 403,
    reason: routeAuth.reason,
    method: routeContext.method,
    route: routeContext.route,
    action: routeContext.action,
    resource_type: routeContext.resource_type,
    resource_id: routeContext.resource_id,
    resource: routeContext.resource,
    required_roles: routeContext.required_roles,
    required_mfa: routeContext.required_mfa === true,
    required_step_up: routeContext.required_step_up === true,
  };
  try {
    await pool.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ($1, $2, $3, $4::jsonb)`,
      [
        "route.authorization.denied",
        requestActor(session),
        safeCorrelationHeader(request.headers["x-correlation-id"]),
        JSON.stringify(details),
      ],
    );
  } catch (error) {
    const failure = new Error("route authorization audit persistence failed");
    failure.code = "route_authorization_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = error;
    throw failure;
  }
}

async function recordHexDnsIntegrationEvent(pool, {
  session,
  request,
  routeContext,
  outcome,
  statusCode,
  code,
  kind,
}) {
  const details = {
    outcome,
    status_code: statusCode,
    code: normalizeBodyString(code) ?? "hexdns_integration",
    route: routeContext.route,
    action: routeContext.action,
    resource_type: routeContext.resource_type,
    credential_kind: normalizeBodyString(kind) ?? "unknown",
    raw_token_returned: false,
    token_stored_in_database: false,
    token_logged: false,
    powerdns_access: false,
    hexdns_database_access: false,
    zone_file_access: false,
  };
  try {
    await pool.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ($1, $2, $3, $4::jsonb)`,
      [
        outcome === "succeeded"
          ? "hexdns.integration.succeeded"
          : "hexdns.integration.rejected",
        requestActor(session),
        safeCorrelationHeader(request.headers["x-correlation-id"]),
        JSON.stringify(details),
      ],
    );
  } catch (error) {
    const failure = new Error("HexDNS integration audit persistence failed");
    failure.code = "hexdns_integration_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = error;
    throw failure;
  }
}

async function recordAuditExportEvent(pool, { session, request, outcome, statusCode, code = null, auditExport = null }) {
  const details = {
    outcome,
    status_code: statusCode,
    code,
    route: "GET /api/v1/audit/events/export",
    event_count: auditExport?.event_count ?? null,
    source_counts: auditExport?.source_counts ?? null,
    limit: auditExport?.filters?.limit ?? null,
    retention_days: auditExport?.filters?.retention_days ?? null,
  };
  try {
    await pool.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ($1, $2, $3, $4::jsonb)`,
      [
        outcome === "succeeded" ? "audit.export.succeeded" : "audit.export.rejected",
        requestActor(session),
        safeCorrelationHeader(request.headers["x-correlation-id"]),
        JSON.stringify(details),
      ],
    );
  } catch (error) {
    const failure = new Error("audit export event persistence failed");
    failure.code = "audit_export_audit_persistence_failed";
    failure.statusCode = 503;
    failure.cause = error;
    throw failure;
  }
}

function safeHeaderText(value) {
  const text = Array.isArray(value) ? value[0] : value;
  if (typeof text !== "string") {
    return null;
  }
  const normalized = text.trim();
  return normalized ? normalized.slice(0, 128) : null;
}

function safeCorrelationHeader(value, { fallbackPrefix = "" } = {}) {
  const candidate = safeHeaderText(value);
  if (!candidate) {
    return null;
  }
  return normalizePublicCorrelationId(
    candidate,
    () => fallbackPrefix ? `${fallbackPrefix}-${randomUUID()}` : randomUUID(),
  );
}

function authorizeApplicationObject(session, application) {
  return authorizeApplicationScope(session, {
    id: application.application_id ?? application.id,
    domain: application.domain,
    environment: application.environment,
    site: application.site,
  });
}

function authorizeApplicationScope(session, application) {
  if (!session) {
    return { ok: true };
  }
  const context = normalizeAuthorizationContext(session.authorization_context);
  const hasApplicationIdentity = application.id || application.domain;
  const applicationAllowed = scopeAllows(context.applications, application.id) ||
    scopeAllows(context.application_domains, application.domain);
  if (hasApplicationIdentity && !applicationAllowed) {
    return { ok: false, reason: "APPLICATION_SCOPE_DENIED", resource_id: application.id ?? null };
  }
  if (application.environment && !scopeAllows(context.environments, application.environment)) {
    return { ok: false, reason: "ENVIRONMENT_SCOPE_DENIED", resource_id: application.id ?? null };
  }
  if (application.site && !scopeAllows(context.sites, application.site)) {
    return { ok: false, reason: "SITE_SCOPE_DENIED", resource_id: application.id ?? null };
  }
  return { ok: true };
}

function scopeAllows(scope, value) {
  if (!Array.isArray(scope) || scope.length === 0) {
    return false;
  }
  if (scope.includes("*")) {
    return true;
  }
  if (!value) {
    return false;
  }
  return scope.includes(String(value).trim().toLowerCase());
}

function authorizationDeniedBody(result, action) {
  return {
    error: "route authorization denied",
    code: "route_authorization_denied",
    reason: result.reason,
    action,
    resource_id: result.resource_id ?? null,
  };
}

function filterApplicationPageForSession(page, session) {
  const applications = session
    ? page.applications.filter((application) => authorizeApplicationObject(session, application).ok)
    : page.applications;
  return {
    ...page,
    applications: applications.map(sanitizeApplicationForResponse),
  };
}

function filterCertificatesForSession(center, session) {
  if (!session) {
    return center;
  }
  return {
    ...center,
    certificates: center.certificates.filter((certificate) => authorizeApplicationObject(session, certificate).ok),
  };
}

function filterActivationsForSession(page, session) {
  const activations = session
    ? page.activations.filter((activation) => authorizeApplicationObject(session, activation).ok)
    : page.activations;
  return {
    ...page,
    activations: activations.map(sanitizeActivationForResponse),
  };
}

function filterGatewayInventoryForSession(inventory, session) {
  if (!session) {
    return inventory;
  }
  const gateways = (inventory.gateways ?? [])
    .map((gateway) => {
      const applications = (gateway.applications ?? [])
        .filter((application) => authorizeApplicationObject(session, application).ok);
      return {
        ...gateway,
        applications,
        application_count: applications.length,
        active_application_count: applications.filter((application) => application.status === "ACTIVE").length,
        unhealthy_backend_count: applications.filter((application) => application.last_backend_health_status === "FAIL").length,
        failed_probe_count: applications.filter((application) => application.last_probe_status === "FAIL").length,
      };
    })
    .filter((gateway) => gateway.application_count > 0);
  return { ...inventory, gateways };
}

function sanitizeApplicationForResponse(application) {
  return {
    ...application,
    last_probe_summary: safeEvidence(application.last_probe_summary),
    last_backend_health_summary: safeEvidence(application.last_backend_health_summary),
  };
}

function sanitizeActivationForResponse(activation) {
  return {
    ...activation,
    last_probe_summary: safeEvidence(activation.last_probe_summary),
    last_backend_health_summary: safeEvidence(activation.last_backend_health_summary),
    timeline: (activation.timeline ?? []).map((event) => ({
      ...event,
      evidence: safeEvidence(event.evidence),
    })),
  };
}

export function dashboardHtml(applications = [], certificates = [], activations = [], identity = null, options = {}) {
  const activationById = new Map(activations.map((activation) => [activation.application_id, activation]));
  const overview = dashboardOverview(applications, certificates, activations, identity);
  const gateways = options.gatewayInventory?.gateways ?? [];
  const rows = applications.length
    ? applications.map((app) => applicationRow(app, activationById.get(app.id), options)).join("")
    : '<tr><td colspan="10">No applications registered</td></tr>';
  const onboardingPanels = applications.length
    ? applications.map((app) => onboardingPanel(app, activationById.get(app.id), certificates)).join("")
    : '<p>No application drafts are currently persisted.</p>';
  const certRows = certificates.length
    ? certificates.map((cert) => `<tr><td>${escapeHtml(cert.application_domain)}</td><td>${escapeHtml(plainCertificateStatus(cert.lifecycle_status))}</td><td>${escapeHtml(cert.subject)}</td><td>${escapeHtml(cert.issuer ?? "Pending")}</td><td>${escapeHtml(cert.serial_number ?? "Pending")}</td><td>${escapeHtml(cert.expiry_date ?? "Pending")}</td><td>${escapeHtml(cert.days_remaining ?? "Pending")}</td><td>${escapeHtml(cert.next_safe_action)}</td></tr>`).join("")
    : '<tr><td colspan="8">No certificate requests yet</td></tr>';
  const activationRows = activations.length
    ? activations.map((activation) => activationSummaryRow(activation)).join("")
    : '<tr><td colspan="7">No activation evidence yet</td></tr>';
  const timelineRows = activations.flatMap((activation) => activation.timeline.map((event) => ({ activation, event })));
  const activationTimelineRows = timelineRows.length
    ? timelineRows.map(({ activation, event }) => `<tr><td>${escapeHtml(activation.domain)}</td><td>${escapeHtml(event.generation)}</td><td>${escapeHtml(plainTimelineEvent(event))}</td><td>${escapeHtml(event.status)}</td><td>${escapeHtml(event.created_at)}</td></tr>`).join("")
    : '<tr><td colspan="5">Run the independent probe before an application can become active</td></tr>';
  const dnsPanels = activations.flatMap((activation) => [
    ...manualDnsPanel(activation),
    ...hexDnsApplicationRecordPanel(activation),
  ]).join("") || '<p>No DNS actions are currently recorded. DNS was manually applied and independently verified appears only after trusted observation evidence. It was not automatically deployed by HexShield unless HexDNS application-record automation records scoped live evidence.</p>';
  const addApplicationForm = dashboardAddApplicationForm(options);
  const workflowPanels = operatorWorkflowPanels(applications, certificates, activations, identity);
  const settingsPanel = dashboardSettingsPanel(options.runtimeSettings);
  const gatewayRows = gateways.length
    ? gateways.map(gatewayRow).join("")
    : '<tr><td colspan="9">No gateway runtime state has been persisted yet</td></tr>';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HexShield Operator Dashboard</title>
  <style>
    :root { color-scheme: light; --ink: #17202a; --muted: #52606d; --line: #d7dee8; --surface: #ffffff; --page: #f7f8fa; --primary: #0f766e; --warn: #8a5b00; --bad: #9f1239; --ok: #116149; --blue: #1d4ed8; }
    body { font-family: system-ui, sans-serif; margin: 0; color: var(--ink); background: var(--page); }
    header { background: var(--primary); color: white; padding: 16px 24px; }
    header p { margin: 4px 0 0; max-width: 900px; }
    nav { display: flex; gap: 10px; flex-wrap: wrap; padding: 10px 24px; background: #eaf5f3; border-bottom: 1px solid var(--line); }
    nav a { color: #124842; text-decoration: none; font-weight: 650; }
    main { max-width: 1180px; margin: 24px auto; padding: 0 16px; }
    section { margin-bottom: 28px; }
    .metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(178px, 1fr)); gap: 12px; }
    .metric { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 12px; min-height: 72px; }
    .metric strong { display: block; font-size: 1.35rem; line-height: 1.2; }
    .metric span, .muted { color: var(--muted); }
    .wide { width: 100%; max-width: 100%; min-width: 0; overflow-x: auto; }
    table { width: 100%; min-width: 760px; border-collapse: collapse; background: var(--surface); border: 1px solid var(--line); }
    th, td { text-align: left; vertical-align: top; padding: 12px; border-bottom: 1px solid #e7ebf0; }
    th { background: #f1f5f9; }
    .status { font-weight: 700; }
    .ok { color: var(--ok); }
    .warn { color: var(--warn); }
    .bad { color: var(--bad); }
    .panel { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 14px; margin: 12px 0; }
    .panel dl, .details-grid { display: grid; grid-template-columns: minmax(130px, 220px) minmax(0, 1fr); gap: 8px 14px; min-width: 0; }
    .steps, .workflow-grid { display: grid; gap: 10px; }
    .steps { grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); list-style: none; padding: 0; margin: 12px 0 0; }
    .step, .workflow-card { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 12px; }
    .step strong, .workflow-card strong { display: block; margin-bottom: 4px; }
    .workflow-grid { grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); }
    .component-list { margin: 8px 0 0; padding-left: 18px; color: var(--muted); }
    .component-list li { margin: 2px 0; }
    form { display: grid; gap: 10px; max-width: 620px; margin-top: 14px; }
    .action-cell { min-width: 280px; }
    .action-cell form { max-width: none; margin: 8px 0 0; }
    .action-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
    .action-grid form { margin: 0; }
    .action-cell details { margin-top: 10px; }
    .action-cell button { width: 100%; justify-self: stretch; }
    .secondary { background: #0f766e; border-color: #0f766e; }
    .neutral { background: #334155; border-color: #334155; }
    label { display: grid; gap: 4px; font-weight: 700; color: var(--muted); }
    input, select, button { font: inherit; min-height: 42px; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; background: var(--surface); color: var(--ink); }
    button { justify-self: start; background: var(--bad); color: #ffffff; border-color: var(--bad); font-weight: 700; cursor: pointer; }
    dt { font-weight: 700; color: var(--muted); }
    dt, dd { min-width: 0; overflow-wrap: anywhere; }
    dd { margin: 0; }
    pre { white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; font: 0.92rem ui-monospace, SFMono-Regular, Menlo, monospace; }
    details summary { cursor: pointer; color: var(--blue); font-weight: 700; }
    :focus-visible { outline: 3px solid #2563eb; outline-offset: 2px; }
    @media (max-width: 760px) { .panel dl, .details-grid { grid-template-columns: minmax(0, 1fr); } }
  </style>
</head>
<body>
  <header>
    <h1>HexShield Applications</h1>
    <p>Operator dashboard backed by persisted control-plane application, certificate, DNS, activation, and probe state.</p>
  </header>
  <nav aria-label="Primary">
    <a href="#overview">Overview</a>
    <a href="#applications">Applications</a>
    <a href="#certificates">Certificates</a>
    <a href="/dashboard/gateways">Gateways</a>
    <a href="#access-policies">Access Policies</a>
    <a href="#users-devices">Users and Devices</a>
    <a href="#operations">Operations</a>
    <a href="/dashboard/dns">DNS</a>
    <a href="/dashboard/certificates">Certificate Center</a>
    <a href="/dashboard/audit">Audit</a>
    <a href="#settings">Settings</a>
  </nav>
  <main>
    <section id="overview" aria-labelledby="overview-heading">
      <h2 id="overview-heading">Overview</h2>
      <div class="metrics">
        <div class="metric"><strong>${escapeHtml(overview.healthyApplications)}</strong><span>Healthy applications</span></div>
        <div class="metric"><strong>${escapeHtml(overview.requiringAction)}</strong><span>Applications requiring action</span></div>
        <div class="metric"><strong>${escapeHtml(overview.backendHealth)}</strong><span>Backend health</span></div>
        <div class="metric"><strong>${escapeHtml(overview.dnsPending)}</strong><span>DNS actions pending</span></div>
        <div class="metric"><strong>${escapeHtml(overview.dnsMode)}</strong><span>DNS mode</span></div>
        <div class="metric"><strong>${escapeHtml(overview.certificatesExpiring)}</strong><span>Certificates expiring within 30 days</span></div>
        <div class="metric"><strong>${escapeHtml(overview.failedRotations)}</strong><span>Failed certificate rotations</span></div>
        <div class="metric"><strong>${escapeHtml(overview.gatewayHealth)}</strong><span>Gateway health</span></div>
        <div class="metric"><strong>${escapeHtml(overview.policyHealth)}</strong><span>Policy health</span></div>
        <div class="metric"><strong>${escapeHtml(overview.externalBlockers)}</strong><span>External blockers</span></div>
        <div class="metric"><strong>${escapeHtml(overview.securityEvents)}</strong><span>Recent security events</span></div>
      </div>
    </section>
	    <section id="applications" aria-labelledby="applications-heading">
	      <h2 id="applications-heading">Applications</h2>
	      ${addApplicationForm}
	      <div class="wide">
      <table aria-label="Applications">
        <thead><tr><th>Domain</th><th>Status</th><th>DNS</th><th>Gateway</th><th>Backend</th><th>Backend health</th><th>Certificate</th><th>Last probe</th><th>Next action</th><th>Actions</th></tr></thead>
        <tbody id="application-rows">${rows}</tbody>
      </table>
      </div>
    </section>
    <section id="application-onboarding" aria-labelledby="application-onboarding-heading">
      <h2 id="application-onboarding-heading">Application Onboarding</h2>
      ${onboardingPanels}
    </section>
    <section id="dns-actions" aria-labelledby="dns-actions-heading">
      <h2 id="dns-actions-heading">DNS Actions</h2>
        ${dnsPanels}
    </section>
    <section id="gateways" aria-labelledby="gateways-heading">
      <h2 id="gateways-heading">Gateways</h2>
      <p>Gateway runtime state is read from persisted xDS/SDS control-plane state and application desired state.</p>
      <div class="wide">
      <table aria-label="Gateways">
        <thead><tr><th>Gateway</th><th>Status</th><th>Apps</th><th>xDS</th><th>SDS</th><th>ACK</th><th>NACK</th><th>Updated</th><th>Next action</th></tr></thead>
        <tbody id="gateway-rows">${gatewayRows}</tbody>
      </table>
      </div>
    </section>
    <section id="access-policies" aria-labelledby="access-policies-heading">
      <h2 id="access-policies-heading">Access Policies</h2>
      ${identityPolicyPanel(identity)}
    </section>
    <section id="users-devices" aria-labelledby="users-devices-heading">
      <h2 id="users-devices-heading">Users and Devices</h2>
      ${identityDevicePanel(identity, options)}
    </section>
    <section id="operations" aria-labelledby="operations-heading">
      <h2 id="operations-heading">Activation Timeline</h2>
      <div class="workflow-grid" aria-label="Operator Workflow States">
        ${workflowPanels}
      </div>
      <div class="wide">
      <table aria-label="Activation Timeline">
        <thead><tr><th>Application</th><th>Generation</th><th>Step</th><th>Status</th><th>Observed</th></tr></thead>
        <tbody id="activation-timeline">${activationTimelineRows}</tbody>
      </table>
      </div>
    </section>
    <section aria-labelledby="activation-summary-heading">
      <h2 id="activation-summary-heading">Activation Summary</h2>
      <div class="wide">
      <table aria-label="Activation Summary">
        <thead><tr><th>Application</th><th>Status</th><th>Generation</th><th>Probe</th><th>xDS</th><th>SDS</th><th>Next Action</th></tr></thead>
        <tbody id="activations">${activationRows}</tbody>
      </table>
      </div>
    </section>
    <section id="certificates" aria-labelledby="certificates-heading">
      <h2 id="certificates-heading">Certificate Center</h2>
      <div class="wide">
      <table aria-label="Certificate Center">
        <thead><tr><th>Application</th><th>Status</th><th>Subject</th><th>Issuer</th><th>Serial</th><th>Expiry</th><th>Days</th><th>Next Action</th></tr></thead>
        <tbody id="certificate-rows">${certRows}</tbody>
      </table>
      </div>
    </section>
    <section id="audit" aria-labelledby="audit-heading">
      <h2 id="audit-heading">Audit</h2>
      <p>Recent security events are counted from persisted failed activation evidence on this page. Full audit event search remains in the API-backed audit workflow.</p>
    </section>
    <section id="settings" aria-labelledby="settings-heading">
      <h2 id="settings-heading">Settings</h2>
      ${settingsPanel}
    </section>
	  </main>
	</body>
	</html>`;
}

export function dashboardGatewaysHtml(gatewayInventory = {}, applications = [], identity = null) {
  const gateways = gatewayInventory.gateways ?? [];
  const gatewayRows = gateways.length
    ? gateways.map(gatewayRow).join("")
    : '<tr><td colspan="9">No gateway runtime state has been persisted yet</td></tr>';
  const appRows = applications.length
    ? applications.map((app) => `<tr><td><a href="/dashboard/applications/${escapeHtml(app.id)}">${escapeHtml(app.domain)}</a></td><td>${escapeHtml(app.gateway_cluster ?? "Pending")}</td><td>${statusBadge(app.status)}</td><td>${escapeHtml(app.backend_url ?? "Not configured")}</td><td>${escapeHtml(plainBackendHealthStatus(app.last_backend_health_status))}</td></tr>`).join("")
    : '<tr><td colspan="5">No applications are assigned to a gateway yet</td></tr>';
  return dashboardConsolePageHtml({
    title: "Gateways",
    subtitle: "xDS/SDS runtime state, application placement, ACK/NACK evidence, and next safe actions.",
    active: "gateways",
    identity,
    body: `
      <section aria-labelledby="gateways-heading">
        <h2 id="gateways-heading">Gateway Runtime</h2>
        <div class="wide">
          <table aria-label="Gateways">
            <thead><tr><th>Gateway</th><th>Status</th><th>Apps</th><th>xDS</th><th>SDS</th><th>ACK</th><th>NACK</th><th>Updated</th><th>Next action</th></tr></thead>
            <tbody>${gatewayRows}</tbody>
          </table>
        </div>
      </section>
      <section aria-labelledby="gateway-applications-heading">
        <h2 id="gateway-applications-heading">Assigned Applications</h2>
        <div class="wide">
          <table aria-label="Gateway applications">
            <thead><tr><th>Hostname</th><th>Gateway</th><th>Status</th><th>Backend</th><th>Backend health</th></tr></thead>
            <tbody>${appRows}</tbody>
          </table>
        </div>
      </section>`,
  });
}

export function dashboardApplicationsHtml(applications = [], activations = [], identity = null, options = {}) {
  const activationById = new Map(activations.map((activation) => [activation.application_id, activation]));
  const rows = applications.length
    ? applications.map((app) => applicationRow(app, activationById.get(app.id), options)).join("")
    : '<tr><td colspan="10">No applications are registered yet</td></tr>';
  return dashboardConsolePageHtml({
    title: "Applications",
    subtitle: "Registered application hostnames, backend targets, activation state, and operator actions.",
    active: "applications",
    identity,
    body: `
      <section aria-labelledby="applications-heading">
        <h2 id="applications-heading">Applications</h2>
        <p><a class="button-link" href="/dashboard/applications/new">Add Application</a></p>
        <div class="wide">
          <table aria-label="Applications">
            <thead><tr><th>Application</th><th>Status</th><th>DNS</th><th>Gateway</th><th>Backend</th><th>Backend health</th><th>Certificate</th><th>Probe</th><th>Next action</th><th>Actions</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>`,
  });
}

export function dashboardAddApplicationHtml(identity = null, options = {}) {
  return dashboardConsolePageHtml({
    title: "Add Application",
    subtitle: "Register one public hostname and backend target for the shared HexShield gateway.",
    active: "add-application",
    identity,
    body: `
      <section aria-labelledby="add-application-heading">
        <h2 id="add-application-heading">Add Application</h2>
        ${dashboardAddApplicationForm(options)}
      </section>`,
  });
}

export function dashboardCertificatesHtml(certificates = [], activations = [], identity = null) {
  const activationById = new Map(activations.map((activation) => [activation.application_id, activation]));
  const rows = certificates.length
    ? certificates.map((cert) => {
      const activation = activationById.get(cert.application_id);
      return `<tr>
        <td>${escapeHtml(cert.application_domain)}</td>
        <td>${statusBadge(cert.lifecycle_status)}</td>
        <td>${escapeHtml(cert.subject)}</td>
        <td>${escapeHtml(cert.issuer ?? "Pending")}</td>
        <td>${escapeHtml(cert.serial_number ?? "Pending")}</td>
        <td>${escapeHtml(cert.expiry_date ?? "Pending")}</td>
        <td>${escapeHtml(cert.days_remaining ?? "Pending")}</td>
        <td>${escapeHtml(certificateSdsVersion(activation))}</td>
        <td>${escapeHtml(cert.next_safe_action)}</td>
      </tr>`;
    }).join("")
    : '<tr><td colspan="9">No certificate requests have been recorded yet</td></tr>';
  return dashboardConsolePageHtml({
    title: "Certificates",
    subtitle: "Certificate inventory, renewal posture, SDS delivery evidence, and application binding.",
    active: "certificates",
    identity,
    body: `
      <section aria-labelledby="certificates-heading">
        <h2 id="certificates-heading">Certificate Center</h2>
        <div class="wide">
          <table aria-label="Certificate Center">
            <thead><tr><th>Application</th><th>Status</th><th>Subject</th><th>Issuer</th><th>Serial</th><th>Expiry</th><th>Days</th><th>SDS version</th><th>Next action</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>`,
  });
}

function certificateSdsVersion(activation) {
  const summary = safeEvidence(activation?.last_probe_summary);
  return summary.sds?.gateway_secret_version ?? latestGatewayRuntimeState(activation).sds_version ?? "SDS evidence pending";
}

export function dashboardDnsHtml(applications = [], activations = [], identity = null, options = {}) {
  const activationById = new Map(activations.map((activation) => [activation.application_id, activation]));
  const rows = applications.length
    ? applications.map((app) => {
      const activation = activationById.get(app.id);
      const dns = latestDnsState(activation);
      const gateway = latestGatewayRuntimeState(activation);
      return `<tr>
        <td><a href="/dashboard/applications/${escapeHtml(app.id)}">${escapeHtml(app.domain)}</a></td>
        <td>${escapeHtml(app.gateway_cluster ?? "Pending")}</td>
        <td>${escapeHtml(dns.mode)}</td>
        <td>${statusBadge(dns.state)}</td>
        <td>${escapeHtml(gateway.xds_version ?? "Gateway evidence pending")}</td>
        <td>${escapeHtml(activation?.next_safe_action ?? "Request DNS or run reconciliation")}</td>
      </tr>`;
    }).join("")
    : '<tr><td colspan="6">No applications have DNS state yet</td></tr>';
  const dnsPanels = activations.flatMap((activation) => [
    ...manualDnsPanel(activation),
    ...hexDnsApplicationRecordPanel(activation),
  ]).join("") || '<article class="panel"><p>No DNS action evidence is recorded yet.</p></article>';
  return dashboardConsolePageHtml({
    title: "DNS",
    subtitle: "Normal application DNS is tracked separately from ACME DNS-01 challenge TXT records.",
    active: "dns",
    identity,
    body: `
      ${dashboardSettingsPanel(options.runtimeSettings)}
      <section aria-labelledby="dns-heading">
        <h2 id="dns-heading">Application DNS</h2>
        <div class="wide">
          <table aria-label="Application DNS">
            <thead><tr><th>Hostname</th><th>Gateway</th><th>Mode</th><th>Status</th><th>xDS version</th><th>Next action</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>
      <section aria-labelledby="dns-actions-heading">
        <h2 id="dns-actions-heading">DNS Actions</h2>
        ${dnsPanels}
      </section>`,
  });
}

export function dashboardHexDnsIntegrationHtml(status = hexdnsCredentialStatus({}), identity = null, options = {}) {
  const csrfToken = options.csrfToken ?? "";
  const rows = [
    ["DNS-01 Manager URL configured", yesNo(status.dns01?.managerUrlConfigured)],
    ["DNS-01 token file configured", yesNo(status.dns01?.tokenFileConfigured)],
    ["DNS-01 token present", yesNo(status.dns01?.tokenPresent)],
    ["DNS-01 token file owner-only", yesNo(status.dns01?.ownerOnlyMode)],
    ["Application-record Manager URL configured", yesNo(status.applicationRecords?.managerUrlConfigured)],
    ["Application-record token file configured", yesNo(status.applicationRecords?.tokenFileConfigured)],
    ["Application-record token present", yesNo(status.applicationRecords?.tokenPresent)],
    ["Application-record token file owner-only", yesNo(status.applicationRecords?.ownerOnlyMode)],
    ["Last validation result", "Run Validate with HexDNS"],
  ].map(([label, value]) => `<tr><td>${escapeHtml(label)}</td><td>${escapeHtml(value)}</td></tr>`).join("");
  return dashboardConsolePageHtml({
    title: "HexDNS Integration",
    subtitle: "Paste one-time HexDNS Manager tokens into HexShield server-side custody and validate capability access.",
    active: "hexdns-integration",
    identity,
    body: `
      <section aria-labelledby="hexdns-integration-status-heading">
        <h2 id="hexdns-integration-status-heading">HexDNS Integration Status</h2>
        <article class="panel">
          <p class="muted">This page shows redacted readiness only. Raw tokens and token-file paths are not rendered.</p>
          <div class="wide">
            <table aria-label="HexDNS integration readiness">
              <thead><tr><th>Check</th><th>Status</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </article>
      </section>
      <section aria-labelledby="hexdns-credential-setup-heading">
        <h2 id="hexdns-credential-setup-heading">Credential Setup</h2>
        <div class="grid">
          <article class="panel">
            <h3>Save DNS-01 token</h3>
            <p class="muted">Paste the one-time HexDNS token created with the HexShield DNS-01 template.</p>
            <form method="post" action="/dashboard/integrations/hexdns/credentials" autocomplete="off">
              <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
              <input type="hidden" name="kind" value="dns01">
              <label>One-time token
                <input type="password" name="token" required autocomplete="off" spellcheck="false">
              </label>
              <button class="secondary" type="submit">Save DNS-01 token</button>
            </form>
          </article>
          <article class="panel">
            <h3>Save application-record token</h3>
            <p class="muted">Paste the one-time HexDNS token created with the HexShield application-record template.</p>
            <form method="post" action="/dashboard/integrations/hexdns/credentials" autocomplete="off">
              <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
              <input type="hidden" name="kind" value="application-records">
              <label>One-time token
                <input type="password" name="token" required autocomplete="off" spellcheck="false">
              </label>
              <button class="secondary" type="submit">Save application-record token</button>
            </form>
          </article>
        </div>
        <article class="panel">
          <h3>Validate with HexDNS</h3>
          <p class="muted">Validation calls HexDNS Manager API capability endpoints only. It never calls PowerDNS, the HexDNS database, or zone files.</p>
          <form method="post" action="/dashboard/integrations/hexdns/validate" autocomplete="off">
            <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
            <button class="neutral" type="submit">Validate with HexDNS</button>
          </form>
        </article>
      </section>`,
  });
}

export function dashboardAuditHtml(auditExport = {}, identity = null) {
  const rows = [
    ...(auditExport.audit_events ?? []).map((event) => ({ ...event, source: "audit_events", label: event.action })),
    ...(auditExport.bff_session_events ?? []).map((event) => ({ ...event, source: "bff_session_events", label: event.event_type })),
  ].sort((left, right) => String(right.created_at ?? "").localeCompare(String(left.created_at ?? "")));
  const eventRows = rows.length
    ? rows.map((event) => `<tr><td>${escapeHtml(event.created_at ?? "Pending")}</td><td>${escapeHtml(event.source)}</td><td>${escapeHtml(event.label ?? "event")}</td><td>${escapeHtml(event.actor ?? "system")}</td><td>${escapeHtml(event.application_id ?? event.session_id ?? "Not scoped")}</td><td>${escapeHtml(event.correlation_id ?? "None")}</td></tr>`).join("")
    : '<tr><td colspan="6">No audit events matched the current bounded window</td></tr>';
  return dashboardConsolePageHtml({
    title: "Audit",
    subtitle: "Bounded, redacted activity view from the same export path used by the audit API.",
    active: "audit",
    identity,
    body: `
      <section aria-labelledby="audit-summary-heading">
        <h2 id="audit-summary-heading">Audit Summary</h2>
        <article class="panel">
          <dl>
            <dt>Generated</dt><dd>${escapeHtml(auditExport.generated_at ?? "Pending")}</dd>
            <dt>Events</dt><dd>${escapeHtml(auditExport.event_count ?? 0)}</dd>
            <dt>Audit events</dt><dd>${escapeHtml(auditExport.source_counts?.audit_events ?? 0)}</dd>
            <dt>Session events</dt><dd>${escapeHtml(auditExport.source_counts?.bff_session_events ?? 0)}</dd>
            <dt>Redacted</dt><dd>${escapeHtml(auditExport.redacted === true ? "Yes" : "Unknown")}</dd>
            <dt>Window</dt><dd>${escapeHtml(`${auditExport.filters?.since ?? "retention floor"} to ${auditExport.filters?.until ?? "now"}`)}</dd>
          </dl>
        </article>
      </section>
      <section aria-labelledby="audit-events-heading">
        <h2 id="audit-events-heading">Recent Activity</h2>
        <div class="wide">
          <table aria-label="Audit activity">
            <thead><tr><th>Time</th><th>Source</th><th>Action</th><th>Actor</th><th>Scope</th><th>Correlation</th></tr></thead>
            <tbody>${eventRows}</tbody>
          </table>
        </div>
      </section>`,
  });
}

export function dashboardAccessHtml(identity = null, options = {}) {
  return dashboardConsolePageHtml({
    title: "Access",
    subtitle: "Authentication, role policy, signed bundle posture, sessions, and managed device state.",
    active: "access",
    identity,
    body: `
      <section aria-labelledby="access-policies-heading">
        <h2 id="access-policies-heading">Access Policies</h2>
        ${identityPolicyPanel(identity)}
      </section>
      <section aria-labelledby="users-devices-heading">
        <h2 id="users-devices-heading">Users and Devices</h2>
        ${identityDevicePanel(identity, options)}
      </section>`,
  });
}

function dashboardConsolePageHtml({ title, subtitle, active, body, identity = null }) {
  const nav = [
    ["overview", "Overview", "/dashboard"],
    ["applications", "Applications", "/dashboard/applications"],
    ["add-application", "Add Application", "/dashboard/applications/new"],
    ["gateways", "Gateways", "/dashboard/gateways"],
    ["dns", "DNS", "/dashboard/dns"],
    ["hexdns-integration", "HexDNS", "/dashboard/integrations/hexdns"],
    ["certificates", "Certificates", "/dashboard/certificates"],
    ["audit", "Audit", "/dashboard/audit"],
    ["access", "Access", "/dashboard/access"],
  ].map(([id, label, href]) => `<a${active === id ? ' aria-current="page"' : ""} href="${escapeHtml(href)}">${escapeHtml(label)}</a>`).join("");
  const accessSummary = active === "access" ? "" : `
    <section aria-labelledby="access-summary-heading">
      <h2 id="access-summary-heading">Access Summary</h2>
      ${identityPolicyPanel(identity)}
    </section>`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HexShield ${escapeHtml(title)}</title>
  <style>
    :root { color-scheme: light; --ink: #17202a; --muted: #52606d; --line: #d7dee8; --surface: #ffffff; --page: #f7f8fa; --primary: #0f766e; --warn: #8a5b00; --bad: #9f1239; --ok: #116149; --blue: #1d4ed8; }
    body { font-family: system-ui, sans-serif; margin: 0; color: var(--ink); background: var(--page); }
    header { background: var(--primary); color: white; padding: 16px 24px; }
    header p { margin: 4px 0 0; max-width: 900px; }
    nav { display: flex; gap: 10px; flex-wrap: wrap; padding: 10px 24px; background: #eaf5f3; border-bottom: 1px solid var(--line); }
    nav a { color: #124842; text-decoration: none; font-weight: 650; }
    nav a[aria-current="page"] { text-decoration: underline; text-underline-offset: 4px; }
    main { max-width: 1180px; margin: 24px auto; padding: 0 16px; }
    section { margin-bottom: 28px; }
    .panel { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 14px; margin: 12px 0; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
    .wide { width: 100%; max-width: 100%; min-width: 0; overflow-x: auto; }
    table { width: 100%; min-width: 760px; border-collapse: collapse; background: var(--surface); border: 1px solid var(--line); }
    th, td { text-align: left; vertical-align: top; padding: 12px; border-bottom: 1px solid #e7ebf0; }
    th { background: #f1f5f9; }
    dl, .details-grid { display: grid; grid-template-columns: minmax(130px, 220px) minmax(0, 1fr); gap: 8px 14px; min-width: 0; }
    dt { color: var(--muted); font-weight: 700; }
    dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
    .status { font-weight: 700; }
    .ok { color: var(--ok); }
    .warn { color: var(--warn); }
    .bad { color: var(--bad); }
    .muted { color: var(--muted); }
    .action-cell { min-width: 260px; }
    .action-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
    form { display: grid; gap: 10px; max-width: 620px; margin-top: 14px; }
    label { display: grid; gap: 4px; font-weight: 700; color: var(--muted); }
    input, select, button { font: inherit; min-height: 42px; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; background: var(--surface); color: var(--ink); }
    button, .button-link { justify-self: start; background: var(--bad); color: #ffffff; border: 1px solid var(--bad); border-radius: 6px; padding: 8px 10px; min-height: 42px; display: inline-flex; align-items: center; font-weight: 700; text-decoration: none; cursor: pointer; box-sizing: border-box; }
    .secondary { background: var(--primary); border-color: var(--primary); }
    .neutral { background: #334155; border-color: #334155; }
    details summary { cursor: pointer; color: var(--blue); font-weight: 700; }
    pre { white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; font: 0.92rem ui-monospace, SFMono-Regular, Menlo, monospace; }
    :focus-visible { outline: 3px solid #2563eb; outline-offset: 2px; }
    @media (max-width: 760px) { dl, .details-grid { grid-template-columns: minmax(0, 1fr); } }
  </style>
</head>
<body>
  <header>
    <h1>HexShield ${escapeHtml(title)}</h1>
    <p>${escapeHtml(subtitle)}</p>
  </header>
  <nav aria-label="Primary">${nav}</nav>
  <main>
    ${body}
    ${accessSummary}
  </main>
</body>
</html>`;
}

export function dashboardApplicationDetailHtml(application, certificates = [], activation = null, identity = null, options = {}) {
  const summary = safeEvidence(activation?.last_probe_summary ?? application.last_probe_summary);
  const backendSummary = safeEvidence(activation?.last_backend_health_summary ?? application.last_backend_health_summary);
  const dns = latestDnsState(activation);
  const gateway = latestGatewayRuntimeState(activation);
  const timelineRows = activation?.timeline?.length
    ? activation.timeline.map((event) => `<tr><td>${escapeHtml(event.generation)}</td><td>${escapeHtml(plainTimelineEvent(event))}</td><td>${escapeHtml(plainApplicationStatus(event.status))}</td><td>${escapeHtml(event.created_at ?? "Pending")}</td></tr>`).join("")
    : '<tr><td colspan="4">No activation events have been recorded yet</td></tr>';
  const certificateRows = certificates.length
    ? certificates.map((cert) => `<tr><td>${escapeHtml(plainCertificateStatus(cert.lifecycle_status))}</td><td>${escapeHtml(cert.subject)}</td><td>${escapeHtml(cert.issuer ?? "Pending")}</td><td>${escapeHtml(cert.serial_number ?? "Pending")}</td><td>${escapeHtml(cert.expiry_date ?? "Pending")}</td><td>${escapeHtml(cert.next_safe_action)}</td></tr>`).join("")
    : '<tr><td colspan="6">No certificate request is recorded for this application</td></tr>';
  const dnsPanels = activation
    ? [...manualDnsPanel(activation), ...hexDnsApplicationRecordPanel(activation)].join("")
    : "";
  const matchingGateway = (options.gatewayInventory?.gateways ?? []).find((entry) => entry.gateway_cluster === application.gateway_cluster);
  const gatewayApplication = matchingGateway?.applications?.find((entry) => entry.id === application.id || entry.domain === application.domain);
  const csrfOptions = {
    csrfToken: options.csrfToken,
    gatewayInventory: options.gatewayInventory,
  };

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HexShield ${escapeHtml(application.domain)}</title>
  <style>
    :root { color-scheme: light; --ink: #17202a; --muted: #52606d; --line: #d7dee8; --surface: #ffffff; --page: #f7f8fa; --primary: #0f766e; --warn: #8a5b00; --bad: #9f1239; --ok: #116149; --blue: #1d4ed8; }
    body { font-family: system-ui, sans-serif; margin: 0; color: var(--ink); background: var(--page); }
    header { background: var(--primary); color: white; padding: 16px 24px; }
    header p { margin: 4px 0 0; }
    nav { display: flex; gap: 10px; flex-wrap: wrap; padding: 10px 24px; background: #eaf5f3; border-bottom: 1px solid var(--line); }
    nav a { color: #124842; text-decoration: none; font-weight: 650; }
    main { max-width: 1120px; margin: 24px auto; padding: 0 16px; }
    section { margin-bottom: 24px; }
    .panel { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 14px; margin: 12px 0; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
    dl, .details-grid { display: grid; grid-template-columns: minmax(130px, 220px) minmax(0, 1fr); gap: 8px 14px; min-width: 0; }
    dt { color: var(--muted); font-weight: 700; }
    dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
    table { width: 100%; min-width: 720px; border-collapse: collapse; background: var(--surface); border: 1px solid var(--line); }
    th, td { text-align: left; vertical-align: top; padding: 12px; border-bottom: 1px solid #e7ebf0; }
    th { background: #f1f5f9; }
    .wide { overflow-x: auto; }
    .status { font-weight: 700; }
    .ok { color: var(--ok); }
    .warn { color: var(--warn); }
    .bad { color: var(--bad); }
    .muted { color: var(--muted); }
    .action-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
    form { display: grid; gap: 10px; max-width: 620px; margin-top: 14px; }
    details { margin-top: 10px; }
    details summary { cursor: pointer; color: var(--blue); font-weight: 700; }
    input, select, button { font: inherit; min-height: 42px; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; background: var(--surface); color: var(--ink); }
    button { justify-self: start; background: var(--bad); color: #ffffff; border-color: var(--bad); font-weight: 700; cursor: pointer; }
    .secondary { background: #0f766e; border-color: #0f766e; }
    .neutral { background: #334155; border-color: #334155; }
    label { display: grid; gap: 4px; font-weight: 700; color: var(--muted); }
    .component-list { margin: 8px 0 0; padding-left: 18px; color: var(--muted); }
    .component-list li { margin: 2px 0; }
    pre { white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; font: 0.92rem ui-monospace, SFMono-Regular, Menlo, monospace; }
    :focus-visible { outline: 3px solid #2563eb; outline-offset: 2px; }
    @media (max-width: 760px) { dl, .details-grid { grid-template-columns: minmax(0, 1fr); } }
  </style>
</head>
<body>
  <header>
    <h1>Application: ${escapeHtml(application.domain)}</h1>
    <p>${escapeHtml(application.name ?? application.domain)} through ${escapeHtml(application.gateway_cluster ?? "gateway pending")}</p>
  </header>
  <nav aria-label="Primary">
    <a href="/dashboard">Dashboard</a>
    <a href="#overview">Overview</a>
    <a href="#components">Components</a>
    <a href="#backend">Backend</a>
    <a href="#dns">DNS</a>
    <a href="#certificates">Certificates</a>
    <a href="#gateway">Gateway</a>
    <a href="#timeline">Timeline</a>
  </nav>
  <main>
    <section id="overview" aria-labelledby="overview-heading">
      <h2 id="overview-heading">Overview</h2>
      <div class="grid">
        <article class="panel">
          <h3>Application State</h3>
          <dl>
            <dt>Status</dt><dd>${statusBadge(application.status)}</dd>
            <dt>Generation</dt><dd>${escapeHtml(application.current_generation ?? "Pending")}</dd>
            <dt>Next action</dt><dd>${escapeHtml(activation?.next_safe_action ?? "Run the activation workflow")}</dd>
            <dt>Probe</dt><dd>${escapeHtml(plainProbeStatus(application.last_probe_status))}</dd>
            <dt>Backend health</dt><dd>${escapeHtml(plainBackendHealthStatus(application.last_backend_health_status))}</dd>
          </dl>
          ${technicalDetails(summary, gateway)}
        </article>
        <article class="panel">
          <h3>Runtime Route</h3>
          <dl>
            <dt>Public hostname</dt><dd>${escapeHtml(application.domain)}</dd>
            <dt>Gateway cluster</dt><dd>${escapeHtml(application.gateway_cluster ?? "Pending")}</dd>
            <dt>Gateway status</dt><dd>${escapeHtml(matchingGateway?.status ?? gateway.label)}</dd>
            <dt>DNS mode</dt><dd>${escapeHtml(dns.mode)}</dd>
            <dt>DNS state</dt><dd>${escapeHtml(dns.state)}</dd>
          </dl>
        </article>
      </div>
    </section>
    <section id="components" aria-labelledby="components-heading">
      <h2 id="components-heading">Component Status</h2>
      ${activationComponentPanel(activation)}
    </section>
    <section id="backend" aria-labelledby="backend-heading">
      <h2 id="backend-heading">Backend</h2>
      <article class="panel">
        <dl>
          <dt>Backend URL</dt><dd>${escapeHtml(application.backend_url ?? "Not configured")}</dd>
          <dt>Scheme</dt><dd>${escapeHtml(application.backend_scheme ?? "Not parsed")}</dd>
          <dt>Host</dt><dd>${escapeHtml(application.backend_host ?? "Not parsed")}</dd>
          <dt>Port</dt><dd>${escapeHtml(application.backend_port ?? "Not parsed")}</dd>
          <dt>Transport mode</dt><dd>${escapeHtml(application.backend_transport_mode ?? "Not configured")}</dd>
          <dt>Backend identity</dt><dd>${escapeHtml(application.backend_identity ?? "Not required")}</dd>
          <dt>Health path</dt><dd>${escapeHtml(application.health_check_path ?? "/")}</dd>
          <dt>Last health check</dt><dd>${escapeHtml(application.last_backend_health_at ?? "Not checked")}</dd>
        </dl>
        ${technicalDetails({ checks: backendSummary?.checks ?? {} })}
      </article>
    </section>
    <section id="dns" aria-labelledby="dns-heading">
      <h2 id="dns-heading">DNS</h2>
      <article class="panel">
        <dl>
          <dt>Application DNS state</dt><dd>${escapeHtml(dns.state)}</dd>
          <dt>Application DNS mode</dt><dd>${escapeHtml(dns.mode)}</dd>
          <dt>Normal DNS automation</dt><dd>${escapeHtml(options.runtimeSettings?.applicationDns?.status ?? "Unknown")}</dd>
          <dt>ACME DNS-01</dt><dd>${escapeHtml(options.runtimeSettings?.dns01?.status ?? "Unknown")}</dd>
        </dl>
      </article>
      ${dnsPanels || '<article class="panel"><p>No application DNS action evidence is recorded for this application.</p></article>'}
    </section>
    <section id="certificates" aria-labelledby="certificates-heading">
      <h2 id="certificates-heading">Certificates</h2>
      <div class="wide">
        <table aria-label="Application certificates">
          <thead><tr><th>Status</th><th>Subject</th><th>Issuer</th><th>Serial</th><th>Expiry</th><th>Next action</th></tr></thead>
          <tbody>${certificateRows}</tbody>
        </table>
      </div>
    </section>
    <section id="gateway" aria-labelledby="gateway-heading">
      <h2 id="gateway-heading">Gateway</h2>
      <article class="panel">
        <dl>
          <dt>Cluster</dt><dd>${escapeHtml(application.gateway_cluster ?? "Pending")}</dd>
          <dt>Status</dt><dd>${escapeHtml(matchingGateway?.status ?? "No persisted gateway state")}</dd>
          <dt>xDS</dt><dd>${escapeHtml(runtimePlaneLabel(matchingGateway?.xds ?? {}))}</dd>
          <dt>SDS</dt><dd>${escapeHtml(runtimePlaneLabel(matchingGateway?.sds ?? {}))}</dd>
          <dt>App status in gateway inventory</dt><dd>${escapeHtml(gatewayApplication?.status ?? "Not listed")}</dd>
          <dt>Next action</dt><dd>${escapeHtml(matchingGateway?.next_safe_action ?? activation?.next_safe_action ?? "Wait for gateway delivery and ACK evidence")}</dd>
        </dl>
        ${gatewayResourceDetails([...(matchingGateway?.xds?.resources ?? []), ...(matchingGateway?.sds?.resources ?? [])])}
      </article>
    </section>
    <section id="timeline" aria-labelledby="timeline-heading">
      <h2 id="timeline-heading">Activation Timeline</h2>
      <div class="wide">
        <table aria-label="Application activation timeline">
          <thead><tr><th>Generation</th><th>Step</th><th>Status</th><th>Observed</th></tr></thead>
          <tbody>${timelineRows}</tbody>
        </table>
      </div>
    </section>
    <section id="access" aria-labelledby="access-heading">
      <h2 id="access-heading">Access</h2>
      ${identityPolicyPanel(identity)}
    </section>
    <section id="actions" aria-labelledby="actions-heading">
      <h2 id="actions-heading">Actions</h2>
      <article class="panel">${applicationActionForms(application, csrfOptions)}</article>
    </section>
  </main>
</body>
</html>`;
}

function dashboardApplicationDetailErrorHtml(title, message) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HexShield ${escapeHtml(title)}</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 0; color: #17202a; background: #f7f8fa; }
    header { background: #0f766e; color: white; padding: 16px 24px; }
    main { max-width: 820px; margin: 24px auto; padding: 0 16px; }
    article { background: #ffffff; border: 1px solid #d7dee8; border-radius: 8px; padding: 16px; }
    a { color: #0f766e; font-weight: 700; }
  </style>
</head>
<body>
  <header><h1>HexShield ${escapeHtml(title)}</h1></header>
  <main>
    <article>
      <p>${escapeHtml(message)}</p>
      <p><a href="/dashboard">Return to dashboard</a></p>
    </article>
  </main>
</body>
</html>`;
}

function dashboardAddApplicationForm(options = {}) {
  const csrfToken = normalizeBodyString(options.csrfToken);
  const idempotencyKey = normalizeBodyString(options.applicationCreateIdempotencyKey) ?? `dashboard-application-${randomUUID()}`;
  const gatewayOptions = dashboardGatewaySelectOptions(options);
  return `<article class="panel">
    <h3>Add Application</h3>
    <form id="add-application-form" method="post" action="/dashboard/applications" aria-label="Add application">
      <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
      <input type="hidden" name="idempotency_key" value="${escapeHtml(idempotencyKey)}">
      <label>Application name
        <input name="name" autocomplete="off" placeholder="HexDNS" required>
      </label>
      <label>Public hostname
        <input name="domain" autocomplete="off" placeholder="dns.hexmon.internal" required>
      </label>
      <label>Backend URL
        <input name="backend_url" autocomplete="off" placeholder="http://192.168.1.101:5173" required>
      </label>
      <label>Backend security mode
        <select name="backend_transport_mode" required>
          <option value="HTTP_LEGACY">HTTP legacy</option>
          <option value="HTTPS">HTTPS</option>
          <option value="MTLS">mTLS</option>
        </select>
      </label>
      <label>Backend identity
        <input name="backend_identity" autocomplete="off" placeholder="Required for HTTPS or mTLS">
      </label>
      <label>Gateway
        <select name="gateway_cluster" required>
          ${gatewayOptions}
        </select>
      </label>
      <label>Environment
        <select name="environment" required>
          <option value="lab">lab</option>
          <option value="dev">dev</option>
          <option value="stage">stage</option>
          <option value="prod">prod</option>
        </select>
      </label>
      <label>Site
        <input name="site" value="lab" autocomplete="off" required>
      </label>
      <label>Health check path
        <input name="health_check_path" value="/" autocomplete="off" required>
      </label>
      <button type="submit">Create application</button>
    </form>
  </article>`;
}

function dashboardGatewaySelectOptions(options = {}) {
  const selectedGatewayCluster = normalizeDashboardGatewayCluster(options.selectedGatewayCluster);
  return dashboardGatewayClusters(options)
    .map((cluster) => `<option value="${escapeHtml(cluster)}"${selectedOption(cluster, selectedGatewayCluster)}>${escapeHtml(dashboardGatewayOptionLabel(cluster, options.gatewayInventory))}</option>`)
    .join("");
}

function dashboardGatewayClusters(options = {}) {
  const clusters = new Set();
  for (const gateway of options.gatewayInventory?.gateways ?? []) {
    const cluster = normalizeDashboardGatewayCluster(gateway?.gateway_cluster);
    if (cluster) {
      clusters.add(cluster);
    }
  }
  for (const extraCluster of [options.selectedGatewayCluster, options.defaultGatewayCluster]) {
    const cluster = normalizeDashboardGatewayCluster(extraCluster);
    if (cluster) {
      clusters.add(cluster);
    }
  }
  const fallback = "gateway-a";
  if (clusters.size === 0) {
    clusters.add(fallback);
  }
  return [...clusters].sort((left, right) => left.localeCompare(right));
}

function dashboardGatewayOptionLabel(cluster, gatewayInventory = null) {
  const gateway = (gatewayInventory?.gateways ?? []).find((entry) => entry.gateway_cluster === cluster);
  if (!gateway) {
    return cluster;
  }
  const status = normalizeBodyString(gateway.status);
  const count = Number(gateway.application_count);
  const applicationCount = Number.isInteger(count) && count >= 0 ? `${count} apps` : null;
  return [cluster, status, applicationCount].filter(Boolean).join(" - ");
}

function normalizeDashboardGatewayCluster(value) {
  const text = normalizeBodyString(value);
  return text && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(text) ? text : null;
}

function onboardingPanel(app, activation, certificates) {
  const appCertificates = certificates.filter((cert) => cert.application_id === app.id || cert.application_domain === app.domain);
  const summary = safeEvidence(activation?.last_probe_summary ?? app.last_probe_summary);
  const gateway = latestGatewayRuntimeState(activation);
  const policyState = workflowState(findLatestEvent(activation, ["policy_load"]));
  const steps = [
    ["1", "Application details", app.id ? "Saved" : "Draft"],
    ["2", "Domain", app.domain ? "Validated" : "Missing"],
    ["3", "Gateway", app.gateway_cluster ? `${app.gateway_cluster}: ${gateway.label}` : "Gateway required"],
    ["4", "Backend", backendOnboardingStatus(app)],
    ["5", "Certificate", certificateStepStatus(appCertificates, summary)],
    ["6", "Access rules", policyState.label],
    ["7", "Review", activation ? activation.next_safe_action : "Ready for review after validation"],
    ["8", "Activate", app.status === "ACTIVE" ? "Active" : "Activation pending"],
  ];
  return `<article class="panel" aria-label="Onboarding workflow for ${escapeHtml(app.domain)}">
    <h3>${escapeHtml(app.domain)}</h3>
    <ol class="steps" aria-label="Application onboarding steps">
      ${steps.map(([number, label, state]) => `<li class="step"><strong>${escapeHtml(number)}. ${escapeHtml(label)}</strong><span>${escapeHtml(state)}</span></li>`).join("")}
    </ol>
  </article>`;
}

function backendOnboardingStatus(app = {}) {
  const mode = String(app.backend_transport_mode ?? "").trim().toUpperCase().replaceAll("-", "_");
  if (mode === "HTTP_LEGACY") {
    return app.backend_url ? `HTTP legacy backend ${app.backend_url}` : "HTTP legacy backend URL required";
  }
  if (app.backend_identity) {
    return `Identity ${app.backend_identity}`;
  }
  return "Backend identity required";
}

function buildDashboardRuntimeSettings(env = process.env, applicationRecordsClient = null) {
  return {
    applicationDns: {
      label: "Normal application DNS",
      status: applicationRecordsClient?.enabled === true ? "Enabled" : "Disabled",
      mode: applicationRecordsClient?.enabled === true ? "HexDNS application-record contract" : "Manual DNS fallback",
      manager: safeDisplayUrl(
        env.HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL ??
        env.HEXDNS_MANAGER_API_URL ??
        env.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL,
      ),
      tokenFileConfigured: hasNonEmptyEnv(env, "HEXSHIELD_HEXDNS_APPLICATION_RECORDS_TOKEN_FILE") ||
        hasNonEmptyEnv(env, "HEXDNS_APPLICATION_RECORD_SCOPED_TOKEN_FILE") ||
        hasNonEmptyEnv(env, "HEXDNS_SCOPED_TOKEN_FILE"),
      contractVersion: env.HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION ?? applicationRecordsClient?.contract_version ?? "default",
      note: applicationRecordsClient?.enabled === true
        ? "Requests still require authoritative HexDNS observation before DNS is treated as ready."
        : "Create records manually or enable the dedicated HexDNS application-record contract.",
    },
    dns01: {
      label: "ACME DNS-01",
      status: hasNonEmptyEnv(env, "HEXSHIELD_HEXDNS_DNS01_MANAGER_URL") && hasNonEmptyEnv(env, "HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE")
        ? "Configured"
        : "Missing configuration",
      mode: "HexDNS Manager API DNS-01 contract",
      manager: safeDisplayUrl(env.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL),
      tokenFileConfigured: hasNonEmptyEnv(env, "HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE"),
      contractVersion: "dns01",
      note: "Used only for temporary _acme-challenge TXT records, not frontend application routing.",
    },
    manualDnsObserver: buildManualDnsObserverRuntimeSetting(env),
    certificateIssuance: {
      label: "Certificate issuance",
      status: envFlag(env, "HEXSHIELD_CP2_ISSUANCE_ENABLED") ? "Enabled" : "Disabled",
      mode: "step-ca/internal ACME",
      manager: safeDisplayUrl(env.HEXSHIELD_STEP_CA_ACME_DIRECTORY_URL),
      tokenFileConfigured: null,
      contractVersion: "gateway-server",
      note: "Registration queues certificate requests; issuance requires this worker flag and ACME/DNS-01 configuration.",
    },
    gatewayDelivery: {
      label: "Gateway runtime delivery",
      status: envFlag(env, "HEXSHIELD_GATEWAY_RUNTIME_DELIVERY_ENABLED") ? "Enabled" : "Disabled",
      mode: "xDS/SDS dynamic delivery",
      manager: "internal xDS/SDS management endpoints",
      tokenFileConfigured: null,
      contractVersion: "gateway-a",
      note: "When enabled, application route and SDS secret state are delivered without manually editing Envoy config.",
    },
    probe: {
      label: "Activation probe",
      status: envFlag(env, "HEXSHIELD_PROBE_RUN_ENABLED") ? "Enabled" : "Disabled",
      mode: "independent probe",
      manager: safeDisplayUrl(env.HEXSHIELD_PROBE_RUN_URL),
      tokenFileConfigured: hasNonEmptyEnv(env, "HEXSHIELD_PROBE_RUN_TOKEN_FILE"),
      contractVersion: "probe",
      note: "Applications become active only after runtime evidence and probe checks pass.",
    },
  };
}

async function buildDashboardRuntimeSettingsWithReadiness(env = process.env, applicationRecordsClient = null) {
  const settings = buildDashboardRuntimeSettings(env, applicationRecordsClient);
  settings.dns01 = await enrichDns01Readiness(settings.dns01, env);
  return settings;
}

async function enrichDns01Readiness(current, env = process.env) {
  if (current.status !== "Configured") {
    return current;
  }
  try {
    const provider = createHexDnsDns01Provider({
      manager_api_url: env.HEXSHIELD_HEXDNS_DNS01_MANAGER_URL,
      token_file: env.HEXSHIELD_HEXDNS_DNS01_TOKEN_FILE,
      ca_file: env.HEXSHIELD_HEXDNS_DNS01_CA_FILE,
      client_cert_file: env.HEXSHIELD_HEXDNS_DNS01_CLIENT_CERT_FILE,
      client_key_file: env.HEXSHIELD_HEXDNS_DNS01_CLIENT_KEY_FILE,
      request_timeout_ms: env.HEXSHIELD_DASHBOARD_DNS01_READINESS_TIMEOUT_MS ?? 3000,
    }, {
      allowHttp: envFlag(env, "HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP"),
      requestTimeoutMs: normalizeDashboardReadinessTimeoutMs(env.HEXSHIELD_DASHBOARD_DNS01_READINESS_TIMEOUT_MS),
      checkMaxAttempts: 1,
    });
    await provider.capabilities({ zone: env.HEXSHIELD_HEXDNS_DNS01_ZONE });
    return {
      ...current,
      status: "Ready",
      note: "Live HexDNS DNS-01 capabilities are ready for certificate reconciliation.",
    };
  } catch (error) {
    const detail = dns01ReadinessErrorDetail(error);
    return {
      ...current,
      status: detail.status,
      note: detail.note,
    };
  }
}

function normalizeDashboardReadinessTimeoutMs(value) {
  const number = Number(value ?? 3000);
  return Number.isInteger(number) && number >= 500 && number <= 10_000 ? number : 3000;
}

function dns01ReadinessErrorDetail(error) {
  if (error instanceof HexDnsDns01Error) {
    if (error.code === "hexdns_dns01_zone_change_set_required") {
      return {
        status: "Blocked external",
        note: "HexDNS DNS-01 is blocked by the zone change-set publication lane; run the HexDNS ACME DNS-01 preflight and enable fenced Agent publication before retrying certificates.",
      };
    }
    if (error.code === "hexdns_dns01_agent_delivery_required") {
      return {
        status: "Blocked external",
        note: "HexDNS DNS-01 Agent publication prerequisites are incomplete; enable fenced Agent publication before retrying certificates.",
      };
    }
    if (error.code === "hexdns_dns01_configuration_required") {
      return {
        status: "Blocked external",
        note: "HexDNS DNS-01 authoritative propagation verification is not fully configured.",
      };
    }
    if (error.operation === "configure") {
      return {
        status: "Invalid",
        note: `HexDNS DNS-01 configuration is invalid: ${redactSensitive(error.code ?? error.message)}`,
      };
    }
    return {
      status: "Unavailable",
      note: `HexDNS DNS-01 readiness check failed: ${redactSensitive(error.code ?? error.message)}`,
    };
  }
  return {
    status: "Unavailable",
    note: `HexDNS DNS-01 readiness check failed: ${redactSensitive(error?.message ?? "unknown_error")}`,
  };
}

function buildManualDnsObserverRuntimeSetting(env = process.env) {
  const mode = String(env.HEXSHIELD_MANUAL_DNS_OBSERVER_MODE ?? "disabled").trim().toLowerCase();
  if (!mode || mode === "disabled") {
    return {
      label: "Manual DNS observer",
      status: "Disabled",
      mode: "No trusted observer",
      manager: "Not configured",
      tokenFileConfigured: null,
      contractVersion: "manual-dns",
      note: "Manual DNS records will not be accepted from caller assertions without independent observation.",
    };
  }
  if (mode === "fixture") {
    const labProfile = String(env.HEXSHIELD_DEPLOYMENT_PROFILE ?? "").trim().toLowerCase() === "lab";
    return {
      label: "Manual DNS observer",
      status: labProfile ? "Configured" : "Invalid",
      mode: "Lab fixture authoritative observer",
      manager: "fixture_authoritative_resolver",
      tokenFileConfigured: null,
      contractVersion: "manual-dns",
      note: labProfile
        ? "Lab-only fallback for manually created application DNS records."
        : "Fixture observer requires HEXSHIELD_DEPLOYMENT_PROFILE=lab.",
    };
  }
  if (mode === "dns") {
    const serversConfigured = hasNonEmptyEnv(env, "HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS");
    const authoritative = envFlag(env, "HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE");
    const resolverId = safeRuntimeLabel(env.HEXSHIELD_MANUAL_DNS_OBSERVER_RESOLVER_ID) ??
      (serversConfigured ? "configured authoritative resolver" : "Not configured");
    return {
      label: "Manual DNS observer",
      status: serversConfigured && authoritative ? "Configured" : "Missing configuration",
      mode: "Trusted authoritative resolver",
      manager: resolverId,
      tokenFileConfigured: null,
      contractVersion: "manual-dns",
      note: serversConfigured && authoritative
        ? "Verifies manually created application A/CNAME records through the configured resolver."
        : "Requires HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS and HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE=true.",
    };
  }
  return {
    label: "Manual DNS observer",
    status: "Invalid",
    mode: "Unsupported observer mode",
    manager: safeRuntimeLabel(mode) ?? "Configured",
    tokenFileConfigured: null,
    contractVersion: "manual-dns",
    note: "Supported modes are disabled, fixture, or dns.",
  };
}

function dashboardSettingsPanel(settings = null) {
  const runtime = settings ?? buildDashboardRuntimeSettings({});
  const rows = Object.values(runtime).map((item) => `<tr>
    <td>${escapeHtml(item.label)}</td>
    <td><span class="status ${statusClass(item.status)}">${escapeHtml(item.status)}</span></td>
    <td>${escapeHtml(item.mode)}</td>
    <td>${escapeHtml(item.manager ?? "Not configured")}</td>
    <td>${escapeHtml(item.tokenFileConfigured === null ? "Not required" : item.tokenFileConfigured ? "Configured" : "Missing")}</td>
    <td>${escapeHtml(item.note)}</td>
  </tr>`).join("");
  return `<article class="panel" aria-label="Runtime onboarding settings">
    <h3>Runtime onboarding settings</h3>
    <p>These values describe local configuration only. They do not claim live HexDNS evidence, production readiness, QA approval, or UAT approval.</p>
    <div class="wide">
      <table aria-label="Runtime onboarding settings">
        <thead><tr><th>Area</th><th>Status</th><th>Mode</th><th>Endpoint</th><th>Token file</th><th>Meaning</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  </article>`;
}

function envFlag(env = {}, name) {
  return ["true", "1", "yes", "on"].includes(String(env[name] ?? "").trim().toLowerCase());
}

function hasNonEmptyEnv(env = {}, name) {
  return typeof env[name] === "string" && env[name].trim().length > 0;
}

function safeDisplayUrl(value) {
  const text = typeof value === "string" ? value.trim() : "";
  if (!text) {
    return "Not configured";
  }
  try {
    const url = new URL(text);
    return `${url.protocol}//${url.host}`;
  } catch {
    return "Configured";
  }
}

function safeRuntimeLabel(value) {
  const text = typeof value === "string" ? value.trim() : "";
  if (!text) {
    return null;
  }
  return /^[a-z0-9][a-z0-9._:-]{0,126}$/i.test(text) ? text : "Configured";
}

function identityPolicyPanel(identity) {
  const policy = identity?.policy ?? {};
  const active = policy.active ?? {};
  const persistence = policy.persistence ?? {};
  const decisions = persistence.decision_summary ?? {};
  return `<article class="panel" aria-label="Access policy runtime">
    <h3>Access policy runtime</h3>
    <dl>
      <dt>Authentication mode</dt><dd>${escapeHtml(identity?.auth?.mode ?? "disabled")}</dd>
      <dt>Authentication required</dt><dd>${escapeHtml(identity?.auth?.required === true ? "Yes" : "No")}</dd>
      <dt>CSRF required</dt><dd>${escapeHtml(identity?.auth?.csrf_required === true ? "Yes" : "No")}</dd>
      <dt>Policy mode</dt><dd>${escapeHtml(policy.mode ?? "disabled")}</dd>
      <dt>Policy required</dt><dd>${escapeHtml(policy.required === true ? "Yes" : "No")}</dd>
      <dt>Policy bundle</dt><dd>${escapeHtml(active.version ?? "No active signed bundle")}</dd>
      <dt>Policy digest</dt><dd>${escapeHtml(active.digest ?? "Pending")}</dd>
      <dt>Persisted bundle</dt><dd>${escapeHtml(persistence.active_bundle?.bundle_version ?? "No persisted bundle metadata")}</dd>
      <dt>Policy decisions</dt><dd>${escapeHtml(decisions.total_decisions ?? 0)} total, ${escapeHtml(decisions.denied_decisions ?? 0)} denied</dd>
      <dt>Live OPA evidence</dt><dd>${escapeHtml(policy.contains_live_opa_evidence === true ? "Present" : "Not present")}</dd>
    </dl>
  </article>`;
}

function identityDevicePanel(identity, options = {}) {
  const sessions = identity?.sessions ?? {};
  const revokeForm = identitySessionRevokeForm(options);
  return `<article class="panel" aria-label="User and device runtime state">
    <h3>User and device runtime state</h3>
    <dl>
      <dt>Total sessions</dt><dd>${escapeHtml(sessions.total_sessions ?? 0)}</dd>
      <dt>Active sessions</dt><dd>${escapeHtml(sessions.active_sessions ?? 0)}</dd>
      <dt>Revoked sessions</dt><dd>${escapeHtml(sessions.revoked_sessions ?? 0)}</dd>
      <dt>Expired sessions</dt><dd>${escapeHtml(sessions.expired_sessions ?? 0)}</dd>
      <dt>Managed device sessions</dt><dd>${escapeHtml(sessions.managed_device_sessions ?? 0)}</dd>
      <dt>Revoked device sessions</dt><dd>${escapeHtml(sessions.revoked_device_sessions ?? 0)}</dd>
    </dl>
    ${revokeForm}
  </article>
  ${localUsersPanel(identity?.local_users, options)}`;
}

function localUsersPanel(localUsers = {}, options = {}) {
  if (localUsers.available !== true) {
    return `<article class="panel" aria-label="Local admin users">
      <h3>Local admin users</h3>
      <p class="muted">Local user registry is unavailable for this auth mode or database state.</p>
    </article>`;
  }
  const csrfToken = normalizeBodyString(options.csrfToken);
  const createForm = localUserCreateForm({ csrfToken });
  const rows = Array.isArray(localUsers.users) && localUsers.users.length > 0
    ? localUsers.users.map((user) => `<tr>
        <td>${escapeHtml(user.username)}</td>
        <td>${escapeHtml(user.display_name)}</td>
        <td>${escapeHtml((user.roles ?? []).join(", ") || "No roles")}</td>
        <td>${escapeHtml(user.mfa_level)}</td>
        <td><span class="status ${user.disabled ? "bad" : "ok"}">${escapeHtml(user.disabled ? "Disabled" : "Enabled")}</span></td>
        <td>${escapeHtml(user.last_login_at ?? "Never")}</td>
        <td>${localUserStatusForm(user, { csrfToken })}</td>
      </tr>`).join("")
    : `<tr><td colspan="7">No local admin users are bootstrapped.</td></tr>`;
  return `<article class="panel" aria-label="Local admin users">
    <h3>Local admin users</h3>
    <dl>
      <dt>Total users</dt><dd>${escapeHtml(localUsers.total_users ?? 0)}</dd>
      <dt>Enabled users</dt><dd>${escapeHtml(localUsers.enabled_users ?? 0)}</dd>
      <dt>Disabled users</dt><dd>${escapeHtml(localUsers.disabled_users ?? 0)}</dd>
    </dl>
    ${createForm}
    <div class="wide">
      <table aria-label="Local admin users">
        <thead><tr><th>User</th><th>Name</th><th>Roles</th><th>MFA</th><th>Status</th><th>Last login</th><th>Action</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  </article>`;
}

function localUserCreateForm({ csrfToken = null } = {}) {
  if (!csrfToken) {
    return `<p class="muted">Local user actions are unavailable until an authenticated browser session is present.</p>`;
  }
  return `<form method="post" action="/dashboard/identity/local-users" aria-label="Create local admin user">
    <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
    <input type="hidden" name="idempotency_key" value="${escapeHtml(`local-user-create-${randomUUID()}`)}">
    <input type="hidden" name="operation" value="create">
    <label>User email
      <input name="username" type="email" autocomplete="username" required>
    </label>
    <label>Display name
      <input name="display_name" autocomplete="name">
    </label>
    <label>Initial password
      <input name="password" type="password" autocomplete="new-password" minlength="12" maxlength="256" required>
    </label>
    <label>Roles
      <input name="roles" value="viewer" autocomplete="off" required>
    </label>
    <label>MFA level
      <select name="mfa_level">
        <option value="step_up">Step-up</option>
        <option value="mfa">MFA</option>
        <option value="none">None</option>
      </select>
    </label>
    <button type="submit">Create local user</button>
  </form>`;
}

function localUserStatusForm(user = {}, { csrfToken = null } = {}) {
  if (!csrfToken || !user.username) {
    return "Unavailable";
  }
  const operation = user.disabled ? "enable" : "disable";
  const confirm = user.disabled ? "" : '<label><input type="checkbox" name="confirm_disable" value="yes" required> Confirm</label>';
  return `<form method="post" action="/dashboard/identity/local-users" aria-label="${escapeHtml(operation)} ${escapeHtml(user.username)}">
    <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
    <input type="hidden" name="idempotency_key" value="${escapeHtml(`local-user-${operation}-${randomUUID()}`)}">
    <input type="hidden" name="operation" value="${escapeHtml(operation)}">
    <input type="hidden" name="username" value="${escapeHtml(user.username)}">
    <input type="hidden" name="reason" value="${escapeHtml(`${operation} local account from Access console`)}">
    ${confirm}
    <button type="submit">${escapeHtml(user.disabled ? "Enable" : "Disable")}</button>
  </form>`;
}

function identitySessionRevokeForm(options = {}) {
  const csrfToken = normalizeBodyString(options.csrfToken);
  const idempotencyKey = normalizeBodyString(options.sessionRevokeIdempotencyKey);
  if (!csrfToken || !idempotencyKey) {
    return `<p class="muted">Session revoke action is unavailable until an authenticated browser session is present.</p>`;
  }
  return `<form method="post" action="/dashboard/identity/sessions/revoke" aria-label="Revoke identity sessions">
    <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
    <input type="hidden" name="idempotency_key" value="${escapeHtml(idempotencyKey)}">
    <label>Target type
      <select name="target_type" required>
        <option value="oidc_subject">OIDC subject</option>
        <option value="user_id">User ID</option>
      </select>
    </label>
    <label>Target
      <input name="target" autocomplete="off" required>
    </label>
    <label>Reason
      <input name="reason" maxlength="160" autocomplete="off" required>
    </label>
    <label><input type="checkbox" name="confirm_revoke" value="yes" required> Confirm revoke</label>
    <button type="submit">Revoke sessions</button>
  </form>`;
}

function normalizeDashboardApplicationCreateForm(input = {}) {
  const fields = validateObjectFields(input, [
    "csrf_token",
    "idempotency_key",
    "name",
    "domain",
    "backend_url",
    "backend_transport_mode",
    "backend_identity",
    "gateway_cluster",
    "environment",
    "site",
    "health_check_path",
  ]);
  if (!fields.ok) {
    return { ok: false, statusCode: 400, error: fields.error, code: fields.code };
  }
  const idempotencyKey = normalizeBodyString(input.idempotency_key);
  if (!idempotencyKey) {
    return { ok: false, statusCode: 400, error: "idempotency_key is required", code: "idempotency_key_required" };
  }
  const application = {
    name: normalizeBodyString(input.name),
    domain: normalizeBodyString(input.domain),
    environment: normalizeBodyString(input.environment),
    site: normalizeBodyString(input.site),
    gateway_cluster: normalizeBodyString(input.gateway_cluster),
    backend_url: normalizeBodyString(input.backend_url),
    backend_transport_mode: normalizeBodyString(input.backend_transport_mode),
    health_check_path: normalizeBodyString(input.health_check_path) ?? "/",
  };
  const backendIdentity = normalizeBodyString(input.backend_identity);
  if (backendIdentity) {
    application.backend_identity = backendIdentity;
  }
  return { ok: true, value: { idempotency_key: idempotencyKey, application } };
}

function normalizeDashboardApplicationActionForm(input = {}, operation) {
  if (operation === "update") {
    return normalizeDashboardApplicationUpdateForm(input);
  }
  const allowed = operation === "delete"
    ? ["csrf_token", "idempotency_key", "confirm_delete"]
    : ["csrf_token", "idempotency_key"];
  const fields = validateObjectFields(input, allowed);
  if (!fields.ok) {
    return { ok: false, statusCode: 400, error: fields.error, code: fields.code };
  }
  const idempotencyKey = normalizeBodyString(input.idempotency_key);
  if (!idempotencyKey) {
    return { ok: false, statusCode: 400, error: "idempotency_key is required", code: "idempotency_key_required" };
  }
  if (operation === "delete" && input.confirm_delete !== "yes") {
    return { ok: false, statusCode: 400, error: "confirm_delete is required", code: "application_delete_confirmation_required" };
  }
  return { ok: true, value: { idempotency_key: idempotencyKey, body: {} } };
}

function normalizeDashboardApplicationUpdateForm(input = {}) {
  const fields = validateObjectFields(input, [
    "csrf_token",
    "idempotency_key",
    "name",
    "backend_url",
    "backend_transport_mode",
    "backend_identity",
    "gateway_cluster",
    "environment",
    "site",
    "health_check_path",
  ]);
  if (!fields.ok) {
    return { ok: false, statusCode: 400, error: fields.error, code: fields.code };
  }
  const idempotencyKey = normalizeBodyString(input.idempotency_key);
  if (!idempotencyKey) {
    return { ok: false, statusCode: 400, error: "idempotency_key is required", code: "idempotency_key_required" };
  }
  const body = {
    name: normalizeBodyString(input.name),
    environment: normalizeBodyString(input.environment),
    site: normalizeBodyString(input.site),
    gateway_cluster: normalizeBodyString(input.gateway_cluster),
    backend_url: normalizeBodyString(input.backend_url),
    backend_transport_mode: normalizeBodyString(input.backend_transport_mode),
    health_check_path: normalizeBodyString(input.health_check_path) ?? "/",
  };
  const backendIdentity = normalizeBodyString(input.backend_identity);
  if (backendIdentity) {
    body.backend_identity = backendIdentity;
  }
  return { ok: true, value: { idempotency_key: idempotencyKey, body } };
}

function normalizeDashboardLocalUserForm(input = {}) {
  const fields = validateObjectFields(input, [
    "csrf_token",
    "idempotency_key",
    "operation",
    "username",
    "display_name",
    "password",
    "roles",
    "mfa_level",
    "reason",
    "confirm_disable",
  ]);
  if (!fields.ok) {
    return { ok: false, statusCode: 400, error: fields.error, code: fields.code };
  }
  const idempotencyKey = normalizeBodyString(input.idempotency_key);
  if (!idempotencyKey) {
    return { ok: false, statusCode: 400, error: "idempotency_key is required", code: "idempotency_key_required" };
  }
  const operation = normalizeLocalUserOperation(input.operation);
  if (!operation) {
    return { ok: false, statusCode: 400, error: "operation must be create, enable, or disable", code: "local_user_operation_invalid" };
  }
  if (operation === "create") {
    const user = normalizeLocalUserCreateInput(input);
    if (!user.ok) {
      return user;
    }
    return { ok: true, value: { operation, idempotencyKey, user: user.value } };
  }
  const username = normalizeLocalUserEmail(input.username);
  if (!username) {
    return { ok: false, statusCode: 400, error: "username must be a valid email address", code: "local_user_username_invalid" };
  }
  if (operation === "disable" && input.confirm_disable !== "yes") {
    return { ok: false, statusCode: 400, error: "confirm_disable is required", code: "local_user_disable_confirmation_required" };
  }
  const reason = normalizeLocalUserReason(input.reason);
  if (!reason.ok) {
    return reason;
  }
  return { ok: true, value: { operation, idempotencyKey, username, reason: reason.value } };
}

function normalizeLocalUserCreateInput(input = {}) {
  const username = normalizeLocalUserEmail(input.username);
  if (!username) {
    return { ok: false, statusCode: 400, error: "username must be a valid email address", code: "local_user_username_invalid" };
  }
  const credential = normalizeLocalUserPassword(input.password);
  if (!credential.ok) {
    return credential;
  }
  const roles = normalizeLocalUserRoles(input.roles);
  if (!roles.ok) {
    return roles;
  }
  const mfaLevel = normalizeLocalUserMfaLevel(input.mfa_level);
  if (!mfaLevel.ok) {
    return mfaLevel;
  }
  return {
    ok: true,
    value: {
      username,
      email: username,
      display_name: normalizeLocalUserDisplayName(input.display_name, username),
      credential: credential.value,
      roles: roles.value,
      mfa_level: mfaLevel.value,
    },
  };
}

function normalizeLocalUserOperation(value) {
  const operation = normalizeBodyString(value);
  return ["create", "enable", "disable"].includes(operation) ? operation : null;
}

function normalizeLocalUserEmail(value) {
  const normalized = normalizeBodyString(value);
  return normalized && LOCAL_USER_EMAIL_PATTERN.test(normalized) ? normalized : null;
}

function normalizeLocalUserDisplayName(value, fallback) {
  const normalized = typeof value === "string" ? value.trim().replaceAll(/\s+/g, " ") : "";
  if (!normalized) {
    return fallback;
  }
  return normalized.length <= 120 && !/["'<>\\]/.test(normalized) && !isSensitiveText(normalized) ? normalized : fallback;
}

function normalizeLocalUserPassword(value) {
  if (typeof value !== "string") {
    return { ok: false, statusCode: 400, error: "password is required", code: "local_user_password_required" };
  }
  const bytes = Buffer.byteLength(value, "utf8");
  if (bytes < 12 || bytes > 256) {
    return { ok: false, statusCode: 400, error: "password length is invalid", code: "local_user_password_invalid" };
  }
  return { ok: true, value };
}

function normalizeLocalUserRoles(value) {
  const roles = String(value ?? "viewer")
    .split(",")
    .map((role) => role.trim().toLowerCase())
    .filter(Boolean);
  if (roles.length === 0 || roles.length > 8 || !roles.every((role) => LOCAL_USER_ROLE_PATTERN.test(role))) {
    return { ok: false, statusCode: 400, error: "roles must be a comma-separated role list", code: "local_user_roles_invalid" };
  }
  return { ok: true, value: [...new Set(roles)] };
}

function normalizeLocalUserMfaLevel(value) {
  const normalized = normalizeBodyString(value) ?? "step_up";
  if (!LOCAL_USER_MFA_LEVELS.has(normalized)) {
    return { ok: false, statusCode: 400, error: "mfa_level must be none, mfa, or step_up", code: "local_user_mfa_level_invalid" };
  }
  return { ok: true, value: normalized };
}

function normalizeLocalUserReason(value) {
  const reason = typeof value === "string" ? value.trim().replaceAll(/\s+/g, " ") : "";
  if (!reason || reason.length > 160 || /[^\x20-\x7e]/.test(reason) || isSensitiveText(reason)) {
    return { ok: false, statusCode: 400, error: "reason must be bounded printable text without secret-like material", code: "local_user_reason_invalid" };
  }
  return { ok: true, value: reason };
}

function dashboardApplicationCreateMessage(result) {
  const body = result?.body ?? {};
  if (result?.statusCode >= 200 && result.statusCode < 300) {
    return "Application created. Certificate request queued.";
  }
  if (body.code === "application_domain_conflict") {
    return "Application hostname already exists.";
  }
  if (body.code === "idempotency_key_conflict") {
    return "Application creation was not applied because the request was already used for a different action.";
  }
  return body.error ?? "Application creation was rejected.";
}

function dashboardApplicationCreateDetails(result, correlationId = null) {
  const body = result?.body ?? {};
  if (result?.statusCode >= 200 && result.statusCode < 300) {
    return {
      code: "application_created",
      application: body.application?.domain ?? null,
      certificate_status: body.certificate_request?.status ?? null,
      existing_traffic: "Existing application traffic is unchanged.",
      next_safe_action: "Return to the dashboard and watch DNS, certificate, gateway, and probe status advance.",
      correlation_id: correlationId,
    };
  }
  return dashboardApplicationActionDetails(body.code ?? "application_create_rejected", correlationId);
}

function dashboardApplicationActionTitle(operation) {
  const titles = {
    update: "Application Update",
    enable: "Application Enable",
    disable: "Application Disable",
    delete: "Application Delete",
    reconcile: "Application Retry",
    certificates: "Certificate Request",
  };
  return titles[operation] ?? "Application Action";
}

function dashboardApplicationActionMessage(operation, result) {
  const body = result?.body ?? {};
  if (result?.statusCode >= 200 && result.statusCode < 300) {
    const messages = {
      update: "Application updated. Gateway reconciliation queued.",
      enable: "Application enabled. Gateway reconciliation queued.",
      disable: "Application disabled. Gateway reconciliation queued.",
      delete: "Application deleted. Gateway reconciliation queued.",
      reconcile: "Application reconciliation queued.",
      certificates: "Certificate request queued.",
    };
    return messages[operation] ?? "Application action accepted.";
  }
  if (body.code === "application_not_found") {
    return "Application was not found.";
  }
  if (body.code === "application_deleted") {
    return "Deleted applications cannot be changed.";
  }
  if (body.code === "idempotency_key_conflict") {
    return "Application action was not applied because the request was already used for a different action.";
  }
  return body.error ?? "Application action was rejected.";
}

function dashboardApplicationResultDetails(result, correlationId = null) {
  const body = result?.body ?? {};
  if (result?.statusCode >= 200 && result.statusCode < 300) {
    return {
      code: "application_action_accepted",
      application: body.application?.domain ?? body.application?.id ?? null,
      status: body.application?.status ?? null,
      generation: body.application?.current_generation ?? null,
      certificate_status: body.certificate_request?.status ?? null,
      certificate_subject: body.certificate_request?.subject ?? null,
      reconciliation: body.reconciliation ?? null,
      correlation_id: body.correlation_id ?? correlationId,
      next_safe_action: "Return to the dashboard and watch DNS, certificate, gateway, and probe status advance.",
    };
  }
  return dashboardApplicationActionDetails(body.code ?? "application_action_rejected", correlationId);
}

function dashboardLocalUserActionMessage(result) {
  const body = result?.body ?? {};
  if (result?.statusCode >= 200 && result.statusCode < 300) {
    const user = body.local_user?.username ?? "local user";
    const messages = {
      create: `Local user ${user} created.`,
      enable: `Local user ${user} enabled.`,
      disable: `Local user ${user} disabled.`,
    };
    return messages[body.operation] ?? "Local user action accepted.";
  }
  if (body.code === "local_user_conflict") {
    return "Local user already exists.";
  }
  if (body.code === "local_user_self_disable_forbidden") {
    return "Current local user cannot disable itself.";
  }
  if (body.code === "local_user_not_found") {
    return "Local user was not found.";
  }
  if (body.code === "idempotency_key_conflict") {
    return "Local user action was not applied because the request was already used for a different action.";
  }
  return body.error ?? "Local user action was rejected.";
}

function dashboardLocalUserActionResultDetails(result, correlationId = null) {
  const body = result?.body ?? {};
  if (result?.statusCode >= 200 && result.statusCode < 300) {
    return {
      code: "local_user_action_accepted",
      operation: body.operation ?? null,
      username: body.local_user?.username ?? null,
      roles: Array.isArray(body.local_user?.roles) ? body.local_user.roles.join(", ") : null,
      status: body.local_user?.disabled ? "disabled" : "enabled",
      submitted_credential_returned: false,
      stored_credential_hash_returned: false,
      correlation_id: correlationId,
    };
  }
  return dashboardIdentityActionDetails(body.code ?? "local_user_action_rejected", correlationId);
}

function dashboardApplicationActionDetails(code, correlationId = null) {
  return {
    code: normalizeBodyString(code) ?? "dashboard_application_action_rejected",
    user_impact: "No application change was applied by this request.",
    existing_traffic: "Existing application traffic is unchanged.",
    next_safe_action: "Review the message, keep the same browser session, and retry with a fresh dashboard form if the action is still required.",
    correlation_id: correlationId,
    runbook_href: "docs/runbooks/CONTROL_PLANE_CORE.md",
  };
}

function dashboardIdentityActionDetails(code, correlationId = null) {
  return {
    code: normalizeBodyString(code) ?? "dashboard_identity_action_rejected",
    user_impact: "No identity change was applied by this request.",
    existing_traffic: "Existing application traffic is unchanged.",
    next_safe_action: "Review the message, keep the same browser session, and retry with a fresh dashboard form if the action is still required.",
    correlation_id: correlationId,
    runbook_href: "docs/runbooks/IDENTITY_AND_POLICY.md",
  };
}

function hexdnsValidationDetails(validation, correlationId = null) {
  return hexdnsCredentialActionDetails(
    validation.ok ? "validation_ready" : "validation_not_ready",
    correlationId,
    {
      dns01_status: validation.dns01?.status ?? "unknown",
      dns01_code: validation.dns01?.code ?? "unknown",
      dns01_request_id: validation.dns01?.requestId ?? "not_returned",
      dns01_hint: validation.dns01?.capabilityHint ?? "not_ready",
      application_records_status: validation.applicationRecords?.status ?? "unknown",
      application_records_code: validation.applicationRecords?.code ?? "unknown",
      application_records_request_id: validation.applicationRecords?.requestId ?? "not_returned",
      application_records_hint: validation.applicationRecords?.capabilityHint ?? "not_ready",
      manager_only: validation.managerOnly === true,
    },
  );
}

function dashboardSessionRevokeMessage(result) {
  const body = result?.body ?? {};
  const succeeded = result?.statusCode >= 200 && result.statusCode < 300;
  if (succeeded && body.current_session_revoked) {
    return "Matching sessions were revoked. Current browser session was cleared.";
  }
  if (succeeded) {
    return "Matching sessions were revoked.";
  }
  if (body.code === "idempotency_key_conflict") {
    return "Session revoke was not applied because the request was already used for a different action.";
  }
  return body.error ?? "Session revoke request was rejected.";
}

function dashboardSessionRevokeDetails(result, correlationId = null) {
  const body = result?.body ?? {};
  const succeeded = result?.statusCode >= 200 && result.statusCode < 300;
  if (succeeded) {
    return {
      revoked_sessions: body.revoked_sessions,
      target_type: body.target_type,
      current_session_revoked: body.current_session_revoked,
    };
  }
  return dashboardErrorDetails(body.code ?? "session_revoke_rejected", correlationId);
}

function dashboardErrorDetails(code, correlationId) {
  return {
    code: normalizeBodyString(code) ?? "dashboard_action_rejected",
    user_impact: "No session revocation was applied by this request.",
    existing_traffic: "Existing application traffic is unchanged.",
    next_safe_action: "Review the message, keep the same browser session, and retry with a fresh dashboard form if the action is still required.",
    correlation_id: correlationId,
    runbook_href: "docs/runbooks/IDENTITY_AND_POLICY.md",
  };
}

function dashboardCorrelationId(request) {
  return safeCorrelationHeader(request.headers["x-correlation-id"], { fallbackPrefix: "dashboard" }) ?? `dashboard-${randomUUID()}`;
}

function isSensitiveText(value) {
  return /(authorization|bearer|client[_ -]?secret|password|private[_ -]?key|raw[_ -]?dns01|secret|token|cookie)/i.test(String(value ?? ""));
}

function dashboardActionResultHtml({
  title,
  ok,
  statusCode,
  message,
  details = null,
  returnHref = "/dashboard#users-devices",
  returnLabel = "Return to Users and Devices",
}) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HexShield ${escapeHtml(title)}</title>
  <style>
    :root { color-scheme: light; --ink: #17202a; --muted: #52606d; --line: #d7dee8; --surface: #ffffff; --page: #f7f8fa; --primary: #0f766e; --bad: #9f1239; --ok: #116149; }
    body { font-family: system-ui, sans-serif; margin: 0; color: var(--ink); background: var(--page); }
    header { background: var(--primary); color: white; padding: 16px 24px; }
    main { max-width: 820px; margin: 24px auto; padding: 0 16px; }
    article { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 16px; }
    .ok { color: var(--ok); font-weight: 700; }
    .bad { color: var(--bad); font-weight: 700; }
    dl { display: grid; grid-template-columns: minmax(130px, 220px) minmax(0, 1fr); gap: 8px 14px; }
    dt { color: var(--muted); font-weight: 700; }
    dd { margin: 0; overflow-wrap: anywhere; }
    a { color: var(--primary); font-weight: 700; }
  </style>
</head>
<body>
  <header><h1>HexShield ${escapeHtml(title)}</h1></header>
  <main>
    <article>
      <p class="${ok ? "ok" : "bad"}">${escapeHtml(message)}</p>
      <dl>
        <dt>Status</dt><dd>${escapeHtml(statusCode)}</dd>
        ${renderDashboardDetails(details)}
      </dl>
      <p><a href="${escapeHtml(returnHref)}">${escapeHtml(returnLabel)}</a></p>
    </article>
  </main>
</body>
</html>`;
}

function renderDashboardDetails(details = null) {
  if (!details) {
    return "";
  }
  return Object.entries(details).map(([key, value]) => {
    if (key === "runbook_href") {
      return `<dt>runbook</dt><dd><a href="${escapeHtml(value)}">Identity and policy runbook</a></dd>`;
    }
    return `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(value)}</dd>`;
  }).join("");
}

function operatorWorkflowPanels(applications, certificates, activations, identity = null) {
  const allEvents = activations.flatMap((activation) => (activation.timeline ?? []).map((event) => ({ activation, event })));
  const policy = dashboardPolicyState(identity);
  const hasActive = applications.some((app) => app.status === "ACTIVE");
  const hasDraft = applications.some((app) => app.status !== "ACTIVE");
  const manualRequest = findLatestEventAcross(allEvents, ["manual_dns_request"]);
  const manualObservation = findLatestEventAcross(allEvents, ["manual_dns_observation"]);
  const hexDnsRequest = findLatestEventAcross(allEvents, ["hexdns_application_record_request"]);
  const hexDnsObservation = findLatestEventAcross(allEvents, ["hexdns_application_record_observation"]);
  const hexDnsCleanup = findLatestEventAcross(allEvents, ["hexdns_application_record_cleanup"]);
  const dnsFailure = findLatestFailedEventAcross(allEvents, ["manual_dns_observation"]);
  const certificateFailure = certificates.find((cert) => cert.lifecycle_status === "FAILED");
  const gatewayNack = findLatestFailedEventAcross(allEvents, ["gateway_config"]);
  const backendFailure = findBackendIdentityFailure(allEvents);
  const opaFailure = findLatestFailedEventAcross(allEvents, ["policy_load"]);
  const sessionExpiry = findLatestEventAcross(allEvents, ["session_expired"]);
  const deviceRevocation = findLatestEventAcross(allEvents, ["device_revoked", "device_access"]);
  const gatewayPlan = findLatestEventAcross(allEvents, ["gateway_deployment_plan"]);
  const gatewayDelivery = findLatestEventAcross(allEvents, ["gateway_deployment_delivery"]);
  const gatewayRemovalPlan = findLatestEventAcross(allEvents, ["gateway_deployment_removal"]);
  const gatewayRemovalDelivery = findLatestEventAcross(allEvents, ["gateway_deployment_removal_delivery"]);
  const gatewayAck = findLatestEventAcross(allEvents, ["gateway_runtime_ack", "gateway_certificate_sds_ack", "gateway_removal_ack"]);
  const recovered = allEvents.some(({ event }) => event.status === "ACTIVE" || event.status === "EXTERNAL_PROBE_PASSED") && allEvents.some(({ event }) => event.status === "FAILED");
  const cards = [
    ["Happy path", hasActive ? "Active application persisted" : "No active application persisted; Active application persisted after DNS, certificate, gateway, policy, backend, and probe evidence pass"],
    ["Invalid input", "Rejected before persistence by API validation"],
    ["Resume draft", hasDraft ? "Persisted draft or validated application can resume" : "No draft application persisted"],
    ["Manual DNS instructions", manualRequest ? workflowEventSummary(manualRequest) : "No manual DNS request persisted"],
    ["HexDNS application record", hexDnsRequest ? workflowEventSummary(hexDnsRequest) : "No HexDNS application-record request persisted"],
    ["HexDNS authoritative verification", hexDnsObservation ? workflowEventSummary(hexDnsObservation) : "No HexDNS authoritative observation persisted"],
    ["HexDNS record cleanup", hexDnsCleanup ? workflowEventSummary(hexDnsCleanup) : "No HexDNS application-record cleanup status persisted"],
    ["DNS verification failure", dnsFailure ? workflowEventSummary(dnsFailure) : "No failed DNS verification persisted"],
    ["DNS verification pending", manualRequest && !manualObservation ? workflowEventSummary(manualRequest) : "No pending manual DNS verification persisted"],
    ["DNS observed", (manualObservation?.event.status === "DNS_OBSERVED" || hexDnsObservation?.event.status === "DNS_OBSERVED") ? workflowEventSummary(hexDnsObservation ?? manualObservation) : "No observed DNS proof persisted"],
    ["Certificate failure", certificateFailure ? `${certificateFailure.application_domain}: ${plainCertificateStatus(certificateFailure.lifecycle_status)}` : "No certificate failure persisted"],
    ["Certificate loaded", allEvents.some(({ event }) => event.event_type === "application_activation" && event.status === "ACTIVE") ? "Loaded certificate evidence persisted" : "No active served-certificate evidence persisted; Certificate loaded serial pending"],
    ["Gateway configured", gatewayAck ? workflowEventSummary(gatewayAck) : allEvents.some(({ event }) => event.status === "EXTERNAL_PROBE_PASSED") ? "Gateway configuration accepted" : "No accepted gateway configuration persisted"],
    ["Gateway planned", gatewayPlan ? workflowEventSummary(gatewayPlan) : "No gateway deployment plan persisted"],
    ["Gateway delivered", gatewayDelivery ? workflowEventSummary(gatewayDelivery) : "No gateway runtime delivery persisted"],
    ["Gateway runtime ACK", gatewayAck ? workflowEventSummary(gatewayAck) : "No xDS/SDS ACK evidence persisted"],
    ["Gateway removal planned", gatewayRemovalPlan ? workflowEventSummary(gatewayRemovalPlan) : "No gateway removal plan persisted"],
    ["Gateway removal delivered", gatewayRemovalDelivery ? workflowEventSummary(gatewayRemovalDelivery) : "No gateway removal delivery persisted"],
    ["Gateway removal ACK", gatewayAck?.event.event_type === "gateway_removal_ack" ? workflowEventSummary(gatewayAck) : "No gateway removal ACK persisted"],
    ["Gateway NACK", gatewayNack ? workflowEventSummary(gatewayNack) : "No gateway NACK persisted"],
    ["Backend verified", allEvents.some(({ event }) => event.status === "EXTERNAL_PROBE_PASSED") ? "Backend identity verified" : "No backend verification persisted"],
    ["Backend identity failure", backendFailure ? workflowEventSummary(backendFailure) : "No backend identity failure persisted"],
    ["Policy loaded", policy.loaded ? policy.label : "No OPA bundle acceptance persisted"],
    ["OPA failure", opaFailure ? workflowEventSummary(opaFailure) : "No OPA failure persisted"],
    ["Session expiry", sessionExpiry ? workflowEventSummary(sessionExpiry) : "No expired session event persisted"],
    ["Device revocation", deviceRevocation ? workflowEventSummary(deviceRevocation) : "No device revocation event persisted"],
    ["Recovery flow", recovered ? "Failure followed by probe or activation evidence" : "No recovered failure persisted"],
  ];
  return cards.map(([label, state]) => `<article class="workflow-card" aria-label="${escapeHtml(label)}"><strong>${escapeHtml(label)}</strong><span>${escapeHtml(state)}</span></article>`).join("");
}

function dashboardOverview(applications, certificates, activations, identity = null) {
  const dnsPendingStates = new Set([
    "DNS_MANUAL_ACTION_REQUIRED",
    "DNS_VERIFICATION_PENDING",
    "WAITING_HEXDNS_APPROVAL",
    "WAITING_HEXDNS_AGENT",
    "WAITING_AUTHORITATIVE_VERIFICATION",
  ]);
  const failedEvents = activations.flatMap((activation) => activation.timeline ?? []).filter((event) => event.status === "FAILED");
  const hasManualDns = activations.some((activation) => (activation.timeline ?? []).some((event) => event.event_type === "manual_dns_request"));
  const hasHexDnsApplicationRecord = activations.some((activation) => (activation.timeline ?? []).some((event) => event.event_type === "hexdns_application_record_request" || event.event_type === "hexdns_application_record_observation"));
  const hasActive = applications.some((app) => app.status === "ACTIVE");
  const policy = dashboardPolicyState(identity);
  return {
    healthyApplications: applications.filter((app) => app.status === "ACTIVE").length,
    requiringAction: applications.filter((app) => app.status !== "ACTIVE").length,
    backendHealth: backendHealthOverview(applications),
    dnsPending: applications.filter((app) => dnsPendingStates.has(app.status)).length,
    dnsMode: hasHexDnsApplicationRecord ? "HexDNS application-record" : hasManualDns ? "Manual" : "Not requested",
    certificatesExpiring: certificates.filter((cert) => Number.isFinite(Number(cert.days_remaining)) && Number(cert.days_remaining) <= 30).length,
    failedRotations: certificates.filter((cert) => cert.lifecycle_status === "FAILED").length,
    gatewayHealth: hasActive ? "Active evidence present" : applications.length ? "Awaiting probe evidence" : "No applications",
    policyHealth: policy.loaded ? policy.label : "Not yet persisted",
    externalBlockers: "Not persisted",
    securityEvents: failedEvents.length,
  };
}

function dashboardPolicyState(identity = null) {
  const persistence = identity?.policy?.persistence ?? {};
  const active = persistence.active_bundle ?? identity?.policy?.active ?? null;
  const version = active?.bundle_version ?? active?.version ?? null;
  const digest = active?.digest ?? null;
  const live = identity?.policy?.contains_live_opa_evidence === true
    || persistence.contains_live_opa_evidence === true
    || active?.contains_live_opa_evidence === true;
  if (!version && !digest) {
    return {
      loaded: false,
      label: "No OPA bundle acceptance persisted",
    };
  }
  return {
    loaded: true,
    label: live ? `OPA bundle ${version ?? "accepted"} accepted with live evidence` : `OPA bundle ${version ?? "accepted"} accepted`,
  };
}

function certificateStepStatus(certificates, summary) {
  if (summary.gateway_certificate?.serial_number) {
    return `Certificate loaded serial ${summary.gateway_certificate.serial_number}`;
  }
  const failed = certificates.find((cert) => cert.lifecycle_status === "FAILED");
  if (failed) {
    return plainCertificateStatus(failed.lifecycle_status);
  }
  const issued = certificates.find((cert) => cert.lifecycle_status === "ISSUED");
  if (issued) {
    return "Certificate issued";
  }
  return "Certificate pending";
}

function workflowState(event) {
  if (!event) {
    return { label: "Policy pending" };
  }
  if (event.status === "OPA_BUNDLE_ACCEPTED") {
    return { label: "Policy loaded" };
  }
  if (event.status === "FAILED") {
    return { label: "OPA failure" };
  }
  return { label: event.status };
}

function findLatestEvent(activation, eventTypes) {
  const wanted = new Set(eventTypes);
  return (activation?.timeline ?? []).filter((event) => wanted.has(event.event_type)).at(-1);
}

function findLatestEventAcross(events, eventTypes) {
  const wanted = new Set(eventTypes);
  return events.filter(({ event }) => wanted.has(event.event_type)).at(-1);
}

function findLatestFailedEventAcross(events, eventTypes) {
  const wanted = new Set(eventTypes);
  return events.filter(({ event }) => wanted.has(event.event_type) && event.status === "FAILED").at(-1);
}

function findBackendIdentityFailure(events) {
  return events.find(({ event }) => {
    const evidence = safeEvidence(event.evidence);
    return event.status === "FAILED" && Array.isArray(evidence.failures) && evidence.failures.some((failure) => String(failure).includes("backend_mtls_authorized"));
  });
}

function workflowEventSummary(entry) {
  return `${entry.activation.domain}: ${plainTimelineEvent(entry.event)}`;
}

function applicationRow(app, activation, options = {}) {
  const summary = safeEvidence(activation?.last_probe_summary ?? app.last_probe_summary);
  const certificateStatus = summary.gateway_certificate?.serial_number ? `Serial ${summary.gateway_certificate.serial_number}` : "Certificate evidence pending";
  const dns = latestDnsState(activation);
  const backendLabel = app.backend_url
    ? `${app.backend_url} (${app.backend_transport_mode ?? "transport pending"})`
    : app.backend_identity;
  const backendHealth = plainBackendHealthStatus(app.last_backend_health_status);
  return `<tr>
    <td><a href="/dashboard/applications/${escapeHtml(app.id)}">${escapeHtml(app.domain)}</a><br><span class="muted">Generation ${escapeHtml(app.current_generation)}</span></td>
    <td><span class="status ${statusClass(app.status)}">${escapeHtml(plainApplicationStatus(app.status))}</span></td>
    <td>${escapeHtml(dns.mode)}<br><span class="muted">${escapeHtml(dns.state)}</span></td>
    <td>${escapeHtml(app.gateway_cluster)}</td>
    <td>${escapeHtml(backendLabel)}<br><span class="muted">Identity ${escapeHtml(app.backend_identity ?? "not required")}</span></td>
    <td><span class="status ${statusClass(app.last_backend_health_status)}">${escapeHtml(backendHealth)}</span><br><span class="muted">${escapeHtml(app.last_backend_health_at ?? "Not checked")}</span></td>
    <td>${escapeHtml(certificateStatus)}</td>
    <td>${escapeHtml(plainProbeStatus(app.last_probe_status))}</td>
    <td>${escapeHtml(activation?.next_safe_action ?? "Run the activation workflow")}</td>
    <td class="action-cell">${applicationActionForms(app, options)}</td>
  </tr>`;
}

function applicationActionForms(app, options = {}) {
  if (options.compactApplicationActions) {
    return `<a href="/dashboard/applications/${escapeHtml(app.id)}">Open details</a>`;
  }
  const csrfToken = normalizeBodyString(options.csrfToken);
  const disabled = app.status === "DISABLED";
  const deleted = app.status === "DELETED";
  if (deleted) {
    return '<span class="muted">Deleted application retained for audit history.</span>';
  }
  const actionButtons = [
    dashboardApplicationActionButton(app, disabled ? "enable" : "disable", disabled ? "Enable" : "Disable", csrfToken, "neutral"),
    dashboardApplicationActionButton(app, "reconcile", "Retry", csrfToken, "secondary"),
    dashboardApplicationActionButton(app, "certificates", "Request certificate", csrfToken, "secondary"),
  ].join("");
  return `<div class="action-grid">${actionButtons}</div>
    <details>
      <summary>Edit backend and routing</summary>
      ${dashboardApplicationUpdateForm(app, csrfToken, options)}
    </details>
    <details>
      <summary>Delete</summary>
      ${dashboardApplicationDeleteForm(app, csrfToken)}
    </details>`;
}

function dashboardApplicationActionButton(app, action, label, csrfToken, buttonClass) {
  return `<form method="post" action="/dashboard/applications/${escapeHtml(app.id)}/${escapeHtml(action)}" aria-label="${escapeHtml(label)} ${escapeHtml(app.domain)}">
    <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
    <input type="hidden" name="idempotency_key" value="${escapeHtml(`dashboard-${action}-${app.id}-${randomUUID()}`)}">
    <button class="${escapeHtml(buttonClass)}" type="submit">${escapeHtml(label)}</button>
  </form>`;
}

function dashboardApplicationUpdateForm(app, csrfToken, options = {}) {
  const mode = app.backend_transport_mode ?? "HTTP_LEGACY";
  const gatewayOptions = dashboardGatewaySelectOptions({
    ...options,
    selectedGatewayCluster: app.gateway_cluster ?? options.defaultGatewayCluster,
    defaultGatewayCluster: app.gateway_cluster ?? options.defaultGatewayCluster,
  });
  return `<form method="post" action="/dashboard/applications/${escapeHtml(app.id)}/update" aria-label="Update ${escapeHtml(app.domain)}">
    <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
    <input type="hidden" name="idempotency_key" value="${escapeHtml(`dashboard-update-${app.id}-${randomUUID()}`)}">
    <label>Application name
      <input name="name" autocomplete="off" value="${escapeHtml(app.name ?? app.domain)}" required>
    </label>
    <label>Backend URL
      <input name="backend_url" autocomplete="off" value="${escapeHtml(app.backend_url ?? "")}" required>
    </label>
    <label>Backend security mode
      <select name="backend_transport_mode" required>
        <option value="HTTP_LEGACY"${selectedOption(mode, "HTTP_LEGACY")}>HTTP legacy</option>
        <option value="HTTPS"${selectedOption(mode, "HTTPS")}>HTTPS</option>
        <option value="MTLS"${selectedOption(mode, "MTLS")}>mTLS</option>
      </select>
    </label>
    <label>Backend identity
      <input name="backend_identity" autocomplete="off" value="${escapeHtml(app.backend_identity ?? "")}">
    </label>
    <label>Gateway
      <select name="gateway_cluster" required>
        ${gatewayOptions}
      </select>
    </label>
    <label>Environment
      <select name="environment" required>
        <option value="lab"${selectedOption(app.environment, "lab")}>lab</option>
        <option value="dev"${selectedOption(app.environment, "dev")}>dev</option>
        <option value="stage"${selectedOption(app.environment, "stage")}>stage</option>
        <option value="prod"${selectedOption(app.environment, "prod")}>prod</option>
      </select>
    </label>
    <label>Site
      <input name="site" autocomplete="off" value="${escapeHtml(app.site ?? "lab")}" required>
    </label>
    <label>Health check path
      <input name="health_check_path" autocomplete="off" value="${escapeHtml(app.health_check_path ?? "/")}" required>
    </label>
    <button class="secondary" type="submit">Save changes</button>
  </form>`;
}

function dashboardApplicationDeleteForm(app, csrfToken) {
  return `<form method="post" action="/dashboard/applications/${escapeHtml(app.id)}/delete" aria-label="Delete ${escapeHtml(app.domain)}">
    <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}">
    <input type="hidden" name="idempotency_key" value="${escapeHtml(`dashboard-delete-${app.id}-${randomUUID()}`)}">
    <label><input type="checkbox" name="confirm_delete" value="yes" required> Confirm deletion</label>
    <button type="submit">Delete application</button>
  </form>`;
}

function selectedOption(actual, expected) {
  return actual === expected ? " selected" : "";
}

const ACTIVATION_COMPONENT_ORDER = [
  ["dns", "DNS"],
  ["certificate", "Certificate"],
  ["gateway", "Gateway"],
  ["backend_health", "Backend health"],
  ["probe", "Probe"],
];

function activationComponentPanel(activation) {
  const components = activationComponentStates(activation);
  const rows = ACTIVATION_COMPONENT_ORDER.map(([key, label]) => {
    const state = components[key];
    return `<tr>
      <td>${escapeHtml(label)}</td>
      <td>${componentStatusBadge(state)}</td>
      <td>${escapeHtml(state.generation ?? "Pending")}</td>
      <td>${escapeHtml(state.event_type ?? "No event recorded")}</td>
      <td>${escapeHtml(state.observed_at ?? "Not observed")}</td>
      <td>${escapeHtml(state.next_safe_action)}</td>
    </tr>`;
  }).join("");
  return `<div class="wide">
    <table aria-label="Application component status">
      <thead><tr><th>Component</th><th>Status</th><th>Generation</th><th>Event</th><th>Observed</th><th>Next action</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>`;
}

function activationComponentList(activation) {
  const components = activationComponentStates(activation);
  const items = ACTIVATION_COMPONENT_ORDER.map(([key, label]) => {
    const state = components[key];
    return `<li>${escapeHtml(label)}: ${escapeHtml(componentStatusLabel(state))}</li>`;
  }).join("");
  return `<ul class="component-list" aria-label="Activation component status">${items}</ul>`;
}

function componentStatusBadge(state) {
  return `<span class="status ${statusClass(state.status)}">${escapeHtml(componentStatusLabel(state))}</span>`;
}

function componentStatusLabel(state) {
  if (state.status_detail) {
    return state.status_detail;
  }
  if (state.component === "backend_health") {
    return plainBackendHealthStatus(state.status);
  }
  if (state.component === "probe") {
    return plainProbeStatus(state.status);
  }
  return plainApplicationStatus(state.status);
}

function activationComponentStates(activation) {
  const componentSource = activation?.components ?? {};
  return Object.fromEntries(ACTIVATION_COMPONENT_ORDER.map(([key, label]) => {
    const source = componentSource[key] ?? fallbackActivationComponent(activation, key, label);
    return [key, sanitizeActivationComponentState(source, key)];
  }));
}

function sanitizeActivationComponentState(source = {}, component) {
  return {
    component,
    status: normalizeComponentText(source.status) ?? "PENDING",
    status_detail: normalizeComponentText(source.status_detail),
    generation: Number.isInteger(Number(source.generation)) ? Number(source.generation) : null,
    event_type: normalizeComponentText(source.event_type),
    observed_at: normalizeComponentText(source.observed_at),
    next_safe_action: normalizeComponentText(source.next_safe_action) ?? "Inspect activation timeline and run reconciliation",
  };
}

function normalizeComponentText(value) {
  if (value === null || value === undefined || value === "") {
    return null;
  }
  const text = String(value);
  return redactSensitive(text) === text ? text : REDACTED;
}

function fallbackActivationComponent(activation, key) {
  if (key === "dns") {
    const event = selectActivationDnsEvent(activation?.timeline ?? []);
    return {
      status: event?.status ?? (activation?.status === "DNS_OBSERVED" || activation?.status === "ACTIVE" ? "DNS_OBSERVED" : "PENDING"),
      generation: event?.generation ?? null,
      event_type: event?.event_type ?? null,
      observed_at: event?.created_at ?? null,
      next_safe_action: event ? "Review application DNS evidence and continue activation" : "Request application DNS or run reconciliation",
    };
  }
  if (key === "certificate") {
    const event = findLatestEvent(activation, ["gateway_certificate_sds_ack", "certificate_issued", "certificate_failed"]);
    return {
      status: event?.status ?? "PENDING",
      generation: event?.generation ?? null,
      event_type: event?.event_type ?? null,
      observed_at: event?.created_at ?? null,
      next_safe_action: event ? "Review certificate and SDS evidence" : "Wait for automatic certificate issuance and SDS delivery",
    };
  }
  if (key === "gateway") {
    const event = findLatestEvent(activation, [
      "gateway_runtime_ack",
      "gateway_certificate_sds_ack",
      "gateway_deployment_delivery",
      "gateway_deployment_plan",
      "gateway_removal_ack",
      "gateway_deployment_removal_delivery",
      "gateway_deployment_removal",
    ]);
    return {
      status: event?.status ?? "PENDING",
      generation: event?.generation ?? null,
      event_type: event?.event_type ?? null,
      observed_at: event?.created_at ?? null,
      next_safe_action: event ? "Review gateway runtime evidence" : "Plan and deliver gateway runtime state",
    };
  }
  if (key === "backend_health") {
    return {
      status: activation?.last_backend_health_status ?? "PENDING",
      generation: null,
      event_type: null,
      observed_at: activation?.last_backend_health_at ?? null,
      next_safe_action: activation?.last_backend_health_status === "PASS" ? "Backend health is passing" : "Run backend health verification",
    };
  }
  return {
    status: activation?.last_probe_status ?? "PENDING",
    generation: null,
    event_type: null,
    observed_at: activation?.last_probe_at ?? null,
    next_safe_action: activation?.last_probe_status === "PASS" ? "Probe passed; monitor runtime health" : "Run independent probe after prerequisites pass",
  };
}

function activationSummaryRow(activation) {
  const summary = safeEvidence(activation.last_probe_summary);
  const gateway = latestGatewayRuntimeState(activation);
  return `<tr>
    <td>${escapeHtml(activation.domain)}</td>
    <td>${escapeHtml(plainApplicationStatus(activation.status))}</td>
    <td>${escapeHtml(activation.current_generation)}</td>
    <td>${escapeHtml(plainProbeStatus(activation.last_probe_status))}</td>
    <td>${escapeHtml(summary.xds?.version ?? gateway.xds_version ?? "Pending")}</td>
    <td>${escapeHtml(summary.sds?.gateway_secret_version ?? gateway.sds_version ?? "Pending")}</td>
    <td>${escapeHtml(activation.next_safe_action)}${activationComponentList(activation)}${technicalDetails(summary, gateway)}</td>
  </tr>`;
}

function gatewayRow(gateway) {
  const xds = gateway.xds ?? {};
  const sds = gateway.sds ?? {};
  const allResources = [...(xds.resources ?? []), ...(sds.resources ?? [])];
  const acked = allResources.filter((resource) => resource.status === "ACKED").length;
  const nacked = allResources.filter((resource) => resource.status === "NACKED").length;
  const pending = allResources.filter((resource) => resource.status === "ACK_PENDING").length;
  const updatedAt = latestTimestamp([xds.updated_at, sds.updated_at, ...allResources.map((resource) => resource.updated_at)]);
  return `<tr>
    <td>${escapeHtml(gateway.gateway_cluster)}</td>
    <td>${statusBadge(gateway.status)}</td>
    <td>${escapeHtml(`${gateway.active_application_count}/${gateway.application_count}`)}</td>
    <td>${escapeHtml(runtimePlaneLabel(xds))}</td>
    <td>${escapeHtml(runtimePlaneLabel(sds))}</td>
    <td>${escapeHtml(`${acked} acknowledged${pending ? `, ${pending} pending` : ""}`)}</td>
    <td>${escapeHtml(nacked ? `${nacked} rejected` : "None")}${gatewayResourceDetails(allResources)}</td>
    <td>${escapeHtml(updatedAt ?? "Pending")}</td>
    <td>${escapeHtml(gateway.next_safe_action)}</td>
  </tr>`;
}

function runtimePlaneLabel(plane) {
  if (plane?.connected !== true) {
    return "Not connected";
  }
  return `${plane.node_id} generation ${plane.current_generation} ${plane.desired_version ?? "version pending"}`;
}

function gatewayResourceDetails(resources) {
  if (!resources?.length) {
    return "";
  }
  const rows = resources.map((resource) => `<tr><td>${escapeHtml(resource.name)}</td><td>${escapeHtml(resource.status)}</td><td>${escapeHtml(resource.desired_version ?? "Pending")}</td><td>${escapeHtml(resource.ack_version ?? "Pending")}</td><td>${escapeHtml(resource.nack_code ?? "None")}</td></tr>`).join("");
  return `<details>
    <summary>Resources</summary>
    <table aria-label="Gateway resources">
      <thead><tr><th>Name</th><th>Status</th><th>Desired</th><th>ACK</th><th>NACK</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </details>`;
}

function latestTimestamp(values) {
  const timestamps = values
    .filter(Boolean)
    .map((value) => new Date(value))
    .filter((value) => !Number.isNaN(value.getTime()))
    .sort((left, right) => right.getTime() - left.getTime());
  return timestamps[0]?.toISOString() ?? null;
}

function manualDnsPanel(activation) {
  const requests = (activation.timeline ?? []).filter((event) => event.event_type === "manual_dns_request");
  return requests.map((event) => {
    const request = safeEvidence(event.evidence);
    const rrset = Array.isArray(request.rrset) ? request.rrset : [];
    const rrsetText = rrset.map((record) => `${record.name} ${record.ttl} IN ${record.type} ${record.value}`).join("\n") || "No RRset recorded";
    return `<article class="panel" aria-label="Manual DNS action for ${escapeHtml(activation.domain)}">
      <h3>${escapeHtml(activation.domain)} DNS action required</h3>
      <p>DNS was manually applied and independently verified. It was not automatically deployed by HexShield.</p>
      <dl>
        <dt>Zone</dt><dd>${escapeHtml(request.zone ?? "Not recorded")}</dd>
        <dt>FQDN</dt><dd>${escapeHtml(request.fqdn)}</dd>
        <dt>Record type</dt><dd>${escapeHtml(request.record_type)}</dd>
        <dt>Complete RRset</dt><dd><pre>${escapeHtml(rrsetText)}</pre></dd>
        <dt>TTL</dt><dd>${escapeHtml(request.ttl)}</dd>
        <dt>Expected gateway/VIP</dt><dd>${escapeHtml(request.target)}</dd>
        <dt>Application generation</dt><dd>${escapeHtml(event.generation)}</dd>
        <dt>Correlation ID</dt><dd>${escapeHtml(event.correlation_id)}</dd>
      </dl>
    </article>`;
  });
}

function hexDnsApplicationRecordPanel(activation) {
  const events = (activation.timeline ?? []).filter((event) => (
    event.event_type === "hexdns_application_record_request" ||
    event.event_type === "hexdns_application_record_observation" ||
    event.event_type === "hexdns_application_record_cleanup"
  ));
  const latest = events.at(-1);
  if (!latest) {
    return [];
  }
  const evidence = safeEvidence(latest.evidence);
  const request = evidence.request ?? {};
  const failure = latest.event_type === "hexdns_application_record_request" ? evidence.failure : null;
  const result = evidence.result ?? evidence.cleanup ?? failure ?? {};
  const values = Array.isArray(request.values) ? request.values.join(", ") : "Not recorded";
  const cleanup = latest.event_type === "hexdns_application_record_cleanup" ? evidence.cleanup : null;
  return [`<article class="panel" aria-label="HexDNS application record for ${escapeHtml(activation.domain)}">
      <h3>${escapeHtml(activation.domain)} HexDNS application record</h3>
      <p>${escapeHtml(hexDnsApplicationRecordSummaryText(latest, failure, cleanup))}</p>
      <dl>
        <dt>Zone</dt><dd>${escapeHtml(request.zone ?? "Not recorded")}</dd>
        <dt>FQDN</dt><dd>${escapeHtml(request.fqdn ?? "Not recorded")}</dd>
        <dt>Record type</dt><dd>${escapeHtml(request.record_type ?? "Not recorded")}</dd>
        <dt>Gateway values</dt><dd>${escapeHtml(values)}</dd>
        <dt>Application generation</dt><dd>${escapeHtml(request.application_generation ?? latest.generation)}</dd>
        <dt>HexDNS change</dt><dd>${escapeHtml(result.change_id ?? "Pending")}</dd>
        <dt>Status</dt><dd>${escapeHtml(hexDnsApplicationRecordStatusText(latest))}</dd>
        ${failure ? `<dt>External gate</dt><dd>${escapeHtml(hexDnsApplicationRecordGateText(failure.external_gate))}</dd>` : ""}
        ${cleanup ? `<dt>Cleanup operation</dt><dd>${escapeHtml(cleanup.required_operation ?? "ReleaseApplicationRecord")}</dd>` : ""}
        ${cleanup ? `<dt>Cleanup result</dt><dd>${escapeHtml(cleanupResultText(cleanup))}</dd>` : ""}
        ${cleanup?.reason ? `<dt>Cleanup note</dt><dd>${escapeHtml(cleanup.reason)}</dd>` : ""}
        <dt>Live evidence</dt><dd>${escapeHtml(result.contains_live_hexdns_evidence === true ? "Authoritative observation present" : "Not yet observed")}</dd>
        <dt>Correlation ID</dt><dd>${escapeHtml(latest.correlation_id)}</dd>
      </dl>
    </article>`];
}

function hexDnsApplicationRecordSummaryText(event = {}, failure = null, cleanup = null) {
  if (cleanup) {
    return cleanupSummaryText(cleanup);
  }
  if (event.event_type === "hexdns_application_record_request" && event.status === "FAILED") {
    return "HexDNS rejected the application-record request. The failure is an external Manager gate; broad DNS admin fallback is not used.";
  }
  return "HexShield requested the dedicated HexDNS application-record contract. Request acceptance is not treated as authoritative DNS proof.";
}

function hexDnsApplicationRecordStatusText(event = {}) {
  if (event.event_type === "hexdns_application_record_request" && event.status === "FAILED") {
    return "HexDNS application-record request failed";
  }
  return plainApplicationStatus(event.status);
}

function hexDnsApplicationRecordGateText(gate) {
  if (gate === "hexdns_zone_required") {
    return "Create the HexDNS zone, then retry application DNS";
  }
  if (gate === "hexdns_zone_change_sets_required") {
    return "Enable HexDNS zone change sets, then retry application DNS";
  }
  if (gate === "hexdns_zone_soa_required") {
    return "Initialize the HexDNS zone SOA desired state, then retry application DNS";
  }
  return "Fix the external HexDNS application-record gate, then retry application DNS";
}

function cleanupSummaryText(cleanup = {}) {
  if (cleanup.status === "HEXDNS_APPLICATION_RECORD_RELEASED") {
    return "HexShield released the owned HexDNS application record through the dedicated scoped contract. Broad DNS admin fallback is not used.";
  }
  return "HexShield recorded HexDNS application-record cleanup status. Broad DNS admin fallback is not used.";
}

function cleanupResultText(cleanup = {}) {
  if (cleanup.status === "HEXDNS_APPLICATION_RECORD_RELEASED") {
    return [
      cleanup.release_delivery_status,
      cleanup.release_agent_status,
      cleanup.release_applied_status,
      cleanup.release_authoritative_verification,
    ].filter(Boolean).join(" / ") || "Release requested";
  }
  return cleanup.reason ?? "Not recorded";
}

function technicalDetails(summary, gateway = null) {
  if ((!summary || Object.keys(summary).length === 0) && !gateway) {
    return "";
  }
  return `<details>
    <summary>Technical evidence</summary>
    <div class="details-grid">
      <dt>Gateway configuration accepted</dt><dd>${escapeHtml(summary.checks?.xds_generation_ok === true ? "Yes" : "Pending")}</dd>
      <dt>Gateway runtime ACK</dt><dd>${escapeHtml(gateway?.label ?? "Pending")}</dd>
      <dt>Certificate loaded</dt><dd>${escapeHtml(summary.gateway_certificate?.serial_number ?? "Pending")}</dd>
      <dt>Backend identity verified</dt><dd>${escapeHtml(summary.checks?.backend_mtls_authorized === true ? "Yes" : "Pending")}</dd>
      <dt>xDS snapshot</dt><dd>${escapeHtml(summary.xds?.version ?? gateway?.xds_version ?? "Pending")}</dd>
      <dt>SDS secret</dt><dd>${escapeHtml(summary.sds?.gateway_secret_version ?? gateway?.sds_version ?? "Pending")}</dd>
      <dt>Certificate SAN</dt><dd>${escapeHtml(summary.gateway_certificate?.subject_alt_name ?? "Pending")}</dd>
    </div>
  </details>`;
}

function latestGatewayRuntimeState(activation) {
  const ack = findLatestEvent(activation, ["gateway_removal_ack", "gateway_runtime_ack", "gateway_certificate_sds_ack"]);
  if (ack) {
    const evidence = safeEvidence(ack.evidence);
    if (ack.event_type === "gateway_removal_ack") {
      return {
        label: ack.status === "GATEWAY_RUNTIME_ACKNOWLEDGED"
          ? "Gateway removal ACK reconciled"
          : "Waiting for gateway removal ACK",
        xds_version: evidence.xds?.expected_snapshot_version ?? evidence.xds?.listener_ack_version ?? null,
        sds_version: evidence.sds?.gateway_secret_name ?? null,
      };
    }
    const runtimeAck = ack.event_type === "gateway_certificate_sds_ack"
      ? safeEvidence(findLatestEvent(activation, ["gateway_runtime_ack"])?.evidence)
      : evidence;
    return {
      label: ack.status === "GATEWAY_RUNTIME_ACKNOWLEDGED"
        ? ack.event_type === "gateway_certificate_sds_ack"
          ? "xDS and certificate SDS ACK reconciled"
          : "xDS/SDS runtime ACK reconciled"
        : "Waiting for xDS/SDS runtime ACK",
      xds_version: runtimeAck.xds?.expected_snapshot_version ?? runtimeAck.xds?.route_ack_version ?? null,
      sds_version: evidence.sds_ack_version ?? evidence.sds?.expected_gateway_secret_version ?? evidence.sds?.gateway_ack_version ?? null,
    };
  }
  const delivery = findLatestEvent(activation, ["gateway_deployment_delivery", "gateway_deployment_removal_delivery"]);
  if (delivery) {
    const evidence = safeEvidence(delivery.evidence);
    if (delivery.event_type === "gateway_deployment_removal_delivery") {
      return {
        label: "Gateway removal delivery accepted; ACK pending",
        xds_version: evidence.xds?.snapshot_version ?? null,
        sds_version: evidence.sds?.gateway_secret_name ?? null,
      };
    }
    return {
      label: "Gateway runtime delivery accepted; ACK pending",
      xds_version: evidence.xds?.snapshot_version ?? null,
      sds_version: evidence.sds?.gateway_secret_version ?? null,
    };
  }
  const plan = findLatestEvent(activation, ["gateway_deployment_plan", "gateway_deployment_removal"]);
  if (plan) {
    const evidence = safeEvidence(plan.evidence);
    if (plan.event_type === "gateway_deployment_removal") {
      return {
        label: "Gateway removal planned",
        xds_version: evidence.xds?.snapshot_version ?? null,
        sds_version: evidence.sds?.gateway_secret_name ?? null,
      };
    }
    return {
      label: "Gateway deployment planned",
      xds_version: evidence.xds?.snapshot_version ?? null,
      sds_version: evidence.sds?.gateway_secret_version ?? null,
    };
  }
  return {
    label: "Gateway evidence pending",
    xds_version: null,
    sds_version: null,
  };
}

function latestDnsState(activation) {
  const lastDnsEvent = selectActivationDnsEvent(activation?.timeline ?? []);
  if (!lastDnsEvent) {
    return { mode: "Not requested", state: "DNS evidence pending" };
  }
  if (lastDnsEvent.event_type === "manual_dns_request") {
    return { mode: "Manual", state: "DNS action required" };
  }
  if (lastDnsEvent.event_type === "manual_dns_observation") {
    if (lastDnsEvent.status === "DNS_OBSERVED") {
      return { mode: "Manual", state: "DNS verified" };
    }
    return { mode: "Manual", state: "DNS verification failed" };
  }
  if (lastDnsEvent.status === "DNS_OBSERVED") {
    return { mode: "HexDNS application-record", state: "DNS verified" };
  }
  if (lastDnsEvent.status === "WAITING_HEXDNS_AGENT") {
    return { mode: "HexDNS application-record", state: "Agent publication pending" };
  }
  if (lastDnsEvent.status === "WAITING_AUTHORITATIVE_VERIFICATION") {
    return { mode: "HexDNS application-record", state: "Authoritative verification pending" };
  }
  if (lastDnsEvent.status === "WAITING_HEXDNS_APPROVAL") {
    return { mode: "HexDNS application-record", state: "HexDNS approval pending" };
  }
  if (lastDnsEvent.event_type === "hexdns_application_record_request" && lastDnsEvent.status === "FAILED") {
    const evidence = safeEvidence(lastDnsEvent.evidence);
    return { mode: "HexDNS application-record", state: hexDnsApplicationRecordGateText(evidence.failure?.external_gate) };
  }
  if (lastDnsEvent.status === "FAILED") {
    return { mode: "HexDNS application-record", state: "DNS verification failed" };
  }
  if (lastDnsEvent.event_type === "hexdns_application_record_cleanup" && lastDnsEvent.status === "BLOCKED_EXTERNAL") {
    return { mode: "HexDNS application-record", state: "DNS cleanup blocked by external contract" };
  }
  if (lastDnsEvent.event_type === "hexdns_application_record_cleanup" && lastDnsEvent.status === "HEXDNS_APPLICATION_RECORD_RELEASED") {
    return { mode: "HexDNS application-record", state: "DNS record released" };
  }
  return { mode: "HexDNS application-record", state: plainApplicationStatus(lastDnsEvent.status) };
}

function selectActivationDnsEvent(events = []) {
  const indexedDnsEvents = events
    .map((event, index) => ({ event, index }))
    .filter(({ event }) => (
      event.event_type === "manual_dns_request" ||
      event.event_type === "manual_dns_observation" ||
      event.event_type === "hexdns_application_record_request" ||
      event.event_type === "hexdns_application_record_observation" ||
      event.event_type === "hexdns_application_record_cleanup"
    ));
  if (indexedDnsEvents.length === 0) {
    return null;
  }
  const latestCleanup = indexedDnsEvents
    .filter(({ event }) => event.event_type === "hexdns_application_record_cleanup")
    .at(-1);
  const latestObserved = indexedDnsEvents
    .filter(({ event }) => (
      (event.event_type === "hexdns_application_record_observation" || event.event_type === "manual_dns_observation") &&
      event.status === "DNS_OBSERVED"
    ))
    .at(-1);
  const latestHexDnsGate = indexedDnsEvents
    .filter(({ event }) => event.event_type === "hexdns_application_record_request" && event.status === "FAILED")
    .at(-1);

  if (latestCleanup && (!latestHexDnsGate || isIndexedActivationEventAfter(latestCleanup, latestHexDnsGate))) {
    return latestCleanup.event;
  }
  if (latestObserved && (!latestHexDnsGate || isIndexedActivationEventAfter(latestObserved, latestHexDnsGate))) {
    return latestObserved.event;
  }
  if (latestHexDnsGate) {
    return latestHexDnsGate.event;
  }
  return indexedDnsEvents.at(-1).event;
}

function isIndexedActivationEventAfter(left, right) {
  const leftTime = Date.parse(left.event.created_at ?? "");
  const rightTime = Date.parse(right.event.created_at ?? "");
  if (Number.isFinite(leftTime) && Number.isFinite(rightTime) && leftTime !== rightTime) {
    return leftTime > rightTime;
  }
  return left.index > right.index;
}

function safeEvidence(value) {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const safe = redactObject(value);
    collapseRedactedSensitiveMarkers(safe);
    restoreSafeDnsRrsets(safe, value);
    restoreSafeHexDnsApplicationRecordValues(safe, value);
    return safe;
  }
  return {};
}

function restoreSafeHexDnsApplicationRecordValues(output, input) {
  if (!output || !input || typeof output !== "object" || typeof input !== "object") {
    return;
  }
  if (Array.isArray(input.values) && Array.isArray(output.values)) {
    output.values = input.values.map((value) => safeDnsScalarValue(value));
  }
  for (const [key, entry] of Object.entries(input)) {
    if (key === "values") {
      continue;
    }
    if (entry && typeof entry === "object" && output[key] && typeof output[key] === "object") {
      restoreSafeHexDnsApplicationRecordValues(output[key], entry);
    }
  }
}

function safeDnsScalarValue(value) {
  const text = String(value ?? "").trim();
  const redacted = redactSensitive(text);
  if (redacted !== text) {
    return REDACTED;
  }
  if (DNS_SAFE_IPV4_PATTERN.test(text) || DNS_SAFE_IPV6_PATTERN.test(text) || DNS_SAFE_NAME_PATTERN.test(text)) {
    return text;
  }
  return REDACTED;
}

function yesNo(value) {
  return value ? "Yes" : "No";
}

function statusClass(status) {
  if (status === "ACTIVE" || status === "DNS_OBSERVED" || status === "PASS" || status === "Enabled" || status === "Configured") {
    return "ok";
  }
  if (status === "READY" || status === "Ready" || status === "CONNECTED_IDLE") {
    return "ok";
  }
  if (status === "FAILED" || status === "FAIL" || status === "BACKEND_UNREACHABLE" || status === "Missing configuration" || status === "Invalid") {
    return "bad";
  }
  if (status === "GATEWAY_NACKED" || status === "APPLICATION_HEALTH_DEGRADED") {
    return "bad";
  }
  if (status === "Blocked external" || status === "Unavailable") {
    return "warn";
  }
  return "warn";
}

function statusBadge(status) {
  return `<span class="status ${statusClass(status)}">${escapeHtml(plainApplicationStatus(status))}</span>`;
}

function plainApplicationStatus(status) {
  if (status === "READY") {
    return "Ready";
  }
  if (status === "CONNECTED_IDLE") {
    return "Connected idle";
  }
  if (status === "CONTROL_PLANE_PENDING") {
    return "Control plane pending";
  }
  if (status === "GATEWAY_NACKED") {
    return "Gateway rejected config";
  }
  if (status === "GATEWAY_ACK_PENDING") {
    return "Gateway ACK pending";
  }
  if (status === "APPLICATION_HEALTH_DEGRADED") {
    return "Application health degraded";
  }
  if (status === "ACTIVE") {
    return "Active";
  }
  if (status === "DISABLED") {
    return "Disabled";
  }
  if (status === "DELETED") {
    return "Deleted";
  }
  if (status === "VALIDATED") {
    return "Saved and validated";
  }
  if (status === "DNS_MANUAL_ACTION_REQUIRED") {
    return "DNS action required";
  }
  if (status === "WAITING_HEXDNS_APPROVAL") {
    return "Waiting for HexDNS approval";
  }
  if (status === "WAITING_HEXDNS_AGENT") {
    return "Waiting for HexDNS Agent";
  }
  if (status === "WAITING_AUTHORITATIVE_VERIFICATION") {
    return "Waiting for authoritative DNS";
  }
  if (status === "DNS_OBSERVED") {
    return "DNS verified";
  }
  if (status === "CERTIFICATE_WAITING_DNS") {
    return "Certificate waiting for DNS";
  }
  if (status === "HEXDNS_APPLICATION_RECORD_RELEASED") {
    return "DNS record released";
  }
  if (status === "GATEWAY_REMOVAL_PLANNED") {
    return "Gateway removal planned";
  }
  if (status === "GATEWAY_REMOVAL_DELIVERED") {
    return "Gateway removal delivered";
  }
  if (status === "GATEWAY_RUNTIME_ACK_PENDING") {
    return "Gateway ACK pending";
  }
  if (status === "GATEWAY_RUNTIME_ACKNOWLEDGED") {
    return "Gateway ACK reconciled";
  }
  return status;
}

function backendHealthOverview(applications) {
  if (applications.some((app) => app.last_backend_health_status === "FAIL")) {
    return `${applications.filter((app) => app.last_backend_health_status === "FAIL").length} failing`;
  }
  if (applications.some((app) => app.last_backend_health_status === "PASS")) {
    return `${applications.filter((app) => app.last_backend_health_status === "PASS").length} reachable`;
  }
  return applications.length ? "Pending checks" : "No applications";
}

function plainBackendHealthStatus(status) {
  if (status === "PASS" || status === "BACKEND_HEALTHY") {
    return "Backend reachable";
  }
  if (status === "FAIL" || status === "BACKEND_UNREACHABLE") {
    return "Backend unreachable";
  }
  return "Backend check pending";
}

const DNS_SAFE_NAME_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?$/i;
const DNS_SAFE_IPV4_PATTERN = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const DNS_SAFE_IPV6_PATTERN = /^[0-9a-f:.]+$/i;

function restoreSafeDnsRrsets(output, input) {
  if (!output || !input || typeof output !== "object" || typeof input !== "object") {
    return;
  }
  if (Array.isArray(input.rrset) && Array.isArray(output.rrset)) {
    output.rrset = input.rrset.map((record, index) => ({
      ...(output.rrset[index] ?? {}),
      value: safeDnsRecordValue(record),
    }));
  }
  for (const [key, entry] of Object.entries(input)) {
    if (key === "rrset") {
      continue;
    }
    if (entry && typeof entry === "object" && output[key] && typeof output[key] === "object") {
      restoreSafeDnsRrsets(output[key], entry);
    }
  }
}

function safeDnsRecordValue(record) {
  const type = String(record?.type ?? record?.record_type ?? "").toUpperCase();
  const value = String(record?.value ?? "").trim();
  const redacted = redactSensitive(value);
  if (redacted !== value) {
    return REDACTED;
  }
  if (type === "A" && DNS_SAFE_IPV4_PATTERN.test(value)) {
    return value;
  }
  if (type === "AAAA" && DNS_SAFE_IPV6_PATTERN.test(value)) {
    return value;
  }
  if (type === "CNAME" && DNS_SAFE_NAME_PATTERN.test(value)) {
    return value;
  }
  return REDACTED;
}

function collapseRedactedSensitiveMarkers(value) {
  if (Array.isArray(value)) {
    value.forEach(collapseRedactedSensitiveMarkers);
    return;
  }
  if (!value || typeof value !== "object") {
    return;
  }
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry === "string") {
      value[key] = entry.replace(
        /\b(?:authorization\s*[:=]\s*(?:bearer\s*)?|bearer\s+|client[_-]?secret\s*[:=]\s*|password\s*[:=]\s*|token\s*[:=]\s*)\[REDACTED\]/gi,
        REDACTED,
      );
    } else {
      collapseRedactedSensitiveMarkers(entry);
    }
  }
}

function plainProbeStatus(status) {
  if (status === "PASS") {
    return "External verification passed";
  }
  if (status === "FAIL") {
    return "External verification failed";
  }
  return "External verification pending";
}

function plainTimelineEvent(event) {
  if (event.event_type === "independent_probe" && event.status === "EXTERNAL_PROBE_PASSED") {
    return "External verification passed";
  }
  if (event.event_type === "application_activation" && event.status === "ACTIVE") {
    return "Active";
  }
  if (event.event_type === "independent_probe" && event.status === "FAILED") {
    return "External verification failed";
  }
  if (event.event_type === "backend_health_check" && event.status === "BACKEND_HEALTHY") {
    return "Backend reachable";
  }
  if (event.event_type === "backend_health_check" && event.status === "BACKEND_UNREACHABLE") {
    return "Backend unreachable";
  }
  if (event.event_type === "certificate_waiting_dns") {
    return "Certificate waiting for DNS";
  }
  if (event.event_type === "manual_dns_request") {
    return "DNS action required";
  }
  if (event.event_type === "manual_dns_observation" && event.status === "DNS_OBSERVED") {
    return "DNS verified";
  }
  if (event.event_type === "manual_dns_observation" && event.status === "FAILED") {
    return "DNS verification failed";
  }
  if (event.event_type === "hexdns_application_record_request" && event.status === "FAILED") {
    return "HexDNS application-record request failed";
  }
  if (event.event_type === "hexdns_application_record_request") {
    return "HexDNS application-record requested";
  }
  if (event.event_type === "hexdns_application_record_observation" && event.status === "DNS_OBSERVED") {
    return "HexDNS authoritative DNS verified";
  }
  if (event.event_type === "hexdns_application_record_observation" && event.status === "WAITING_AUTHORITATIVE_VERIFICATION") {
    return "Authoritative verification pending";
  }
  if (event.event_type === "hexdns_application_record_cleanup" && event.status === "BLOCKED_EXTERNAL") {
    return "DNS cleanup blocked by external contract";
  }
  if (event.event_type === "hexdns_application_record_cleanup" && event.status === "HEXDNS_APPLICATION_RECORD_RELEASED") {
    return "HexDNS application-record released";
  }
  if (event.event_type === "gateway_deployment_plan") {
    return "Gateway deployment planned";
  }
  if (event.event_type === "gateway_deployment_delivery") {
    return "Gateway runtime delivery accepted";
  }
  if (event.event_type === "gateway_deployment_removal") {
    return "Gateway removal planned";
  }
  if (event.event_type === "gateway_deployment_removal_delivery") {
    return "Gateway removal delivery accepted";
  }
  if (event.event_type === "gateway_removal_ack" && event.status === "GATEWAY_RUNTIME_ACKNOWLEDGED") {
    return "Gateway removal ACK reconciled";
  }
  if (event.event_type === "gateway_removal_ack") {
    return "Waiting for gateway removal ACK";
  }
  if (event.event_type === "gateway_runtime_ack" && event.status === "GATEWAY_RUNTIME_ACKNOWLEDGED") {
    return "xDS/SDS runtime ACK reconciled";
  }
  if (event.event_type === "gateway_runtime_ack") {
    return "Waiting for xDS/SDS runtime ACK";
  }
  if (event.event_type === "gateway_certificate_sds_ack" && event.status === "GATEWAY_RUNTIME_ACKNOWLEDGED") {
    return "Certificate SDS ACK reconciled";
  }
  if (event.event_type === "gateway_certificate_sds_ack") {
    return "Waiting for certificate SDS ACK";
  }
  return event.event_type;
}

function plainCertificateStatus(status) {
  if (status === "ISSUED") {
    return "Certificate issued";
  }
  if (status === "ISSUING") {
    return "Waiting for DNS proof";
  }
  if (status === "FAILED") {
    return "Certificate validation failed";
  }
  if (status === "CANCELLED_APPLICATION_REMOVED") {
    return "Certificate request cancelled after application removal";
  }
  if (status === "RETIRED_AFTER_APPLICATION_REMOVAL") {
    return "Certificate retired after application removal";
  }
  if (status === "RETIRED_AFTER_RENEWAL") {
    return "Certificate retired after renewal";
  }
  return "Certificate requested";
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("\"", "&quot;")
    .replaceAll("'", "&#39;");
}

if (import.meta.url === `file://${process.argv[1]}`) {
  listen().then(() => {
    console.log(`hexshield-api listening on ${process.env.PORT ?? 8080}`);
  });
}
