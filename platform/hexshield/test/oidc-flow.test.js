import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";

import {
  createOidcRuntime,
  exchangeAuthorizationCode,
  fetchJwks,
  oidcClaimsToSessionInput,
  verifyOidcLogoutToken,
  oidcTransactionCookieName,
  verifyOidcIdToken,
} from "../internal/identity/oidc-flow.js";

test("OIDC role mapping denies missing and unmapped roles without privilege fallback", () => {
  assert.deepEqual(
    oidcClaimsToSessionInput({ sub: "subject-1" }),
    { ok: false, reason: "OIDC_ROLE_MAPPING_REQUIRED" },
  );
  assert.deepEqual(
    oidcClaimsToSessionInput({
      sub: "subject-1",
      realm_access: { roles: ["offline_access", "uma_authorization"] },
    }),
    { ok: false, reason: "OIDC_ROLE_MAPPING_REQUIRED" },
  );

  const mapped = oidcClaimsToSessionInput({
    sub: "subject-1",
    email: "viewer@example.test",
    realm_access: { roles: ["offline_access", "viewer", "viewer"] },
    hexshield_account_status: "disabled",
  });
  assert.equal(mapped.ok, true);
  assert.deepEqual(mapped.session_input.roles, ["viewer"]);
  assert.equal(mapped.session_input.authorization_context.account_disabled, true);

  const workloadMapped = oidcClaimsToSessionInput({
    sub: "subject-2",
    preferred_username: "operator",
    realm_access: { roles: ["operator"] },
    hexshield_authorization: {
      workload_identity: "spiffe://hexshield.test/ns/platform/sa/operator",
    },
  });
  assert.equal(workloadMapped.ok, true);
  assert.equal(
    workloadMapped.session_input.authorization_context.workload_identity,
    "spiffe://hexshield.test/ns/platform/sa/operator",
  );

  const workloadAliasMapped = oidcClaimsToSessionInput({
    sub: "subject-3",
    preferred_username: "operator",
    realm_access: { roles: ["operator"] },
    spiffe_id: "spiffe://hexshield.test/ns/platform/sa/alias",
  });
  assert.equal(workloadAliasMapped.ok, true);
  assert.equal(
    workloadAliasMapped.session_input.authorization_context.workload_identity,
    "spiffe://hexshield.test/ns/platform/sa/alias",
  );

  assert.deepEqual(
    oidcClaimsToSessionInput({
      sub: { nested: "subject" },
      realm_access: { roles: ["viewer"] },
    }),
    { ok: false, reason: "OIDC_SUBJECT_REQUIRED" },
  );

  const sanitizedIdentity = oidcClaimsToSessionInput({
    sub: "subject-4",
    email: "unsafe\nemail@example.test",
    preferred_username: "operator",
    sid: "realm-session\n001",
    device_id: "device\n001",
    realm_access: { roles: ["operator"] },
  });
  assert.equal(sanitizedIdentity.ok, true);
  assert.equal(sanitizedIdentity.session_input.user_id, "operator");
  assert.equal(sanitizedIdentity.session_input.oidc_subject, "subject-4");
  assert.equal(sanitizedIdentity.session_input.oidc_sid, null);
  assert.equal(sanitizedIdentity.session_input.device_id, null);

  const stringAmr = oidcClaimsToSessionInput({
    sub: "subject-5",
    realm_access: { roles: ["operator"] },
    amr: "notmfa",
  });
  assert.equal(stringAmr.ok, true);
  assert.equal(stringAmr.session_input.mfa_level, "none");

  const arrayAmr = oidcClaimsToSessionInput({
    sub: "subject-6",
    realm_access: { roles: ["operator"] },
    amr: ["pwd", "mfa"],
  });
  assert.equal(arrayAmr.ok, true);
  assert.equal(arrayAmr.session_input.mfa_level, "mfa");

  const unsafeScopes = oidcClaimsToSessionInput({
    sub: "subject-7",
    realm_access: { roles: ["viewer"] },
    hexshield_authorization: {
      applications: ["APP-1", { nested: "app" }, "bad value"],
      application_domains: ["Secure.HexShield.Test", "bad<domain>"],
      environments: ["Prod", "dev\nops"],
      sites: ["HQ"],
      approval_subjects: ["Security@Example.Test", "bad\"subject"],
    },
  });
  assert.equal(unsafeScopes.ok, true);
  assert.deepEqual(unsafeScopes.session_input.authorization_context.applications, ["app-1"]);
  assert.deepEqual(unsafeScopes.session_input.authorization_context.application_domains, ["secure.hexshield.test"]);
  assert.deepEqual(unsafeScopes.session_input.authorization_context.environments, ["prod"]);
  assert.deepEqual(unsafeScopes.session_input.authorization_context.sites, ["hq"]);
  assert.deepEqual(unsafeScopes.session_input.authorization_context.approval_subjects, ["security@example.test"]);
});

test("OIDC multi-audience token requires matching authorized party", () => {
  const fixture = oidcTokenFixture({
    aud: ["hexshield", "account"],
    azp: "account",
  });
  assert.equal(verifyFixture(fixture).reason, "OIDC_AUTHORIZED_PARTY_MISMATCH");

  const accepted = oidcTokenFixture({
    aud: ["hexshield", "account"],
    azp: "hexshield",
  });
  assert.equal(verifyFixture(accepted).ok, true);

  const singleAudienceMismatch = oidcTokenFixture({
    aud: "hexshield",
    azp: "account",
  });
  assert.equal(verifyFixture(singleAudienceMismatch).reason, "OIDC_AUTHORIZED_PARTY_MISMATCH");

  const structuredAudience = oidcTokenFixture({
    aud: ["hexshield", { nested: "audience" }],
    azp: "hexshield",
  });
  assert.equal(verifyFixture(structuredAudience).reason, "OIDC_AUDIENCE_MISMATCH");

  const unsafeAudience = oidcTokenFixture({
    aud: ["hexshield", "account\nadmin"],
    azp: "hexshield",
  });
  assert.equal(verifyFixture(unsafeAudience).reason, "OIDC_AUDIENCE_MISMATCH");
});

test("OIDC token validation enforces issued-at and not-before sanity", () => {
  const missingIat = oidcTokenFixture({ iat: undefined });
  assert.equal(verifyFixture(missingIat).reason, "OIDC_ISSUED_AT_REQUIRED");

  const futureIat = oidcTokenFixture({ iat: NOW_SECONDS + 61 });
  assert.equal(verifyFixture(futureIat).reason, "OIDC_ID_TOKEN_ISSUED_IN_FUTURE");

  const futureNbf = oidcTokenFixture({ nbf: NOW_SECONDS + 61 });
  assert.equal(verifyFixture(futureNbf).reason, "OIDC_ID_TOKEN_NOT_YET_VALID");

  const invalidWindow = oidcTokenFixture({
    iat: NOW_SECONDS + 30,
    exp: NOW_SECONDS + 20,
  });
  assert.equal(verifyFixture(invalidWindow).reason, "OIDC_ID_TOKEN_TIME_INVALID");

  const invalidExpiry = oidcTokenFixture({ exp: "not-a-number" });
  assert.equal(verifyFixture(invalidExpiry).reason, "OIDC_ID_TOKEN_EXPIRED");

  const nonStringSubject = oidcTokenFixture({ sub: { nested: "subject" } });
  assert.equal(verifyFixture(nonStringSubject).reason, "OIDC_SUBJECT_REQUIRED");
});

test("OIDC token validation rejects wrong issuer audience nonce and expired tokens", () => {
  assert.equal(
    verifyFixture(oidcTokenFixture({ iss: "https://idp.example.test/realms/other" })).reason,
    "OIDC_ISSUER_MISMATCH",
  );
  assert.equal(
    verifyFixture(oidcTokenFixture({ aud: "different-client" })).reason,
    "OIDC_AUDIENCE_MISMATCH",
  );
  assert.equal(
    verifyFixture(oidcTokenFixture({ nonce: "different-nonce" })).reason,
    "OIDC_NONCE_MISMATCH",
  );
  assert.equal(
    verifyFixture(oidcTokenFixture({ exp: NOW_SECONDS - 1 })).reason,
    "OIDC_ID_TOKEN_EXPIRED",
  );
});

test("OIDC token validation fails closed for invalid ambiguous realm keys", () => {
  const fixture = oidcTokenFixture();
  const unsafeKid = oidcTokenFixture({}, { kid: "oidc-test-key\n1" });
  assert.equal(verifyFixture(unsafeKid).reason, "OIDC_REALM_KEY_NOT_FOUND");

  assert.equal(verifyFixture({
    ...fixture,
    jwks: {
      keys: [{
        kid: "oidc-test-key",
        kty: "RSA",
        alg: "RS256",
        use: "sig",
      }],
    },
  }).reason, "OIDC_REALM_KEY_INVALID");

  assert.equal(verifyFixture({
    ...fixture,
    jwks: {
      keys: [
        fixture.jwks.keys[0],
        { ...fixture.jwks.keys[0] },
      ],
    },
  }).reason, "OIDC_REALM_KEY_AMBIGUOUS");

  assert.equal(verifyFixture({
    ...fixture,
    jwks: {
      keys: [{ ...fixture.jwks.keys[0], alg: "RS512" }],
    },
  }).reason, "OIDC_REALM_KEY_INVALID");

  assert.equal(verifyFixture({
    ...fixture,
    jwks: {
      keys: [{ ...fixture.jwks.keys[0], use: "enc" }],
    },
  }).reason, "OIDC_REALM_KEY_INVALID");
});

test("OIDC logout token validation fails closed for invalid realm keys", () => {
  const fixture = oidcTokenFixture({
    nonce: undefined,
    sid: "realm-session-001",
    jti: "logout-jti-001",
    events: {
      "http://schemas.openid.net/event/backchannel-logout": {},
    },
  });
  assert.equal(verifyOidcLogoutToken({
    logoutToken: fixture.idToken,
    jwks: {
      keys: [{
        kid: "oidc-test-key",
        kty: "RSA",
        alg: "RS256",
        use: "sig",
      }],
    },
    issuer: "https://idp.example.test/realms/hexshield",
    clientId: "hexshield",
    now: new Date("2026-07-24T00:00:00.000Z"),
  }).reason, "OIDC_REALM_KEY_INVALID");
});

test("OIDC logout token validation rejects unsafe replay and target claims", () => {
  const unsafeJti = oidcTokenFixture({
    nonce: undefined,
    sid: "realm-session-001",
    jti: "logout-jti\n001",
    events: {
      "http://schemas.openid.net/event/backchannel-logout": {},
    },
  });
  assert.equal(verifyOidcLogoutToken({
    logoutToken: unsafeJti.idToken,
    jwks: unsafeJti.jwks,
    issuer: "https://idp.example.test/realms/hexshield",
    clientId: "hexshield",
    now: new Date("2026-07-24T00:00:00.000Z"),
  }).reason, "OIDC_LOGOUT_TOKEN_JTI_REQUIRED");

  const unsafeTarget = oidcTokenFixture({
    nonce: undefined,
    sub: "subject\n1",
    sid: "realm-session\n001",
    jti: "logout-jti-001",
    events: {
      "http://schemas.openid.net/event/backchannel-logout": {},
    },
  });
  assert.equal(verifyOidcLogoutToken({
    logoutToken: unsafeTarget.idToken,
    jwks: unsafeTarget.jwks,
    issuer: "https://idp.example.test/realms/hexshield",
    clientId: "hexshield",
    now: new Date("2026-07-24T00:00:00.000Z"),
  }).reason, "OIDC_LOGOUT_TARGET_REQUIRED");
});

test("OIDC login state is one-use expires and remains capacity bounded", () => {
  let now = new Date("2026-07-24T00:00:00.000Z");
  const runtime = createOidcRuntime(oidcEnv(), {
    now: () => now,
    stateTtlSeconds: 30,
    stateCapacity: 2,
  });
  assert.equal(runtime.ok, true);

  const firstState = loginState(runtime.beginLogin());
  const secondLogin = runtime.beginLogin();
  const secondState = loginState(secondLogin);
  const thirdState = loginState(runtime.beginLogin());
  assert.equal(runtime.takeState(firstState), null);
  assert.equal(secondLogin.cookies.length, 1);
  assert.match(secondLogin.cookies[0], new RegExp(`${oidcTransactionCookieName()}=`));
  assert.match(secondLogin.cookies[0], /HttpOnly/);
  assert.match(secondLogin.cookies[0], /Secure/);
  assert.match(secondLogin.cookies[0], /SameSite=Lax/);
  assert.equal(runtime.takeState(secondState, "wrong-browser-binding"), null);
  assert.ok(runtime.takeState(secondState, cookieValue(secondLogin.cookies[0])));
  assert.equal(runtime.takeState(secondState), null);

  now = new Date("2026-07-24T00:00:31.000Z");
  assert.equal(runtime.takeState(thirdState), null);
});

test("OIDC state limit configuration rejects unsafe values", () => {
  const invalidTtl = createOidcRuntime({
    ...oidcEnv(),
    HEXSHIELD_OIDC_STATE_TTL_SECONDS: "0",
  });
  assert.equal(invalidTtl.ok, false);
  assert.match(invalidTtl.error, /STATE_TTL_SECONDS/);

  const invalidCapacity = createOidcRuntime({
    ...oidcEnv(),
    HEXSHIELD_OIDC_STATE_CAPACITY: "10001",
  });
  assert.equal(invalidCapacity.ok, false);
  assert.match(invalidCapacity.error, /STATE_CAPACITY/);
});

test("OIDC runtime validates redirect URI before login state creation", () => {
  const invalidUrl = createOidcRuntime({
    ...oidcEnv(),
    HEXSHIELD_OIDC_REDIRECT_URI: "/api/v1/auth/callback",
  });
  assert.equal(invalidUrl.ok, false);
  assert.match(invalidUrl.error, /valid absolute URL/);

  const httpProd = createOidcRuntime({
    ...oidcEnv(),
    HEXSHIELD_OIDC_REDIRECT_URI: "http://hexshield.example.test/api/v1/auth/callback",
  });
  assert.equal(httpProd.ok, false);
  assert.match(httpProd.error, /must use HTTPS/);

  const credentialed = createOidcRuntime({
    ...oidcEnv(),
    HEXSHIELD_OIDC_REDIRECT_URI: "https://user:pass@hexshield.example.test/api/v1/auth/callback",
  });
  assert.equal(credentialed.ok, false);
  assert.match(credentialed.error, /must not include credentials/);

  const query = createOidcRuntime({
    ...oidcEnv(),
    HEXSHIELD_OIDC_REDIRECT_URI: "https://hexshield.example.test/api/v1/auth/callback?token=opaque",
  });
  assert.equal(query.ok, false);
  assert.match(query.error, /must not include query or fragment/);

  const fragment = createOidcRuntime({
    ...oidcEnv(),
    HEXSHIELD_OIDC_REDIRECT_URI: "https://hexshield.example.test/api/v1/auth/callback#token",
  });
  assert.equal(fragment.ok, false);
  assert.match(fragment.error, /must not include query or fragment/);

  const loopbackLab = createOidcRuntime({
    ...oidcEnv(),
    HEXSHIELD_OIDC_ALLOW_HTTP_FOR_LAB: "true",
    HEXSHIELD_OIDC_REDIRECT_URI: "http://127.0.0.1:3000/api/v1/auth/callback",
  });
  assert.equal(loopbackLab.ok, true);
  const login = loopbackLab.beginLogin();
  assert.equal(new URL(login.authorization_url).searchParams.get("redirect_uri"), "http://127.0.0.1:3000/api/v1/auth/callback");
});

test("OIDC transport rejects redirects without forwarding confidential token fields", async () => {
  let forwardedBody = "";
  const result = await exchangeAuthorizationCode({
    config: {
      client_id: "hexshield",
      client_secret_ref: "env:HEXSHIELD_TEST_SECRET",
      endpoints: { token: "https://idp.example.test/token" },
    },
    code: "auth-code",
    redirectUri: "https://hexshield.example.test/api/v1/auth/callback",
    codeVerifier: "verifier",
    clientSecretResolver: () => "client-secret-fixture",
    fetcher: async (_url, options) => {
      forwardedBody = String(options.body);
      assert.equal(options.redirect, "manual");
      assert.equal(options.signal.aborted, false);
      return jsonResponse({ error: "moved" }, { status: 307 });
    },
  });

  assert.equal(result.ok, false);
  assert.equal(result.statusCode, 502);
  assert.match(result.error, /rejected redirect/);
  assert.match(forwardedBody, /client_secret=client-secret-fixture/);
});

test("OIDC transport fails closed for timeout and oversized identity responses", async () => {
  const timeout = await fetchJwks({
    endpoints: { jwks: "https://idp.example.test/certs" },
  }, async (_url, options) => {
    options.signal.dispatchEvent(new Event("abort"));
    const error = new Error("aborted");
    error.name = "AbortError";
    throw error;
  }, { fetch_timeout_ms: 100, jwks_response_max_bytes: 1024 });
  assert.equal(timeout.ok, false);
  assert.equal(timeout.statusCode, 504);
  assert.match(timeout.error, /timed out/);

  const oversized = await fetchJwks({
    endpoints: { jwks: "https://idp.example.test/certs" },
  }, async () => jsonResponse({ keys: [], padding: "x".repeat(2048) }), {
    fetch_timeout_ms: 1000,
    jwks_response_max_bytes: 1024,
  });
  assert.equal(oversized.ok, false);
  assert.equal(oversized.statusCode, 502);
  assert.match(oversized.error, /exceeded response size limit/);
});

const NOW_SECONDS = Math.floor(new Date("2026-07-24T00:00:00.000Z").getTime() / 1000);

function oidcTokenFixture(overrides = {}, headerOverrides = {}) {
  return oidcTokenFixtureWithHeader(overrides, headerOverrides);
}

function oidcTokenFixtureWithHeader(overrides = {}, headerOverrides = {}) {
  const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const publicJwk = keys.publicKey.export({ format: "jwk" });
  publicJwk.kid = headerOverrides.kid ?? "oidc-test-key";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";
  const claims = {
    iss: "https://idp.example.test/realms/hexshield",
    sub: "subject-1",
    aud: "hexshield",
    exp: NOW_SECONDS + 300,
    iat: NOW_SECONDS - 10,
    nonce: "nonce-1",
    ...overrides,
  };
  if (overrides.iat === undefined && Object.hasOwn(overrides, "iat")) {
    delete claims.iat;
  }
  const header = { alg: "RS256", kid: publicJwk.kid, typ: "JWT", ...headerOverrides };
  const encodedHeader = Buffer.from(JSON.stringify(header)).toString("base64url");
  const encodedClaims = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = sign(
    "RSA-SHA256",
    Buffer.from(`${encodedHeader}.${encodedClaims}`),
    keys.privateKey,
  ).toString("base64url");
  return {
    idToken: `${encodedHeader}.${encodedClaims}.${signature}`,
    jwks: { keys: [publicJwk] },
  };
}

function verifyFixture(fixture) {
  return verifyOidcIdToken({
    ...fixture,
    issuer: "https://idp.example.test/realms/hexshield",
    clientId: "hexshield",
    nonce: "nonce-1",
    now: new Date("2026-07-24T00:00:00.000Z"),
  });
}

function oidcEnv() {
  return {
    HEXSHIELD_OIDC_ISSUER: "https://idp.example.test/realms/hexshield",
    HEXSHIELD_OIDC_CLIENT_ID: "hexshield",
    HEXSHIELD_OIDC_CLIENT_SECRET_REF: "env:HEXSHIELD_TEST_SECRET",
    HEXSHIELD_OIDC_REDIRECT_URI: "https://hexshield.example.test/api/v1/auth/callback",
  };
}

function loginState(login) {
  return new URL(login.authorization_url).searchParams.get("state");
}

function cookieValue(cookie) {
  return cookie.split(";", 1)[0].split("=", 2)[1];
}

function jsonResponse(body, { status = 200 } = {}) {
  const raw = `${JSON.stringify(body)}\n`;
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get(name) {
        return String(name).toLowerCase() === "content-length" ? String(Buffer.byteLength(raw)) : null;
      },
    },
    async text() {
      return raw;
    },
  };
}
