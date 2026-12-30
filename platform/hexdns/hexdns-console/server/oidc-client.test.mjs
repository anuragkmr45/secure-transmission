import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as signBytes } from "node:crypto";
import { test } from "node:test";

import { createOidcClient, OidcRefreshTokenRejectedError } from "./oidc-client.mjs";

const issuer = "https://keycloak.test/realms/hexdns";
const clientId = "hexdns-console";
const redirectUri = "https://console.test/api/v1/auth/oidc/callback";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const publicJwk = publicKey.export({ format: "jwk" });
Object.assign(publicJwk, { alg: "RS256", kid: "key-1", use: "sig" });

test("authorization code exchange validates discovery, PKCE inputs, nonce, and ID-token signature", async () => {
  const requests = [];
  const now = Date.parse("2026-07-15T00:00:00Z");
  const client = createOidcClient({
    issuer,
    clientId,
    clientSecret: "server-only-secret",
    redirectUri,
    now: () => now,
    transport: oidcTransport(requests, now),
  });

  const authorization = await client.authorizationURL({
    state: "state-value",
    nonce: "nonce-value",
    codeChallenge: "challenge-value",
  });
  assert.equal(
    authorization.origin + authorization.pathname,
    `${issuer}/protocol/openid-connect/auth`,
  );
  assert.equal(authorization.searchParams.get("response_type"), "code");
  assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
  assert.equal(authorization.searchParams.get("code_challenge"), "challenge-value");
  assert.equal(authorization.searchParams.get("state"), "state-value");
  assert.equal(authorization.searchParams.get("nonce"), "nonce-value");

  const tokens = await client.exchangeAuthorizationCode({
    code: "one-time-code",
    codeVerifier: "v".repeat(43),
    nonce: "nonce-value",
  });
  assert.equal(tokens.accessToken, "keycloak-access-token");
  assert.equal(tokens.refreshToken, "keycloak-refresh-token");
  assert.equal(tokens.subject, "subject-1");
  assert.equal(tokens.accessExpiresAt, now + 60_000);
  assert.equal(tokens.refreshExpiresAt, now + 300_000);

  const tokenRequest = requests.find((entry) => entry.url.endsWith("/token"));
  assert.ok(tokenRequest);
  assert.match(tokenRequest.authorization, /^Basic /);
  assert.equal(tokenRequest.body.get("grant_type"), "authorization_code");
  assert.equal(tokenRequest.body.get("code_verifier"), "v".repeat(43));
  assert.equal(tokenRequest.body.get("client_secret"), null);
});

test("ID-token validation rejects nonce mismatch and never falls back to unsigned tokens", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const client = createOidcClient({
    issuer,
    clientId,
    redirectUri,
    now: () => now,
    transport: oidcTransport([], now),
  });

  await assert.rejects(
    client.exchangeAuthorizationCode({
      code: "one-time-code",
      codeVerifier: "v".repeat(43),
      nonce: "different-nonce",
    }),
    /ID token is invalid/,
  );
});

test("ID-token validation requires issued-at and binds a present access-token hash", async (t) => {
  const now = Date.parse("2026-07-15T00:00:00Z");

  await t.test("missing issued-at is rejected", async () => {
    const fallback = oidcTransport([], now);
    const client = createOidcClient({
      issuer,
      clientId,
      redirectUri,
      now: () => now,
      transport: tokenResponseTransport(fallback, now, {
        nonce: "nonce-value",
        iat: undefined,
      }),
    });

    await assert.rejects(
      client.exchangeAuthorizationCode({
        code: "one-time-code",
        codeVerifier: "v".repeat(43),
        nonce: "nonce-value",
      }),
      /ID token is invalid/,
    );
  });

  await t.test("mismatched access-token hash is rejected", async () => {
    const fallback = oidcTransport([], now);
    const client = createOidcClient({
      issuer,
      clientId,
      redirectUri,
      now: () => now,
      transport: tokenResponseTransport(fallback, now, {
        nonce: "nonce-value",
        at_hash: accessTokenHash("different-access-token"),
      }),
    });

    await assert.rejects(
      client.exchangeAuthorizationCode({
        code: "one-time-code",
        codeVerifier: "v".repeat(43),
        nonce: "nonce-value",
      }),
      /ID token is invalid/,
    );
  });

  await t.test("non-canonical access-token hash is rejected", async () => {
    const fallback = oidcTransport([], now);
    const canonicalHash = accessTokenHash("keycloak-access-token");
    const nonCanonicalHash = Array.from(canonicalHash, (character) =>
      String.fromCharCode(character.charCodeAt(0) + 256),
    ).join("");
    const client = createOidcClient({
      issuer,
      clientId,
      redirectUri,
      now: () => now,
      transport: tokenResponseTransport(fallback, now, {
        nonce: "nonce-value",
        at_hash: nonCanonicalHash,
      }),
    });

    await assert.rejects(
      client.exchangeAuthorizationCode({
        code: "one-time-code",
        codeVerifier: "v".repeat(43),
        nonce: "nonce-value",
      }),
      /ID token is invalid/,
    );
  });

  await t.test("matching access-token hash is accepted", async () => {
    const fallback = oidcTransport([], now);
    const client = createOidcClient({
      issuer,
      clientId,
      redirectUri,
      now: () => now,
      transport: tokenResponseTransport(fallback, now, {
        nonce: "nonce-value",
        at_hash: accessTokenHash("keycloak-access-token"),
      }),
    });

    const tokens = await client.exchangeAuthorizationCode({
      code: "one-time-code",
      codeVerifier: "v".repeat(43),
      nonce: "nonce-value",
    });
    assert.equal(tokens.subject, "subject-1");
  });
});

test("configured authentication assurance is requested and bound to signed ID-token claims", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const nowSeconds = Math.floor(now / 1000);
  const fallback = oidcTransport([], now);
  const client = createOidcClient({
    issuer,
    clientId,
    redirectUri,
    now: () => now,
    clockSkewMs: 1_000,
    requiredAcrValues: ["urn:hexdns:assurance:mfa", "urn:hexdns:assurance:strong"],
    requiredAmrValues: ["pwd", "otp"],
    maxAuthenticationAgeSeconds: 300,
    requireAuthenticationAssurance: true,
    transport: tokenResponseTransport(fallback, now, {
      nonce: "nonce-value",
      acr: "urn:hexdns:assurance:mfa",
      amr: ["pwd", "otp"],
      auth_time: nowSeconds - 120,
    }),
  });

  const authorization = await client.authorizationURL({
    state: "state-value",
    nonce: "nonce-value",
    codeChallenge: "challenge-value",
  });
  assert.equal(
    authorization.searchParams.get("acr_values"),
    "urn:hexdns:assurance:mfa urn:hexdns:assurance:strong",
  );
  assert.equal(authorization.searchParams.get("max_age"), "300");

  const tokens = await client.exchangeAuthorizationCode({
    code: "one-time-code",
    codeVerifier: "v".repeat(43),
    nonce: "nonce-value",
  });
  assert.equal(tokens.acr, "urn:hexdns:assurance:mfa");
  assert.deepEqual(tokens.amr, ["pwd", "otp"]);
  assert.equal(tokens.authenticatedAt, now - 120_000);
  assert.equal(tokens.assuranceExpiresAt, now + 181_000);
});

test("action step-up forces a fresh provider authentication without weakening assurance selectors", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const client = createOidcClient({
    issuer,
    clientId,
    redirectUri,
    now: () => now,
    requiredAcrValues: ["urn:hexdns:assurance:mfa"],
    requiredAmrValues: ["pwd", "otp"],
    maxAuthenticationAgeSeconds: 300,
    transport: oidcTransport([], now),
  });

  const authorization = await client.authorizationURL({
    state: "step-up-state",
    nonce: "step-up-nonce",
    codeChallenge: "step-up-challenge",
    forceReauthentication: true,
  });

  assert.equal(authorization.searchParams.get("prompt"), "login");
  assert.equal(authorization.searchParams.get("max_age"), "0");
  assert.equal(authorization.searchParams.get("acr_values"), "urn:hexdns:assurance:mfa");
});

test("configured authentication assurance rejects missing, malformed, stale, or unapproved claims", async (t) => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const nowSeconds = Math.floor(now / 1000);
  const validClaims = {
    nonce: "nonce-value",
    acr: "urn:hexdns:assurance:mfa",
    amr: ["pwd", "otp"],
    auth_time: nowSeconds - 60,
  };
  const cases = [
    ["missing ACR", { acr: undefined }],
    ["unapproved ACR", { acr: "urn:hexdns:assurance:password" }],
    ["missing required AMR", { amr: ["pwd"] }],
    ["duplicate AMR", { amr: ["pwd", "otp", "otp"] }],
    ["missing authentication time", { auth_time: undefined }],
    ["stale authentication time", { auth_time: nowSeconds - 302 }],
    ["future authentication time", { auth_time: nowSeconds + 2 }],
  ];

  for (const [name, overrides] of cases) {
    await t.test(name, async () => {
      const fallback = oidcTransport([], now);
      const client = createOidcClient({
        issuer,
        clientId,
        redirectUri,
        now: () => now,
        clockSkewMs: 1_000,
        requiredAcrValues: ["urn:hexdns:assurance:mfa"],
        requiredAmrValues: ["pwd", "otp"],
        maxAuthenticationAgeSeconds: 300,
        requireAuthenticationAssurance: true,
        transport: tokenResponseTransport(fallback, now, { ...validClaims, ...overrides }),
      });

      await assert.rejects(
        client.exchangeAuthorizationCode({
          code: "one-time-code",
          codeVerifier: "v".repeat(43),
          nonce: "nonce-value",
        }),
        /ID token is invalid/,
      );
    });
  }
});

test("production authentication assurance rejects incomplete or ambiguous policy", () => {
  const base = { issuer, clientId, redirectUri, requireAuthenticationAssurance: true };
  assert.throws(
    () => createOidcClient({ ...base, maxAuthenticationAgeSeconds: 300 }),
    /authentication assurance policy/,
  );
  assert.throws(
    () =>
      createOidcClient({
        ...base,
        requiredAcrValues: ["urn:hexdns:assurance:mfa value"],
        maxAuthenticationAgeSeconds: 300,
      }),
    /requiredAcrValues/,
  );
  assert.throws(
    () =>
      createOidcClient({
        ...base,
        requiredAmrValues: ["otp", "otp"],
        maxAuthenticationAgeSeconds: 300,
      }),
    /requiredAmrValues/,
  );
  assert.throws(
    () =>
      createOidcClient({
        ...base,
        requiredAmrValues: ["otp"],
        maxAuthenticationAgeSeconds: 86_401,
      }),
    /maxAuthenticationAgeSeconds/,
  );

  assert.doesNotThrow(() =>
    createOidcClient({
      ...base,
      requiredAcrValues: [],
      requiredAmrValues: ["otp"],
      maxAuthenticationAgeSeconds: 300,
    }),
  );
});

test("refresh ID tokens cannot weaken the configured authentication assurance", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const fallback = oidcTransport([], now);
  const client = createOidcClient({
    issuer,
    clientId,
    redirectUri,
    now: () => now,
    requiredAcrValues: ["urn:hexdns:assurance:mfa"],
    requiredAmrValues: ["pwd", "otp"],
    maxAuthenticationAgeSeconds: 300,
    transport: tokenResponseTransport(fallback, now, {
      acr: "urn:hexdns:assurance:password",
      amr: ["pwd"],
      auth_time: Math.floor(now / 1000) - 60,
    }),
  });

  await assert.rejects(
    client.refreshTokens({ refreshToken: "old-refresh-token", subject: "subject-1" }),
    /ID token is invalid/,
  );
});

test("oversized provider tokens fail closed before entering the BFF session store", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const fallback = oidcTransport([], now);
  const client = createOidcClient({
    issuer,
    clientId,
    redirectUri,
    now: () => now,
    transport: async (url, options) => {
      if (String(url).endsWith("/token")) {
        return Response.json({
          access_token: "x".repeat(32 * 1024 + 1),
          refresh_token: "bounded-refresh-token",
          id_token: signedToken(now, { nonce: "nonce-value" }),
          token_type: "Bearer",
          expires_in: 60,
        });
      }
      return fallback(url, options);
    },
  });

  await assert.rejects(
    client.exchangeAuthorizationCode({
      code: "one-time-code",
      codeVerifier: "v".repeat(43),
      nonce: "nonce-value",
    }),
    /access_token is oversized/,
  );
});

test("refresh rotates server-held tokens and preserves the bound subject", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const requests = [];
  const client = createOidcClient({
    issuer,
    clientId,
    redirectUri,
    now: () => now,
    transport: oidcTransport(requests, now),
  });

  const refreshed = await client.refreshTokens({
    refreshToken: "old-refresh-token",
    subject: "subject-1",
  });
  assert.equal(refreshed.accessToken, "rotated-access-token");
  assert.equal(refreshed.refreshToken, "rotated-refresh-token");
  assert.equal(refreshed.subject, "subject-1");
  const request = requests.find((entry) => entry.body?.get("grant_type") === "refresh_token");
  assert.equal(request.body.get("refresh_token"), "old-refresh-token");
});

test("refresh exposes only a typed generic invalid-grant signal for containment", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const fallback = oidcTransport([], now);
  const client = createOidcClient({
    issuer,
    clientId,
    redirectUri,
    now: () => now,
    transport: async (url, options = {}) => {
      const body = new URLSearchParams(options.body);
      if (String(url).endsWith("/token") && body.get("grant_type") === "refresh_token") {
        return Response.json(
          {
            error: "invalid_grant",
            error_description: "provider detail that must remain server-internal",
          },
          { status: 400 },
        );
      }
      return fallback(url, options);
    },
  });

  await assert.rejects(
    client.refreshTokens({ refreshToken: "old-refresh-token", subject: "subject-1" }),
    (error) => {
      assert.equal(error instanceof OidcRefreshTokenRejectedError, true);
      assert.equal(error.message, "OIDC refresh token was rejected");
      assert.equal(error.message.includes("provider detail"), false);
      return true;
    },
  );
});

test("refresh does not classify outages or non-400 provider errors as rejected grants", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  for (const response of [
    Response.json({ error: "temporarily_unavailable" }, { status: 400 }),
    Response.json({ error: "invalid_grant" }, { status: 503 }),
    new Response("not-json", { status: 400 }),
  ]) {
    const fallback = oidcTransport([], now);
    const client = createOidcClient({
      issuer,
      clientId,
      redirectUri,
      now: () => now,
      transport: async (url, options = {}) => {
        const body = new URLSearchParams(options.body);
        if (String(url).endsWith("/token") && body.get("grant_type") === "refresh_token") {
          return response.clone();
        }
        return fallback(url, options);
      },
    });
    await assert.rejects(
      client.refreshTokens({ refreshToken: "old-refresh-token", subject: "subject-1" }),
      (error) => {
        assert.equal(error instanceof OidcRefreshTokenRejectedError, false);
        assert.equal(error.message, "OIDC token request failed");
        return true;
      },
    );
  }
});

test("server-side logout revokes refresh and access tokens through the discovered endpoint", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const requests = [];
  const client = createOidcClient({
    issuer,
    clientId,
    clientSecret: "server-only-secret",
    redirectUri,
    now: () => now,
    transport: oidcTransport(requests, now),
  });

  await client.revokeTokens({ refreshToken: "refresh-secret", accessToken: "access-secret" });
  const revocations = requests.filter((entry) => entry.url.endsWith("/revoke"));
  assert.deepEqual(
    revocations.map(({ body }) => [body.get("token"), body.get("token_type_hint")]),
    [
      ["refresh-secret", "refresh_token"],
      ["access-secret", "access_token"],
    ],
  );
  assert.equal(
    revocations.every(({ authorization }) => /^Basic /.test(authorization)),
    true,
  );
  assert.equal(
    requests.some((entry) => entry.url.endsWith("/logout")),
    false,
  );
});

test("server-side OIDC secret provider observes an atomic rotation for token and revocation requests", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const requests = [];
  let activeSecret = "old-server-secret";
  const client = createOidcClient({
    issuer,
    clientId,
    redirectUri,
    clientSecretProvider: () => activeSecret,
    now: () => now,
    transport: oidcTransport(requests, now),
  });

  await client.exchangeAuthorizationCode({
    code: "one-time-code",
    codeVerifier: "v".repeat(43),
    nonce: "nonce-value",
  });
  activeSecret = "new-server-secret";
  await client.refreshTokens({ refreshToken: "old-refresh-token", subject: "subject-1" });
  await client.revokeTokens({ refreshToken: "refresh-secret" });

  const authenticatedRequests = requests.filter((entry) => entry.authorization);
  assert.equal(authenticatedRequests.length, 3);
  assert.deepEqual(
    authenticatedRequests.map(({ authorization }) =>
      Buffer.from(authorization.slice("Basic ".length), "base64").toString("utf8"),
    ),
    [
      `${clientId}:old-server-secret`,
      `${clientId}:new-server-secret`,
      `${clientId}:new-server-secret`,
    ],
  );
});

test("OIDC secret-provider failure fails closed before a token request", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const requests = [];
  const fallback = oidcTransport(requests, now);
  const client = createOidcClient({
    issuer,
    clientId,
    redirectUri,
    clientSecretProvider: () => {
      throw new Error("secret is unavailable");
    },
    now: () => now,
    transport: fallback,
  });

  await assert.rejects(
    client.exchangeAuthorizationCode({
      code: "one-time-code",
      codeVerifier: "v".repeat(43),
      nonce: "nonce-value",
    }),
    /secret is unavailable/,
  );
  assert.equal(requests.filter((entry) => entry.url.endsWith("/token")).length, 0);
});

test("server-side logout completes refresh-token revocation before attempting access-token cleanup", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const requests = [];
  const fallback = oidcTransport(requests, now);
  let releaseRefresh;
  let accessStarted = false;
  const refreshGate = new Promise((resolve) => {
    releaseRefresh = resolve;
  });
  const client = createOidcClient({
    issuer,
    clientId,
    redirectUri,
    now: () => now,
    transport: async (url, options) => {
      if (String(url).endsWith("/revoke")) {
        const body = new URLSearchParams(options.body);
        if (body.get("token_type_hint") === "refresh_token") {
          await refreshGate;
        } else {
          accessStarted = true;
        }
        return new Response(null, { status: 200 });
      }
      return fallback(url, options);
    },
  });

  const operation = client.revokeTokens({
    refreshToken: "refresh-secret",
    accessToken: "access-secret",
  });
  await new Promise((resolve) => setImmediate(resolve));
  const accessStartedBeforeRefreshCompleted = accessStarted;
  releaseRefresh();
  await operation;

  assert.equal(accessStartedBeforeRefreshCompleted, false);
  assert.equal(accessStarted, true);
});

test("revocation endpoint errors remain generic after both server-held tokens are attempted", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const requests = [];
  const fallback = oidcTransport(requests, now);
  const client = createOidcClient({
    issuer,
    clientId,
    clientSecret: "server-only-secret",
    redirectUri,
    now: () => now,
    transport: async (url, options) => {
      if (String(url).endsWith("/revoke")) {
        const body = new URLSearchParams(options.body);
        requests.push({
          url: String(url),
          authorization: new Headers(options.headers).get("authorization"),
          body,
        });
        return Response.json(
          { error: "provider_detail_that_must_not_escape" },
          { status: body.get("token_type_hint") === "refresh_token" ? 503 : 400 },
        );
      }
      return fallback(url, options);
    },
  });

  await assert.rejects(
    client.revokeTokens({ refreshToken: "refresh-secret", accessToken: "access-secret" }),
    (error) => {
      assert.equal(error.message, "OIDC token revocation failed");
      assert.equal(error.message.includes("provider_detail"), false);
      return true;
    },
  );
  assert.equal(requests.filter((entry) => entry.url.endsWith("/revoke")).length, 2);
});

test("cross-origin revocation metadata is rejected before either token is transmitted", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const requests = [];
  const fallback = oidcTransport(requests, now);
  const client = createOidcClient({
    issuer,
    clientId,
    clientSecret: "server-only-secret",
    redirectUri,
    now: () => now,
    transport: async (url, options) => {
      if (String(url).endsWith("/.well-known/openid-configuration")) {
        requests.push({ url: String(url) });
        const response = await fallback(url, options);
        const document = await response.json();
        document.revocation_endpoint = "https://attacker.test/collect";
        return Response.json(document);
      }
      return fallback(url, options);
    },
  });

  await assert.rejects(
    client.revokeTokens({ refreshToken: "refresh-secret", accessToken: "access-secret" }),
    /revocation_endpoint is invalid/,
  );
  assert.equal(
    requests.some(({ url }) => url === "https://attacker.test/collect"),
    false,
  );
  assert.equal(
    requests.some(
      ({ body }) =>
        body?.get("token") === "refresh-secret" || body?.get("token") === "access-secret",
    ),
    false,
  );
});

test("providers without revocation metadata retain the bounded legacy logout fallback", async () => {
  const now = Date.parse("2026-07-15T00:00:00Z");
  const requests = [];
  const client = createOidcClient({
    issuer,
    clientId,
    clientSecret: "server-only-secret",
    redirectUri,
    now: () => now,
    transport: oidcTransport(requests, now, { advertiseRevocation: false }),
  });

  await client.revokeTokens({ refreshToken: "refresh-secret", accessToken: "access-secret" });
  const logout = requests.find((entry) => entry.url.endsWith("/logout"));
  assert.equal(logout.body.get("refresh_token"), "refresh-secret");
  assert.match(logout.authorization, /^Basic /);
});

function oidcTransport(requests, now, { advertiseRevocation = true } = {}) {
  return async (url, options = {}) => {
    const body = typeof options.body === "string" ? new URLSearchParams(options.body) : undefined;
    requests.push({
      url: String(url),
      authorization: new Headers(options.headers).get("authorization"),
      body,
    });
    if (String(url).endsWith("/.well-known/openid-configuration")) {
      const metadata = {
        issuer,
        authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
        token_endpoint: `${issuer}/protocol/openid-connect/token`,
        jwks_uri: `${issuer}/protocol/openid-connect/certs`,
        end_session_endpoint: `${issuer}/protocol/openid-connect/logout`,
        code_challenge_methods_supported: ["S256"],
      };
      if (advertiseRevocation) {
        metadata.revocation_endpoint = `${issuer}/protocol/openid-connect/revoke`;
      }
      return Response.json(metadata);
    }
    if (String(url).endsWith("/certs")) return Response.json({ keys: [publicJwk] });
    if (String(url).endsWith("/revoke")) return new Response(null, { status: 200 });
    if (String(url).endsWith("/logout")) return new Response(null, { status: 204 });
    if (String(url).endsWith("/token") && body?.get("grant_type") === "refresh_token") {
      return Response.json({
        access_token: "rotated-access-token",
        refresh_token: "rotated-refresh-token",
        id_token: signedToken(now),
        token_type: "Bearer",
        expires_in: 60,
        refresh_expires_in: 300,
      });
    }
    if (String(url).endsWith("/token")) {
      return Response.json({
        access_token: "keycloak-access-token",
        refresh_token: "keycloak-refresh-token",
        id_token: signedToken(now, { nonce: "nonce-value" }),
        token_type: "Bearer",
        expires_in: 60,
        refresh_expires_in: 300,
      });
    }
    throw new Error(`unexpected URL ${url}`);
  };
}

function tokenResponseTransport(fallback, now, claims) {
  return async (url, options) => {
    if (String(url).endsWith("/token")) {
      return Response.json({
        access_token: "keycloak-access-token",
        refresh_token: "keycloak-refresh-token",
        id_token: signedToken(now, claims),
        token_type: "Bearer",
        expires_in: 60,
        refresh_expires_in: 300,
      });
    }
    return fallback(url, options);
  };
}

function accessTokenHash(accessToken) {
  return createHash("sha256")
    .update(Buffer.from(accessToken, "ascii"))
    .digest()
    .subarray(0, 16)
    .toString("base64url");
}

function signedToken(now, overrides = {}) {
  const header = encode({ alg: "RS256", kid: "key-1", typ: "JWT" });
  const payload = encode({
    iss: issuer,
    aud: clientId,
    sub: "subject-1",
    exp: Math.floor(now / 1000) + 60,
    iat: Math.floor(now / 1000),
    ...overrides,
  });
  const signingInput = `${header}.${payload}`;
  const signature = signBytes("RSA-SHA256", Buffer.from(signingInput), privateKey).toString(
    "base64url",
  );
  return `${signingInput}.${signature}`;
}

function encode(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}
