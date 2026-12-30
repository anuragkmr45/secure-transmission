import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import { Pool } from "pg";

import { createBffSessionHandler } from "./bff-session.mjs";
import {
  createBffSessionPayloadCodec,
  createPostgresBffSessionStore,
} from "./bff-session-store.mjs";
import { OidcRefreshTokenRejectedError } from "./oidc-client.mjs";

const consoleOrigin = "https://console.postgres.test";
const managerBaseUrl = "http://manager.postgres.test";
const managerToken = "manager-token-encrypted-in-postgres";

test("PostgreSQL BFF custody is encrypted, shared, bounded, and refresh-safe", async (context) => {
  const adminDatabaseUrl = requiredEnvironment("HEXDNS_BFF_TEST_ADMIN_DATABASE_URL");
  const runtimeDatabaseUrl = requiredEnvironment("HEXDNS_BFF_TEST_RUNTIME_DATABASE_URL");
  const runtimePassword = requiredEnvironment("HEXDNS_BFF_TEST_RUNTIME_PASSWORD");
  const adminPool = new Pool({ connectionString: adminDatabaseUrl, ssl: false, max: 2 });
  const stores = [];
  context.after(async () => {
    await Promise.allSettled(stores.map((store) => store.close()));
    await adminPool.end();
  });

  await adminPool.query(`
    DO $provision$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hexdns_bff_session_runtime') THEN
        CREATE ROLE hexdns_bff_session_runtime NOLOGIN
          NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
      END IF;
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hexdns_bff_quality') THEN
        CREATE ROLE hexdns_bff_quality LOGIN INHERIT
          NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
      END IF;
    END
    $provision$;
  `);
  await adminPool.query(
    `REVOKE ALL ON ALL TABLES IN SCHEMA public FROM hexdns_bff_session_runtime`,
  );
  await adminPool.query(
    `REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM hexdns_bff_session_runtime`,
  );
  await adminPool.query(`REVOKE CREATE ON SCHEMA public FROM hexdns_bff_session_runtime`);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO hexdns_bff_session_runtime`);
  await adminPool.query(`
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE bff_session_state, bff_rate_limit_state
      TO hexdns_bff_session_runtime
  `);
  const passwordCommand = await adminPool.query(
    `SELECT format('ALTER ROLE hexdns_bff_quality PASSWORD %L', $1::text) AS command`,
    [runtimePassword],
  );
  await adminPool.query(passwordCommand.rows[0].command);
  await adminPool.query(`GRANT hexdns_bff_session_runtime TO hexdns_bff_quality`);

  const keyring = {
    activeKeyId: "quality-current",
    keys: { "quality-current": Buffer.alloc(32, 0x42) },
  };
  const rateLimitHashKey = Buffer.alloc(32, 0x5a);
  const createStore = async () => {
    const pool = new Pool({ connectionString: runtimeDatabaseUrl, ssl: false, max: 3 });
    const store = createPostgresBffSessionStore({ pool, keyring });
    stores.push(store);
    await store.assertReady();
    return store;
  };
  const firstStore = await createStore();
  const secondStore = await createStore();

  await context.test("runtime role is limited to the two BFF state tables", async () => {
    const runtime = new Pool({ connectionString: runtimeDatabaseUrl, ssl: false, max: 1 });
    try {
      await assert.rejects(runtime.query(`SELECT id FROM users LIMIT 1`), /permission denied/);
      const privilege = await runtime.query(`
        SELECT
          has_table_privilege(current_user, 'public.bff_session_state', 'SELECT,INSERT,UPDATE,DELETE')
          AND has_table_privilege(current_user, 'public.bff_rate_limit_state', 'SELECT,INSERT,UPDATE,DELETE')
          AS allowed
      `);
      assert.equal(privilege.rows[0].allowed, true);
    } finally {
      await runtime.end();
    }

    await adminPool.query(`GRANT SELECT ON TABLE audit_events TO hexdns_bff_session_runtime`);
    const excessivePool = new Pool({
      connectionString: runtimeDatabaseUrl,
      ssl: false,
      max: 1,
    });
    const excessiveStore = createPostgresBffSessionStore({
      pool: excessivePool,
      keyring,
    });
    try {
      await assert.rejects(excessiveStore.assertReady(), /least-privilege contract/);
    } finally {
      await excessiveStore.close();
      await adminPool.query(`REVOKE SELECT ON TABLE audit_events FROM hexdns_bff_session_runtime`);
    }
  });

  await context.test(
    "login and API rate limits are shared across pools without retaining client identity",
    async () => {
      await adminPool.query(`DELETE FROM bff_rate_limit_state`);
      await adminPool.query(`DELETE FROM bff_session_state`);
      const transport = fakeManagerTransport([]);
      const options = {
        rateLimitHashKey,
        loginRateLimitWindowMs: 60_000,
        loginRateLimitMaxAttempts: 1,
        loginAccountRateLimitWindowMs: 60_000,
        loginAccountRateLimitMaxAttempts: 10,
        apiRateLimitWindowMs: 60_000,
        apiRateLimitMaxRequests: 1,
      };
      const first = handler(firstStore, transport, options);
      const second = handler(secondStore, transport, options);
      const clientAddress = "192.0.2.90";

      const loginResponses = await Promise.all([
        first.handle(loginRequest(), { clientAddress }),
        second.handle(loginRequest(), { clientAddress }),
      ]);
      assert.deepEqual(loginResponses.map(({ status }) => status).sort(), [200, 429]);
      const login = loginResponses.find(({ status }) => status === 200);
      const deniedLogin = loginResponses.find(({ status }) => status === 429);
      assert.equal((await deniedLogin.json()).errors[0].code, "BFF_RATE_LIMITED");

      const cookie = login.headers.get("set-cookie").split(";", 1)[0];
      const apiResponses = await Promise.all([
        first.handle(apiRequest("/api/v1/auth/me", { cookie })),
        second.handle(apiRequest("/api/v1/auth/me", { cookie })),
      ]);
      assert.deepEqual(apiResponses.map(({ status }) => status).sort(), [200, 429]);
      const deniedAPI = apiResponses.find(({ status }) => status === 429);
      assert.equal((await deniedAPI.json()).errors[0].code, "BFF_RATE_LIMITED");

      const retained = await adminPool.query(`
        SELECT scope, key_hash, request_count::integer
        FROM bff_rate_limit_state
        ORDER BY scope
      `);
      assert.equal(retained.rowCount, 3);
      assert.deepEqual(
        retained.rows.map(({ scope }) => scope),
        ["api", "login", "login_account"],
      );
      for (const row of retained.rows) {
        assert.match(row.key_hash, /^[0-9a-f]{64}$/);
        assert.equal(row.request_count, 1);
        assert.equal(JSON.stringify(row).includes(clientAddress), false);
      }
    },
  );

  await context.test(
    "normalized account budget is shared across client peers without retaining the username",
    async () => {
      await adminPool.query(`DELETE FROM bff_rate_limit_state`);
      await adminPool.query(`DELETE FROM bff_session_state`);
      const managerRequests = [];
      const options = {
        rateLimitHashKey,
        loginRateLimitWindowMs: 60_000,
        loginRateLimitMaxAttempts: 100,
        loginAccountRateLimitWindowMs: 60_000,
        loginAccountRateLimitMaxAttempts: 2,
      };
      const first = handler(firstStore, fakeManagerTransport(managerRequests), options);
      const second = handler(secondStore, fakeManagerTransport(managerRequests), options);

      const initial = await Promise.all([
        first.handle(loginRequest(" Admin "), { clientAddress: "192.0.2.96" }),
        second.handle(loginRequest("ADMIN"), { clientAddress: "192.0.2.97" }),
      ]);
      assert.deepEqual(initial.map(({ status }) => status).sort(), [200, 200]);
      const denied = await first.handle(loginRequest("admin"), {
        clientAddress: "192.0.2.98",
      });
      assert.equal(denied.status, 429);
      const deniedText = await denied.text();
      assert.equal(JSON.parse(deniedText).errors[0].code, "BFF_RATE_LIMITED");
      assert.equal(deniedText.includes("admin"), false);
      assert.equal(managerRequests.filter(({ path }) => path === "/api/v1/auth/login").length, 2);
      assert.equal(
        (
          await second.handle(loginRequest("operator"), {
            clientAddress: "192.0.2.99",
          })
        ).status,
        200,
      );

      const retained = await adminPool.query(`
        SELECT key_hash, request_count::integer
        FROM bff_rate_limit_state
        WHERE scope = 'login_account'
        ORDER BY key_hash
      `);
      assert.equal(retained.rowCount, 2);
      const adminHash = createHmac("sha256", rateLimitHashKey)
        .update(`hexdns-bff-rate-limit-v1\0login_account\0valid:admin`, "utf8")
        .digest("hex");
      const adminRow = retained.rows.find(({ key_hash: keyHash }) => keyHash === adminHash);
      assert.deepEqual(adminRow, { key_hash: adminHash, request_count: 2 });
      assert.equal(JSON.stringify(retained.rows).includes("admin"), false);
      assert.equal(JSON.stringify(retained.rows).includes("operator"), false);
    },
  );

  await context.test(
    "rate-limit HMAC rotation converges opposite active-key replicas without resetting budget",
    async () => {
      await adminPool.query(`DELETE FROM bff_rate_limit_state`);
      await adminPool.query(`DELETE FROM bff_session_state`);
      const oldKey = Buffer.alloc(32, 0x61);
      const newKey = Buffer.alloc(32, 0x62);
      const clientAddress = "192.0.2.93";
      const options = {
        loginRateLimitWindowMs: 60_000,
        loginRateLimitMaxAttempts: 2,
      };
      const oldOnly = handler(firstStore, fakeManagerTransport([]), {
        ...options,
        rateLimitHashKey: oldKey,
      });
      const oldActive = handler(secondStore, fakeManagerTransport([]), {
        ...options,
        rateLimitHashKeys: [oldKey, newKey],
      });
      const newActive = handler(firstStore, fakeManagerTransport([]), {
        ...options,
        rateLimitHashKeys: [newKey, oldKey],
      });

      assert.equal((await oldOnly.handle(loginRequest(), { clientAddress })).status, 200);
      assert.equal((await oldActive.handle(loginRequest(), { clientAddress })).status, 200);
      const denied = await newActive.handle(loginRequest(), { clientAddress });
      assert.equal(denied.status, 429);
      assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");

      const retained = await adminPool.query(`
        SELECT key_hash, request_count::integer
        FROM bff_rate_limit_state
        WHERE scope = 'login'
      `);
      assert.equal(retained.rowCount, 1);
      assert.equal(retained.rows[0].request_count, 2);
      assert.equal(
        retained.rows[0].key_hash,
        createHmac("sha256", newKey)
          .update(`hexdns-bff-rate-limit-v1\0login\0${clientAddress}`, "utf8")
          .digest("hex"),
      );

      await adminPool.query(`DELETE FROM bff_rate_limit_state`);
      const concurrent = await Promise.all([
        oldActive.handle(loginRequest(), { clientAddress }),
        newActive.handle(loginRequest(), { clientAddress }),
      ]);
      assert.deepEqual(concurrent.map(({ status }) => status).sort(), [200, 200]);
      const finalDenied = await oldActive.handle(loginRequest(), { clientAddress });
      assert.equal(finalDenied.status, 429);
      const consolidated = await adminPool.query(`
        SELECT count(*)::integer AS rows, max(request_count)::integer AS request_count
        FROM bff_rate_limit_state
        WHERE scope = 'login'
      `);
      assert.equal(consolidated.rows[0].rows, 1);
      assert.equal(consolidated.rows[0].request_count, 2);

      for (let iteration = 0; iteration < 12; iteration += 1) {
        await adminPool.query(`DELETE FROM bff_rate_limit_state`);
        const mixedClientAddress = `192.0.2.${100 + iteration}`;
        const mixedReplicaResponses = await Promise.all([
          oldOnly.handle(loginRequest(), { clientAddress: mixedClientAddress }),
          oldActive.handle(loginRequest(), { clientAddress: mixedClientAddress }),
        ]);
        assert.deepEqual(mixedReplicaResponses.map(({ status }) => status).sort(), [200, 200]);
        const mixedReplicaDenied = await oldActive.handle(loginRequest(), {
          clientAddress: mixedClientAddress,
        });
        assert.equal(mixedReplicaDenied.status, 429);
      }

      await adminPool.query(`DELETE FROM bff_rate_limit_state`);
      const capacityLimited = handler(firstStore, fakeManagerTransport([]), {
        rateLimitHashKeys: [newKey, oldKey],
        loginRateLimitWindowMs: 60_000,
        loginRateLimitMaxAttempts: 10,
        rateLimitMaxKeysPerLimiter: 1,
      });
      assert.equal(
        (
          await capacityLimited.handle(loginRequest("first"), {
            clientAddress: "192.0.2.94",
          })
        ).status,
        200,
      );
      const capacityDenied = await capacityLimited.handle(loginRequest("second"), {
        clientAddress: "192.0.2.95",
      });
      assert.equal(capacityDenied.status, 429);
      assert.equal((await capacityDenied.json()).errors[0].code, "BFF_RATE_LIMITED");
      const capacityRows = await adminPool.query(`
        SELECT count(*)::integer AS rows
        FROM bff_rate_limit_state
        WHERE scope = 'login'
      `);
      assert.equal(capacityRows.rows[0].rows, 1);
    },
  );

  await context.test(
    "account budget survives HMAC rotation across distinct client peers",
    async () => {
      await adminPool.query(`DELETE FROM bff_rate_limit_state`);
      await adminPool.query(`DELETE FROM bff_session_state`);
      const oldKey = Buffer.alloc(32, 0x71);
      const newKey = Buffer.alloc(32, 0x72);
      const options = {
        loginRateLimitWindowMs: 60_000,
        loginRateLimitMaxAttempts: 100,
        loginAccountRateLimitWindowMs: 60_000,
        loginAccountRateLimitMaxAttempts: 2,
      };
      const oldOnly = handler(firstStore, fakeManagerTransport([]), {
        ...options,
        rateLimitHashKey: oldKey,
      });
      const oldActive = handler(secondStore, fakeManagerTransport([]), {
        ...options,
        rateLimitHashKeys: [oldKey, newKey],
      });
      const newActive = handler(firstStore, fakeManagerTransport([]), {
        ...options,
        rateLimitHashKeys: [newKey, oldKey],
      });

      assert.equal(
        (await oldOnly.handle(loginRequest("Admin"), { clientAddress: "192.0.2.110" })).status,
        200,
      );
      assert.equal(
        (await oldActive.handle(loginRequest(" admin "), { clientAddress: "192.0.2.111" })).status,
        200,
      );
      const denied = await newActive.handle(loginRequest("ADMIN"), {
        clientAddress: "192.0.2.112",
      });
      assert.equal(denied.status, 429);
      assert.equal((await denied.json()).errors[0].code, "BFF_RATE_LIMITED");

      const retained = await adminPool.query(`
      SELECT key_hash, request_count::integer
      FROM bff_rate_limit_state
      WHERE scope = 'login_account'
    `);
      const expectedHash = createHmac("sha256", newKey)
        .update(`hexdns-bff-rate-limit-v1\0login_account\0valid:admin`, "utf8")
        .digest("hex");
      assert.deepEqual(retained.rows, [{ key_hash: expectedHash, request_count: 2 }]);
    },
  );

  await context.test("database-clock expiry reclaims shared rate-limit capacity", async () => {
    await adminPool.query(`DELETE FROM bff_rate_limit_state`);
    await adminPool.query(`DELETE FROM bff_session_state`);
    const first = handler(firstStore, fakeManagerTransport([]), {
      rateLimitHashKey,
      loginRateLimitWindowMs: 60_000,
      loginRateLimitMaxAttempts: 10,
      rateLimitMaxKeysPerLimiter: 1,
    });

    assert.equal(
      (await first.handle(loginRequest("first"), { clientAddress: "192.0.2.91" })).status,
      200,
    );
    const full = await first.handle(loginRequest("second"), {
      clientAddress: "192.0.2.92",
    });
    assert.equal(full.status, 429);
    assert.match(full.headers.get("retry-after"), /^[1-9][0-9]*$/);

    await adminPool.query(`
        UPDATE bff_rate_limit_state
        SET window_expires_at = clock_timestamp() - interval '1 second'
        WHERE scope IN ('login', 'login_account')
      `);
    assert.equal(
      (await first.handle(loginRequest("second"), { clientAddress: "192.0.2.92" })).status,
      200,
    );
    const retained = await adminPool.query(`
        SELECT scope, count(*)::integer AS count
        FROM bff_rate_limit_state
        WHERE scope IN ('login', 'login_account')
        GROUP BY scope
        ORDER BY scope
      `);
    assert.deepEqual(retained.rows, [
      { scope: "login", count: 1 },
      { scope: "login_account", count: 1 },
    ]);
  });

  await context.test(
    "local sessions survive handler replacement and logout revokes every replica",
    async () => {
      await adminPool.query(`DELETE FROM bff_session_state`);
      const managerRequests = [];
      const transport = fakeManagerTransport(managerRequests);
      const first = handler(firstStore, transport);
      const replacement = handler(secondStore, transport);
      const login = await first.handle(loginRequest());
      assert.equal(login.status, 200);
      const cookie = login.headers.get("set-cookie").split(";", 1)[0];
      const rawCookie = cookie.split("=", 2)[1];
      const csrf = login.headers.get("x-hexdns-csrf-token");

      const retained = await adminPool.query(`
      SELECT key_hash, encryption_key_id, ciphertext
      FROM bff_session_state
      WHERE kind = 'session'
    `);
      assert.equal(retained.rowCount, 1);
      assert.notEqual(retained.rows[0].key_hash, rawCookie);
      assert.equal(retained.rows[0].encryption_key_id, "quality-current");
      assert.equal(retained.rows[0].ciphertext.includes(Buffer.from(managerToken)), false);
      assert.equal(retained.rows[0].ciphertext.includes(Buffer.from(csrf)), false);

      assert.equal(
        (await replacement.handle(apiRequest("/api/v1/auth/me", { cookie }))).status,
        200,
      );
      const logout = await replacement.handle(
        apiRequest("/api/v1/auth/logout", { method: "POST", cookie, csrf, body: "{}" }),
      );
      assert.equal(logout.status, 200);
      assert.equal((await first.handle(apiRequest("/api/v1/auth/me", { cookie }))).status, 401);
      assert.equal(
        Number(
          (await adminPool.query(`SELECT count(*)::integer AS count FROM bff_session_state`))
            .rows[0].count,
        ),
        0,
      );
    },
  );

  await context.test(
    "stale local reauthentication rotates encrypted state across independent pools",
    async () => {
      await adminPool.query(`DELETE FROM bff_rate_limit_state`);
      await adminPool.query(`DELETE FROM bff_session_state`);
      let now = Date.parse("2026-07-18T00:00:00Z");
      let loginCalls = 0;
      const requests = [];
      const initialToken = "postgres-local-initial-token";
      const rotatedToken = "postgres-local-rotated-token";
      const transport = async (request, accessToken) => {
        const path = new URL(request.url).pathname;
        const body = await request.text();
        requests.push({ path, body, accessToken });
        if (path === "/api/v1/auth/login") {
          loginCalls += 1;
          return postgresLocalLoginResponse(loginCalls === 1 ? initialToken : rotatedToken);
        }
        if (path === "/api/v1/auth/logout") {
          return Response.json({ data: { status: "logged_out" } });
        }
        if (path === "/api/v1/auth/me" && [initialToken, rotatedToken].includes(accessToken)) {
          return Response.json({
            data: {
              id: "quality-user",
              type: "user",
              displayName: "Quality User",
              roles: ["Platform Admin"],
              scopes: [],
              permissions: ["*"],
            },
          });
        }
        if (accessToken === rotatedToken) {
          return Response.json({ data: { status: "ok" } });
        }
        return Response.json({ errors: [{ code: "UNAUTHORIZED" }] }, { status: 401 });
      };
      const options = {
        localStepUpMaxAgeMs: 120_000,
        now: () => now,
      };
      const first = handler(firstStore, transport, options);
      const second = handler(secondStore, transport, options);
      const login = await first.handle(loginRequest());
      assert.equal(login.status, 200);
      const cookie = login.headers.get("set-cookie").split(";", 1)[0];
      const csrf = login.headers.get("x-hexdns-csrf-token");

      const encrypted = await adminPool.query(`
        SELECT ciphertext
        FROM bff_session_state
        WHERE kind = 'session'
      `);
      assert.equal(encrypted.rowCount, 1);
      for (const secret of [initialToken, "quality-user", "admin", csrf]) {
        assert.equal(encrypted.rows[0].ciphertext.includes(Buffer.from(secret)), false);
      }

      now += 121_000;
      const managerRequestsBeforeDeniedMutation = requests.length;
      const deniedMutation = await first.handle(
        apiRequest("/api/v1/backups", { method: "POST", cookie, csrf, body: "{}" }),
      );
      assert.equal(deniedMutation.status, 428);
      assert.equal((await deniedMutation.json()).errors[0].code, "LOCAL_STEP_UP_REQUIRED");
      assert.equal(requests.length, managerRequestsBeforeDeniedMutation);

      const reauthenticated = await second.handle(
        apiRequest("/api/v1/auth/local/step-up", {
          method: "POST",
          cookie,
          csrf,
          body: JSON.stringify({ password: "quality-only-password" }),
        }),
      );
      assert.equal(reauthenticated.status, 200);
      assert.equal(reauthenticated.headers.get("set-cookie"), null);
      assert.deepEqual(await reauthenticated.json(), { data: { status: "reauthenticated" } });
      assert.deepEqual(
        JSON.parse(requests.filter(({ path }) => path === "/api/v1/auth/login").at(-1).body),
        { username: "admin", password: "quality-only-password" },
      );
      assert.equal(
        requests.some(
          ({ path, accessToken }) => path === "/api/v1/auth/logout" && accessToken === initialToken,
        ),
        true,
      );

      const retry = await first.handle(
        apiRequest("/api/v1/backups", { method: "POST", cookie, csrf, body: "{}" }),
      );
      assert.equal(retry.status, 200);
      assert.equal(requests.at(-1).accessToken, rotatedToken);
      const rotated = await adminPool.query(`
        SELECT ciphertext
        FROM bff_session_state
        WHERE kind = 'session'
      `);
      assert.equal(rotated.rowCount, 1);
      assert.equal(rotated.rows[0].ciphertext.includes(Buffer.from(rotatedToken)), false);
    },
  );

  await context.test(
    "one-time OIDC callback and refresh rotation work across independent pools",
    async () => {
      await adminPool.query(`DELETE FROM bff_session_state`);
      let now = Date.parse("2026-07-17T00:00:00Z");
      const oidc = fakeOidcClient(() => now);
      const managerRequests = [];
      const transport = fakeManagerTransport(managerRequests);
      const options = {
        authMode: "oidc",
        oidcClient: oidc,
        now: () => now,
        oidcRefreshSkewMs: 5_000,
      };
      const first = handler(firstStore, transport, options);
      const second = handler(secondStore, transport, options);
      const start = await first.handle(apiRequest("/api/v1/auth/oidc/login"));
      const transactionCookie = start.headers.get("set-cookie").split(";", 1)[0];
      const callbackPath = `/api/v1/auth/oidc/callback?code=code&state=${oidc.authorization.state}`;
      const callback = await second.handle(apiRequest(callbackPath, { cookie: transactionCookie }));
      assert.equal(callback.status, 303);
      const sessionCookie = callback.headers
        .getSetCookie()
        .find((value) => value.startsWith("__Host-hexdns_session="))
        .split(";", 1)[0];
      assert.equal(
        (await first.handle(apiRequest(callbackPath, { cookie: transactionCookie }))).status,
        400,
      );

      now += 56_000;
      const [left, right] = await Promise.all([
        first.handle(apiRequest("/api/v1/auth/me", { cookie: sessionCookie })),
        second.handle(apiRequest("/api/v1/auth/me", { cookie: sessionCookie })),
      ]);
      assert.equal(left.status, 200);
      assert.equal(right.status, 200);
      assert.equal(oidc.refreshCalls, 1);
      assert.equal(
        managerRequests
          .slice(-2)
          .every(({ authorization }) => authorization === "Bearer rotated-keycloak-access-token"),
        true,
      );
    },
  );

  await context.test(
    "same-identity OIDC step-up updates one encrypted session across independent pools",
    async () => {
      await adminPool.query(`DELETE FROM bff_session_state`);
      let now = Date.parse("2026-07-18T00:00:00Z");
      const oidc = fakeOidcClient(() => now);
      oidc.authenticatedAt = now - 61_000;
      oidc.assuranceExpiresAt = now + 120_000;
      const managerRequests = [];
      const transport = fakeManagerTransport(managerRequests);
      const options = {
        authMode: "oidc",
        oidcClient: oidc,
        now: () => now,
        oidcStepUpMaxAgeMs: 60_000,
      };
      const first = handler(firstStore, transport, options);
      const second = handler(secondStore, transport, options);
      const sessionCookie = await completeOidcSession(first, oidc);
      const me = await second.handle(apiRequest("/api/v1/auth/me", { cookie: sessionCookie }));
      const csrf = me.headers.get("x-hexdns-csrf-token");
      const managerCount = managerRequests.length;

      const stale = await first.handle(
        apiRequest("/api/v1/zones/example.test/records", {
          method: "POST",
          cookie: sessionCookie,
          csrf,
          body: JSON.stringify({ name: "api", type: "A", value: "10.20.30.40" }),
        }),
      );
      assert.equal(stale.status, 428);
      assert.equal(managerRequests.length, managerCount);

      const start = await second.handle(
        apiRequest("/api/v1/auth/oidc/step-up?return_to=%2Fzones", {
          cookie: sessionCookie,
        }),
      );
      assert.equal(start.status, 302);
      assert.equal(oidc.authorization.forceReauthentication, true);
      const transactionCookie = start.headers.get("set-cookie").split(";", 1)[0];
      oidc.accessToken = "rotated-keycloak-access-token";
      oidc.refreshToken = "rotated-keycloak-refresh-token";
      oidc.idToken = "rotated-keycloak-id-token";
      oidc.authenticatedAt = now;
      oidc.assuranceExpiresAt = now + 120_000;
      const callback = await first.handle(
        apiRequest(`/api/v1/auth/oidc/callback?code=step-up&state=${oidc.authorization.state}`, {
          cookie: transactionCookie,
        }),
      );
      assert.equal(callback.status, 303);
      assert.equal(callback.headers.get("location"), "/zones");

      const retry = await second.handle(
        apiRequest("/api/v1/zones/example.test/records", {
          method: "POST",
          cookie: sessionCookie,
          csrf,
          body: JSON.stringify({ name: "api", type: "A", value: "10.20.30.40" }),
        }),
      );
      assert.equal(retry.status, 200);
      assert.equal(managerRequests.at(-1).authorization, "Bearer rotated-keycloak-access-token");
      const retained = await adminPool.query(
        `SELECT kind, count(*)::integer AS count FROM bff_session_state GROUP BY kind`,
      );
      assert.deepEqual(retained.rows, [{ kind: "session", count: 1 }]);
    },
  );

  await context.test(
    "failed OIDC refresh commits shared-session deletion before provider revocation",
    async () => {
      await adminPool.query(`DELETE FROM bff_session_state`);
      let now = Date.parse("2026-07-17T00:00:00Z");
      const oidc = fakeOidcClient(() => now);
      const managerRequests = [];
      const transport = fakeManagerTransport(managerRequests);
      const options = {
        authMode: "oidc",
        oidcClient: oidc,
        now: () => now,
        oidcRefreshSkewMs: 5_000,
      };
      const first = handler(firstStore, transport, options);
      const second = handler(secondStore, transport, options);
      const start = await first.handle(apiRequest("/api/v1/auth/oidc/login"));
      const transactionCookie = start.headers.get("set-cookie").split(";", 1)[0];
      const callback = await second.handle(
        apiRequest(`/api/v1/auth/oidc/callback?code=code&state=${oidc.authorization.state}`, {
          cookie: transactionCookie,
        }),
      );
      const sessionCookie = callback.headers
        .getSetCookie()
        .find((value) => value.startsWith("__Host-hexdns_session="))
        .split(";", 1)[0];

      oidc.failRefresh = true;
      oidc.onRevoke = async () => {
        oidc.sessionRowsAtRevocation = Number(
          (await adminPool.query(`SELECT count(*)::integer AS count FROM bff_session_state`))
            .rows[0].count,
        );
      };
      now += 56_000;
      const rejected = await first.handle(apiRequest("/api/v1/auth/me", { cookie: sessionCookie }));
      assert.equal(rejected.status, 401);
      assert.equal((await rejected.json()).errors[0].code, "SESSION_REFRESH_FAILED");
      assert.match(rejected.headers.get("set-cookie"), /Max-Age=0/);
      assert.equal(oidc.sessionRowsAtRevocation, 0);
      assert.deepEqual(oidc.revoked, {
        accessToken: "keycloak-access-token",
        refreshToken: "keycloak-refresh-token",
      });
      assert.equal(managerRequests.length, 0);
      assert.equal(
        Number(
          (await adminPool.query(`SELECT count(*)::integer AS count FROM bff_session_state`))
            .rows[0].count,
        ),
        0,
      );
    },
  );

  await context.test(
    "provider invalid-grant atomically contains every PostgreSQL session for one identity",
    async () => {
      await adminPool.query(`DELETE FROM bff_session_state`);
      let now = Date.parse("2026-07-17T00:00:00Z");
      const oidc = fakeOidcClient(() => now);
      const managerRequests = [];
      const securityEvents = [];
      const transport = fakeManagerTransport(managerRequests);
      const options = {
        authMode: "oidc",
        oidcClient: oidc,
        onSecurityEvent: async (event) => securityEvents.push(event),
        now: () => now,
        oidcRefreshSkewMs: 5_000,
      };
      const first = handler(firstStore, transport, options);
      const second = handler(secondStore, transport, options);
      const firstSession = await completeOidcSession(first, oidc);
      const secondSession = await completeOidcSession(second, oidc);

      const identities = await adminPool.query(`
        SELECT oidc_identity_hash
        FROM bff_session_state
        WHERE kind = 'session'
        ORDER BY key_hash
      `);
      assert.equal(identities.rowCount, 2);
      assert.match(identities.rows[0].oidc_identity_hash, /^[0-9a-f]{64}$/);
      assert.equal(
        identities.rows.every(
          ({ oidc_identity_hash: identity }) => identity === identities.rows[0].oidc_identity_hash,
        ),
        true,
      );

      const legacyMetadata = {
        keyHash: "e".repeat(64),
        kind: "session",
        authMode: "oidc",
        revision: 1,
        absoluteExpiresAt: now + 300_000,
        idleExpiresAt: now + 120_000,
      };
      const legacySession = {
        authMode: "oidc",
        accessToken: "legacy-keycloak-access-token",
        refreshToken: "legacy-keycloak-refresh-token",
        subject: "subject-1",
        accessExpiresAt: now + 60_000,
        refreshExpiresAt: now + 300_000,
        csrfToken: "legacy-csrf-token",
        csrfHash: "a".repeat(64),
        absoluteExpiresAt: legacyMetadata.absoluteExpiresAt,
        idleExpiresAt: legacyMetadata.idleExpiresAt,
      };
      const legacyEncrypted = createBffSessionPayloadCodec(keyring).encrypt(
        legacySession,
        legacyMetadata,
      );
      await adminPool.query(
        `INSERT INTO bff_session_state
           (key_hash, kind, auth_mode, oidc_identity_hash, encryption_key_id, revision,
            nonce, ciphertext, auth_tag, absolute_expires_at, idle_expires_at)
         VALUES ($1, 'session', 'oidc', NULL, $2, 1, $3, $4, $5,
                 $6::timestamptz, $7::timestamptz)`,
        [
          legacyMetadata.keyHash,
          legacyEncrypted.encryptionKeyId,
          legacyEncrypted.nonce,
          legacyEncrypted.ciphertext,
          legacyEncrypted.authTag,
          new Date(legacyMetadata.absoluteExpiresAt).toISOString(),
          new Date(legacyMetadata.idleExpiresAt).toISOString(),
        ],
      );

      oidc.subject = "subject-2";
      const unrelatedSession = await completeOidcSession(second, oidc);

      oidc.rejectRefreshToken = true;
      oidc.sessionRowsAtRevocations = [];
      oidc.onRevoke = async () => {
        oidc.sessionRowsAtRevocations.push(
          Number(
            (await adminPool.query(`SELECT count(*)::integer AS count FROM bff_session_state`))
              .rows[0].count,
          ),
        );
      };
      now += 56_000;
      const rejected = await first.handle(apiRequest("/api/v1/auth/me", { cookie: firstSession }));
      assert.equal(rejected.status, 401);
      assert.equal((await rejected.json()).errors[0].code, "SESSION_REFRESH_FAILED");
      assert.match(rejected.headers.get("set-cookie"), /Max-Age=0/);
      assert.deepEqual(oidc.sessionRowsAtRevocations, [1, 1, 1]);
      assert.equal(oidc.revocations.length, 3);
      assert.equal(managerRequests.length, 0);
      assert.deepEqual(securityEvents, [
        {
          eventType: "bff.oidc.invalid_grant_containment",
          affectedSessionCount: 3,
        },
      ]);

      const related = await second.handle(apiRequest("/api/v1/auth/me", { cookie: secondSession }));
      assert.equal(related.status, 401);
      assert.equal((await related.json()).errors[0].code, "SESSION_REQUIRED");

      oidc.rejectRefreshToken = false;
      const unrelated = await second.handle(
        apiRequest("/api/v1/auth/me", { cookie: unrelatedSession }),
      );
      assert.equal(unrelated.status, 200);
      assert.equal(managerRequests.length, 1);
    },
  );

  await context.test("OIDC identity projection tampering fails closed", async () => {
    await adminPool.query(`DELETE FROM bff_session_state`);
    let now = Date.parse("2026-07-17T00:00:00Z");
    const oidc = fakeOidcClient(() => now);
    const managerRequests = [];
    const first = handler(firstStore, fakeManagerTransport(managerRequests), {
      authMode: "oidc",
      oidcClient: oidc,
      now: () => now,
    });
    const cookie = await completeOidcSession(first, oidc);
    await adminPool.query(`
      UPDATE bff_session_state
      SET oidc_identity_hash = repeat('f', 64)
      WHERE kind = 'session'
    `);

    const rejected = await first.handle(apiRequest("/api/v1/auth/me", { cookie }));
    assert.equal(rejected.status, 503);
    assert.equal((await rejected.json()).errors[0].code, "SESSION_STORE_UNAVAILABLE");
    assert.equal(managerRequests.length, 0);
  });

  await context.test("ciphertext tampering fails closed without a Manager request", async () => {
    await adminPool.query(`DELETE FROM bff_session_state`);
    const managerRequests = [];
    const transport = fakeManagerTransport(managerRequests);
    const first = handler(firstStore, transport);
    const second = handler(secondStore, transport);
    const login = await first.handle(loginRequest());
    const cookie = login.headers.get("set-cookie").split(";", 1)[0];
    await adminPool.query(`
      UPDATE bff_session_state
      SET ciphertext = set_byte(ciphertext, 0, (get_byte(ciphertext, 0) + 1) % 256)
      WHERE kind = 'session'
    `);
    const managerCount = managerRequests.length;
    const rejected = await second.handle(apiRequest("/api/v1/auth/me", { cookie }));
    assert.equal(rejected.status, 503);
    assert.equal((await rejected.json()).errors[0].code, "SESSION_STORE_UNAVAILABLE");
    assert.equal(managerRequests.length, managerCount);
  });

  await context.test(
    "capacity is shared and expired entries are reclaimed atomically",
    async () => {
      await adminPool.query(`DELETE FROM bff_session_state`);
      let now = Date.parse("2026-07-17T00:00:00Z");
      const transport = fakeManagerTransport([]);
      const options = { maxSessions: 1, now: () => now };
      const first = handler(firstStore, transport, options);
      const second = handler(secondStore, transport, options);
      assert.equal((await first.handle(loginRequest("first"))).status, 200);
      const full = await second.handle(loginRequest("second"));
      assert.equal(full.status, 503);
      assert.equal((await full.json()).errors[0].code, "SESSION_CAPACITY_REACHED");

      now += 15 * 60 * 1000 + 1;
      assert.equal((await second.handle(loginRequest("second"))).status, 200);
      assert.equal(
        Number(
          (await adminPool.query(`SELECT count(*)::integer AS count FROM bff_session_state`))
            .rows[0].count,
        ),
        1,
      );
    },
  );
});

function handler(sessionStore, managerTransport, extra = {}) {
  return createBffSessionHandler({
    managerBaseUrl,
    allowedOrigin: consoleOrigin,
    secureCookies: true,
    managerTransport,
    sessionStore,
    ...extra,
  });
}

async function completeOidcSession(handlerValue, oidc) {
  const start = await handlerValue.handle(apiRequest("/api/v1/auth/oidc/login"));
  const transactionCookie = start.headers.get("set-cookie").split(";", 1)[0];
  const callback = await handlerValue.handle(
    apiRequest(`/api/v1/auth/oidc/callback?code=code&state=${oidc.authorization.state}`, {
      cookie: transactionCookie,
    }),
  );
  assert.equal(callback.status, 303);
  return callback.headers
    .getSetCookie()
    .find((value) => value.startsWith("__Host-hexdns_session="))
    .split(";", 1)[0];
}

function loginRequest(username = "admin") {
  return apiRequest("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password: "quality-only-password" }),
  });
}

function apiRequest(path, { method = "GET", cookie, csrf, body } = {}) {
  const headers = new Headers({ origin: consoleOrigin, "sec-fetch-site": "same-origin" });
  if (cookie) headers.set("cookie", cookie);
  if (csrf) headers.set("x-hexdns-csrf-token", csrf);
  if (body !== undefined) headers.set("content-type", "application/json");
  return new Request(`${consoleOrigin}${path}`, { method, headers, body });
}

function fakeManagerTransport(requests) {
  return async (request, accessToken) => {
    const path = new URL(request.url).pathname;
    requests.push({ path, authorization: accessToken ? `Bearer ${accessToken}` : undefined });
    if (path === "/api/v1/auth/login") {
      return Response.json({
        data: {
          token: managerToken,
          expiresAt: "2030-01-01T00:00:00Z",
          actor: {
            id: "quality-user",
            type: "user",
            displayName: "Quality User",
            roles: ["Platform Admin"],
            scopes: [],
            permissions: ["*"],
          },
          user: { id: "quality-user", username: "admin", roles: ["Platform Admin"] },
        },
      });
    }
    if (
      accessToken !== managerToken &&
      accessToken !== "keycloak-access-token" &&
      accessToken !== "rotated-keycloak-access-token"
    ) {
      return Response.json({ errors: [{ code: "UNAUTHORIZED" }] }, { status: 401 });
    }
    if (path === "/api/v1/auth/me") {
      return Response.json({ data: { id: "quality-user", permissions: ["*"] } });
    }
    return Response.json({ data: { status: "ok" } });
  };
}

function postgresLocalLoginResponse(token) {
  return Response.json({
    data: {
      token,
      expiresAt: "2030-01-01T00:00:00Z",
      actor: {
        id: "quality-user",
        type: "user",
        displayName: "Quality User",
        roles: ["Platform Admin"],
        scopes: [],
        permissions: ["*"],
      },
      user: { id: "quality-user", username: "admin", roles: ["Platform Admin"] },
    },
  });
}

function fakeOidcClient(now) {
  return {
    issuer: "https://keycloak.test/realms/hexdns",
    subject: "subject-1",
    accessToken: "keycloak-access-token",
    refreshToken: "keycloak-refresh-token",
    idToken: "keycloak-id-token",
    refreshCalls: 0,
    failRefresh: false,
    rejectRefreshToken: false,
    revocations: [],
    async authorizationURL(values) {
      this.authorization = values;
      return new URL("https://keycloak.test/authorize");
    },
    async exchangeAuthorizationCode() {
      return {
        accessToken: this.accessToken,
        refreshToken: this.refreshToken,
        idToken: this.idToken,
        subject: this.subject,
        authenticatedAt: this.authenticatedAt,
        assuranceExpiresAt: this.assuranceExpiresAt,
        accessExpiresAt: now() + 60_000,
        refreshExpiresAt: now() + 300_000,
      };
    },
    async refreshTokens() {
      this.refreshCalls += 1;
      await new Promise((resolve) => setTimeout(resolve, 25));
      if (this.rejectRefreshToken) throw new OidcRefreshTokenRejectedError();
      if (this.failRefresh) throw new Error("invalid_grant");
      return {
        accessToken: "rotated-keycloak-access-token",
        refreshToken: "rotated-keycloak-refresh-token",
        idToken: "rotated-keycloak-id-token",
        subject: this.subject,
        authenticatedAt: this.authenticatedAt,
        assuranceExpiresAt: this.assuranceExpiresAt,
        accessExpiresAt: now() + 60_000,
        refreshExpiresAt: now() + 300_000,
      };
    },
    async revokeTokens(values) {
      this.revoked = values;
      this.revocations.push(values);
      await this.onRevoke?.();
    },
  };
}

function requiredEnvironment(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required for PostgreSQL BFF QA`);
  return value;
}
