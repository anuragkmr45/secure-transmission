import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  authenticateLocalUser,
  ensureLocalAdminBootstrap,
  hashLocalPassword,
  normalizeLocalAuthBootstrapConfig,
  verifyLocalPassword,
} from "../internal/identity/local-auth.js";

test("local auth hashes and verifies passwords without accepting wrong material", () => {
  const hash = hashLocalPassword("CorrectHorseBatteryStaple1!");

  assert.match(hash, /^scrypt\$v=1\$/);
  assert.equal(verifyLocalPassword("CorrectHorseBatteryStaple1!", hash), true);
  assert.equal(verifyLocalPassword("CorrectHorseBatteryStaple2!", hash), false);
  assert.equal(verifyLocalPassword("CorrectHorseBatteryStaple1!", "not-a-supported-hash"), false);
});

test("local auth bootstrap requires absolute owner-only password file", () => {
  const defaultConfig = normalizeLocalAuthBootstrapConfig({
    HEXSHIELD_LOCAL_ADMIN_EMAIL: "admin@example.test",
    HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE: "/tmp/hexshield-local-admin-password",
  });
  assert.deepEqual(defaultConfig.roles, ["admin"]);
  assert.equal(defaultConfig.display_name, "HexShield Admin");
  assert.deepEqual(
    normalizeLocalAuthBootstrapConfig({
      HEXSHIELD_LOCAL_ADMIN_EMAIL: "admin@example.test",
      HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE: "relative-password-file",
    }),
    {
      ok: false,
      statusCode: 500,
      error: "HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE must be absolute",
    },
  );
});

test("local auth bootstraps one DB user and authenticates into BFF session input", async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "hexshield-local-auth-"));
  const passwordFile = path.join(tempDir, "admin-password");
  fs.writeFileSync(passwordFile, "CorrectHorseBatteryStaple1!\n", { mode: 0o600 });
  try {
    const pool = createLocalAuthPool();
    const first = await ensureLocalAdminBootstrap(pool, {
      HEXSHIELD_LOCAL_ADMIN_EMAIL: "Admin@Example.Test",
      HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE: passwordFile,
      HEXSHIELD_LOCAL_ADMIN_DISPLAY_NAME: "Primary Operator",
      HEXSHIELD_LOCAL_ADMIN_ROLES: "operator,viewer",
    });
    const second = await ensureLocalAdminBootstrap(pool, {
      HEXSHIELD_LOCAL_ADMIN_EMAIL: "admin@example.test",
      HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE: passwordFile,
    });

    assert.equal(first.ok, true);
    assert.equal(first.created, true);
    assert.equal(second.ok, true);
    assert.equal(second.created, false);
    assert.equal(pool.users.length, 1);
    assert.notEqual(pool.users[0].password_hash, "CorrectHorseBatteryStaple1!");

    const rejected = await authenticateLocalUser(pool, {
      username: "admin@example.test",
      password: "CorrectHorseBatteryStaple2!",
    });
    assert.equal(rejected.ok, false);
    assert.equal(rejected.statusCode, 401);

    const authenticated = await authenticateLocalUser(pool, {
      username: "admin@example.test",
      password: "CorrectHorseBatteryStaple1!",
    });
    assert.equal(authenticated.ok, true);
    assert.deepEqual(authenticated.session_input.roles, ["operator", "viewer"]);
    assert.equal(authenticated.session_input.user_id, "admin@example.test");
    assert.match(authenticated.session_input.oidc_subject, /^local:/);
    assert.equal(authenticated.session_input.mfa_level, "step_up");
    assert.equal(new Date(authenticated.session_input.step_up_expires_at) > new Date(), true);
    assert.deepEqual(authenticated.session_input.authorized_applications, ["*"]);
    assert.equal(pool.users[0].last_login_at, "now");
    assert.doesNotMatch(JSON.stringify(authenticated), /CorrectHorseBatteryStaple|password_hash/i);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

function createLocalAuthPool() {
  const users = [];
  return {
    users,
    async query(sql, params = []) {
      if (sql.includes("SELECT id") && sql.includes("FROM local_admin_users") && !sql.includes("password_hash")) {
        const username = params[0];
        const rows = users.filter((user) => user.username === username || user.email === username).map((user) => ({ id: user.id }));
        return { rowCount: rows.length, rows };
      }
      if (sql.startsWith("INSERT INTO local_admin_users")) {
        users.push({
          id: `00000000-0000-4000-8000-${String(users.length + 1).padStart(12, "0")}`,
          username: params[0],
          email: params[1],
          display_name: params[2],
          password_hash: params[3],
          roles: JSON.parse(params[4]),
          mfa_level: "step_up",
          disabled_at: null,
          last_login_at: null,
        });
        return { rowCount: 1, rows: [] };
      }
      if (sql.includes("SELECT id, username, email, display_name, password_hash")) {
        const username = params[0];
        const rows = users.filter((user) => user.username === username || user.email === username);
        return { rowCount: rows.length, rows };
      }
      if (sql.startsWith("UPDATE local_admin_users")) {
        const user = users.find((entry) => entry.id === params[0]);
        if (user) {
          user.last_login_at = "now";
        }
        return { rowCount: user ? 1 : 0, rows: [] };
      }
      throw new Error(`unexpected SQL: ${sql}`);
    },
  };
}
