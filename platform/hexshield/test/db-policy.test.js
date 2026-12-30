import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  CONTROL_PLANE_MIGRATIONS,
  DATABASE_PURPOSE_ROLES,
  buildDatabasePoolConfig,
  validateDatabaseConnectionPolicy,
} from "../internal/control-plane/db.js";
import { createSdsStateStore } from "../services/sds/state-store.js";
import { createXdsStateStore } from "../services/xds/state-store.js";

const EMPTY_ENV = Object.freeze({});
const PLAINTEXT_URL = "postgres://hexshield@127.0.0.1:5432/hexshield";
const ROOT_CA = [
  "-----BEGIN CERTIFICATE-----",
  "TEST-FIXTURE-ONLY",
  "-----END CERTIFICATE-----",
  "",
].join("\n");

test("database policy requires explicit lab opt-out for plaintext PostgreSQL", () => {
  assert.throws(
    () => validateDatabaseConnectionPolicy(PLAINTEXT_URL, {
      deploymentProfile: "lab",
      purpose: "api",
      env: EMPTY_ENV,
    }),
    { code: "database_plaintext_lab_opt_out_required" },
  );

  const policy = validateDatabaseConnectionPolicy(PLAINTEXT_URL, {
    deploymentProfile: "lab",
    purpose: "api",
    allowPlaintextLab: true,
    env: EMPTY_ENV,
  });

  assert.equal(policy.lab_plaintext_explicit, true);
  assert.equal(policy.tls_verified, false);
  assert.equal(policy.purpose, "api");
});

test("database policy rejects production PostgreSQL without verify-full TLS", () => {
  assert.throws(
    () => validateDatabaseConnectionPolicy(
      "postgres://hexshield_api@postgres.prod.hexshield.test:5432/hexshield",
      {
        deploymentProfile: "prod",
        purpose: "api",
        allowPlaintextLab: true,
        env: EMPTY_ENV,
      },
    ),
    { code: "database_sslmode_verify_full_required" },
  );
});

test("database policy rejects production shared-role connections", async (t) => {
  const root = await writeRootCa(t);
  assert.throws(
    () => validateDatabaseConnectionPolicy(secureUrl("hexshield", root), {
      deploymentProfile: "prod",
      purpose: "api",
      env: EMPTY_ENV,
    }),
    { code: "database_role_mismatch" },
  );
});

test("database policy builds verified TLS options for production role-specific DSNs", async (t) => {
  const root = await writeRootCa(t);
  const connectionString = secureUrl(DATABASE_PURPOSE_ROLES.api, root);
  const poolConfig = buildDatabasePoolConfig(connectionString, {
    deploymentProfile: "production",
    purpose: "api",
    env: EMPTY_ENV,
    poolSize: 3,
  });
  const policy = validateDatabaseConnectionPolicy(connectionString, {
    deploymentProfile: "production",
    purpose: "api",
    env: EMPTY_ENV,
  });

  assert.equal(poolConfig.max, 3);
  assert.equal(poolConfig.ssl.rejectUnauthorized, true);
  assert.equal(poolConfig.ssl.servername, "postgres.prod.hexshield.test");
  assert.equal(poolConfig.ssl.ca, ROOT_CA);
  assert.equal(policy.tls_verified, true);
  assert.equal(policy.role, DATABASE_PURPOSE_ROLES.api);
});

test("xDS and SDS durability stores reuse the same production DB policy", async (t) => {
  const root = await writeRootCa(t);
  assert.throws(
    () => createXdsStateStore({
      connectionString: secureUrl(DATABASE_PURPOSE_ROLES.api, root),
      databasePolicy: { deploymentProfile: "prod", env: EMPTY_ENV },
    }),
    { code: "database_role_mismatch" },
  );
  assert.throws(
    () => createSdsStateStore({
      connectionString: secureUrl(DATABASE_PURPOSE_ROLES.api, root),
      databasePolicy: { deploymentProfile: "prod", env: EMPTY_ENV },
    }),
    { code: "database_role_mismatch" },
  );

  const xdsStore = createXdsStateStore({
    connectionString: secureUrl(DATABASE_PURPOSE_ROLES.xds, root),
    databasePolicy: { deploymentProfile: "prod", env: EMPTY_ENV },
  });
  const sdsStore = createSdsStateStore({
    connectionString: secureUrl(DATABASE_PURPOSE_ROLES.sds, root),
    databasePolicy: { deploymentProfile: "prod", env: EMPTY_ENV },
  });

  await xdsStore.close();
  await sdsStore.close();
});

test("production PostgreSQL role contract keeps runtime roles out of DDL and audit mutation", () => {
  const sql = readFileSync(
    new URL("../deploy/postgres/production-roles.sql", import.meta.url),
    "utf8",
  );

  for (const role of Object.values(DATABASE_PURPOSE_ROLES)) {
    assert.match(sql, new RegExp(`CREATE ROLE ${role} NOLOGIN`));
    assert.match(sql, new RegExp(`ALTER ROLE ${role} SET search_path = public, pg_catalog`));
  }

  assert.match(sql, /GRANT CREATE, USAGE ON SCHEMA public TO hexshield_migrator/);
  assert.match(sql, /REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM/);
  assert.match(sql, /GRANT SELECT, INSERT ON audit_events TO hexshield_api, hexshield_worker/);
  assert.match(sql, /REVOKE UPDATE, DELETE, TRUNCATE ON bff_session_events FROM/);
  assert.match(sql, /GRANT SELECT, INSERT ON bff_session_events TO hexshield_api, hexshield_worker/);
  assert.match(sql, /GRANT SELECT ON audit_events, bff_session_events TO hexshield_audit/);
  assert.doesNotMatch(sql, /GRANT\s+CREATE[^;]+TO\s+hexshield_(api|worker|xds|sds)/i);
});

test("audit event migrations install append-only guards for control-plane and session audit history", () => {
  assert.deepEqual(CONTROL_PLANE_MIGRATIONS.find((migration) => migration.version === "015_audit_event_append_only"), {
    version: "015_audit_event_append_only",
    path: "migrations/015_audit_event_append_only.sql",
  });

  const sql = readFileSync(
    new URL("../migrations/015_audit_event_append_only.sql", import.meta.url),
    "utf8",
  );

  assert.match(sql, /CREATE OR REPLACE FUNCTION public\.hexshield_audit_append_only_guard\(\)/);
  assert.match(sql, /RAISE EXCEPTION 'HexShield audit event history is append-only'/);
  assert.match(sql, /BEFORE UPDATE OR DELETE ON audit_events/);
  assert.match(sql, /BEFORE TRUNCATE ON audit_events/);
  assert.match(sql, /BEFORE UPDATE OR DELETE ON bff_session_events/);
  assert.match(sql, /BEFORE TRUNCATE ON bff_session_events/);
});

test("application backend runtime migration is part of the fresh database sequence", () => {
  assert.deepEqual(CONTROL_PLANE_MIGRATIONS.find((migration) => migration.version === "018_application_backend_runtime"), {
    version: "018_application_backend_runtime",
    path: "migrations/018_application_backend_runtime.sql",
  });
  assert.deepEqual(CONTROL_PLANE_MIGRATIONS.find((migration) => migration.version === "019_application_backend_health"), {
    version: "019_application_backend_health",
    path: "migrations/019_application_backend_health.sql",
  });
  assert.deepEqual(CONTROL_PLANE_MIGRATIONS.at(-1), {
    version: "021_secure_transmission_snapshot_projection",
    path: "migrations/021_secure_transmission_snapshot_projection.sql",
  });

  const runtimeSql = readFileSync(
    new URL("../migrations/018_application_backend_runtime.sql", import.meta.url),
    "utf8",
  );
  const healthSql = readFileSync(
    new URL("../migrations/019_application_backend_health.sql", import.meta.url),
    "utf8",
  );
  const localAdminSql = readFileSync(
    new URL("../migrations/020_local_admin_users.sql", import.meta.url),
    "utf8",
  );

  assert.match(runtimeSql, /ADD COLUMN IF NOT EXISTS backend_host text/);
  assert.match(runtimeSql, /ADD COLUMN IF NOT EXISTS backend_port integer/);
  assert.match(runtimeSql, /backend_transport_mode IN \('HTTP_LEGACY', 'HTTPS', 'MTLS'\)/);
  assert.match(runtimeSql, /ALTER COLUMN backend_host SET NOT NULL/);
  assert.match(runtimeSql, /ALTER COLUMN backend_port SET NOT NULL/);
  assert.match(healthSql, /ADD COLUMN IF NOT EXISTS last_backend_health_at timestamptz/);
  assert.match(healthSql, /ADD COLUMN IF NOT EXISTS last_backend_health_status text/);
  assert.match(healthSql, /last_backend_health_status IN \('PASS', 'FAIL'\)/);
  assert.match(localAdminSql, /CREATE TABLE IF NOT EXISTS local_admin_users/);
  assert.match(localAdminSql, /password_hash text NOT NULL/);
  assert.match(localAdminSql, /CHECK \(jsonb_typeof\(roles\) = 'array'\)/);
});

async function writeRootCa(t) {
  const dir = await mkdtemp(join(tmpdir(), "hexshield-db-policy-"));
  const root = join(dir, "root-ca.pem");
  await writeFile(root, ROOT_CA, { mode: 0o600 });
  t.after(async () => {
    await rm(dir, { recursive: true, force: true });
  });
  return root;
}

function secureUrl(role, root) {
  const url = new URL(`postgresql://${role}@postgres.prod.hexshield.test:5432/hexshield`);
  url.searchParams.set("sslmode", "verify-full");
  url.searchParams.set("sslrootcert", root);
  return url.toString();
}
