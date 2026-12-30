import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import pg from "pg";

const { Pool } = pg;

const STRICT_DATABASE_PROFILES = new Set(["prod", "production", "stage", "staging"]);
const LAB_DATABASE_PROFILES = new Set(["dev", "development", "lab", "local", "test", "ci"]);

export const DATABASE_PURPOSE_ROLES = Object.freeze({
  migration: "hexshield_migrator",
  api: "hexshield_api",
  worker: "hexshield_worker",
  xds: "hexshield_xds",
  sds: "hexshield_sds",
  read: "hexshield_read",
  audit: "hexshield_audit",
  backup: "hexshield_backup",
  restore: "hexshield_restore",
  snapshot: "hexshield_snapshot",
});

export class DatabaseSecurityPolicyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "DatabaseSecurityPolicyError";
    this.code = code;
  }
}

export function createPool(connectionString = process.env.DATABASE_URL, options = {}) {
  if (!connectionString) {
    throw new Error("DATABASE_URL is required");
  }
  return new Pool(buildDatabasePoolConfig(connectionString, options));
}

export function buildDatabasePoolConfig(connectionString = process.env.DATABASE_URL, options = {}) {
  if (!connectionString) {
    throw new Error("DATABASE_URL is required");
  }
  const env = options.env ?? process.env;
  const policy = validateDatabaseConnectionPolicy(connectionString, options);
  const poolConfig = {
    connectionString,
    max: normalizePositiveInteger(
      options.poolSize ?? options.max ?? env.HEXSHIELD_DB_POOL_SIZE ?? options.defaultPoolSize ?? 4,
      "database pool size",
    ),
    idleTimeoutMillis: options.idleTimeoutMillis ?? 5000,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? 5000,
  };
  if (policy.ssl) {
    poolConfig.ssl = policy.ssl;
  }
  return poolConfig;
}

export function validateDatabaseConnectionPolicy(connectionString = process.env.DATABASE_URL, options = {}) {
  if (!connectionString) {
    throw new Error("DATABASE_URL is required");
  }
  const env = options.env ?? process.env;
  const url = parsePostgresUrl(connectionString);
  const deploymentProfile = normalizeDeploymentProfile(
    options.deploymentProfile
      ?? env.HEXSHIELD_DEPLOYMENT_PROFILE
      ?? env.HEXSHIELD_ENVIRONMENT
      ?? "lab",
  );
  const strict = STRICT_DATABASE_PROFILES.has(deploymentProfile);
  const purpose = normalizeDatabasePurpose(options.purpose ?? env.HEXSHIELD_DB_PURPOSE);
  const allowPlaintextLab = booleanOption(
    options.allowPlaintextLab ?? env.HEXSHIELD_DB_ALLOW_PLAINTEXT_LAB,
  );
  const sslmode = normalizeString(url.searchParams.get("sslmode"));
  const sslRootCertPath =
    options.sslRootCertPath
    ?? url.searchParams.get("sslrootcert")
    ?? env.PGSSLROOTCERT
    ?? env.HEXSHIELD_DB_SSL_ROOT_CERT;
  const sslCertPath =
    options.sslCertPath
    ?? url.searchParams.get("sslcert")
    ?? env.PGSSLCERT
    ?? env.HEXSHIELD_DB_SSL_CERT;
  const sslKeyPath =
    options.sslKeyPath
    ?? url.searchParams.get("sslkey")
    ?? env.PGSSLKEY
    ?? env.HEXSHIELD_DB_SSL_KEY;
  const requireClientCert = booleanOption(
    options.requireClientCert ?? env.HEXSHIELD_DB_REQUIRE_CLIENT_CERT,
  );

  if (strict) {
    if (!purpose) {
      throw databasePolicyError(
        "database_purpose_required",
        "production database connections require a declared HexShield database purpose",
      );
    }
    const expectedRole = DATABASE_PURPOSE_ROLES[purpose];
    if (expectedRole && decodeURIComponent(url.username) !== expectedRole) {
      throw databasePolicyError(
        "database_role_mismatch",
        `production database purpose ${purpose} must use role ${expectedRole}`,
      );
    }
    if (sslmode !== "verify-full") {
      throw databasePolicyError(
        "database_sslmode_verify_full_required",
        "production database connections require sslmode=verify-full",
      );
    }
    if (!sslRootCertPath) {
      throw databasePolicyError(
        "database_sslrootcert_required",
        "production database connections require a trusted PostgreSQL root certificate",
      );
    }
  } else if (!LAB_DATABASE_PROFILES.has(deploymentProfile)) {
    throw databasePolicyError(
      "database_deployment_profile_unknown",
      "database deployment profile must be lab/dev/test or stage/prod",
    );
  }

  const hasTls = sslmode === "verify-full" || Boolean(sslRootCertPath);
  if (!strict && !hasTls && !allowPlaintextLab) {
    throw databasePolicyError(
      "database_plaintext_lab_opt_out_required",
      "plaintext PostgreSQL is allowed only with an explicit lab opt-out",
    );
  }
  if (allowPlaintextLab && strict) {
    throw databasePolicyError(
      "database_plaintext_lab_opt_out_forbidden",
      "lab plaintext PostgreSQL opt-out is forbidden for production profiles",
    );
  }
  if (requireClientCert && (!sslCertPath || !sslKeyPath)) {
    throw databasePolicyError(
      "database_client_certificate_required",
      "PostgreSQL client certificate enforcement requires sslcert and sslkey",
    );
  }

  const ssl = hasTls
    ? buildSslOptions({
        hostname: url.hostname,
        sslRootCertPath,
        sslCertPath,
        sslKeyPath,
        requireClientCert,
      })
    : null;

  return {
    ok: true,
    deployment_profile: deploymentProfile,
    purpose: purpose ?? "lab-unspecified",
    role: decodeURIComponent(url.username),
    sslmode: sslmode ?? "not-set",
    tls_verified: sslmode === "verify-full" && Boolean(sslRootCertPath),
    lab_plaintext_explicit: !hasTls && allowPlaintextLab,
    ssl,
  };
}

export const CONTROL_PLANE_MIGRATIONS = Object.freeze([
  { version: "001_core_control_plane", path: "migrations/001_core_control_plane.sql" },
  { version: "002_pki_certificate_inventory", path: "migrations/002_pki_certificate_inventory.sql" },
  { version: "003_application_activation", path: "migrations/003_application_activation.sql" },
  { version: "004_bff_sessions", path: "migrations/004_bff_sessions.sql" },
  { version: "005_bff_session_device_state", path: "migrations/005_bff_session_device_state.sql" },
  { version: "006_policy_runtime_audit", path: "migrations/006_policy_runtime_audit.sql" },
  { version: "007_policy_generation_guard", path: "migrations/007_policy_generation_guard.sql" },
  { version: "008_probe_evidence", path: "migrations/008_probe_evidence.sql" },
  { version: "009_worker_leases", path: "migrations/009_worker_leases.sql" },
  { version: "010_xds_sds_state", path: "migrations/010_xds_sds_state.sql" },
  { version: "011_performance_indexes", path: "migrations/011_performance_indexes.sql" },
  { version: "012_restore_reconciliation", path: "migrations/012_restore_reconciliation.sql" },
  { version: "013_worker_side_effects", path: "migrations/013_worker_side_effects.sql" },
  { version: "014_bff_session_authorization_context", path: "migrations/014_bff_session_authorization_context.sql" },
  { version: "015_audit_event_append_only", path: "migrations/015_audit_event_append_only.sql" },
  { version: "016_bff_session_lifecycle", path: "migrations/016_bff_session_lifecycle.sql" },
  { version: "017_bff_session_oidc_sid", path: "migrations/017_bff_session_oidc_sid.sql" },
  { version: "018_application_backend_runtime", path: "migrations/018_application_backend_runtime.sql" },
  { version: "019_application_backend_health", path: "migrations/019_application_backend_health.sql" },
  { version: "020_local_admin_users", path: "migrations/020_local_admin_users.sql" },
  { version: "021_secure_transmission_snapshot_projection", path: "migrations/021_secure_transmission_snapshot_projection.sql" },
]);

export async function runMigrations(pool, migrations = CONTROL_PLANE_MIGRATIONS) {
  const client = await pool.connect();
  try {
    await client.query("SELECT pg_advisory_lock(hashtext($1))", ["hexshield_schema_migrations"]);
    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version text PRIMARY KEY,
        applied_at timestamptz NOT NULL DEFAULT now()
      )
    `);
    for (const migration of migrations) {
      await client.query("BEGIN");
      const alreadyApplied = await client.query("SELECT 1 FROM schema_migrations WHERE version = $1", [migration.version]);
      if (alreadyApplied.rowCount === 0) {
        await client.query(readFileSync(migration.path, "utf8"));
        await client.query("INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT DO NOTHING", [migration.version]);
      }
      await client.query("COMMIT");
    }
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    await client.query("SELECT pg_advisory_unlock(hashtext($1))", ["hexshield_schema_migrations"]).catch(() => {});
    client.release();
  }
}

export function requestHash(payload) {
  return createHash("sha256").update(JSON.stringify(payload)).digest("hex");
}

export async function closePool(pool) {
  if (pool) {
    await pool.end();
  }
}

function parsePostgresUrl(connectionString) {
  try {
    const url = new URL(connectionString);
    if (!["postgres:", "postgresql:"].includes(url.protocol)) {
      throw databasePolicyError(
        "database_url_protocol_unsupported",
        "DATABASE_URL must use postgres or postgresql protocol",
      );
    }
    if (!url.hostname) {
      throw databasePolicyError(
        "database_hostname_required",
        "DATABASE_URL must include a hostname for server identity validation",
      );
    }
    return url;
  } catch (error) {
    if (error instanceof DatabaseSecurityPolicyError) {
      throw error;
    }
    throw databasePolicyError("database_url_invalid", "DATABASE_URL is invalid");
  }
}

function buildSslOptions({
  hostname,
  sslRootCertPath,
  sslCertPath,
  sslKeyPath,
  requireClientCert,
}) {
  const ssl = {
    rejectUnauthorized: true,
    servername: hostname,
  };
  if (sslRootCertPath) {
    ssl.ca = readFileSync(sslRootCertPath, "utf8");
  }
  if (sslCertPath) {
    ssl.cert = readFileSync(sslCertPath, "utf8");
  }
  if (sslKeyPath) {
    ssl.key = readFileSync(sslKeyPath, "utf8");
  }
  if (requireClientCert && (!ssl.cert || !ssl.key)) {
    throw databasePolicyError(
      "database_client_certificate_required",
      "PostgreSQL client certificate enforcement requires sslcert and sslkey",
    );
  }
  return ssl;
}

function normalizeDeploymentProfile(value) {
  const normalized = normalizeString(value);
  return normalized === "production" ? "prod" : normalized;
}

function normalizeDatabasePurpose(value) {
  if (value == null || value === "") {
    return null;
  }
  const normalized = normalizeString(value);
  if (!Object.hasOwn(DATABASE_PURPOSE_ROLES, normalized)) {
    throw databasePolicyError(
      "database_purpose_unknown",
      "database purpose is not in the HexShield role contract",
    );
  }
  return normalized;
}

function normalizeString(value) {
  if (value == null) {
    return "";
  }
  return String(value).trim().toLowerCase();
}

function booleanOption(value) {
  return value === true || normalizeString(value) === "true";
}

function normalizePositiveInteger(value, name) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new Error(`${name} must be a positive integer`);
  }
  return parsed;
}

function databasePolicyError(code, message) {
  return new DatabaseSecurityPolicyError(code, message);
}
