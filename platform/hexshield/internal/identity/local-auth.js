import fs from "node:fs";
import path from "node:path";
import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

const EMAIL_PATTERN = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/;
const ROLE_PATTERN = /^[a-z][a-z0-9_:-]{0,63}$/;
const PASSWORD_MIN_BYTES = 12;
const PASSWORD_MAX_BYTES = 256;
const SCRYPT_PARAMS = Object.freeze({ N: 16_384, r: 8, p: 1, keyLength: 64, maxmem: 64 * 1024 * 1024 });
const LOCAL_STEP_UP_TTL_MS = 15 * 60 * 1000;

export function normalizeLocalAuthBootstrapConfig(env = process.env) {
  const username = normalizeEmail(env.HEXSHIELD_LOCAL_ADMIN_EMAIL ?? env.HEXSHIELD_LOCAL_ADMIN_USERNAME);
  const passwordFile = normalizePasswordFilePath(env.HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE);
  const displayName = normalizeDisplayName(env.HEXSHIELD_LOCAL_ADMIN_DISPLAY_NAME, "HexShield Admin");
  const roles = normalizeRoles(env.HEXSHIELD_LOCAL_ADMIN_ROLES ?? "admin");
  if (!username) {
    return { ok: false, statusCode: 500, error: "local auth requires HEXSHIELD_LOCAL_ADMIN_EMAIL" };
  }
  if (!passwordFile.ok) {
    return { ok: false, statusCode: 500, error: passwordFile.error };
  }
  if (!roles.ok) {
    return { ok: false, statusCode: 500, error: roles.error };
  }
  return {
    ok: true,
    username,
    email: username,
    display_name: displayName,
    password_file: passwordFile.value,
    roles: roles.value,
  };
}

export async function ensureLocalAdminBootstrap(pool, env = process.env) {
  const config = normalizeLocalAuthBootstrapConfig(env);
  if (!config.ok) {
    return config;
  }
  const password = readBootstrapPassword(config.password_file);
  if (!password.ok) {
    return { ok: false, statusCode: 500, error: password.error };
  }
  const existing = await pool.query(
    `SELECT id
     FROM local_admin_users
     WHERE username = $1 OR email = $1
     LIMIT 1`,
    [config.username],
  );
  if (existing.rowCount > 0) {
    return { ok: true, created: false, username: config.username };
  }
  const passwordHash = hashLocalPassword(password.value);
  await pool.query(
    `INSERT INTO local_admin_users (username, email, display_name, password_hash, roles, mfa_level)
     VALUES ($1, $2, $3, $4, $5::jsonb, 'step_up')`,
    [
      config.username,
      config.email,
      config.display_name,
      passwordHash,
      JSON.stringify(config.roles),
    ],
  );
  return { ok: true, created: true, username: config.username };
}

export async function authenticateLocalUser(pool, input = {}) {
  const username = normalizeEmail(input.username ?? input.email ?? input.user_id);
  const password = normalizePassword(input.password);
  if (!username || !password.ok) {
    return { ok: false, statusCode: 401, error: "invalid username or password" };
  }
  const result = await pool.query(
    `SELECT id, username, email, display_name, password_hash, roles, mfa_level, disabled_at
     FROM local_admin_users
     WHERE username = $1 OR email = $1
     LIMIT 1`,
    [username],
  );
  if (result.rowCount === 0) {
    return { ok: false, statusCode: 401, error: "invalid username or password", username };
  }
  const user = result.rows[0];
  if (user.disabled_at) {
    return { ok: false, statusCode: 403, error: "account disabled", username };
  }
  if (!verifyLocalPassword(password.value, user.password_hash)) {
    return { ok: false, statusCode: 401, error: "invalid username or password", username };
  }
  await pool.query(
    `UPDATE local_admin_users
     SET last_login_at = now(), updated_at = now()
     WHERE id = $1`,
    [user.id],
  );
  const mfaLevel = user.mfa_level ?? "step_up";
  return {
    ok: true,
    user: publicLocalUser(user),
    session_input: {
      user_id: user.email,
      oidc_subject: `local:${user.id}`,
      roles: normalizeStoredRoles(user.roles),
      mfa_level: mfaLevel,
      step_up_expires_at: mfaLevel === "step_up" ? new Date(Date.now() + LOCAL_STEP_UP_TTL_MS).toISOString() : null,
      device_managed: true,
      authorized_applications: ["*"],
      authorized_application_domains: ["*"],
      authorized_environments: ["*"],
      authorized_sites: ["*"],
      approval_subjects: [user.email],
    },
  };
}

export function hashLocalPassword(password) {
  const normalized = normalizePassword(password);
  if (!normalized.ok) {
    throw new Error(normalized.error);
  }
  const salt = randomBytes(16);
  const key = scryptSync(Buffer.from(normalized.value, "utf8"), salt, SCRYPT_PARAMS.keyLength, {
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
    maxmem: SCRYPT_PARAMS.maxmem,
  });
  return [
    "scrypt",
    "v=1",
    `N=${SCRYPT_PARAMS.N}`,
    `r=${SCRYPT_PARAMS.r}`,
    `p=${SCRYPT_PARAMS.p}`,
    salt.toString("base64url"),
    key.toString("base64url"),
  ].join("$");
}

export function verifyLocalPassword(password, encodedHash) {
  const normalized = normalizePassword(password);
  const parsed = parsePasswordHash(encodedHash);
  if (!normalized.ok || !parsed.ok) {
    return false;
  }
  const key = scryptSync(Buffer.from(normalized.value, "utf8"), parsed.salt, parsed.key.length, {
    N: parsed.N,
    r: parsed.r,
    p: parsed.p,
    maxmem: SCRYPT_PARAMS.maxmem,
  });
  return key.length === parsed.key.length && timingSafeEqual(key, parsed.key);
}

function readBootstrapPassword(filePath) {
  const safety = assertSecretFileSafety(filePath);
  if (!safety.ok) {
    return safety;
  }
  const raw = fs.readFileSync(filePath, "utf8");
  const password = raw.replace(/\r?\n$/, "");
  const normalized = normalizePassword(password);
  if (!normalized.ok) {
    return normalized;
  }
  return { ok: true, value: normalized.value };
}

function assertSecretFileSafety(filePath) {
  let stat;
  try {
    stat = fs.lstatSync(filePath);
  } catch {
    return { ok: false, error: "local admin password file is unreadable" };
  }
  if (stat.isSymbolicLink()) {
    return { ok: false, error: "local admin password file must not be a symlink" };
  }
  if (!stat.isFile()) {
    return { ok: false, error: "local admin password file must be a regular file" };
  }
  if ((stat.mode & 0o077) !== 0) {
    return { ok: false, error: "local admin password file must be owner-only mode 0600" };
  }
  return { ok: true };
}

function normalizePasswordFilePath(value) {
  const candidate = String(value ?? "").trim();
  if (!candidate) {
    return { ok: false, error: "local auth requires HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE" };
  }
  if (!path.isAbsolute(candidate)) {
    return { ok: false, error: "HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE must be absolute" };
  }
  return { ok: true, value: candidate };
}

function normalizeEmail(value) {
  const normalized = String(value ?? "").trim().toLowerCase();
  return EMAIL_PATTERN.test(normalized) ? normalized : null;
}

function normalizeDisplayName(value, fallback) {
  const normalized = String(value ?? "").trim().replaceAll(/\s+/g, " ");
  return normalized && normalized.length <= 120 ? normalized : fallback;
}

function normalizeRoles(value) {
  const roles = String(value ?? "")
    .split(",")
    .map((role) => role.trim().toLowerCase())
    .filter(Boolean);
  if (roles.length === 0 || roles.length > 8 || !roles.every((role) => ROLE_PATTERN.test(role))) {
    return { ok: false, error: "HEXSHIELD_LOCAL_ADMIN_ROLES must be a comma-separated role list" };
  }
  return { ok: true, value: [...new Set(roles)] };
}

function normalizeStoredRoles(value) {
  if (Array.isArray(value)) {
    return value.map(String).filter((role) => ROLE_PATTERN.test(role));
  }
  if (typeof value === "string") {
    try {
      return normalizeStoredRoles(JSON.parse(value));
    } catch {
      return [];
    }
  }
  return [];
}

function normalizePassword(value) {
  if (typeof value !== "string") {
    return { ok: false, error: "password is required" };
  }
  const bytes = Buffer.byteLength(value, "utf8");
  if (bytes < PASSWORD_MIN_BYTES || bytes > PASSWORD_MAX_BYTES) {
    return { ok: false, error: "password length is invalid" };
  }
  if (/[\u0000-\u001f\u007f]/u.test(value)) {
    return { ok: false, error: "password contains unsupported control characters" };
  }
  return { ok: true, value };
}

function parsePasswordHash(encodedHash) {
  const parts = String(encodedHash ?? "").split("$");
  if (parts.length !== 7 || parts[0] !== "scrypt" || parts[1] !== "v=1") {
    return { ok: false };
  }
  const N = Number(parts[2].replace(/^N=/, ""));
  const r = Number(parts[3].replace(/^r=/, ""));
  const p = Number(parts[4].replace(/^p=/, ""));
  if (N !== SCRYPT_PARAMS.N || r !== SCRYPT_PARAMS.r || p !== SCRYPT_PARAMS.p) {
    return { ok: false };
  }
  try {
    const salt = Buffer.from(parts[5], "base64url");
    const key = Buffer.from(parts[6], "base64url");
    return salt.length >= 16 && key.length === SCRYPT_PARAMS.keyLength
      ? { ok: true, N, r, p, salt, key }
      : { ok: false };
  } catch {
    return { ok: false };
  }
}

function publicLocalUser(user) {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    display_name: user.display_name,
    roles: normalizeStoredRoles(user.roles),
    mfa_level: user.mfa_level,
    disabled: Boolean(user.disabled_at),
  };
}
