import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const SUPPORTED_PROVIDERS = new Set(["env", "file", "development-protected-filesystem", "docker-secret"]);
const EXTERNAL_PROVIDERS = new Set(["pkcs11", "tpm", "hsm", "external-secret-store"]);

export function resolveSecretReference(ref, {
  env = process.env,
  dockerSecretDir = "/run/secrets",
  expectedOwnerUid = currentProcessUid(),
} = {}) {
  const parsed = parseSecretReference(ref);
  if (!parsed.ok) {
    return parsed;
  }
  if (EXTERNAL_PROVIDERS.has(parsed.provider)) {
    return {
      ok: false,
      provider: parsed.provider,
      reason: "SECRET_PROVIDER_NOT_AVAILABLE",
      retriable: false,
      fallback_used: false,
    };
  }
  if (!SUPPORTED_PROVIDERS.has(parsed.provider)) {
    return { ok: false, reason: "SECRET_PROVIDER_UNSUPPORTED", fallback_used: false };
  }
  if (parsed.provider === "env") {
    const value = env[parsed.location];
    return typeof value === "string" && value.trim()
      ? resolvedValue(parsed.provider, value.trim())
      : { ok: false, provider: parsed.provider, reason: "SECRET_REF_UNRESOLVED", fallback_used: false };
  }
  const filePath = parsed.provider === "docker-secret"
    ? join(dockerSecretDir, parsed.location)
    : parsed.location;
  const fileCheck = validateProtectedSecretFile(filePath, { expectedOwnerUid });
  if (!fileCheck.ok) {
    return { ...fileCheck, provider: parsed.provider, fallback_used: false };
  }
  const value = readFileSync(filePath, "utf8").trim();
  if (!value) {
    return { ok: false, provider: parsed.provider, reason: "SECRET_REF_EMPTY", fallback_used: false };
  }
  return resolvedValue(parsed.provider, value);
}

export function createClientSecretResolver(options = {}) {
  return (ref) => {
    const result = resolveSecretReference(ref, options);
    return result.ok ? result.value : null;
  };
}

export function planClientSecretRotation({ current_ref, next_ref } = {}, options = {}) {
  if (!current_ref || !next_ref) {
    return { ok: false, reason: "CURRENT_AND_NEXT_SECRET_REFS_REQUIRED" };
  }
  if (current_ref === next_ref) {
    return { ok: false, reason: "NEXT_SECRET_REF_MUST_DIFFER" };
  }
  const current = resolveSecretReference(current_ref, options);
  if (!current.ok) {
    return { ok: false, reason: "CURRENT_SECRET_UNRESOLVED", current_error: publicSecretError(current) };
  }
  const next = resolveSecretReference(next_ref, options);
  if (!next.ok) {
    return { ok: false, reason: "NEXT_SECRET_UNRESOLVED", next_error: publicSecretError(next) };
  }
  const currentFingerprint = secretFingerprint(current.value);
  const nextFingerprint = secretFingerprint(next.value);
  if (currentFingerprint === nextFingerprint) {
    return { ok: false, reason: "NEXT_SECRET_VALUE_MUST_DIFFER" };
  }
  return {
    ok: true,
    current_ref,
    next_ref,
    current_provider: current.provider,
    next_provider: next.provider,
    current_fingerprint: currentFingerprint,
    next_fingerprint: nextFingerprint,
    raw_secret_returned: false,
    fallback_used: false,
  };
}

export function parseSecretReference(ref) {
  const value = String(ref ?? "").trim();
  const separator = value.indexOf(":");
  if (separator <= 0 || separator === value.length - 1) {
    return { ok: false, reason: "SECRET_REF_INVALID" };
  }
  const provider = value.slice(0, separator);
  const location = value.slice(separator + 1);
  if (!/^[a-z0-9-]+$/i.test(provider)) {
    return { ok: false, reason: "SECRET_PROVIDER_INVALID" };
  }
  if (provider === "docker-secret" && !/^[a-z0-9._-]+$/i.test(location)) {
    return { ok: false, provider, reason: "DOCKER_SECRET_NAME_INVALID" };
  }
  if (provider === "env" && !/^[a-z_][a-z0-9_]*$/i.test(location)) {
    return { ok: false, provider, reason: "ENV_SECRET_NAME_INVALID" };
  }
  return { ok: true, provider, location };
}

export function validateProtectedSecretFile(path, { expectedOwnerUid = currentProcessUid() } = {}) {
  let stats;
  try {
    stats = lstatSync(path);
  } catch {
    return { ok: false, reason: "SECRET_FILE_NOT_FOUND" };
  }
  if (stats.isSymbolicLink()) {
    return { ok: false, reason: "SECRET_FILE_SYMLINK_FORBIDDEN" };
  }
  if (!stats.isFile()) {
    return { ok: false, reason: "SECRET_FILE_NOT_REGULAR" };
  }
  if ((stats.mode & 0o077) !== 0) {
    return { ok: false, reason: "SECRET_FILE_PERMISSIONS_TOO_BROAD" };
  }
  if (Number.isInteger(expectedOwnerUid) && stats.uid !== expectedOwnerUid) {
    return { ok: false, reason: "SECRET_FILE_OWNER_INVALID" };
  }
  return { ok: true, path: resolve(path) };
}

function resolvedValue(provider, value) {
  return {
    ok: true,
    provider,
    value,
    fingerprint: secretFingerprint(value),
    fallback_used: false,
  };
}

function secretFingerprint(value) {
  return `sha256:${createHash("sha256").update(value).digest("hex").slice(0, 16)}`;
}

function publicSecretError(result) {
  return {
    provider: result.provider ?? null,
    reason: result.reason,
    fallback_used: result.fallback_used === true,
  };
}

function currentProcessUid() {
  return typeof process.getuid === "function" ? process.getuid() : null;
}
