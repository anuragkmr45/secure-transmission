import { readFileSync } from "node:fs";
import { extname } from "node:path";

import {
  getProfilePolicy,
  isProductionLikeEnvironment,
  isSupportedEnvironment,
  profileAllowsPlainHttp,
  resolveEffectivePolicy,
  SUPPORTED_ENVIRONMENTS,
  SUPPORTED_PROFILES,
} from "../policy/profiles.js";
import { STEP_CA_PROVIDER_NAME, validateStepCaConfig } from "../ca/stepca/client.js";
import { BRAND, configPath } from "../brand/identity.js";

export const defaultConfigNames = [BRAND.configFileName, BRAND.configFileName.replace(/\.yaml$/u, ".yml")];
export const currentConfigVersion = "v1alpha1";

const ROOT_KEYS = new Set([BRAND.configRootKey]);
const CONFIG_KEYS = new Set([
  "version",
  "app_id",
  "environment",
  "profile",
  "metadata",
  "dns",
  "ca",
  "tls_policy",
  "mtls",
  "native",
  "legacy_sidecar",
  "entropy",
  "pq_tls",
  "overlays",
]);
const TLS_POLICY_KEYS = new Set([
  "min_version",
  "allowed_versions",
  "allow_tls12_fallback",
  "tls12_exception",
  "verify_server_name",
  "production_http_allowed",
  "allow_plain_http",
  "endpoint_url",
  "protocols",
  "insecureSkipVerify",
  "rejectUnauthorized",
  "verify",
  "sslmode",
]);
const MTLS_KEYS = new Set([
  "enabled",
  "client_auth",
  "require_client_certificate",
  "verify_client_certificate",
  "cert_file",
  "key_file",
  "ca_file",
]);
const PQ_TLS_KEYS = new Set([
  "enabled",
  "experimental",
  "mode",
  "provider",
  "min_tls_version",
  "preferred_groups",
  "allow_classical_fallback",
  "require_runtime_capability",
  "require_negotiated_group_evidence",
  "signature_algorithms",
  "openssl",
  "production_exception",
  "governance_ticket",
]);
const PQ_TLS_SIGNATURE_KEYS = new Set(["allowed", "mode"]);
const PQ_TLS_OPENSSL_KEYS = new Set(["min_version", "require_default_provider"]);
const ENTROPY_KEYS = new Set([
  "mode",
  "device",
  "service",
  "require_kernel_entropy_pool",
  "evidence_dir",
  "expected_driver",
  "expected_available_driver",
  "require_rngd",
  "require_vendor_health",
  "allow_raw_seed_in_config",
]);
const FORBIDDEN_ENTROPY_KEYS = new Set([
  "seed",
  "randomSeed",
  "seed_file",
  "seedFile",
  "rawEntropy",
  "raw_entropy",
  "entropyBytes",
  "entropy_bytes",
  "qrngBytes",
  "qrng_bytes",
  "randomBytes",
  "random_bytes",
  "privateKey",
  "private_key",
  "keyMaterial",
  "key_material",
]);
const LEGACY_SIDECAR_KEYS = new Set([
  "plaintext_bind",
  "loopback_only",
  "allow_plaintext_loopback",
]);
const NATIVE_KEYS = new Set(["postgres_sslmode", "sslmode"]);
const CA_KEYS = new Set([
  "provider",
  "acme_directory_url",
  "trust_bundle_path",
  "acme_profile",
  "directory_timeout_seconds",
  "server_name",
]);
const LEGACY_TLS = new Set(["SSLV2", "SSLV3", "TLS1.0", "TLS1.1"]);
const WEAK_POSTGRES_SSLMODES = new Set(["disable", "allow", "prefer"]);
const PQ_TLS_MODES = new Set(["off", "audit-only", "prefer-hybrid", "require-hybrid"]);
const PQ_TLS_SIGNATURE_MODES = new Set(["audit-only", "require"]);
const PQ_TLS_PROVIDERS = new Set(["openssl"]);
const PQ_HYBRID_GROUPS = new Set([
  "X25519MLKEM768",
  "SECP256R1MLKEM768",
  "SECP384R1MLKEM1024",
]);

export class ConfigValidationError extends Error {
  constructor(issues, message = `${BRAND.productName} config validation failed`) {
    super(message);
    this.name = "ConfigValidationError";
    this.issues = issues;
  }
}

export function loadConfigFile(filePath, options = {}) {
  const text = readFileSync(filePath, "utf8");
  return loadConfigFromText(text, { ...options, source: filePath });
}

export function validateConfigFile(filePath, options = {}) {
  const text = readFileSync(filePath, "utf8");
  return validateConfigText(text, {
    ...options,
    source: filePath,
    format: options.format ?? formatFromPath(filePath),
  });
}

export function loadConfigFromText(text, options = {}) {
  const result = validateConfigText(text, options);
  if (!result.valid) {
    throw new ConfigValidationError(result.issues);
  }

  return result;
}

export function validateConfigText(text, options = {}) {
  let document;
  try {
    document = parseConfigText(text, options);
  } catch (error) {
    if (error instanceof ConfigValidationError) {
      return {
        valid: false,
        issues: error.issues,
        config: null,
        policy: null,
        source: options.source ?? "<inline>",
      };
    }

    throw error;
  }

  return validateConfigDocument(document, options);
}

export function parseConfigText(text, options = {}) {
  const trimmed = String(text).trim();
  if (!trimmed) {
    throw new ConfigValidationError([issue("$", "config file is empty", "empty_config")]);
  }

  if (options.format === "json" || trimmed.startsWith("{")) {
    try {
      return JSON.parse(trimmed);
    } catch {
      throw new ConfigValidationError([issue("$", "config JSON is invalid", "invalid_json")]);
    }
  }

  return parseYamlSubset(String(text));
}

export function validateConfigDocument(document, options = {}) {
  const issues = [];
  if (!isPlainObject(document)) {
    return invalid([issue("$", "config document must be a mapping", "invalid_document")], options);
  }

  checkUnknownKeys(document, ROOT_KEYS, "$", issues);
  const root = document[BRAND.configRootKey];
  if (!isPlainObject(root)) {
    issues.push(issue(configPath(), `\`${BRAND.configRootKey}\` mapping is required`, "missing_root"));
    return invalid(issues, options);
  }

  validateOverlayDefinitions(root, issues);
  const requestedEnvironment = options.environment;
  if (requestedEnvironment !== undefined && !isSupportedEnvironment(requestedEnvironment)) {
    issues.push(
      issue(
        configPath("environment"),
        `environment must be one of ${SUPPORTED_ENVIRONMENTS.join(", ")}`,
        "invalid_environment",
      ),
    );
  }

  const config = buildEffectiveConfig(root, requestedEnvironment, issues);
  validateConfigShape(config, issues);
  validatePolicy(config, issues);

  return {
    valid: issues.length === 0,
    issues,
    config: issues.length === 0 ? config : null,
    policy: issues.length === 0 ? resolveEffectivePolicy(config) : null,
    source: options.source ?? "<inline>",
  };
}

function validateOverlayDefinitions(root, issues) {
  checkUnknownKeys(root, CONFIG_KEYS, configPath(), issues);
  if (root.overlays === undefined) {
    return;
  }

  if (!isPlainObject(root.overlays)) {
    issues.push(issue(configPath("overlays"), "`overlays` must be a mapping", "invalid_type"));
    return;
  }

  for (const [environment, overlay] of Object.entries(root.overlays)) {
    const path = `hex_shield.overlays.${environment}`;
    if (!isSupportedEnvironment(environment)) {
      issues.push(
        issue(path, `overlay key must be one of ${SUPPORTED_ENVIRONMENTS.join(", ")}`, "invalid_overlay"),
      );
    }

    if (!isPlainObject(overlay)) {
      issues.push(issue(path, "overlay must be a mapping", "invalid_type"));
      continue;
    }

    if (Object.hasOwn(overlay, "overlays")) {
      issues.push(issue(`${path}.overlays`, "nested overlays are not allowed", "nested_overlays"));
    }
    checkUnknownKeys(overlay, CONFIG_KEYS, path, issues);
  }
}

function buildEffectiveConfig(root, requestedEnvironment, issues) {
  const environment = requestedEnvironment ?? root.environment;
  const base = deepClone(root);
  const overlays = base.overlays;
  delete base.overlays;

  if (!environment) {
    return base;
  }

  let effective = base;
  if (isPlainObject(overlays) && isPlainObject(overlays[environment])) {
    const overlay = deepClone(overlays[environment]);
    if (overlay.environment !== undefined && overlay.environment !== environment) {
      issues.push(
        issue(
          `hex_shield.overlays.${environment}.environment`,
          "overlay environment must match its overlay key",
          "overlay_environment_mismatch",
        ),
      );
    }

    delete overlay.overlays;
    effective = deepMerge(effective, overlay);
  }

  if (requestedEnvironment !== undefined) {
    effective.environment = requestedEnvironment;
  }

  return effective;
}

function validateConfigShape(config, issues) {
  requiredString(config, "version", "hex_shield.version", issues);
  requiredString(config, "app_id", "hex_shield.app_id", issues);
  requiredString(config, "environment", "hex_shield.environment", issues);
  requiredString(config, "profile", "hex_shield.profile", issues);

  if (config.version !== undefined && config.version !== currentConfigVersion) {
    issues.push(
      issue("hex_shield.version", `version must be ${currentConfigVersion}`, "unsupported_version"),
    );
  }

  if (typeof config.app_id === "string" && !/^[a-z0-9][a-z0-9._-]{1,62}$/i.test(config.app_id)) {
    issues.push(
      issue(
        "hex_shield.app_id",
        "app_id must be 2-63 characters using letters, numbers, dot, dash, or underscore",
        "invalid_app_id",
      ),
    );
  }

  if (config.environment !== undefined && !isSupportedEnvironment(config.environment)) {
    issues.push(
      issue(
        "hex_shield.environment",
        `environment must be one of ${SUPPORTED_ENVIRONMENTS.join(", ")}`,
        "invalid_environment",
      ),
    );
  }

  if (config.profile !== undefined && !SUPPORTED_PROFILES.includes(config.profile)) {
    issues.push(
      issue(
        "hex_shield.profile",
        `profile must be one of ${SUPPORTED_PROFILES.join(", ")}`,
        "invalid_profile",
      ),
    );
  }

  validateOptionalObject(config, "metadata", "hex_shield.metadata", issues);
  validateOptionalObject(config, "dns", "hex_shield.dns", issues);
  validateKnownSection(config.ca, CA_KEYS, "hex_shield.ca", issues);
  validateKnownSection(config.tls_policy, TLS_POLICY_KEYS, "hex_shield.tls_policy", issues);
  validateKnownSection(config.mtls, MTLS_KEYS, "hex_shield.mtls", issues);
  validateKnownSection(config.native, NATIVE_KEYS, "hex_shield.native", issues);
  validateKnownSection(config.legacy_sidecar, LEGACY_SIDECAR_KEYS, "hex_shield.legacy_sidecar", issues);
  validateKnownSection(config.entropy, ENTROPY_KEYS, "hex_shield.entropy", issues);
  validateKnownSection(config.pq_tls, PQ_TLS_KEYS, "hex_shield.pq_tls", issues);
  validateNestedPqShape(config.pq_tls, issues);
}

function validatePolicy(config, issues) {
  const profilePolicy = getProfilePolicy(config.profile);
  if (!profilePolicy || !isSupportedEnvironment(config.environment)) {
    return;
  }

  const tlsPolicy = config.tls_policy ?? {};
  const mtls = config.mtls ?? {};
  const isProductionLike = isProductionLikeEnvironment(config.environment);

  scanUnsafeKnobs(config, "hex_shield", issues, config.environment);
  validateTlsVersions(tlsPolicy, issues, config.environment, profilePolicy.minTlsVersion);
  validateHttpPolicy(config, issues);
  validateMtlsProfile(profilePolicy, mtls, issues);
  validateLegacySidecar(config, issues);
  validateEntropyPolicy(config, issues);
  validatePqPolicy(config, issues);
  validateCaPolicy(config, issues);

  if (isProductionLike && profilePolicy.productionAllowed === false) {
    issues.push(
      issue(
        "hex_shield.profile",
        "selected profile is not allowed for stage or production",
        "profile_not_production_safe",
      ),
    );
  }

  if (isProductionLike && tlsPolicy.verify_server_name === false) {
    issues.push(
      issue(
        "hex_shield.tls_policy.verify_server_name",
        "server name verification cannot be disabled in stage or production",
        "server_name_verification_disabled",
      ),
    );
  }
}

function validateCaPolicy(config, issues) {
  if (config.ca === undefined) {
    return;
  }

  if (!isPlainObject(config.ca)) {
    return;
  }

  if (config.ca.provider !== STEP_CA_PROVIDER_NAME) {
    issues.push(
      issue(
        "hex_shield.ca.provider",
        "S8 supports only provider step-ca in the CA section",
        "ca_provider_unsupported",
      ),
    );
    return;
  }

  const validation = validateStepCaConfig({ hex_shield: config });
  for (const item of validation.issues) {
    issues.push(
      issue(
        item.path.startsWith("transport.")
          ? `hex_shield.ca.${item.path}`
          : `hex_shield.${item.path}`,
        item.message,
        item.code,
      ),
    );
  }
}

function validateTlsVersions(tlsPolicy, issues, environment, defaultMinVersion) {
  const minVersion = normalizeTlsVersion(tlsPolicy.min_version ?? defaultMinVersion);
  if (minVersion && LEGACY_TLS.has(minVersion)) {
    issues.push(
      issue(
        "hex_shield.tls_policy.min_version",
        "SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are forbidden",
        "legacy_tls_forbidden",
      ),
    );
  }

  const allowedVersions = asArray(tlsPolicy.allowed_versions ?? tlsPolicy.protocols);
  for (const version of allowedVersions) {
    const normalized = normalizeTlsVersion(version);
    if (LEGACY_TLS.has(normalized)) {
      issues.push(
        issue(
          "hex_shield.tls_policy.allowed_versions",
          "SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are forbidden",
          "legacy_tls_forbidden",
        ),
      );
    }
  }

  if (isProductionLikeEnvironment(environment)) {
    const tls12Used =
      minVersion === "TLS1.2" || allowedVersions.some((version) => normalizeTlsVersion(version) === "TLS1.2");
    if (tls12Used && !hasApprovedTls12Exception(tlsPolicy)) {
      issues.push(
        issue(
          "hex_shield.tls_policy.tls12_exception",
          "TLS 1.2 in stage or production requires an approved exception",
          "tls12_exception_required",
        ),
      );
    }

    if (tlsPolicy.allow_tls12_fallback === true && !hasApprovedTls12Exception(tlsPolicy)) {
      issues.push(
        issue(
          "hex_shield.tls_policy.allow_tls12_fallback",
          "TLS 1.2 fallback requires an approved exception",
          "unsafe_tls12_fallback",
        ),
      );
    }
  }
}

function validateHttpPolicy(config, issues) {
  const tlsPolicy = config.tls_policy ?? {};
  const productionLike = isProductionLikeEnvironment(config.environment);
  const httpPaths = findHttpUrls(config, "hex_shield");

  if (productionLike && (tlsPolicy.production_http_allowed === true || tlsPolicy.allow_plain_http === true)) {
    issues.push(
      issue(
        "hex_shield.tls_policy.production_http_allowed",
        "plain HTTP is forbidden in stage and production",
        "production_http_forbidden",
      ),
    );
  }

  if (httpPaths.length === 0) {
    return;
  }

  if (!profileAllowsPlainHttp(config.profile, config.environment)) {
    issues.push(
      issue(
        httpPaths[0],
        "plain HTTP URLs are allowed only by the dev-local profile in dev or lab",
        "http_url_forbidden",
      ),
    );
  }
}

function validateMtlsProfile(profilePolicy, mtls, issues) {
  if (!profilePolicy.mtlsRequired) {
    return;
  }

  if (mtls.enabled !== true) {
    issues.push(
      issue("hex_shield.mtls.enabled", "selected profile requires mTLS to be enabled", "mtls_required"),
    );
  }

  if (mtls.client_auth !== "required" && mtls.require_client_certificate !== true) {
    issues.push(
      issue(
        "hex_shield.mtls.client_auth",
        "selected profile requires client certificate authentication",
        "client_auth_required",
      ),
    );
  }

  if (mtls.verify_client_certificate === false) {
    issues.push(
      issue(
        "hex_shield.mtls.verify_client_certificate",
        "client certificate verification cannot be disabled for mTLS profiles",
        "client_certificate_verification_disabled",
      ),
    );
  }
}

function validateLegacySidecar(config, issues) {
  if (config.profile !== "legacy-sidecar") {
    return;
  }

  const sidecar = config.legacy_sidecar ?? {};
  if (sidecar.plaintext_bind !== undefined && !isLoopbackBind(sidecar.plaintext_bind)) {
    issues.push(
      issue(
        "hex_shield.legacy_sidecar.plaintext_bind",
        "legacy plaintext bind must be loopback-only",
        "legacy_plaintext_not_loopback",
      ),
    );
  }

  if (sidecar.loopback_only === false) {
    issues.push(
      issue(
        "hex_shield.legacy_sidecar.loopback_only",
        "legacy sidecar plaintext boundary must stay loopback-only",
        "legacy_loopback_required",
      ),
    );
  }
}

function validatePqPolicy(config, issues) {
  const pq = config.pq_tls ?? {};
  const mode = normalizePqMode(pq);
  const pqEnabled = config.profile === "pq-tls-experimental" || pq.enabled === true || mode !== "off";
  if (!pqEnabled) {
    return;
  }

  if (mode === "off" && pq.enabled === true) {
    issues.push(
      issue(
        "hex_shield.pq_tls.enabled",
        "pq_tls.mode=off requires enabled=false",
        "pq_off_requires_disabled",
      ),
    );
  }

  if (config.profile !== "pq-tls-experimental") {
    issues.push(
      issue(
        "hex_shield.profile",
        "post-quantum TLS settings require the pq-tls-experimental profile",
        "pq_profile_required",
      ),
    );
  }

  if (pq.experimental !== true) {
    issues.push(
      issue(
        "hex_shield.pq_tls.experimental",
        "post-quantum TLS must be explicitly marked experimental",
        "pq_experimental_flag_required",
      ),
    );
  }

  if (isProductionLikeEnvironment(config.environment)) {
    if (pq.production_exception !== true || !nonEmptyString(pq.governance_ticket)) {
      issues.push(
        issue(
          "hex_shield.pq_tls.governance_ticket",
          "stage or production post-quantum TLS requires explicit governance approval",
          "pq_governance_required",
        ),
      );
    }
  }

  validatePqModePolicy(config, pq, mode, issues);
}

function validateEntropyPolicy(config, issues) {
  const entropy = config.entropy;
  if (entropy === undefined || !isPlainObject(entropy)) {
    return;
  }

  scanForbiddenEntropyKeys(entropy, "hex_shield.entropy", issues);

  const mode = normalizeOptionalString(entropy.mode);
  if (!mode) {
    issues.push(issue("hex_shield.entropy.mode", "entropy mode is required", "entropy_mode_required"));
  } else if (mode !== "os-hwrng") {
    issues.push(
      issue(
        "hex_shield.entropy.mode",
        "only entropy mode os-hwrng is supported; QRNG REST/API modes are out of scope",
        "entropy_mode_unsupported",
      ),
    );
  }

  if (entropy.device !== undefined && entropy.device !== "/dev/hwrng") {
    issues.push(
      issue(
        "hex_shield.entropy.device",
        "entropy device must be /dev/hwrng for QRNG card method 1",
        "entropy_device_unsupported",
      ),
    );
  }

  if (entropy.allow_raw_seed_in_config === true) {
    issues.push(
      issue(
        "hex_shield.entropy.allow_raw_seed_in_config",
        "raw seed material is forbidden in hexshield.yaml",
        "entropy_raw_seed_forbidden",
      ),
    );
  }

  for (const [key, value] of Object.entries({
    require_kernel_entropy_pool: entropy.require_kernel_entropy_pool,
    require_rngd: entropy.require_rngd,
    require_vendor_health: entropy.require_vendor_health,
    allow_raw_seed_in_config: entropy.allow_raw_seed_in_config,
  })) {
    if (value !== undefined && typeof value !== "boolean") {
      issues.push(issue(`hex_shield.entropy.${key}`, "field must be a boolean", "invalid_type"));
    }
  }

  for (const [key, value] of Object.entries({
    service: entropy.service,
    evidence_dir: entropy.evidence_dir,
    expected_driver: entropy.expected_driver,
    expected_available_driver: entropy.expected_available_driver,
  })) {
    if (value !== undefined && !nonEmptyString(value)) {
      issues.push(issue(`hex_shield.entropy.${key}`, "field must be a non-empty string", "invalid_type"));
    }
  }
}

function validateNestedPqShape(pq, issues) {
  if (pq === undefined || !isPlainObject(pq)) {
    return;
  }

  validateKnownSection(pq.signature_algorithms, PQ_TLS_SIGNATURE_KEYS, "hex_shield.pq_tls.signature_algorithms", issues);
  validateKnownSection(pq.openssl, PQ_TLS_OPENSSL_KEYS, "hex_shield.pq_tls.openssl", issues);
}

function validatePqModePolicy(config, pq, mode, issues) {
  if (!PQ_TLS_MODES.has(mode)) {
    issues.push(
      issue(
        "hex_shield.pq_tls.mode",
        "pq_tls.mode must be one of off, audit-only, prefer-hybrid, require-hybrid",
        "pq_mode_invalid",
      ),
    );
    return;
  }

  if (pq.provider !== undefined && !PQ_TLS_PROVIDERS.has(String(pq.provider))) {
    issues.push(issue("hex_shield.pq_tls.provider", "pq_tls.provider must be openssl", "pq_provider_unsupported"));
  }

  if (pq.min_tls_version !== undefined && normalizeTlsVersion(pq.min_tls_version) !== "TLS1.3") {
    issues.push(
      issue(
        "hex_shield.pq_tls.min_tls_version",
        "post-quantum TLS policy requires TLS 1.3",
        "pq_tls13_required",
      ),
    );
  }

  if (pq.preferred_groups !== undefined && !Array.isArray(pq.preferred_groups)) {
    issues.push(issue("hex_shield.pq_tls.preferred_groups", "preferred_groups must be a list", "invalid_type"));
  }

  const preferredGroups = asArray(pq.preferred_groups).map((entry) => String(entry));
  if ((mode === "prefer-hybrid" || mode === "require-hybrid") && !hasHybridPqGroup(preferredGroups)) {
    issues.push(
      issue(
        "hex_shield.pq_tls.preferred_groups",
        "hybrid PQ TLS modes require a hybrid group such as X25519MLKEM768",
        "pq_hybrid_group_required",
      ),
    );
  }

  if (mode === "require-hybrid") {
    const effectiveMinVersion = pq.min_tls_version ?? config.tls_policy?.min_version ?? getProfilePolicy(config.profile)?.minTlsVersion;
    if (normalizeTlsVersion(effectiveMinVersion) !== "TLS1.3") {
      issues.push(
        issue(
          "hex_shield.pq_tls.min_tls_version",
          "require-hybrid mode requires TLS 1.3",
          "pq_tls13_required",
        ),
      );
    }

    if (pq.allow_classical_fallback !== false) {
      issues.push(
        issue(
          "hex_shield.pq_tls.allow_classical_fallback",
          "require-hybrid mode forbids classical fallback",
          "pq_classical_fallback_forbidden",
        ),
      );
    }

    if (pq.require_runtime_capability !== true) {
      issues.push(
        issue(
          "hex_shield.pq_tls.require_runtime_capability",
          "require-hybrid mode requires runtime capability evidence",
          "pq_runtime_capability_required",
        ),
      );
    }

    if (pq.require_negotiated_group_evidence !== true) {
      issues.push(
        issue(
          "hex_shield.pq_tls.require_negotiated_group_evidence",
          "require-hybrid mode requires negotiated group evidence",
          "pq_negotiated_group_required",
        ),
      );
    }
  }

  if (pq.signature_algorithms !== undefined) {
    const signature = pq.signature_algorithms;
    if (!isPlainObject(signature)) {
      return;
    }

    if (signature.mode !== undefined && !PQ_TLS_SIGNATURE_MODES.has(String(signature.mode))) {
      issues.push(
        issue(
          "hex_shield.pq_tls.signature_algorithms.mode",
          "signature algorithm mode must be audit-only or require",
          "pq_signature_mode_invalid",
        ),
      );
    }

    if (signature.allowed !== undefined && !Array.isArray(signature.allowed)) {
      issues.push(issue("hex_shield.pq_tls.signature_algorithms.allowed", "allowed must be a list", "invalid_type"));
    }
  }

  if (pq.openssl !== undefined && isPlainObject(pq.openssl)) {
    if (pq.openssl.min_version !== undefined && !nonEmptyString(pq.openssl.min_version)) {
      issues.push(issue("hex_shield.pq_tls.openssl.min_version", "min_version must be a non-empty string", "invalid_type"));
    }

    if (pq.openssl.require_default_provider !== undefined && typeof pq.openssl.require_default_provider !== "boolean") {
      issues.push(
        issue(
          "hex_shield.pq_tls.openssl.require_default_provider",
          "require_default_provider must be a boolean",
          "invalid_type",
        ),
      );
    }
  }
}

function scanForbiddenEntropyKeys(value, path, issues) {
  if (Array.isArray(value)) {
    value.forEach((entry, index) => scanForbiddenEntropyKeys(entry, `${path}[${index}]`, issues));
    return;
  }

  if (!isPlainObject(value)) {
    return;
  }

  for (const [key, entry] of Object.entries(value)) {
    const entryPath = `${path}.${key}`;
    if (FORBIDDEN_ENTROPY_KEYS.has(key)) {
      issues.push(
        issue(
          entryPath,
          "raw entropy, seed, random bytes, and private key material are forbidden in hexshield.yaml",
          "entropy_secret_field_forbidden",
        ),
      );
    }
    scanForbiddenEntropyKeys(entry, entryPath, issues);
  }
}

function normalizePqMode(pq) {
  if (pq.mode === undefined || pq.mode === null) {
    return pq.enabled === true ? "audit-only" : "off";
  }

  return String(pq.mode).trim().toLowerCase();
}

function hasHybridPqGroup(groups) {
  return groups.some((entry) => PQ_HYBRID_GROUPS.has(String(entry).toUpperCase()));
}

function normalizeOptionalString(value) {
  if (typeof value !== "string") {
    return "";
  }

  return value.trim();
}

function scanUnsafeKnobs(value, path, issues, environment) {
  if (Array.isArray(value)) {
    value.forEach((entry, index) => scanUnsafeKnobs(entry, `${path}[${index}]`, issues, environment));
    return;
  }

  if (!isPlainObject(value)) {
    return;
  }

  for (const [key, entry] of Object.entries(value)) {
    const entryPath = `${path}.${key}`;
    if (key === "insecureSkipVerify" && entry === true) {
      issues.push(issue(entryPath, "insecureSkipVerify is forbidden", "insecure_skip_verify_forbidden"));
    }

    if (key === "rejectUnauthorized" && entry === false) {
      issues.push(issue(entryPath, "rejectUnauthorized=false is forbidden", "reject_unauthorized_false"));
    }

    if (key === "verify" && entry === false) {
      issues.push(issue(entryPath, "verification cannot be disabled", "verification_disabled"));
    }

    if (key === "sslmode" && WEAK_POSTGRES_SSLMODES.has(String(entry).toLowerCase())) {
      const code = isProductionLikeEnvironment(environment)
        ? "postgres_sslmode_forbidden"
        : "postgres_sslmode_unsafe";
      issues.push(
        issue(entryPath, "sslmode must not disable certificate verification", code),
      );
    }

    scanUnsafeKnobs(entry, entryPath, issues, environment);
  }
}

function validateKnownSection(section, allowedKeys, path, issues) {
  if (section === undefined) {
    return;
  }

  if (!isPlainObject(section)) {
    issues.push(issue(path, "section must be a mapping", "invalid_type"));
    return;
  }

  checkUnknownKeys(section, allowedKeys, path, issues);
}

function validateOptionalObject(config, key, path, issues) {
  if (config[key] !== undefined && !isPlainObject(config[key])) {
    issues.push(issue(path, "section must be a mapping", "invalid_type"));
  }
}

function requiredString(config, key, path, issues) {
  if (!nonEmptyString(config[key])) {
    issues.push(issue(path, "field is required and must be a non-empty string", "required"));
  }
}

function checkUnknownKeys(value, allowedKeys, path, issues) {
  for (const key of Object.keys(value)) {
    if (!allowedKeys.has(key)) {
      issues.push(issue(`${path}.${key}`, "unknown field is not allowed", "unknown_field"));
    }
  }
}

function hasApprovedTls12Exception(tlsPolicy) {
  const exception = tlsPolicy.tls12_exception;
  const approvalDate = parseApprovalTimestamp(exception?.approval_date);
  const reviewDate = parseApprovalTimestamp(exception?.expiry_or_review_date);
  const now = new Date();
  return (
    tlsPolicy.allow_tls12_fallback === true &&
    isPlainObject(exception) &&
    exception.approved === true &&
    nonEmptyString(exception.ticket) &&
    approvalDate !== null &&
    reviewDate !== null &&
    approvalDate <= now &&
    reviewDate > approvalDate &&
    reviewDate > now
  );
}

function parseApprovalTimestamp(value) {
  if (typeof value !== "string") {
    return null;
  }
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) {
    return null;
  }
  const timestamp = new Date(value);
  return Number.isNaN(timestamp.getTime()) ? null : timestamp;
}

function findHttpUrls(value, path) {
  if (Array.isArray(value)) {
    return value.flatMap((entry, index) => findHttpUrls(entry, `${path}[${index}]`));
  }

  if (isPlainObject(value)) {
    return Object.entries(value).flatMap(([key, entry]) => findHttpUrls(entry, `${path}.${key}`));
  }

  if (typeof value === "string" && /^http:\/\//i.test(value)) {
    return [path];
  }

  return [];
}

function isLoopbackBind(value) {
  if (typeof value !== "string") {
    return false;
  }

  return (
    value === "localhost" ||
    value.startsWith("localhost:") ||
    value === "::1" ||
    value.startsWith("[::1]") ||
    value === "127.0.0.1" ||
    value.startsWith("127.")
  );
}

function normalizeTlsVersion(value) {
  if (value === undefined || value === null) {
    return null;
  }

  return String(value).toUpperCase().replace(/\s+/g, "").replace(/^TLSV/, "TLS").replace(/^SSLV/, "SSLV");
}

function asArray(value) {
  if (value === undefined || value === null) {
    return [];
  }

  return Array.isArray(value) ? value : [value];
}

function invalid(issues, options) {
  return {
    valid: false,
    issues,
    config: null,
    policy: null,
    source: options.source ?? "<inline>",
  };
}

function issue(path, message, code) {
  return { path, message, code };
}

function formatFromPath(filePath) {
  return extname(filePath).toLowerCase() === ".json" ? "json" : "yaml";
}

function parseYamlSubset(text) {
  const tokens = tokenizeYaml(text);
  const root = {};
  const stack = [{ indent: -1, value: root }];

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    while (token.indent <= stack[stack.length - 1].indent) {
      stack.pop();
    }

    const parent = stack[stack.length - 1].value;
    if (token.text.startsWith("- ")) {
      if (!Array.isArray(parent)) {
        throw new ConfigValidationError([
          issue("$", "YAML list item must be nested under a list field", "invalid_yaml"),
        ]);
      }

      parseYamlListItem(parent, token, tokens, index, stack);
      continue;
    }

    if (!isPlainObject(parent)) {
      throw new ConfigValidationError([
        issue("$", "YAML mapping entry must be nested under a mapping field", "invalid_yaml"),
      ]);
    }

    const { key, valueText } = splitYamlKeyValue(token.text);
    if (!key) {
      throw new ConfigValidationError([issue("$", "YAML mapping key is empty", "invalid_yaml")]);
    }

    if (Object.hasOwn(parent, key)) {
      throw new ConfigValidationError([issue(key, "duplicate YAML mapping key", "duplicate_key")]);
    }

    if (valueText === "") {
      const container = nextYamlContainer(tokens, index, token.indent);
      parent[key] = container;
      stack.push({ indent: token.indent, value: container });
    } else {
      parent[key] = parseYamlScalar(valueText);
    }
  }

  return root;
}

function parseYamlListItem(parent, token, tokens, index, stack) {
  const itemText = token.text.slice(2).trim();
  if (itemText === "") {
    const container = nextYamlContainer(tokens, index, token.indent);
    parent.push(container);
    stack.push({ indent: token.indent, value: container });
    return;
  }

  if (findUnquotedColon(itemText) !== -1) {
    const item = {};
    const { key, valueText } = splitYamlKeyValue(itemText);
    if (valueText === "") {
      const container = nextYamlContainer(tokens, index, token.indent);
      item[key] = container;
      parent.push(item);
      stack.push({ indent: token.indent, value: item });
      stack.push({ indent: token.indent + 2, value: container });
    } else {
      item[key] = parseYamlScalar(valueText);
      parent.push(item);
      stack.push({ indent: token.indent, value: item });
    }
    return;
  }

  parent.push(parseYamlScalar(itemText));
}

function tokenizeYaml(text) {
  const tokens = [];
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const raw = stripInlineComment(lines[index]);
    if (!raw.trim()) {
      continue;
    }

    const indentText = raw.match(/^ */)[0];
    if (raw.slice(0, indentText.length).includes("\t")) {
      throw new ConfigValidationError([
        issue("$", "YAML indentation must use spaces, not tabs", "invalid_yaml"),
      ]);
    }

    if (indentText.length % 2 !== 0) {
      throw new ConfigValidationError([
        issue("$", "YAML indentation must use two-space levels", "invalid_yaml"),
      ]);
    }

    tokens.push({ indent: indentText.length, text: raw.trim(), line: index + 1 });
  }

  return tokens;
}

function stripInlineComment(line) {
  let singleQuoted = false;
  let doubleQuoted = false;
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (char === "'" && !doubleQuoted) {
      singleQuoted = !singleQuoted;
    } else if (char === '"' && !singleQuoted) {
      doubleQuoted = !doubleQuoted;
    } else if (char === "#" && !singleQuoted && !doubleQuoted) {
      if (index === 0 || /\s/.test(line[index - 1])) {
        return line.slice(0, index);
      }
    }
  }

  return line;
}

function splitYamlKeyValue(text) {
  const colonIndex = findUnquotedColon(text);
  if (colonIndex === -1) {
    throw new ConfigValidationError([issue("$", "YAML mapping entry requires ':'", "invalid_yaml")]);
  }

  return {
    key: text.slice(0, colonIndex).trim(),
    valueText: text.slice(colonIndex + 1).trim(),
  };
}

function findUnquotedColon(text) {
  let singleQuoted = false;
  let doubleQuoted = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (char === "'" && !doubleQuoted) {
      singleQuoted = !singleQuoted;
    } else if (char === '"' && !singleQuoted) {
      doubleQuoted = !doubleQuoted;
    } else if (char === ":" && !singleQuoted && !doubleQuoted) {
      return index;
    }
  }

  return -1;
}

function nextYamlContainer(tokens, index, indent) {
  const next = tokens[index + 1];
  if (next && next.indent > indent && next.text.startsWith("- ")) {
    return [];
  }

  return {};
}

function parseYamlScalar(valueText) {
  if ((valueText.startsWith('"') && valueText.endsWith('"')) || (valueText.startsWith("'") && valueText.endsWith("'"))) {
    return valueText.slice(1, -1);
  }

  if (valueText === "true") {
    return true;
  }

  if (valueText === "false") {
    return false;
  }

  if (valueText === "null") {
    return null;
  }

  if (/^-?\d+(\.\d+)?$/.test(valueText)) {
    return Number(valueText);
  }

  if (valueText.startsWith("[") && valueText.endsWith("]")) {
    const inner = valueText.slice(1, -1).trim();
    if (!inner) {
      return [];
    }

    return inner.split(",").map((entry) => parseYamlScalar(entry.trim()));
  }

  return valueText;
}

function deepMerge(base, overlay) {
  const merged = deepClone(base);
  for (const [key, value] of Object.entries(overlay)) {
    if (isPlainObject(value) && isPlainObject(merged[key])) {
      merged[key] = deepMerge(merged[key], value);
    } else {
      merged[key] = deepClone(value);
    }
  }

  return merged;
}

function deepClone(value) {
  if (Array.isArray(value)) {
    return value.map((entry) => deepClone(entry));
  }

  if (isPlainObject(value)) {
    return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, deepClone(entry)]));
  }

  return value;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function nonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}
