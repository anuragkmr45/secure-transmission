import {
  assertCaProvider,
  assertCaProviderCapabilities,
  CaProviderError,
} from "../provider.js";
import { REDACTED, redactObject } from "../../logging/redaction.js";
import { validateTransportConfig } from "../../transport/transport.js";

export const STEP_CA_PROVIDER_NAME = "step-ca";
export const STEP_CA_DEFAULT_ACME_PROFILE = "internal";
export const STEP_CA_DEFAULT_DIRECTORY_TIMEOUT_SECONDS = 30;
export const STEP_CA_MAX_DIRECTORY_TIMEOUT_SECONDS = 300;
export const STEP_CA_CAPABILITIES = Object.freeze({
  provider: STEP_CA_PROVIDER_NAME,
  protocols: ["acme"],
  challengeTypes: ["dns-01"],
  operations: ["capabilities", "validateConfig"],
  privateCa: true,
  issuesCertificates: false,
});

const INLINE_SECRET_KEYS = new Set([
  "account_key",
  "account_key_pem",
  "accountKey",
  "accountKeyPem",
  "api_key",
  "client_secret",
  "password",
  "private_key",
  "private_key_pem",
  "privateKey",
  "privateKeyPem",
  "token",
]);

export class StepCaAdapterError extends CaProviderError {
  constructor(options = {}) {
    super({
      provider: STEP_CA_PROVIDER_NAME,
      ...options,
    });
    this.name = "StepCaAdapterError";
  }
}

export function createStepCaProvider(config, options = {}) {
  const normalized = normalizeStepCaConfig(config, options);
  assertStepCaConfig(normalized);

  const provider = {
    name: STEP_CA_PROVIDER_NAME,

    async capabilities() {
      return assertCaProviderCapabilities(STEP_CA_CAPABILITIES);
    },

    async validateConfig() {
      return {
        ok: true,
        provider: STEP_CA_PROVIDER_NAME,
        operation: "validateConfig",
        config: describeStepCaConfig(normalized),
      };
    },

    describe() {
      return describeStepCaConfig(normalized);
    },
  };

  return assertCaProvider(provider);
}

export function validateStepCaConfig(config, options = {}) {
  const normalized = normalizeStepCaConfig(config, options);
  const issues = [];

  if (normalized.provider !== STEP_CA_PROVIDER_NAME) {
    issues.push(issue("ca.provider", "step-ca ACME config requires provider step-ca", "provider_not_step_ca"));
  }

  if (!normalized.acmeDirectoryUrl) {
    issues.push(issue("ca.acme_directory_url", "step-ca ACME directory URL is required", "acme_directory_url_required"));
  } else {
    try {
      new URL(normalized.acmeDirectoryUrl);
    } catch {
      issues.push(issue("ca.acme_directory_url", "step-ca ACME directory URL must be absolute", "acme_directory_url_invalid"));
    }
  }

  if (!normalized.trustBundlePath) {
    issues.push(issue("ca.trust_bundle_path", "step-ca trust bundle path is required", "trust_bundle_required"));
  }

  if (!normalized.acmeProfile) {
    issues.push(issue("ca.acme_profile", "step-ca ACME profile must be non-empty", "acme_profile_required"));
  }

  if (!Number.isInteger(normalized.directoryTimeoutSeconds) ||
      normalized.directoryTimeoutSeconds <= 0 ||
      normalized.directoryTimeoutSeconds > STEP_CA_MAX_DIRECTORY_TIMEOUT_SECONDS) {
    issues.push(
      issue(
        "ca.directory_timeout_seconds",
        `step-ca ACME directory timeout must be 1-${STEP_CA_MAX_DIRECTORY_TIMEOUT_SECONDS} seconds`,
        "directory_timeout_invalid",
      ),
    );
  }

  for (const key of normalized.inlineSecretKeys) {
    issues.push(
      issue(
        `ca.${key}`,
        "inline CA secret material is forbidden; use file-backed secret management instead",
        "inline_ca_secret_forbidden",
      ),
    );
  }

  const transportValidation = validateTransportConfig(createStepCaTransportConfig(normalized));
  if (!transportValidation.valid) {
    for (const transportIssue of transportValidation.issues) {
      issues.push(
        issue(
          `transport.${transportIssue.path}`,
          transportIssue.message,
          transportIssue.code,
        ),
      );
    }
  }

  return {
    valid: issues.length === 0,
    issues,
    config: issues.length === 0 ? normalized : null,
  };
}

export function assertStepCaConfig(config, options = {}) {
  const validation = validateStepCaConfig(config, options);
  if (!validation.valid) {
    throw new StepCaAdapterError({
      code: "stepca_config_invalid",
      message: "step-ca private ACME configuration is invalid",
      operation: "validateConfig",
      details: { issues: validation.issues },
    });
  }

  return validation.config;
}

export function normalizeStepCaConfig(input = {}, options = {}) {
  if (input.provider && input.acmeDirectoryUrl && input.transport) {
    return {
      ...input,
      inlineSecretKeys: input.inlineSecretKeys ?? [],
    };
  }

  const root = input.hex_shield ?? input;
  const source = root.stepca ?? root.step_ca ?? root.ca ?? root;
  const standaloneTls = source.tls ?? {};
  const standaloneMtls = standaloneTls.mtls ?? {};
  const mtls = root.mtls ?? {};
  const environment = options.environment ?? root.environment ?? source.environment ?? "prod";
  const acmeDirectoryUrl =
    options.acmeDirectoryUrl ??
    source.acmeDirectoryUrl ??
    source.acme_directory_url;
  const trustBundlePath =
    options.trustBundlePath ??
    source.trustBundlePath ??
    source.trust_bundle_path ??
    root.ca?.trust_bundle_path;
  const mtlsEnabled = Boolean(options.mtls?.enabled ?? mtls.enabled ?? standaloneMtls.enabled ?? false);

  return {
    provider: options.provider ?? source.provider ?? STEP_CA_PROVIDER_NAME,
    environment,
    profile: root.profile ?? source.profile,
    acmeDirectoryUrl,
    trustBundlePath,
    inlineSecretKeys: findInlineSecretKeys(source),
    acmeProfile:
      options.acmeProfile ??
      source.acmeProfile ??
      source.acme_profile ??
      STEP_CA_DEFAULT_ACME_PROFILE,
    directoryTimeoutSeconds: numberOrDefault(
      options.directoryTimeoutSeconds ??
        source.directoryTimeoutSeconds ??
        source.directory_timeout_seconds,
      STEP_CA_DEFAULT_DIRECTORY_TIMEOUT_SECONDS,
    ),
    serverName: options.serverName ?? source.serverName ?? source.server_name,
    transport: {
      profile: options.transportProfile ?? (mtlsEnabled ? "mtls-service" : "tls-server"),
      minVersion: root.tls_policy?.min_version ?? source.tls_policy?.min_version ?? "TLS1.3",
      allowTls12Fallback: root.tls_policy?.allow_tls12_fallback ?? source.tls_policy?.allow_tls12_fallback ?? false,
      tls12Exception: root.tls_policy?.tls12_exception ?? source.tls_policy?.tls12_exception,
      verifyServerName: root.tls_policy?.verify_server_name ?? source.tls_policy?.verify_server_name ?? true,
      insecureSkipVerify: root.tls_policy?.insecureSkipVerify ?? source.tls_policy?.insecureSkipVerify ?? false,
      rejectUnauthorized: root.tls_policy?.rejectUnauthorized ?? source.tls_policy?.rejectUnauthorized ?? true,
      caFile: options.caFile ??
        mtls.ca_file ??
        trustBundlePath ??
        standaloneMtls.ca_bundle_file ??
        standaloneMtls.caFile,
      serverName: options.serverName ?? source.serverName ?? source.server_name,
      mtls: {
        enabled: mtlsEnabled,
        clientAuth: mtlsEnabled ? "required" : "none",
        requireClientCertificate: mtlsEnabled,
        verifyClientCertificate:
          mtls.verify_client_certificate ??
          standaloneMtls.verify_client_certificate ??
          true,
        certFile: options.certFile ?? mtls.cert_file ?? standaloneMtls.client_cert_file ?? standaloneMtls.certFile,
        keyFile: options.keyFile ?? mtls.key_file ?? standaloneMtls.client_key_file ?? standaloneMtls.keyFile,
        caFile: options.caFile ??
          mtls.ca_file ??
          trustBundlePath ??
          standaloneMtls.ca_bundle_file ??
          standaloneMtls.caFile,
      },
    },
  };
}

export function describeStepCaConfig(input = {}, options = {}) {
  const normalized = normalizeStepCaConfig(input, options);
  return redactObject({
    provider: normalized.provider,
    acmeDirectoryUrl: normalized.acmeDirectoryUrl,
    trustBundlePath: normalized.trustBundlePath,
    acmeProfile: normalized.acmeProfile,
    directoryTimeoutSeconds: normalized.directoryTimeoutSeconds,
    serverName: normalized.serverName,
    environment: normalized.environment,
    profile: normalized.profile,
    mtls: {
      enabled: normalized.transport.mtls.enabled,
      clientAuth: normalized.transport.mtls.clientAuth,
      certFile: normalized.transport.mtls.certFile,
      keyFile: normalized.transport.mtls.keyFile ? REDACTED : undefined,
      caFile: normalized.transport.mtls.caFile,
    },
  }, {
    knownSensitiveValues: [
      normalized.transport.mtls.certFile,
      normalized.transport.mtls.keyFile,
      normalized.transport.mtls.caFile,
    ].filter(Boolean),
  });
}

export function createStepCaTransportConfig(config) {
  return {
    environment: config.environment,
    profile: config.transport.profile,
    endpointUrl: config.acmeDirectoryUrl,
    timeoutMs: config.directoryTimeoutSeconds * 1000,
    tls: {
      minVersion: config.transport.minVersion,
      allowTls12Fallback: config.transport.allowTls12Fallback,
      tls12Exception: config.transport.tls12Exception,
      verifyServerName: config.transport.verifyServerName,
      insecureSkipVerify: config.transport.insecureSkipVerify,
      rejectUnauthorized: config.transport.rejectUnauthorized,
      caFile: config.transport.caFile,
      serverName: config.transport.serverName,
    },
    mtls: config.transport.mtls,
  };
}

function numberOrDefault(value, fallback) {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function findInlineSecretKeys(source) {
  return Object.keys(source).filter((key) => INLINE_SECRET_KEYS.has(key));
}

function issue(path, message, code) {
  return { path, message, code };
}
