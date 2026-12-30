import { redactObject, redactSensitive } from "../logging/redaction.js";

export const CA_PROVIDER_METHODS = Object.freeze(["capabilities", "validateConfig"]);
export const CA_PROVIDER_OPERATIONS = Object.freeze([...CA_PROVIDER_METHODS]);
export const ACME_PROTOCOL = "acme";
export const DNS01_CHALLENGE_TYPE = "dns-01";

export class CaProviderError extends Error {
  constructor({
    code = "ca_provider_error",
    message = "CA provider operation failed",
    operation,
    provider,
    retryable = false,
    details = {},
    redaction = {},
  } = {}) {
    super(redactSensitive(message, redaction));
    this.name = "CaProviderError";
    this.code = code;
    this.operation = operation;
    this.provider = provider;
    this.retryable = retryable;
    this.details = redactObject(details, redaction);
  }

  toJSON() {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
      operation: this.operation,
      provider: this.provider,
      retryable: this.retryable,
      details: this.details,
    };
  }
}

export function validateCaProvider(provider) {
  const issues = [];

  if (!provider || typeof provider !== "object") {
    issues.push(issue("provider", "CA provider must be an object", "provider_invalid"));
    return { valid: false, issues };
  }

  if (!provider.name || typeof provider.name !== "string") {
    issues.push(issue("provider.name", "CA provider name is required", "provider_name_required"));
  }

  for (const method of CA_PROVIDER_METHODS) {
    if (typeof provider[method] !== "function") {
      issues.push(issue(`provider.${method}`, `${method}() method is required`, "provider_method_required"));
    }
  }

  return { valid: issues.length === 0, issues };
}

export function assertCaProvider(provider) {
  const validation = validateCaProvider(provider);
  if (!validation.valid) {
    throw new CaProviderError({
      code: "ca_provider_contract_invalid",
      message: "CA provider does not satisfy HexShield provider contract",
      details: { issues: validation.issues },
    });
  }

  return provider;
}

export function validateCaProviderCapabilities(capabilities = {}) {
  const normalized = normalizeCapabilities(capabilities);
  const issues = [];

  if (!normalized.provider) {
    issues.push(issue("provider", "provider name is required", "provider_name_required"));
  }

  if (!normalized.protocols.includes(ACME_PROTOCOL)) {
    issues.push(issue("protocols", "CA provider must support ACME", "acme_protocol_required"));
  }

  if (!normalized.challengeTypes.includes(DNS01_CHALLENGE_TYPE)) {
    issues.push(issue("challengeTypes", "CA provider must support DNS-01 challenges", "dns01_challenge_required"));
  }

  for (const operation of CA_PROVIDER_OPERATIONS) {
    if (!normalized.operations.includes(operation)) {
      issues.push(issue("operations", `${operation} operation is required`, "operation_required"));
    }
  }

  return {
    valid: issues.length === 0,
    issues,
    capabilities: issues.length === 0 ? normalized : null,
  };
}

export function assertCaProviderCapabilities(capabilities) {
  const validation = validateCaProviderCapabilities(capabilities);
  if (!validation.valid) {
    throw new CaProviderError({
      code: "ca_provider_capabilities_invalid",
      message: "CA provider capabilities are not safe for private ACME",
      operation: "capabilities",
      provider: capabilities?.provider,
      details: { issues: validation.issues },
    });
  }

  return validation.capabilities;
}

export function describeCaConfig(config = {}, redaction = {}) {
  return redactObject({
    provider: config.provider,
    acmeDirectoryUrl: config.acmeDirectoryUrl,
    trustBundlePath: config.trustBundlePath,
    acmeProfile: config.acmeProfile,
    directoryTimeoutSeconds: config.directoryTimeoutSeconds,
    serverName: config.serverName,
    environment: config.environment,
    profile: config.profile,
    mtls: {
      enabled: config.mtls?.enabled,
      clientAuth: config.mtls?.clientAuth,
      certFile: config.mtls?.certFile,
      keyFile: config.mtls?.keyFile,
      caFile: config.mtls?.caFile,
    },
  }, redaction);
}

function normalizeCapabilities(capabilities = {}) {
  return {
    provider: capabilities.provider ?? capabilities.name,
    protocols: normalizeArray(capabilities.protocols ?? capabilities.supported_protocols),
    challengeTypes: normalizeArray(capabilities.challengeTypes ?? capabilities.challenge_types),
    operations: normalizeArray(capabilities.operations ?? capabilities.supported_operations),
    privateCa: capabilities.privateCa ?? capabilities.private_ca ?? true,
    issuesCertificates: capabilities.issuesCertificates ?? capabilities.issues_certificates ?? false,
  };
}

function normalizeArray(value) {
  if (Array.isArray(value)) {
    return value.map(String);
  }

  if (value === undefined || value === null) {
    return [];
  }

  return [String(value)];
}

function issue(path, message, code) {
  return { path, message, code };
}
