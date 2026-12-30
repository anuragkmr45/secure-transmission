import { redactObject, redactSensitive } from "../logging/redaction.js";

export const DNS01_SCOPE = "dns01";
export const DNS_TXT_RECORD = "TXT";
export const DEFAULT_DNS01_TTL_SECONDS = 120;
export const MIN_DNS01_TTL_SECONDS = 30;
export const MAX_DNS01_TTL_SECONDS = 86400;
export const DNS_PROVIDER_METHODS = Object.freeze([
  "capabilities",
  "present",
  "check",
  "cleanup",
  "cleanupStale",
]);
export const DNS_PROVIDER_OPERATIONS = Object.freeze([...DNS_PROVIDER_METHODS]);

const BROAD_SCOPE_PATTERN = /(^|\b)(admin|zone-admin|zone:admin|zone:write|records:write|dns:write|powerdns|postgres|zonefile)(\b|$)/i;

export class DnsProviderError extends Error {
  constructor({
    code = "dns_provider_error",
    message = "DNS provider operation failed",
    operation,
    provider,
    retryable = false,
    status,
    details = {},
    redaction = {},
  } = {}) {
    super(redactSensitive(message));
    this.name = "DnsProviderError";
    this.code = code;
    this.operation = operation;
    this.provider = provider;
    this.retryable = retryable;
    this.status = status;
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
      status: this.status,
      details: this.details,
    };
  }
}

export function validateDnsProvider(provider) {
  const issues = [];

  if (!provider || typeof provider !== "object") {
    issues.push(issue("provider", "DNS provider must be an object", "provider_invalid"));
    return { valid: false, issues };
  }

  if (!provider.name || typeof provider.name !== "string") {
    issues.push(issue("provider.name", "DNS provider name is required", "provider_name_required"));
  }

  for (const method of DNS_PROVIDER_METHODS) {
    if (typeof provider[method] !== "function") {
      issues.push(issue(`provider.${method}`, `${method}() method is required`, "provider_method_required"));
    }
  }

  return { valid: issues.length === 0, issues };
}

export function assertDnsProvider(provider) {
  const validation = validateDnsProvider(provider);
  if (!validation.valid) {
    throw new DnsProviderError({
      code: "provider_contract_invalid",
      message: "DNS provider does not satisfy HexShield provider contract",
      details: { issues: validation.issues },
    });
  }

  return provider;
}

export function validateDnsProviderCapabilities(capabilities) {
  const normalized = normalizeCapabilities(capabilities);
  const issues = [];

  if (!normalized.provider) {
    issues.push(issue("provider", "provider name is required", "provider_name_required"));
  }

  if (!normalized.scopes.includes(DNS01_SCOPE)) {
    issues.push(issue("scopes", "DNS provider must declare dns01 scope", "dns01_scope_required"));
  }

  for (const scope of normalized.scopes) {
    if (scope !== DNS01_SCOPE && !scope.startsWith(`${DNS01_SCOPE}:`)) {
      issues.push(issue("scopes", "DNS provider scopes must be dns01-only", "scope_not_dns01"));
    }

    if (BROAD_SCOPE_PATTERN.test(scope)) {
      issues.push(issue("scopes", "broad DNS admin scopes are not allowed", "broad_scope_forbidden"));
    }
  }

  for (const operation of DNS_PROVIDER_OPERATIONS) {
    if (!normalized.operations.includes(operation)) {
      issues.push(issue("operations", `${operation} operation is required`, "operation_required"));
    }
  }

  if (!normalized.recordTypes.includes(DNS_TXT_RECORD)) {
    issues.push(issue("recordTypes", "DNS-01 provider must support TXT records", "txt_record_required"));
  }

  return {
    valid: issues.length === 0,
    issues,
    capabilities: issues.length === 0 ? normalized : null,
  };
}

export function assertDnsProviderCapabilities(capabilities) {
  const validation = validateDnsProviderCapabilities(capabilities);
  if (!validation.valid) {
    throw new DnsProviderError({
      code: "provider_capabilities_invalid",
      message: "DNS provider capabilities are not safe for DNS-01",
      operation: "capabilities",
      provider: capabilities?.provider,
      details: { issues: validation.issues },
    });
  }

  return validation.capabilities;
}

export function validateDns01PresentRequest(request) {
  return validateDns01ValueRequest(request, "present", "value");
}

export function assertDns01PresentRequest(request) {
  return assertDns01Request(validateDns01PresentRequest(request), request, "present");
}

export function validateDns01CheckRequest(request) {
  return validateDns01ValueRequest(request, "check", "expectedValue");
}

export function assertDns01CheckRequest(request) {
  return assertDns01Request(validateDns01CheckRequest(request), request, "check");
}

export function validateDns01CleanupRequest(request) {
  return validateDns01ValueRequest(request, "cleanup", "value");
}

export function assertDns01CleanupRequest(request) {
  return assertDns01Request(validateDns01CleanupRequest(request), request, "cleanup");
}

export function validateDns01CleanupStaleRequest(request = {}) {
  const issues = [];
  const zone = normalizeDnsName(request.zone);
  const olderThanSeconds = request.olderThanSeconds ?? request.older_than_seconds;

  if (!zone) {
    issues.push(issue("zone", "cleanup-stale zone is required", "zone_required"));
  } else if (!isValidDnsName(zone)) {
    issues.push(issue("zone", "cleanup-stale zone must be a DNS name", "zone_invalid"));
  }

  if (!Number.isInteger(olderThanSeconds) || olderThanSeconds <= 0) {
    issues.push(
      issue(
        "olderThanSeconds",
        "cleanup-stale threshold must be a positive integer number of seconds",
        "older_than_invalid",
      ),
    );
  }

  return {
    valid: issues.length === 0,
    issues,
    request: issues.length === 0
      ? {
          zone,
          olderThanSeconds,
          now: request.now,
        }
      : null,
  };
}

export function assertDns01CleanupStaleRequest(request) {
  const validation = validateDns01CleanupStaleRequest(request);
  if (!validation.valid) {
    throw new DnsProviderError({
      code: "dns01_cleanup_stale_request_invalid",
      message: "DNS-01 cleanup-stale request is invalid",
      operation: "cleanupStale",
      details: { issues: validation.issues },
    });
  }

  return validation.request;
}

export function describeDns01Request(request = {}) {
  const challengeFqdn = normalizeChallengeFqdn(request.challengeFqdn ?? request.challenge_fqdn ?? request.fqdn);
  const zone = normalizeDnsName(request.zone);
  const value =
    request.value ?? request.txtValue ?? request.txt_value ?? request.expectedValue ?? request.expected_value;

  return redactObject({
    challengeFqdn,
    zone,
    recordType: normalizeRecordType(request.recordType ?? request.record_type ?? request.type ?? DNS_TXT_RECORD),
    ttl: request.ttl,
    hasTxtValue: typeof value === "string" && value.length > 0,
    hasIdempotencyKey: Boolean(request.idempotencyKey ?? request.idempotency_key),
  }, { knownSensitiveValues: [value].filter(Boolean) });
}

export function createMockDnsProvider(options = {}) {
  const provider = options.name ?? "mock-dns";
  const ttlRange = options.ttlRange ?? {
    min: MIN_DNS01_TTL_SECONDS,
    max: MAX_DNS01_TTL_SECONDS,
    default: DEFAULT_DNS01_TTL_SECONDS,
  };
  const now = options.now ?? (() => new Date());
  const records = new Map();

  const providerObject = {
    name: provider,

    async capabilities() {
      return assertDnsProviderCapabilities({
        provider,
        scopes: [DNS01_SCOPE],
        operations: DNS_PROVIDER_OPERATIONS,
        recordTypes: [DNS_TXT_RECORD],
        ttlRange,
        supportsCleanupStale: true,
      });
    },

    async present(request) {
      const normalized = assertDns01PresentRequest(request);
      const entries = records.get(normalized.challengeFqdn) ?? [];
      const createdAt = now();
      if (!entries.some((entry) => entry.value === normalized.value)) {
        entries.push({
          value: normalized.value,
          ttl: normalized.ttl,
          automationOwned: true,
          createdAt,
        });
      }
      records.set(normalized.challengeFqdn, entries);

      return operationResult("present", normalized, {
        created: true,
        valueCount: entries.length,
        createdAt: createdAt.toISOString(),
      });
    },

    async check(request) {
      const normalized = assertDns01CheckRequest(request);
      const entries = records.get(normalized.challengeFqdn) ?? [];
      const propagated = entries.some((entry) => entry.value === normalized.expectedValue);

      return operationResult("check", normalized, {
        propagated,
        checkedAt: now().toISOString(),
      });
    },

    async cleanup(request) {
      const normalized = assertDns01CleanupRequest(request);
      const entries = records.get(normalized.challengeFqdn) ?? [];
      const kept = entries.filter((entry) => entry.value !== normalized.value);
      const removed = entries.length - kept.length;

      if (kept.length > 0) {
        records.set(normalized.challengeFqdn, kept);
      } else {
        records.delete(normalized.challengeFqdn);
      }

      return operationResult("cleanup", normalized, {
        removed,
        remainingValueCount: kept.length,
      });
    },

    async cleanupStale(request) {
      const normalized = assertDns01CleanupStaleRequest(request);
      const nowMs = normalized.now instanceof Date ? normalized.now.getTime() : now().getTime();
      let removed = 0;

      for (const [challengeFqdn, entries] of records.entries()) {
        if (!challengeFqdn.endsWith(`.${normalized.zone}`) && challengeFqdn !== normalized.zone) {
          continue;
        }

        const kept = entries.filter((entry) => {
          const ageSeconds = Math.floor((nowMs - entry.createdAt.getTime()) / 1000);
          const stale = entry.automationOwned === true && ageSeconds >= normalized.olderThanSeconds;
          if (stale) {
            removed += 1;
          }
          return !stale;
        });

        if (kept.length > 0) {
          records.set(challengeFqdn, kept);
        } else {
          records.delete(challengeFqdn);
        }
      }

      return {
        ok: true,
        operation: "cleanupStale",
        provider,
        zone: normalized.zone,
        removed,
      };
    },

    seedManualTxt(request) {
      const normalized = assertDns01PresentRequest(request);
      const entries = records.get(normalized.challengeFqdn) ?? [];
      entries.push({
        value: normalized.value,
        ttl: normalized.ttl,
        automationOwned: false,
        createdAt: now(),
      });
      records.set(normalized.challengeFqdn, entries);
      return operationResult("seedManualTxt", normalized, {
        valueCount: entries.length,
      });
    },

    snapshot() {
      return Array.from(records.entries()).map(([challengeFqdn, entries]) => ({
        challengeFqdn,
        valueCount: entries.length,
        automationOwnedCount: entries.filter((entry) => entry.automationOwned === true).length,
        manualValueCount: entries.filter((entry) => entry.automationOwned !== true).length,
      }));
    },
  };

  return assertDnsProvider(providerObject);
}

function validateDns01ValueRequest(request = {}, operation, valueField) {
  const issues = [];
  const challengeFqdn = normalizeChallengeFqdn(request.challengeFqdn ?? request.challenge_fqdn ?? request.fqdn);
  const zone = normalizeDnsName(request.zone);
  const recordType = normalizeRecordType(request.recordType ?? request.record_type ?? request.type ?? DNS_TXT_RECORD);
  const ttl = request.ttl ?? DEFAULT_DNS01_TTL_SECONDS;
  const value = valueField === "expectedValue"
    ? request.expectedValue ?? request.expected_value ?? request.value
    : request.value ?? request.txtValue ?? request.txt_value;
  const idempotencyKey = request.idempotencyKey ?? request.idempotency_key;

  if (!challengeFqdn) {
    issues.push(issue("challengeFqdn", "DNS-01 challenge FQDN is required", "challenge_fqdn_required"));
  } else if (!challengeFqdn.startsWith("_acme-challenge.")) {
    issues.push(
      issue(
        "challengeFqdn",
        "DNS-01 challenge FQDN must start with _acme-challenge.",
        "challenge_fqdn_not_acme",
      ),
    );
  } else if (!isValidDnsName(challengeFqdn, { allowAcmePrefix: true })) {
    issues.push(issue("challengeFqdn", "DNS-01 challenge FQDN is invalid", "challenge_fqdn_invalid"));
  }

  if (recordType !== DNS_TXT_RECORD) {
    issues.push(issue("recordType", "DNS-01 operations are TXT-only", "record_type_not_txt"));
  }

  if (zone !== undefined && !isValidDnsName(zone)) {
    issues.push(issue("zone", "zone must be a DNS name", "zone_invalid"));
  }

  if (!Number.isInteger(ttl) || ttl < MIN_DNS01_TTL_SECONDS || ttl > MAX_DNS01_TTL_SECONDS) {
    issues.push(
      issue(
        "ttl",
        `TTL must be an integer from ${MIN_DNS01_TTL_SECONDS} through ${MAX_DNS01_TTL_SECONDS} seconds`,
        "ttl_invalid",
      ),
    );
  }

  if (typeof value !== "string" || value.length === 0) {
    issues.push(issue(valueField, "DNS-01 TXT value is required", "txt_value_required"));
  }

  return {
    valid: issues.length === 0,
    issues,
    request: issues.length === 0
      ? {
          operation,
          challengeFqdn,
          zone,
          recordType,
          ttl,
          [valueField]: value,
          ...(valueField === "value" ? { value } : {}),
          idempotencyKey,
        }
      : null,
  };
}

function assertDns01Request(validation, request, operation) {
  if (!validation.valid) {
    const value =
      request?.value ?? request?.txtValue ?? request?.txt_value ?? request?.expectedValue ?? request?.expected_value;
    throw new DnsProviderError({
      code: `dns01_${operation}_request_invalid`,
      message: `DNS-01 ${operation} request is invalid`,
      operation,
      details: {
        request: describeDns01Request(request),
        issues: validation.issues,
      },
      redaction: { knownSensitiveValues: [value].filter(Boolean) },
    });
  }

  return validation.request;
}

function operationResult(operation, request, extra = {}) {
  return {
    ok: true,
    operation,
    challengeFqdn: request.challengeFqdn,
    zone: request.zone,
    recordType: DNS_TXT_RECORD,
    ttl: request.ttl,
    hasTxtValue: true,
    hasIdempotencyKey: Boolean(request.idempotencyKey),
    ...extra,
  };
}

function normalizeCapabilities(capabilities = {}) {
  return {
    provider: capabilities.provider ?? capabilities.name,
    scopes: uniqueStrings(capabilities.scopes ?? []),
    operations: uniqueStrings(capabilities.operations ?? []),
    recordTypes: uniqueStrings(capabilities.recordTypes ?? capabilities.record_types ?? []).map(normalizeRecordType),
    ttlRange: capabilities.ttlRange ?? capabilities.ttl_range,
    supportsCleanupStale: Boolean(capabilities.supportsCleanupStale ?? capabilities.supports_cleanup_stale),
  };
}

function uniqueStrings(values) {
  return Array.from(new Set(values.filter((value) => typeof value === "string" && value.length > 0)));
}

function normalizeRecordType(value) {
  return String(value ?? "").trim().toUpperCase();
}

function normalizeChallengeFqdn(value) {
  return normalizeDnsName(value);
}

function normalizeDnsName(value) {
  if (typeof value !== "string") {
    return undefined;
  }

  const trimmed = value.trim().toLowerCase().replace(/\.$/, "");
  return trimmed.length > 0 ? trimmed : undefined;
}

function isValidDnsName(value, options = {}) {
  if (typeof value !== "string" || value.length < 1 || value.length > 253) {
    return false;
  }

  const labels = value.split(".");
  if (labels.some((label) => label.length < 1 || label.length > 63)) {
    return false;
  }

  return labels.every((label, index) => {
    if (options.allowAcmePrefix === true && index === 0 && label === "_acme-challenge") {
      return true;
    }

    return /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label);
  });
}

function issue(path, message, code) {
  return { path, message, code };
}
