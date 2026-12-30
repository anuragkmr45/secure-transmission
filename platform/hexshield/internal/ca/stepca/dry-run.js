import {
  assertDnsProvider,
  assertDnsProviderCapabilities,
  describeDns01Request,
} from "../../dns/provider.js";
import { redactError, redactObject, redactSensitive } from "../../logging/redaction.js";
import { createIdempotencyKey } from "../../transport/transport.js";
import {
  assertStepCaConfig,
  createStepCaProvider,
  STEP_CA_PROVIDER_NAME,
  StepCaAdapterError,
} from "./client.js";

export const STEP_CA_DNS01_DRY_RUN_MODE = "step-ca-dns01-dry-run";
export const DEFAULT_DNS01_DRY_RUN_TTL_SECONDS = 60;
export const DEFAULT_DNS01_DRY_RUN_TIMEOUT_SECONDS = 120;

export class StepCaDns01DryRunError extends StepCaAdapterError {
  constructor({
    code = "stepca_dns01_dry_run_failed",
    message = "step-ca DNS-01 dry-run failed",
    phase,
    retryable = false,
    details = {},
    redaction = {},
  } = {}) {
    super({
      code,
      message,
      operation: "dns01DryRun",
      retryable,
      details: {
        phase,
        ...details,
      },
      redaction,
    });
    this.name = "StepCaDns01DryRunError";
    this.phase = phase;
  }
}

export function createMockStepCaAcmeClient(options = {}) {
  const now = options.now ?? (() => new Date());
  const orderId = options.orderId ?? "dry-run-order-1";
  const challengeToken = options.challengeToken ?? "dry-run-challenge-token";
  const challengeValue = options.challengeValue ?? "dry-run-dns01-txt-value";

  return {
    async createOrder(request = {}) {
      return {
        orderId,
        status: "pending",
        dryRun: true,
        identifiers: request.identifiers ?? [],
        directoryUrl: request.directoryUrl,
        acmeProfile: request.acmeProfile,
        createdAt: now().toISOString(),
      };
    },

    async getDns01Challenge(request = {}) {
      return {
        type: "dns-01",
        status: "pending",
        orderId: request.order?.orderId ?? orderId,
        challengeFqdn: request.challengeFqdn,
        token: challengeToken,
        value: challengeValue,
      };
    },

    async validateChallenge(request = {}) {
      if (options.failValidation === true) {
        throw new StepCaDns01DryRunError({
          code: "stepca_mock_validation_failed",
          message: "mock step-ca DNS-01 challenge validation failed",
          phase: "acme_validate",
          retryable: true,
          details: {
            challengeFqdn: request.challenge?.challengeFqdn,
          },
        });
      }

      return {
        status: "valid",
        validatedAt: now().toISOString(),
        challengeFqdn: request.challenge?.challengeFqdn,
      };
    },

    async finalizeOrder(request = {}) {
      return {
        orderId: request.order?.orderId ?? orderId,
        status: "dry-run-complete",
        certificateIssued: false,
        finalizedAt: now().toISOString(),
      };
    },
  };
}

export async function runStepCaDns01DryRun(input = {}) {
  const redaction = {
    knownSensitiveValues: [],
  };
  const steps = [];
  const stepCaConfig = normalizeDryRunCaConfig(input);
  const dnsProvider = assertDnsProvider(input.dnsProvider);
  const caProvider = input.caProvider ?? createStepCaProvider(stepCaConfig);
  const acmeClient = input.acmeClient ?? createMockStepCaAcmeClient();
  const request = normalizeDryRunRequest(input);
  validateDryRunRequest(request, redaction);

  let phase = "init";
  let presented = false;
  let challenge;
  let challengeMaterial;
  let cleanup = {
    attempted: false,
    ok: false,
  };

  try {
    phase = "ca_capabilities";
    const caCapabilities = await caProvider.capabilities();
    recordStep(steps, "ca_capabilities", {
      provider: caCapabilities.provider,
      protocols: caCapabilities.protocols,
      challengeTypes: caCapabilities.challengeTypes,
      issuesCertificates: caCapabilities.issuesCertificates,
    }, redaction);

    phase = "dns_capabilities";
    const dnsCapabilities = assertDnsProviderCapabilities(await dnsProvider.capabilities());
    recordStep(steps, "dns_capabilities", {
      provider: dnsCapabilities.provider,
      scopes: dnsCapabilities.scopes,
      recordTypes: dnsCapabilities.recordTypes,
      supportsCleanupStale: dnsCapabilities.supportsCleanupStale,
    }, redaction);

    phase = "acme_order";
    const order = await acmeClient.createOrder({
      identifiers: [request.fqdn],
      directoryUrl: stepCaConfig.acmeDirectoryUrl,
      acmeProfile: stepCaConfig.acmeProfile,
      dryRun: true,
    });
    recordStep(steps, "acme_order", {
      orderId: order.orderId,
      status: order.status,
      identifiers: [request.fqdn],
      dryRun: true,
    }, redaction);

    phase = "acme_dns01_challenge";
    challenge = await acmeClient.getDns01Challenge({
      order,
      fqdn: request.fqdn,
      challengeFqdn: request.challengeFqdn,
    });
    challengeMaterial = normalizeChallengeMaterial(challenge, redaction);
    recordStep(steps, "acme_dns01_challenge", {
      type: "dns-01",
      status: challenge.status,
      challengeFqdn: request.challengeFqdn,
      hasChallengeToken: Boolean(challengeMaterial.token),
      hasTxtValue: true,
    }, redaction);

    phase = "dns_present";
    const presentRequest = {
      zone: request.zone,
      fqdn: request.fqdn,
      challengeFqdn: request.challengeFqdn,
      value: challengeMaterial.value,
      ttl: request.ttlSeconds,
      idempotencyKey: createIdempotencyKey("stepca-dns01-dryrun-present"),
    };
    const presentResult = await dnsProvider.present(presentRequest);
    presented = true;
    recordStep(steps, "dns_present", {
      request: describeDns01Request(presentRequest),
      result: presentResult,
    }, redaction);

    phase = "dns_check";
    const checkRequest = {
      zone: request.zone,
      challengeFqdn: request.challengeFqdn,
      expectedValue: challengeMaterial.value,
      timeoutSeconds: request.timeoutSeconds,
      idempotencyKey: createIdempotencyKey("stepca-dns01-dryrun-check"),
    };
    const checkResult = await dnsProvider.check(checkRequest);
    recordStep(steps, "dns_check", {
      request: describeDns01Request(checkRequest),
      result: checkResult,
    }, redaction);
    if (checkResult.propagated !== true) {
      throw new StepCaDns01DryRunError({
        code: "stepca_dns01_dry_run_not_propagated",
        message: "DNS-01 propagation did not complete during dry-run",
        phase,
        retryable: true,
        details: {
          challengeFqdn: request.challengeFqdn,
          checkResult,
        },
        redaction,
      });
    }

    phase = "acme_validate";
    const validation = await acmeClient.validateChallenge({
      order,
      challenge,
      dryRun: true,
    });
    recordStep(steps, "acme_validate", {
      status: validation.status,
      challengeFqdn: request.challengeFqdn,
      validatedAt: validation.validatedAt,
    }, redaction);

    phase = "acme_finalize";
    const finalization = typeof acmeClient.finalizeOrder === "function"
      ? await acmeClient.finalizeOrder({ order, validation, dryRun: true })
      : { status: "dry-run-complete", certificateIssued: false };
    recordStep(steps, "acme_finalize", {
      orderId: finalization.orderId ?? order.orderId,
      status: finalization.status,
      certificateIssued: false,
    }, redaction);

    cleanup = await cleanupDnsChallenge({
      dnsProvider,
      request,
      value: challengeMaterial.value,
      redaction,
      steps,
    });

    return redactObject({
      ok: true,
      mode: STEP_CA_DNS01_DRY_RUN_MODE,
      provider: STEP_CA_PROVIDER_NAME,
      dnsProvider: dnsProvider.name,
      fqdn: request.fqdn,
      challengeFqdn: request.challengeFqdn,
      zone: request.zone,
      certificateIssued: false,
      issuanceAttempted: false,
      liveAcmeRequest: false,
      cleanup,
      steps,
    }, redaction);
  } catch (error) {
    if (presented && challengeMaterial) {
      cleanup = await cleanupDnsChallenge({
        dnsProvider,
        request,
        value: challengeMaterial.value,
        redaction,
        steps,
      });
    }

    throw dryRunErrorFrom(error, {
      phase,
      steps,
      cleanup,
      redaction,
    });
  }
}

function normalizeDryRunCaConfig(input) {
  const config = input.hexShieldConfig ?? input.hex_shield ?? input.config;
  return assertStepCaConfig(config?.hex_shield ? config : { hex_shield: config });
}

function normalizeDryRunRequest(input) {
  const fqdn = normalizeDnsName(input.fqdn ?? input.commonName ?? input.common_name);
  return {
    fqdn,
    zone: normalizeDnsName(input.zone),
    challengeFqdn: normalizeDnsName(input.challengeFqdn ?? input.challenge_fqdn ?? (fqdn ? `_acme-challenge.${fqdn}` : undefined)),
    ttlSeconds: numberOrDefault(input.ttlSeconds ?? input.ttl_seconds ?? input.ttl, DEFAULT_DNS01_DRY_RUN_TTL_SECONDS),
    timeoutSeconds: numberOrDefault(
      input.timeoutSeconds ?? input.timeout_seconds,
      DEFAULT_DNS01_DRY_RUN_TIMEOUT_SECONDS,
    ),
  };
}

function validateDryRunRequest(request, redaction) {
  const issues = [];

  if (!request.fqdn || !isValidDnsName(request.fqdn)) {
    issues.push(issue("fqdn", "certificate FQDN must be a DNS name", "fqdn_invalid"));
  }

  if (!request.zone || !isValidDnsName(request.zone)) {
    issues.push(issue("zone", "DNS zone must be a DNS name", "zone_invalid"));
  }

  if (!request.challengeFqdn || !request.challengeFqdn.startsWith("_acme-challenge.")) {
    issues.push(
      issue(
        "challengeFqdn",
        "DNS-01 challenge FQDN must start with _acme-challenge.",
        "challenge_fqdn_not_acme",
      ),
    );
  } else if (!isValidDnsName(request.challengeFqdn, { allowAcmePrefix: true })) {
    issues.push(issue("challengeFqdn", "DNS-01 challenge FQDN is invalid", "challenge_fqdn_invalid"));
  }

  if (request.challengeFqdn && request.zone && !challengeUnderZone(request.challengeFqdn, request.zone)) {
    issues.push(
      issue(
        "challengeFqdn",
        "DNS-01 challenge FQDN must be inside the requested zone",
        "challenge_fqdn_outside_zone",
      ),
    );
  }

  if (!Number.isInteger(request.ttlSeconds) || request.ttlSeconds <= 0) {
    issues.push(issue("ttlSeconds", "DNS-01 dry-run TTL must be a positive integer", "ttl_invalid"));
  }

  if (!Number.isInteger(request.timeoutSeconds) || request.timeoutSeconds <= 0) {
    issues.push(
      issue(
        "timeoutSeconds",
        "DNS-01 dry-run propagation timeout must be a positive integer",
        "timeout_invalid",
      ),
    );
  }

  if (issues.length > 0) {
    throw new StepCaDns01DryRunError({
      code: "stepca_dns01_dry_run_request_invalid",
      message: "step-ca DNS-01 dry-run request is invalid",
      phase: "validate_request",
      details: { issues },
      redaction,
    });
  }
}

function normalizeChallengeMaterial(challenge, redaction) {
  const value = challenge?.value ?? challenge?.txtValue ?? challenge?.txt_value ?? challenge?.dns01Value;
  const token = challenge?.token ?? challenge?.challengeToken ?? challenge?.challenge_token;

  redaction.knownSensitiveValues.push(value, token);

  if (typeof value !== "string" || value.length === 0) {
    throw new StepCaDns01DryRunError({
      code: "stepca_dns01_challenge_value_missing",
      message: "ACME DNS-01 challenge did not include TXT material",
      phase: "acme_dns01_challenge",
      details: {
        challenge: redactObject(challenge, redaction),
      },
      redaction,
    });
  }

  return { value, token };
}

async function cleanupDnsChallenge({ dnsProvider, request, value, redaction, steps }) {
  const cleanupRequest = {
    zone: request.zone,
    challengeFqdn: request.challengeFqdn,
    value,
    idempotencyKey: createIdempotencyKey("stepca-dns01-dryrun-cleanup"),
  };

  try {
    const result = await dnsProvider.cleanup(cleanupRequest);
    const cleanup = {
      attempted: true,
      ok: true,
      result,
    };
    recordStep(steps, "dns_cleanup", {
      request: describeDns01Request(cleanupRequest),
      result,
    }, redaction);
    return redactObject(cleanup, redaction);
  } catch (error) {
    const cleanup = {
      attempted: true,
      ok: false,
      error: safeError(error, redaction),
    };
    recordStep(steps, "dns_cleanup", cleanup, redaction);
    return redactObject(cleanup, redaction);
  }
}

function dryRunErrorFrom(error, { phase, steps, cleanup, redaction }) {
  if (error instanceof StepCaDns01DryRunError) {
    return new StepCaDns01DryRunError({
      code: error.code,
      message: error.message,
      phase: error.phase ?? phase,
      retryable: error.retryable,
      details: {
        cause: error.toJSON(),
        steps,
        cleanup,
      },
      redaction,
    });
  }

  return new StepCaDns01DryRunError({
    code: error.code ?? "stepca_dns01_dry_run_failed",
    message: "step-ca DNS-01 dry-run failed",
    phase,
    retryable: Boolean(error.retryable),
    details: {
      cause: safeError(error, redaction),
      steps,
      cleanup,
    },
    redaction,
  });
}

function recordStep(steps, name, details, redaction) {
  steps.push(redactObject({
    name,
    ok: true,
    ...details,
  }, redaction));
}

function safeError(error, redaction) {
  if (typeof error?.toJSON === "function") {
    return redactObject(error.toJSON(), redaction);
  }

  if (error instanceof Error) {
    return redactError(error, redaction);
  }

  return redactObject({
    message: redactSensitive(String(error), redaction),
  }, redaction);
}

function numberOrDefault(value, fallback) {
  const parsed = Number(value);
  return Number.isInteger(parsed) ? parsed : fallback;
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

function challengeUnderZone(challengeFqdn, zone) {
  return challengeFqdn === zone || challengeFqdn.endsWith(`.${zone}`);
}

function issue(path, message, code) {
  return { path, message, code };
}
