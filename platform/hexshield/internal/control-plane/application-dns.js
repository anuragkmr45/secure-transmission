import { randomUUID } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { requestHash } from "./db.js";
import { errorBody, requireIdempotencyKey, validateObjectFields } from "./api-contract.js";
import { normalizePublicCorrelationId, recordIdempotencyConflict, scopedIdempotencyStorageKey } from "./idempotency.js";
import { applicationMutationDigest, authorizeApplicationMutation, recordApplicationMutationDenied } from "./mutation-authorization.js";
import { HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION } from "../integrations/hexdns/application-records.js";
import { readOwnedApplicationRecordTombstone, requestOwnedApplicationRecordRemoval, verifyRemovalTombstone } from "../integrations/hexdns/application-record-removal.js";

export const APPLICATION_DNS_MODES = Object.freeze({
  HEXDNS_DNS01: "HEXDNS_DNS01",
  MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION: "MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION",
});

export const APPLICATION_DNS_STATUS = Object.freeze({
  DNS_MANUAL_ACTION_REQUIRED: "DNS_MANUAL_ACTION_REQUIRED",
  WAITING_HEXDNS_APPROVAL: "WAITING_HEXDNS_APPROVAL",
  WAITING_HEXDNS_AGENT: "WAITING_HEXDNS_AGENT",
  WAITING_AUTHORITATIVE_VERIFICATION: "WAITING_AUTHORITATIVE_VERIFICATION",
  DNS_OBSERVED: "DNS_OBSERVED",
  FAILED: "FAILED",
});

const TERMINAL_DNS_STATUSES = [
  APPLICATION_DNS_STATUS.DNS_OBSERVED,
  "ACTIVE",
];

const DEFAULT_GATEWAY_TARGETS = Object.freeze({
  "gateway-a": { record_type: "CNAME", target: "gateway-a.hexshield.test", ttl: 60 },
});

const DOMAIN_PATTERN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;
const IPV4_PATTERN = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

export function buildManualDnsRequest(app, input = {}, { gatewayDnsTargets = null, env = process.env } = {}) {
  const planned = resolveGatewayDnsTarget(app.gateway_cluster, { gatewayDnsTargets, env });
  if (!planned) {
    return {
      ok: false,
      statusCode: 422,
      error: `no approved gateway DNS target exists for gateway cluster ${app.gateway_cluster}`,
    };
  }

  const requestedType = normalizeRecordType(input.record_type ?? planned.record_type);
  const requestedTarget = normalizeDnsValue(input.target ?? planned.target);
  const ttl = Number(input.ttl ?? planned.ttl);
  const expectedTarget = normalizeDnsValue(planned.target);

  if (requestedType !== planned.record_type) {
    return { ok: false, statusCode: 400, error: `record_type must be ${planned.record_type}` };
  }
  const targetValidation = validateGatewayDnsTarget(requestedType, requestedTarget);
  if (!targetValidation.ok) {
    return { ok: false, statusCode: 400, error: targetValidation.error };
  }
  if (requestedTarget !== expectedTarget) {
    return { ok: false, statusCode: 400, error: "target must match the approved Envoy gateway target" };
  }
  if (requestedTarget === normalizeDnsValue(app.backend_identity) || requestedTarget === backendUrlHost(app.backend_url)) {
    return { ok: false, statusCode: 400, error: "application DNS target must not point at the backend" };
  }
  if (!Number.isInteger(ttl) || ttl < 30 || ttl > 300) {
    return { ok: false, statusCode: 400, error: "ttl must be between 30 and 300 seconds" };
  }

  const fqdn = normalizeDnsValue(app.domain);
  const zone = normalizeDnsValue(input.zone ?? deriveZone(fqdn));
  return {
    ok: true,
    request: {
      mode: APPLICATION_DNS_MODES.MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION,
      status: APPLICATION_DNS_STATUS.DNS_MANUAL_ACTION_REQUIRED,
      provider: "HexDNS",
      zone,
      fqdn,
      record_type: requestedType,
      ttl,
      target: requestedTarget,
      rrset: [{ type: requestedType, name: fqdn, value: requestedTarget, ttl }],
      operator_instruction: `Create or update ${fqdn} ${requestedType} ${requestedTarget} with TTL ${ttl} in HexDNS, then run independent DNS verification.`,
      limitations: [
        "HexShield did not deploy this application DNS record through the HexDNS API",
        "HexDNS application-record live automation requires an approved endpoint, scoped token_file custody, trust material, and authoritative evidence before it can replace manual DNS",
      ],
    },
  };
}

export function evaluateManualDnsObservation(app, manualRequest, observation = {}, { trustedObservation = null } = {}) {
  const failures = [];
  const callerAssertion = normalizeObservationAssertion(observation);
  const observed = normalizeTrustedObservation(trustedObservation ?? observation);

  if (observed.fqdn !== manualRequest.fqdn) {
    failures.push("fqdn_mismatch");
  }
  if (observed.record_type !== manualRequest.record_type) {
    failures.push("record_type_mismatch");
  }
  if (!observed.values.includes(manualRequest.target)) {
    failures.push("target_not_observed");
  }
  if (observed.values.includes(normalizeDnsValue(app.backend_identity)) || observed.values.includes(backendUrlHost(app.backend_url))) {
    failures.push("backend_target_observed");
  }
  if (observed.authoritative !== true) {
    failures.push("authoritative_evidence_missing");
  }
  if (trustedObservation) {
    const callerMismatch = callerAssertion.fqdn && callerAssertion.fqdn !== observed.fqdn
      || callerAssertion.record_type && callerAssertion.record_type !== observed.record_type
      || callerAssertion.values.length > 0 && !sameDnsValues(callerAssertion.values, observed.values)
      || Object.hasOwn(observation, "authoritative") && callerAssertion.authoritative !== observed.authoritative;
    if (callerMismatch) {
      failures.push("caller_assertion_mismatch");
    }
  }

  return {
    ok: failures.length === 0,
    status: failures.length === 0 ? APPLICATION_DNS_STATUS.DNS_OBSERVED : APPLICATION_DNS_STATUS.FAILED,
    observed,
    caller_assertion: callerAssertion,
    failures,
  };
}

export function createManualDnsObserver(env = {}, options = {}) {
  const mode = String(env.HEXSHIELD_MANUAL_DNS_OBSERVER_MODE ?? "disabled").trim().toLowerCase();
  if (mode === "disabled" || mode === "") {
    return null;
  }
  if (mode === "dns") {
    return createDnsManualDnsObserver(env, options);
  }
  if (mode !== "fixture") {
    throw new Error("unsupported manual DNS observer mode");
  }
  const deploymentProfile = String(env.HEXSHIELD_DEPLOYMENT_PROFILE ?? env.HEXSHIELD_ENVIRONMENT ?? env.NODE_ENV ?? "").trim().toLowerCase();
  if (deploymentProfile !== "lab" && deploymentProfile !== "local" && deploymentProfile !== "dev" && deploymentProfile !== "test") {
    throw new Error("fixture manual DNS observer requires a lab or local deployment profile");
  }
  return async (context) => ({
    ok: true,
    observation: {
      fqdn: context.fqdn,
      record_type: context.record_type,
      values: context.expected_values,
      authoritative: true,
      source: "fixture_authoritative_resolver",
      resolver_id: "hexshield-lab-fixture",
      observed_at: new Date().toISOString(),
      evidence_digest: requestHash({
        source: "fixture_authoritative_resolver",
        application_id: context.application_id,
        generation: context.generation,
        fqdn: context.fqdn,
        record_type: context.record_type,
        values: context.expected_values,
      }),
    },
  });
}

function createDnsManualDnsObserver(env = {}, {
  ResolverClass = Resolver,
  now = () => new Date(),
} = {}) {
  const servers = String(env.HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS ?? "")
    .split(",")
    .map((server) => server.trim())
    .filter(Boolean);
  if (servers.length === 0) {
    throw new Error("dns manual DNS observer requires HEXSHIELD_MANUAL_DNS_OBSERVER_SERVERS");
  }
  if (String(env.HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE ?? "").toLowerCase() !== "true") {
    throw new Error("dns manual DNS observer requires HEXSHIELD_MANUAL_DNS_OBSERVER_AUTHORITATIVE=true");
  }
  const timeoutMs = normalizeObserverTimeout(env.HEXSHIELD_MANUAL_DNS_OBSERVER_TIMEOUT_MS);
  const resolverId = safeEvidenceLabel(env.HEXSHIELD_MANUAL_DNS_OBSERVER_RESOLVER_ID ?? servers.join(","));
  const source = safeEvidenceLabel(env.HEXSHIELD_MANUAL_DNS_OBSERVER_SOURCE ?? "configured_authoritative_dns_resolver");

  return async (context) => {
    const resolver = new ResolverClass();
    if (typeof resolver.setServers === "function") {
      resolver.setServers(servers);
    }
    const fqdn = normalizeDnsValue(context.fqdn);
    const recordType = normalizeRecordType(context.record_type);
    let values = [];
    try {
      values = await withObserverTimeout(resolveManualDnsRecord(resolver, fqdn, recordType), timeoutMs);
    } catch (error) {
      if (["ENODATA", "ENOTFOUND", "ENOTIMP", "ENODOMAIN"].includes(error?.code)) {
        values = [];
      } else {
        return {
          ok: false,
          statusCode: 503,
          code: "trusted_dns_observer_failed",
          error: "trusted DNS observer failed",
        };
      }
    }
    const normalizedValues = normalizeValues(values);
    const observedAt = now().toISOString();
    return {
      ok: true,
      observation: {
        fqdn,
        record_type: recordType,
        values: normalizedValues,
        authoritative: true,
        source,
        resolver_id: resolverId,
        observed_at: observedAt,
        evidence_digest: requestHash({
          source,
          resolver_id: resolverId,
          application_id: context.application_id,
          generation: context.generation,
          fqdn,
          record_type: recordType,
          values: normalizedValues,
          authoritative: true,
        }),
      },
    };
  };
}

async function resolveManualDnsRecord(resolver, fqdn, recordType) {
  if (recordType === "A") {
    return resolver.resolve4(fqdn);
  }
  if (recordType === "CNAME") {
    return resolver.resolveCname(fqdn);
  }
  const error = new Error("unsupported manual DNS observer record type");
  error.code = "unsupported_manual_dns_observer_record_type";
  throw error;
}

async function withObserverTimeout(promise, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          const error = new Error("trusted DNS observer timed out");
          error.code = "trusted_dns_observer_timeout";
          reject(error);
        }, timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function normalizeObserverTimeout(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) {
    return 5000;
  }
  return Math.min(30000, Math.max(100, Math.trunc(number)));
}

export async function requestManualApplicationDns(pool, applicationId, input = {}, headers = {}, { actor = "api", authorization = null } = {}) {
  const idempotency = requireIdempotencyKey(headers);
  if (!idempotency.ok) {
    return { statusCode: 400, body: errorBody(idempotency.code, idempotency.error) };
  }
  const fields = validateObjectFields(input, ["record_type", "target", "ttl", "zone", "approval"]);
  if (!fields.ok) {
    return { statusCode: 400, body: errorBody(fields.code, fields.error, { field_count: fields.field_count }) };
  }
  const app = await findApplication(pool, applicationId);
  if (!app) {
    return { statusCode: 404, body: errorBody("application_not_found", "application not found") };
  }
  const planned = buildManualDnsRequest(app, input);
  if (!planned.ok) {
    return { statusCode: planned.statusCode, body: errorBody("manual_dns_request_invalid", planned.error) };
  }

  const correlationId = normalizePublicCorrelationId(headers["x-correlation-id"], randomUUID);
  const action = "manual_dns.request";
  const resource = `application:${app.id}:generation:${app.current_generation}`;
  const contentDigest = applicationMutationDigest({
    action,
    application: app,
    generation: app.current_generation,
    request: planned.request,
  });
  const authorizationResult = authorizeApplicationMutation({
    actor,
    authorization,
    action,
    application: app,
    generation: app.current_generation,
    contentDigest,
    approval: input.approval,
  });
  if (!authorizationResult.ok) {
    await recordApplicationMutationDenied(pool, {
      actor,
      correlationId,
      application: app,
      action,
      resource,
      generation: app.current_generation,
      contentDigest,
      authorizationResult,
    });
    return { statusCode: 403, body: errorBody(authorizationResult.code, "manual DNS request is not authorized", { reason: authorizationResult.reason }) };
  }
  const storageKey = scopedIdempotencyStorageKey(idempotency.value, { actor, action, resource });
  const hash = requestHash({
    operation: "manual_dns_request",
    application_id: app.id,
    generation: app.current_generation,
    approval_context: authorizationResult.approval_context,
    idempotency_context: {
      actor,
      action,
      resource,
    },
    request: planned.request,
  });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existingKey = await client.query("SELECT request_hash, response_body, status_code FROM idempotency_keys WHERE key = $1 FOR UPDATE", [
      storageKey,
    ]);
    if (existingKey.rowCount > 0) {
      const row = existingKey.rows[0];
      if (row.request_hash !== hash) {
        await client.query("ROLLBACK");
        await recordIdempotencyConflict(pool, {
          actor,
          correlationId,
          applicationId: app.id,
          action,
          resource,
          generation: app.current_generation,
        });
        return { statusCode: 409, body: errorBody("idempotency_key_conflict", "idempotency key was used with a different request") };
      }
      await client.query("COMMIT");
      return { statusCode: row.status_code, body: row.response_body };
    }
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'manual_dns_request', $3, $4, $5)`,
      [app.id, app.current_generation, APPLICATION_DNS_STATUS.DNS_MANUAL_ACTION_REQUIRED, planned.request, correlationId],
    );
    await client.query(
      `UPDATE applications
       SET status = CASE
             WHEN status = ANY($3::text[]) THEN status
             ELSE $2
           END,
           updated_at = now()
       WHERE id = $1`,
      [app.id, APPLICATION_DNS_STATUS.DNS_MANUAL_ACTION_REQUIRED, TERMINAL_DNS_STATUSES],
    );
    await client.query(
      `UPDATE application_generations
       SET status = CASE
             WHEN status = ANY($4::text[]) THEN status
             ELSE $3
           END
       WHERE application_id = $1 AND generation = $2`,
      [app.id, app.current_generation, APPLICATION_DNS_STATUS.DNS_MANUAL_ACTION_REQUIRED, TERMINAL_DNS_STATUSES],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
      VALUES ('application.manual_dns_requested', $1, $2, $3, $4)`,
      [actor, correlationId, app.id, {
        mode: planned.request.mode,
        fqdn: planned.request.fqdn,
        record_type: planned.request.record_type,
        approval_context: authorizationResult.approval_context,
        content_digest: contentDigest,
      }],
    );
    const body = {
      dns_request: {
        ...planned.request,
        application_id: app.id,
        generation: app.current_generation,
        correlation_id: correlationId,
      },
    };
    await client.query("INSERT INTO idempotency_keys (key, request_hash, response_body, status_code) VALUES ($1, $2, $3, 202)", [
      storageKey,
      hash,
      body,
    ]);
    await client.query("COMMIT");
    return { statusCode: 202, body };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export async function requestHexDnsApplicationRecord(pool, applicationId, input = {}, headers = {}, {
  actor = "api",
  authorization = null,
  applicationRecordsClient = null,
  serviceIdentity = "hexshield-control-plane",
  now = () => new Date(),
  gatewayDnsTargets = null,
  env = process.env,
} = {}) {
  const idempotency = requireIdempotencyKey(headers);
  if (!idempotency.ok) {
    return { statusCode: 400, body: errorBody(idempotency.code, idempotency.error) };
  }
  const fields = validateObjectFields(input, [
    "record_type",
    "target",
    "ttl",
    "zone",
    "approval",
    "application_generation",
    "request_expires_at",
    "cname_approved",
  ]);
  if (!fields.ok) {
    return { statusCode: 400, body: errorBody(fields.code, fields.error, { field_count: fields.field_count }) };
  }
  if (!applicationRecordsClient?.enabled || typeof applicationRecordsClient.RequestApplicationRecord !== "function") {
    return {
      statusCode: 503,
      body: errorBody("hexdns_application_records_unavailable", "HexDNS application-record live automation is not enabled", {
        classification: "BLOCKED_EXTERNAL",
        contains_live_hexdns_evidence: false,
        generic_record_crud_substitute_allowed: false,
      }),
    };
  }
  const app = await findApplication(pool, applicationId);
  if (!app) {
    return { statusCode: 404, body: errorBody("application_not_found", "application not found") };
  }
  if (input.application_generation !== undefined && Number(input.application_generation) !== Number(app.current_generation)) {
    return { statusCode: 409, body: errorBody("hexdns_application_record_stale_generation", "application generation is stale") };
  }

  const correlationId = normalizePublicCorrelationId(headers["x-correlation-id"], randomUUID);
  const planned = buildHexDnsApplicationRecordRequest(app, input, {
    actor,
    correlationId,
    serviceIdentity,
    now,
    gatewayDnsTargets,
    env,
  });
  if (!planned.ok) {
    return { statusCode: planned.statusCode, body: errorBody(planned.code, planned.error) };
  }

  const action = "hexdns_application_record.request";
  const resource = `application:${app.id}:generation:${app.current_generation}`;
  const contentDigest = applicationMutationDigest({
    action,
    application: app,
    generation: app.current_generation,
    request: planned.request,
  });
  const authorizationResult = authorizeApplicationMutation({
    actor,
    authorization,
    action,
    application: app,
    generation: app.current_generation,
    contentDigest,
    approval: input.approval,
  });
  if (!authorizationResult.ok) {
    await recordApplicationMutationDenied(pool, {
      actor,
      correlationId,
      application: app,
      action,
      resource,
      generation: app.current_generation,
      contentDigest,
      authorizationResult,
    });
    return { statusCode: 403, body: errorBody(authorizationResult.code, "HexDNS application-record request is not authorized", { reason: authorizationResult.reason }) };
  }

  const storageKey = scopedIdempotencyStorageKey(idempotency.value, { actor, action, resource });
  const hash = requestHash({
    operation: "hexdns_application_record_request",
    application_id: app.id,
    generation: app.current_generation,
    approval_context: authorizationResult.approval_context,
    idempotency_context: {
      actor,
      action,
      resource,
    },
    request: {
      ...planned.public_request,
      request_expires_at: input.request_expires_at ?? null,
    },
  });
  const existing = await readExistingIdempotency(pool, storageKey);
  if (existing) {
    if (existing.request_hash !== hash) {
      await recordIdempotencyConflict(pool, {
        actor,
        correlationId,
        applicationId: app.id,
        action,
        resource,
        generation: app.current_generation,
      });
      return { statusCode: 409, body: errorBody("idempotency_key_conflict", "idempotency key was used with a different request") };
    }
    return { statusCode: existing.status_code, body: existing.response_body };
  }

  let capabilities;
  let result;
  try {
    capabilities = await applicationRecordsClient.GetCapabilities();
    result = await applicationRecordsClient.RequestApplicationRecord({
      ...planned.request,
      approvalContext: applicationRecordApprovalContext({
        actor,
        input,
        authorizationResult,
      }),
      idempotencyKey: idempotency.value,
    });
  } catch (error) {
    const failureStatusCode = Number(error.status) || 503;
    const failureBody = errorBody(error.code ?? "hexdns_application_records_request_failed", error.message ?? "HexDNS application-record request failed", {
      classification: error.classification ?? "BLOCKED_EXTERNAL",
      retryable: error.retryable === true,
      contains_live_hexdns_evidence: false,
      request_accepted_is_live_proof: false,
    });
    await recordHexDnsApplicationRecordRequestFailure(pool, {
      app,
      actor,
      correlationId,
      contentDigest,
      authorizationResult,
      planned,
      capabilities,
      error,
      statusCode: failureStatusCode,
      responseBody: failureBody,
      storageKey,
      hash,
    });
    return {
      statusCode: failureStatusCode,
      body: failureBody,
    };
  }

  const status = statusFromApplicationRecordResult(result);
  const evidence = {
    mode: "HEXDNS_APPLICATION_RECORD_LIVE",
    provider: "HexDNS",
    contract_version: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
    capabilities: {
      product: capabilities.product,
      contract_version: capabilities.contractVersion,
      complete_rrset_required: capabilities.applicationRecord?.completeRRSetRequired === true,
      approved_gateway_vip_required: capabilities.applicationRecord?.approvedGatewayVIPRequired === true,
      broad_zone_administration: capabilities.applicationRecord?.broadZoneAdministration === true,
    },
    request: planned.public_request,
    result: {
      request_id: result.requestId,
      change_id: result.changeId,
      delivery_status: result.deliveryStatus,
      agent_status: result.agentStatus,
      applied_status: result.appliedStatus,
      authoritative_verification: result.authoritativeVerification,
      convergence_state: result.convergenceState,
      contains_live_hexdns_evidence: result.containsLiveHexDnsEvidence === true,
      request_accepted_is_live_proof: false,
      generic_record_crud_substitute_allowed: false,
    },
  };
  const body = {
    dns_request: {
      application_id: app.id,
      generation: app.current_generation,
      status,
      correlation_id: correlationId,
      provider: "HexDNS",
      mode: "HEXDNS_APPLICATION_RECORD_LIVE",
      change_id: result.changeId,
      contains_live_hexdns_evidence: result.containsLiveHexDnsEvidence === true,
      request_accepted_is_live_proof: false,
      generic_record_crud_substitute_allowed: false,
      evidence,
    },
  };

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'hexdns_application_record_request', $3, $4, $5)`,
      [app.id, app.current_generation, status, evidence, correlationId],
    );
    await client.query(
      `UPDATE applications
       SET status = CASE
             WHEN status = ANY($3::text[]) THEN status
             ELSE $2
           END,
           updated_at = now()
       WHERE id = $1`,
      [app.id, status, TERMINAL_DNS_STATUSES],
    );
    await client.query(
      `UPDATE application_generations
       SET status = CASE
             WHEN status = ANY($4::text[]) THEN status
             ELSE $3
           END
       WHERE application_id = $1 AND generation = $2`,
      [app.id, app.current_generation, status, TERMINAL_DNS_STATUSES],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.hexdns_application_record_requested', $1, $2, $3, $4)`,
      [actor, correlationId, app.id, {
        status,
        generation: app.current_generation,
        change_id: result.changeId,
        content_digest: contentDigest,
        approval_context: authorizationResult.approval_context,
        contains_live_hexdns_evidence: result.containsLiveHexDnsEvidence === true,
      }],
    );
    await client.query(
      `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
       VALUES ('hexdns.application_record.reconcile', 'application', $1, $2)`,
      [app.id, {
        application_id: app.id,
        application_generation: app.current_generation,
        change_id: result.changeId,
        fqdn: planned.public_request.fqdn,
        record_type: planned.public_request.record_type,
        correlation_id: correlationId,
        request_accepted_is_live_proof: false,
        generic_record_crud_substitute_allowed: false,
      }],
    );
    await client.query("INSERT INTO idempotency_keys (key, request_hash, response_body, status_code) VALUES ($1, $2, $3, 202)", [
      storageKey,
      hash,
      body,
    ]);
    await client.query("COMMIT");
    return { statusCode: 202, body };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function recordHexDnsApplicationRecordRequestFailure(pool, {
  app,
  actor,
  correlationId,
  contentDigest,
  authorizationResult,
  planned,
  capabilities = null,
  error,
  statusCode,
  responseBody,
  storageKey,
  hash,
}) {
  const status = APPLICATION_DNS_STATUS.FAILED;
  const failureCode = safeEvidenceLabel(error?.code ?? responseBody?.code ?? "hexdns_application_records_request_failed");
  const retryable = error?.retryable === true || responseBody?.retryable === true;
  const evidence = {
    mode: "HEXDNS_APPLICATION_RECORD_LIVE",
    provider: "HexDNS",
    contract_version: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
    capabilities: capabilities
      ? {
          product: capabilities.product,
          contract_version: capabilities.contractVersion,
          complete_rrset_required: capabilities.applicationRecord?.completeRRSetRequired === true,
          approved_gateway_vip_required: capabilities.applicationRecord?.approvedGatewayVIPRequired === true,
          broad_zone_administration: capabilities.applicationRecord?.broadZoneAdministration === true,
        }
      : null,
    request: planned.public_request,
    failure: {
      code: failureCode,
      status_code: Number(statusCode),
      retryable,
      classification: safeEvidenceLabel(error?.classification ?? responseBody?.classification ?? "BLOCKED_EXTERNAL"),
      external_gate: failureCode === "hexdns_application_record_zone_not_found"
        ? "hexdns_zone_required"
        : failureCode === "hexdns_application_record_change_sets_disabled"
          ? "hexdns_zone_change_sets_required"
          : failureCode === "hexdns_application_record_soa_unavailable"
            ? "hexdns_zone_soa_required"
            : "hexdns_application_record_request_failed",
      contains_live_hexdns_evidence: false,
      request_accepted_is_live_proof: false,
      generic_record_crud_substitute_allowed: false,
    },
  };
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'hexdns_application_record_request', $3, $4, $5)`,
      [app.id, app.current_generation, status, evidence, correlationId],
    );
    await client.query(
      `UPDATE applications
       SET status = CASE
             WHEN status = ANY($3::text[]) THEN status
             ELSE $2
           END,
           updated_at = now()
       WHERE id = $1`,
      [app.id, status, TERMINAL_DNS_STATUSES],
    );
    await client.query(
      `UPDATE application_generations
       SET status = CASE
             WHEN status = ANY($4::text[]) THEN status
             ELSE $3
           END
       WHERE application_id = $1 AND generation = $2`,
      [app.id, app.current_generation, status, TERMINAL_DNS_STATUSES],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.hexdns_application_record_failed', $1, $2, $3, $4)`,
      [actor, correlationId, app.id, {
        status,
        generation: app.current_generation,
        code: failureCode,
        retryable,
        content_digest: contentDigest,
        approval_context: authorizationResult.approval_context,
        contains_live_hexdns_evidence: false,
        request_accepted_is_live_proof: false,
        generic_record_crud_substitute_allowed: false,
      }],
    );
    await client.query(
      "INSERT INTO idempotency_keys (key, request_hash, response_body, status_code) VALUES ($1, $2, $3, $4)",
      [storageKey, hash, responseBody, statusCode],
    );
    await client.query("COMMIT");
  } catch (persistenceError) {
    await client.query("ROLLBACK").catch(() => {});
    throw persistenceError;
  } finally {
    client.release();
  }
}

export async function reconcileHexDnsApplicationRecord(pool, applicationId, input = {}, {
  actor = "worker",
  applicationRecordsClient = null,
} = {}) {
  const fields = validateObjectFields(input, ["application_generation"]);
  if (!fields.ok) {
    return { statusCode: 400, body: errorBody(fields.code, fields.error, { field_count: fields.field_count }) };
  }
  if (
    !applicationRecordsClient?.enabled ||
    typeof applicationRecordsClient.GetApplicationRecordChange !== "function" ||
    typeof applicationRecordsClient.GetApplicationRecordObservedState !== "function" ||
    typeof applicationRecordsClient.GetAuthoritativeVerification !== "function"
  ) {
    return {
      statusCode: 503,
      body: errorBody("hexdns_application_records_unavailable", "HexDNS application-record live status reconciliation is not enabled", {
        classification: "BLOCKED_EXTERNAL",
        contains_live_hexdns_evidence: false,
        generic_record_crud_substitute_allowed: false,
      }),
    };
  }

  const app = await findApplication(pool, applicationId);
  if (!app) {
    return { statusCode: 404, body: errorBody("application_not_found", "application not found") };
  }
  if (input.application_generation !== undefined && Number(input.application_generation) !== Number(app.current_generation)) {
    return { statusCode: 409, body: errorBody("hexdns_application_record_stale_generation", "application generation is stale") };
  }
  const requestEvent = await latestHexDnsApplicationRecordRequest(pool, app.id, app.current_generation);
  if (!requestEvent) {
    return {
      statusCode: 409,
      body: errorBody("hexdns_application_record_request_required", "HexDNS application-record request is required before status reconciliation"),
    };
  }

  const changeId = requestEvent.evidence?.result?.change_id;
  const request = requestEvent.evidence?.request ?? {};
  const filters = {
    fqdn: request.fqdn,
    recordType: request.record_type,
  };
  if (!changeId || !filters.fqdn || !filters.recordType) {
    return {
      statusCode: 409,
      body: errorBody("hexdns_application_record_request_evidence_invalid", "HexDNS application-record request evidence is incomplete"),
    };
  }

  let change;
  let observedState;
  let authoritativeVerification;
  try {
    change = await applicationRecordsClient.GetApplicationRecordChange(changeId, filters);
    observedState = await applicationRecordsClient.GetApplicationRecordObservedState(changeId, filters);
    authoritativeVerification = await applicationRecordsClient.GetAuthoritativeVerification(changeId, filters);
  } catch (error) {
    return {
      statusCode: Number(error.status) || 503,
      body: errorBody(error.code ?? "hexdns_application_records_reconcile_failed", error.message ?? "HexDNS application-record status reconciliation failed", {
        classification: error.classification ?? "BLOCKED_EXTERNAL",
        retryable: error.retryable === true,
        contains_live_hexdns_evidence: false,
        request_accepted_is_live_proof: false,
      }),
    };
  }

  const status = statusFromApplicationRecordObservation({
    change,
    observedState,
    authoritativeVerification,
  });
  const containsLiveHexDnsEvidence = status === APPLICATION_DNS_STATUS.DNS_OBSERVED;
  const correlationId = requestEvent.correlation_id ?? randomUUID();
  const evidence = {
    mode: "HEXDNS_APPLICATION_RECORD_LIVE",
    provider: "HexDNS",
    contract_version: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
    request: {
      fqdn: request.fqdn,
      record_type: request.record_type,
      values: request.values ?? [],
      zone: request.zone,
      gateway_cluster_id: request.gateway_cluster_id,
      application_generation: request.application_generation,
    },
    change: applicationRecordStateEvidence(change),
    observed_state: applicationRecordStateEvidence(observedState),
    authoritative_verification: applicationRecordStateEvidence(authoritativeVerification),
    result: {
      change_id: changeId,
      status,
      contains_live_hexdns_evidence: containsLiveHexDnsEvidence,
      request_accepted_is_live_proof: false,
      generic_record_crud_substitute_allowed: false,
    },
  };
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const duplicateObservation = await latestMatchingHexDnsObservation(client, {
      applicationId: app.id,
      generation: app.current_generation,
      status,
      evidence,
    });
    if (!duplicateObservation) {
      await client.query(
        `INSERT INTO application_activation_events (
          application_id, generation, event_type, status, evidence, correlation_id
         )
         VALUES ($1, $2, 'hexdns_application_record_observation', $3, $4, $5)`,
        [app.id, app.current_generation, status, evidence, correlationId],
      );
    }
    await client.query(
      `UPDATE applications
       SET status = CASE
             WHEN status = ANY($3::text[]) THEN status
             ELSE $2
           END,
           updated_at = now()
       WHERE id = $1`,
      [app.id, status, TERMINAL_DNS_STATUSES],
    );
    await client.query(
      `UPDATE application_generations
       SET status = CASE
             WHEN status = ANY($4::text[]) THEN status
             ELSE $3
           END
       WHERE application_id = $1 AND generation = $2`,
      [app.id, app.current_generation, status, TERMINAL_DNS_STATUSES],
    );
    const certificateRequeue = containsLiveHexDnsEvidence
      ? await queueAutomaticCertificateRequestsAfterDnsObserved(client, app, app.current_generation, {
        actor,
        correlationId,
      })
      : { queued: 0 };
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.hexdns_application_record_reconciled', $1, $2, $3, $4)`,
      [actor, correlationId, app.id, {
        status,
        generation: app.current_generation,
        change_id: changeId,
        contains_live_hexdns_evidence: containsLiveHexDnsEvidence,
        certificate_reconcile_queued: certificateRequeue.queued,
        duplicate_observation_suppressed: duplicateObservation,
      }],
    );
    await client.query("COMMIT");
    return {
      statusCode: containsLiveHexDnsEvidence ? 202 : 200,
      body: {
        dns_observation: {
          application_id: app.id,
          generation: app.current_generation,
          status,
          correlation_id: correlationId,
          provider: "HexDNS",
          mode: "HEXDNS_APPLICATION_RECORD_LIVE",
          change_id: changeId,
          contains_live_hexdns_evidence: containsLiveHexDnsEvidence,
          request_accepted_is_live_proof: false,
          generic_record_crud_substitute_allowed: false,
          duplicate_observation_suppressed: duplicateObservation,
          evidence,
        },
      },
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function latestMatchingHexDnsObservation(client, {
  applicationId,
  generation,
  status,
  evidence,
}) {
  if (status === APPLICATION_DNS_STATUS.DNS_OBSERVED) {
    return false;
  }
  const latest = await client.query(
    `SELECT status, evidence
     FROM application_activation_events
     WHERE application_id = $1
       AND generation = $2
       AND event_type = 'hexdns_application_record_observation'
     ORDER BY created_at DESC
     LIMIT 1`,
    [applicationId, generation],
  );
  if (latest.rowCount === 0) {
    return false;
  }
  const row = latest.rows[0];
  return row.status === status && requestHash(row.evidence ?? {}) === requestHash(evidence ?? {});
}

export async function recordHexDnsApplicationRecordCleanupStatus(pool, applicationId, input = {}, {
  actor = "worker",
  applicationRecordsClient = null,
  serviceIdentity = "hexshield-control-plane",
} = {}) {
  const fields = validateObjectFields(input, ["application_generation", "previous_application_generation"]);
  if (!fields.ok) {
    return { statusCode: 400, body: errorBody(fields.code, fields.error, { field_count: fields.field_count }) };
  }
  if (!applicationRecordsClient?.enabled) {
    return {
      statusCode: 200,
      body: {
        dns_cleanup: {
          application_id: applicationId,
          skipped: true,
          status: "HEXDNS_APPLICATION_RECORDS_DISABLED",
        },
      },
    };
  }
  const app = await findApplication(pool, applicationId);
  if (!app) {
    return { statusCode: 404, body: errorBody("application_not_found", "application not found") };
  }
  const requestedGeneration = input.previous_application_generation ?? input.application_generation;
  const requestEvent = await latestHexDnsApplicationRecordRequest(pool, app.id, requestedGeneration);
  if (!requestEvent) {
    return {
      statusCode: 200,
      body: {
        dns_cleanup: {
          application_id: app.id,
          skipped: true,
          status: "NO_HEXDNS_APPLICATION_RECORD_REQUEST",
        },
      },
    };
  }

  const request = requestEvent.evidence?.request ?? {};
  const correlationId = requestEvent.correlation_id ?? randomUUID();
  if (typeof applicationRecordsClient.RequestApplicationRecordRemoval !== "function" ||
    typeof applicationRecordsClient.GetApplicationRecordTombstone !== "function") {
    const status = "BLOCKED_EXTERNAL";
    const requiredOperation = "RequestApplicationRecordRemoval/GetApplicationRecordTombstone";
    const evidence = {
      mode: "HEXDNS_APPLICATION_RECORD_LIVE",
      provider: "HexDNS",
      contract_version: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
      request: {
        fqdn: request.fqdn, record_type: request.record_type, values: request.values ?? [],
        zone: request.zone, gateway_cluster_id: request.gateway_cluster_id,
        application_generation: request.application_generation,
      },
      cleanup: {
        status,
        publication_change_id: requestEvent.evidence?.result?.change_id,
        required_operation: requiredOperation,
        reason: "HexDNS explicit owned-RRset removal and retained tombstone contract is unavailable",
        no_broad_dns_admin_fallback: true,
        generic_record_crud_substitute_allowed: false,
        contains_live_hexdns_evidence: false,
        request_accepted_is_live_proof: false,
      },
    };
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        `INSERT INTO application_activation_events (
          application_id, generation, event_type, status, evidence, correlation_id
         ) VALUES ($1, $2, 'hexdns_application_record_cleanup', $3, $4, $5)`,
        [app.id, Number(requestEvent.generation), status, evidence, correlationId],
      );
      await client.query(
        `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
         VALUES ('application.hexdns_application_record_cleanup_blocked', $1, $2, $3, $4)`,
        [actor, correlationId, app.id, {
          status, generation: Number(requestEvent.generation), required_operation: requiredOperation,
          no_broad_dns_admin_fallback: true, generic_record_crud_substitute_allowed: false,
        }],
      );
      await client.query("COMMIT");
      return {
        statusCode: 202,
        body: { dns_cleanup: {
          application_id: app.id, generation: Number(requestEvent.generation), status,
          provider: "HexDNS", mode: "HEXDNS_APPLICATION_RECORD_LIVE",
          change_id: requestEvent.evidence?.result?.change_id, correlation_id: correlationId,
          contains_live_hexdns_evidence: false, generic_record_crud_substitute_allowed: false,
        } },
      };
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }
  if (app.status === "RETIRED") {
    return { statusCode: 200, body: { dns_cleanup: { application_id: app.id, skipped: true, status: "ALREADY_RETIRED" } } };
  }
  const staleRemoval = () => Object.assign(new Error("DNS removal conflicts with the current application generation"), {
    code: "hexdns_application_record_removal_conflict", retryable: false,
  });
  if (app.status !== "DELETED" || !requestEvent.correlation_id ||
    !Number.isSafeInteger(Number(requestEvent.generation)) || Number(requestEvent.generation) < 1 ||
    Number(app.current_generation) !== Number(requestEvent.generation) + 1 ||
    String(request.application_generation) !== String(requestEvent.generation)) throw staleRemoval();
  const approvalContext = await latestApplicationRetirementApproval(pool, app, actor);
  if (!approvalContext) {
    throw Object.assign(new Error("application retirement approval context is required before DNS removal"), {
      code: "hexdns_application_record_removal_approval_required",
      retryable: false,
    });
  }
  const removalRequest = {
    serviceIdentity,
    applicationId: app.id,
    applicationGeneration: String(requestEvent.generation),
    applicationOwner: request.application_owner ?? app.owner ?? actor,
    environment: request.environment ?? app.environment,
    site: request.site ?? app.site,
    zone: request.zone,
    fqdn: request.fqdn,
    recordType: request.record_type,
    expectedValues: request.values ?? [],
    expectedTtl: request.ttl,
    gatewayClusterId: request.gateway_cluster_id ?? app.gateway_cluster,
    approvedGatewayVIPs: request.approved_gateway_vips ?? request.values ?? [],
    correlationId,
    requestExpiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
    cnameApproved: request.record_type === "CNAME",
    approvalContext,
    idempotencyKey: `hexdns-app-record-removal-${app.id}-${requestEvent.generation}`,
  };
  let removal;
  try {
    removal = await requestOwnedApplicationRecordRemoval(applicationRecordsClient, removalRequest);
  } catch (error) {
    throw Object.assign(error, {
      code: error.code ?? "hexdns_application_record_removal_failed",
      retryable: error.retryable !== false,
    });
  }
  const removalChangeId = removal.changeId;
  const tombstone = await readOwnedApplicationRecordTombstone(applicationRecordsClient, removalChangeId);
  const removed = verifyRemovalTombstone(removalRequest, removal, tombstone);
  const status = removed ? "HEXDNS_APPLICATION_RECORD_TOMBSTONE_OBSERVED" : "WAITING_HEXDNS_REMOVAL_TOMBSTONE";
  const evidence = {
    mode: "HEXDNS_APPLICATION_RECORD_LIVE",
    provider: "HexDNS",
    contract_version: HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
    request: {
      fqdn: request.fqdn,
      record_type: request.record_type,
      values: request.values ?? [],
      zone: request.zone,
      gateway_cluster_id: request.gateway_cluster_id,
      application_generation: request.application_generation,
    },
    cleanup: {
      status,
      publication_change_id: requestEvent.evidence?.result?.change_id,
      removal_change_id: removalChangeId,
      removal_request_id: removal.requestId,
      removal_source_generation: removal.raw?.sourceGeneration ?? null,
      tombstone_status: tombstone.status,
      tombstone_source_generation: tombstone.sourceGeneration,
      tombstone_evidence_reference: tombstone.evidenceReference,
      no_broad_dns_admin_fallback: true,
      generic_record_crud_substitute_allowed: false,
      contains_live_hexdns_evidence: removed,
      request_accepted_is_live_proof: false,
    },
  };
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const duplicate = await client.query(
      `SELECT 1 FROM application_activation_events
       WHERE application_id = $1 AND generation = $2
         AND event_type = 'hexdns_application_record_cleanup'
         AND status = $3 AND evidence->'cleanup'->>'removal_change_id' = $4
       LIMIT 1`,
      [app.id, Number(requestEvent.generation), status, removalChangeId],
    );
    if (duplicate.rowCount === 0) await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'hexdns_application_record_cleanup', $3, $4, $5)`,
      [app.id, Number(requestEvent.generation), status, evidence, correlationId],
    );
    const locked = await client.query(
      `UPDATE applications
       SET secure_transmission_retirement_requested_at = COALESCE(secure_transmission_retirement_requested_at, now()),
           updated_at = now()
       WHERE id = $1 AND current_generation = $2 AND status = 'DELETED'`,
      [app.id, app.current_generation],
    );
    if (locked.rowCount !== 1) throw staleRemoval();
    if (removed) {
      const inserted = await client.query(
        `INSERT INTO secure_transmission_application_tombstones (
           application_id, application_generation, hexdns_change_id, hexdns_source_generation,
           fqdn, record_type, expected_values, expected_ttl, removed_observed_at,
           evidence_reference, correlation_id
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (application_id) DO NOTHING`,
        [app.id, Number(requestEvent.generation), removalChangeId, Number(tombstone.sourceGeneration),
          request.fqdn, request.record_type, request.values ?? [], Number(request.ttl), tombstone.observedAt,
          tombstone.evidenceReference, correlationId],
      );
      if (inserted.rowCount !== 1) throw staleRemoval();
      const retired = await client.query(
        `UPDATE applications
         SET status = 'RETIRED', secure_transmission_retired_at = COALESCE(secure_transmission_retired_at, now()), updated_at = now()
         WHERE id = $1 AND current_generation = $2 AND status = 'DELETED'`,
        [app.id, app.current_generation],
      );
      if (retired.rowCount !== 1) throw staleRemoval();
    }
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ($1, $2, $3, $4, $5)`,
      [removed ? "application.hexdns_application_record_retired" : "application.hexdns_application_record_removal_pending", actor, correlationId, app.id, {
        status,
        generation: Number(requestEvent.generation),
        removal_change_id: removalChangeId,
        tombstone_source_generation: tombstone.sourceGeneration ?? null,
        no_broad_dns_admin_fallback: true,
        generic_record_crud_substitute_allowed: false,
      }],
    );
    await client.query("COMMIT");
    if (!removed) {
      throw Object.assign(new Error("HexDNS authoritative and resolver removal tombstone is pending"), {
        code: "hexdns_application_record_tombstone_pending",
        retryable: true,
      });
    }
    return {
      statusCode: 200,
      body: {
        dns_cleanup: {
          application_id: app.id,
          generation: Number(requestEvent.generation),
          status,
          provider: "HexDNS",
          mode: "HEXDNS_APPLICATION_RECORD_LIVE",
          change_id: removalChangeId,
          correlation_id: correlationId,
          contains_live_hexdns_evidence: true,
          generic_record_crud_substitute_allowed: false,
        },
      },
    };
  } catch (error) {
    if (error.code !== "hexdns_application_record_tombstone_pending") {
      await client.query("ROLLBACK").catch(() => {});
    }
    throw error;
  } finally {
    client.release();
  }
}

async function latestApplicationRetirementApproval(pool, app, actor) {
  const result = await pool.query(
    `SELECT details->'approval_context' AS approval_context
     FROM audit_events
     WHERE application_id = $1 AND action = 'application.deleted'
     ORDER BY created_at DESC
     LIMIT 1`,
    [app.id],
  );
  const approval = result.rows[0]?.approval_context;
  if (approval?.approved_by) {
    return {
      approvalId: safeEvidenceLabel(approval.approval_reference ?? approval.signature_or_approval_reference ?? `retirement-${app.id}`),
      approvedBy: safeEvidenceLabel(approval.approved_by),
      ...(approval.approved_at ? { approvedAt: new Date(approval.approved_at).toISOString() } : {}),
      reason: "approved HexShield application retirement",
    };
  }
  if (["dev", "development", "lab", "local", "test", "ci"].includes(String(app.environment).toLowerCase())) {
    return { approvalId: "dev-local-policy", approvedBy: safeEvidenceLabel(actor), reason: "non-production application retirement" };
  }
  return null;
}

export async function recordManualDnsObservation(pool, applicationId, input = {}, headers = {}, { observer = null, actor = "api", authorization = null } = {}) {
  const idempotency = requireIdempotencyKey(headers);
  if (!idempotency.ok) {
    return { statusCode: 400, body: errorBody(idempotency.code, idempotency.error) };
  }
  const fields = validateObjectFields(input, ["fqdn", "record_type", "values", "authoritative", "approval"]);
  if (!fields.ok) {
    return { statusCode: 400, body: errorBody(fields.code, fields.error, { field_count: fields.field_count }) };
  }
  const app = await findApplication(pool, applicationId);
  if (!app) {
    return { statusCode: 404, body: errorBody("application_not_found", "application not found") };
  }
  const requestEvent = await latestManualDnsRequest(pool, app.id, app.current_generation);
  if (!requestEvent) {
    return { statusCode: 409, body: errorBody("manual_dns_request_required", "manual DNS request is required before recording observation") };
  }

  const trusted = await getTrustedManualDnsObservation({ app, manualRequest: requestEvent.evidence, observer });
  if (!trusted.ok) {
    return { statusCode: trusted.statusCode, body: errorBody(trusted.code, trusted.error) };
  }

  const evaluation = evaluateManualDnsObservation(app, requestEvent.evidence, input, {
    trustedObservation: trusted.observation,
  });
  const evidence = {
    mode: APPLICATION_DNS_MODES.MANUAL_DNS_WITH_INDEPENDENT_VERIFICATION,
    request: requestEvent.evidence,
    caller_assertion: evaluation.caller_assertion,
    observation: evaluation.observed,
    result: evaluation.ok ? "PASS" : "FAIL",
    failures: evaluation.failures,
    trusted_observer: trusted.provenance,
    limitation: "authoritative DNS observation is obtained by a trusted observer for manual onboarding, not accepted from caller assertion and not HexDNS application-record API deployment",
  };
  const correlationId = normalizePublicCorrelationId(headers["x-correlation-id"], randomUUID);
  const action = "manual_dns.observe";
  const resource = `application:${app.id}:generation:${app.current_generation}`;
  const contentDigest = applicationMutationDigest({
    action,
    application: app,
    generation: app.current_generation,
    request: {
      fqdn: evaluation.observed.fqdn,
      record_type: evaluation.observed.record_type,
      values: evaluation.observed.values,
      authoritative: evaluation.observed.authoritative,
    },
  });
  const authorizationResult = authorizeApplicationMutation({
    actor,
    authorization,
    action,
    application: app,
    generation: app.current_generation,
    contentDigest,
    approval: input.approval,
  });
  if (!authorizationResult.ok) {
    await recordApplicationMutationDenied(pool, {
      actor,
      correlationId,
      application: app,
      action,
      resource,
      generation: app.current_generation,
      contentDigest,
      authorizationResult,
    });
    return { statusCode: 403, body: errorBody(authorizationResult.code, "manual DNS observation is not authorized", { reason: authorizationResult.reason }) };
  }
  const storageKey = scopedIdempotencyStorageKey(idempotency.value, { actor, action, resource });
  const hash = requestHash({
    operation: "manual_dns_observation",
    application_id: app.id,
    generation: app.current_generation,
    approval_context: authorizationResult.approval_context,
    idempotency_context: {
      actor,
      action,
      resource,
    },
    caller_assertion: evaluation.caller_assertion,
  });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existingKey = await client.query("SELECT request_hash, response_body, status_code FROM idempotency_keys WHERE key = $1 FOR UPDATE", [
      storageKey,
    ]);
    if (existingKey.rowCount > 0) {
      const row = existingKey.rows[0];
      if (row.request_hash !== hash) {
        await client.query("ROLLBACK");
        await recordIdempotencyConflict(pool, {
          actor,
          correlationId,
          applicationId: app.id,
          action,
          resource,
          generation: app.current_generation,
        });
        return { statusCode: 409, body: errorBody("idempotency_key_conflict", "idempotency key was used with a different request") };
      }
      await client.query("COMMIT");
      return { statusCode: row.status_code, body: row.response_body };
    }
    await client.query(
      `INSERT INTO application_activation_events (
        application_id, generation, event_type, status, evidence, correlation_id
       )
       VALUES ($1, $2, 'manual_dns_observation', $3, $4, $5)`,
      [app.id, app.current_generation, evaluation.status, evidence, correlationId],
    );
    if (evaluation.ok) {
      await client.query(
        `UPDATE applications
         SET status = $2, updated_at = now()
         WHERE id = $1`,
        [app.id, APPLICATION_DNS_STATUS.DNS_OBSERVED],
      );
      await client.query(
        `UPDATE application_generations
         SET status = $3
         WHERE application_id = $1 AND generation = $2`,
        [app.id, app.current_generation, APPLICATION_DNS_STATUS.DNS_OBSERVED],
      );
      await queueAutomaticCertificateRequestsAfterDnsObserved(client, app, app.current_generation, {
        actor,
        correlationId,
      });
    }
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.manual_dns_observed', $1, $2, $3, $4)`,
      [actor, correlationId, app.id, {
        status: evaluation.status,
        generation: app.current_generation,
        failures: evaluation.failures,
        approval_context: authorizationResult.approval_context,
        content_digest: contentDigest,
      }],
    );
    const statusCode = evaluation.ok ? 202 : 422;
    const body = {
      dns_observation: {
        application_id: app.id,
        generation: app.current_generation,
        status: evaluation.status,
        result: evaluation.ok ? "PASS" : "FAIL",
        failures: evaluation.failures,
        correlation_id: correlationId,
      },
    };
    await client.query("INSERT INTO idempotency_keys (key, request_hash, response_body, status_code) VALUES ($1, $2, $3, $4)", [
      storageKey,
      hash,
      body,
      statusCode,
    ]);
    await client.query("COMMIT");
    return { statusCode, body };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export function resolveGatewayDnsTarget(gatewayCluster, { gatewayDnsTargets = null, env = process.env } = {}) {
  const cluster = String(gatewayCluster ?? "").trim().toLowerCase();
  if (!cluster) {
    return null;
  }
  const configuredTargets = gatewayDnsTargets ?? parseGatewayDnsTargetsEnv(env);
  const configured = configuredTargets?.[cluster];
  const target = configured ?? DEFAULT_GATEWAY_TARGETS[cluster];
  if (!target) {
    return null;
  }
  return {
    record_type: normalizeRecordType(target.record_type ?? target.recordType),
    target: normalizeDnsValue(target.target),
    ttl: Number(target.ttl ?? 60),
  };
}

export async function queueAutomaticCertificateRequestsAfterDnsObserved(client, app, generation, {
  actor = "worker",
  correlationId = randomUUID(),
} = {}) {
  const pending = await client.query(
    `SELECT cr.id
     FROM certificate_requests cr
     WHERE cr.application_id = $1
       AND cr.application_generation = $2
       AND cr.profile_id = 'gateway-server'
       AND cr.identity_type = 'dns'
       AND cr.identity_id = $3
       AND cr.status IN ('REQUESTED', 'FAILED')
       AND NOT EXISTS (
         SELECT 1
         FROM outbox_events event
         WHERE event.topic = 'certificate.requested'
           AND event.aggregate_id = cr.id
           AND event.status IN ('PENDING', 'PROCESSING', 'FAILED_RETRYABLE')
       )
     ORDER BY cr.created_at ASC`,
    [app.id, generation, app.domain],
  );
  for (const row of pending.rows) {
    await client.query(
      `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
       VALUES ('certificate.requested', 'certificate_request', $1, $2)`,
      [row.id, {
        certificate_request_id: row.id,
        application_id: app.id,
        application_generation: generation,
        correlation_id: correlationId,
      }],
    );
  }
  if (pending.rowCount > 0) {
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('certificate.reconcile_requested_after_dns_observed', $1, $2, $3, $4)`,
      [actor, correlationId, app.id, {
        generation,
        request_ids: pending.rows.map((row) => row.id),
        automatic_onboarding: true,
      }],
    );
  }
  return { queued: pending.rowCount, request_ids: pending.rows.map((row) => row.id) };
}

function parseGatewayDnsTargetsEnv(env) {
  const json = env.HEXSHIELD_GATEWAY_DNS_TARGETS_JSON ?? env.HEXSHIELD_GATEWAY_DNS_TARGETS;
  if (json) {
    try {
      const parsed = JSON.parse(json);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return Object.fromEntries(Object.entries(parsed).map(([key, value]) => [
          String(key).trim().toLowerCase(),
          value,
        ]));
      }
    } catch {
      return null;
    }
  }
  const prefix = "HEXSHIELD_GATEWAY_DNS_TARGET_";
  const records = {};
  for (const [key, value] of Object.entries(env)) {
    if (!key.startsWith(prefix) || !key.endsWith("_TARGET")) {
      continue;
    }
    const clusterKey = key.slice(prefix.length, -"_TARGET".length);
    const cluster = clusterKey.toLowerCase().replaceAll("_", "-");
    records[cluster] = {
      target: value,
      record_type: env[`${prefix}${clusterKey}_RECORD_TYPE`] ?? env[`${prefix}${clusterKey}_TYPE`] ?? "A",
      ttl: env[`${prefix}${clusterKey}_TTL`] ?? 60,
    };
  }
  return Object.keys(records).length > 0 ? records : null;
}

function validateGatewayDnsTarget(recordType, target) {
  if (recordType === "A" && !IPV4_PATTERN.test(target)) {
    return { ok: false, error: "A application records require an IPv4 gateway target" };
  }
  if (recordType === "CNAME" && !DOMAIN_PATTERN.test(target)) {
    return { ok: false, error: "CNAME application records require a DNS gateway target" };
  }
  if (!["A", "CNAME"].includes(recordType)) {
    return { ok: false, error: "application record_type must be A or CNAME" };
  }
  return { ok: true };
}

function buildHexDnsApplicationRecordRequest(app, input = {}, {
  actor,
  correlationId,
  serviceIdentity,
  now,
  gatewayDnsTargets = null,
  env = process.env,
}) {
  const planned = resolveGatewayDnsTarget(app.gateway_cluster, { gatewayDnsTargets, env });
  if (!planned) {
    return {
      ok: false,
      statusCode: 422,
      code: "hexdns_application_record_gateway_unapproved",
      error: `no approved gateway DNS target exists for gateway cluster ${app.gateway_cluster}`,
    };
  }
  const requestedType = normalizeRecordType(input.record_type ?? planned.record_type);
  const requestedTarget = normalizeDnsValue(input.target ?? planned.target);
  const expectedTarget = normalizeDnsValue(planned.target);
  const ttl = Number(input.ttl ?? planned.ttl);
  const fqdn = normalizeDnsValue(app.domain);
  const zone = normalizeDnsValue(input.zone ?? deriveZone(fqdn));
  if (requestedType !== planned.record_type) {
    return {
      ok: false,
      statusCode: 400,
      code: "hexdns_application_record_type_invalid",
      error: `record_type must be ${planned.record_type}`,
    };
  }
  const targetValidation = validateGatewayDnsTarget(requestedType, requestedTarget);
  if (!targetValidation.ok) {
    return {
      ok: false,
      statusCode: 400,
      code: "hexdns_application_record_gateway_target_invalid",
      error: targetValidation.error,
    };
  }
  if (requestedTarget !== expectedTarget) {
    return {
      ok: false,
      statusCode: 400,
      code: "hexdns_application_record_gateway_values_unapproved",
      error: "target must match the approved Envoy gateway target",
    };
  }
  if (requestedTarget === normalizeDnsValue(app.backend_identity) || requestedTarget === backendUrlHost(app.backend_url)) {
    return {
      ok: false,
      statusCode: 400,
      code: "hexdns_application_record_backend_target_forbidden",
      error: "application DNS target must not point at the backend",
    };
  }
  if (!Number.isInteger(ttl) || ttl < 30 || ttl > 3600) {
    return {
      ok: false,
      statusCode: 400,
      code: "hexdns_application_record_ttl_invalid",
      error: "ttl must be between 30 and 3600 seconds",
    };
  }
  if (requestedType === "CNAME" && input.cname_approved !== true) {
    return {
      ok: false,
      statusCode: 400,
      code: "hexdns_application_record_cname_approval_required",
      error: "CNAME application records require cname_approved=true",
    };
  }
  const values = [requestedTarget];
  const requestExpiresAt = validIsoTime(input.request_expires_at)
    ? new Date(input.request_expires_at).toISOString()
    : new Date(now().getTime() + 15 * 60 * 1000).toISOString();
  const request = {
    serviceIdentity: safeEvidenceLabel(serviceIdentity),
    applicationId: safeEvidenceLabel(app.id),
    applicationGeneration: String(app.current_generation),
    applicationOwner: safeEvidenceLabel(app.owner ?? app.application_owner ?? actor),
    environment: safeEvidenceLabel(app.environment ?? "unknown"),
    site: safeEvidenceLabel(app.site ?? "unknown"),
    zone,
    fqdn,
    recordType: requestedType,
    values,
    gatewayClusterId: safeEvidenceLabel(app.gateway_cluster),
    approvedGatewayVIPs: values,
    ttl,
    correlationId,
    requestExpiresAt,
    ...(requestedType === "CNAME" ? { cnameApproved: true } : {}),
  };
  return {
    ok: true,
    request,
    public_request: {
      application_id: app.id,
      application_generation: app.current_generation,
      application_owner: app.owner ?? app.application_owner ?? actor,
      environment: app.environment,
      site: app.site,
      zone,
      fqdn,
      record_type: requestedType,
      values,
      gateway_cluster_id: app.gateway_cluster,
      approved_gateway_vips: values,
      ttl,
      request_expires_at: requestExpiresAt,
    },
  };
}

function applicationRecordApprovalContext({ actor, input, authorizationResult }) {
  const approved = authorizationResult.approval_context;
  if (approved) {
    return {
      approvalId: safeEvidenceLabel(input.approval?.approval_reference ?? input.approval?.signature_or_approval_reference ?? "approval-reference-present"),
      approvedBy: safeEvidenceLabel(approved.approved_by),
      approvedAt: approved.approved_at,
      reason: "authorized production-like application DNS deployment",
    };
  }
  return {
    approvalId: "dev-local-policy",
    approvedBy: safeEvidenceLabel(actor),
    reason: "non-production HexShield application DNS automation",
  };
}

function statusFromApplicationRecordResult(result = {}) {
  if (result.containsLiveHexDnsEvidence === true || result.authoritativeVerification === "observed") {
    return APPLICATION_DNS_STATUS.DNS_OBSERVED;
  }
  if (String(result.agentStatus ?? "").includes("pending")) {
    return APPLICATION_DNS_STATUS.WAITING_HEXDNS_AGENT;
  }
  if (String(result.authoritativeVerification ?? "").includes("pending")) {
    return APPLICATION_DNS_STATUS.WAITING_AUTHORITATIVE_VERIFICATION;
  }
  return APPLICATION_DNS_STATUS.WAITING_HEXDNS_APPROVAL;
}

function statusFromApplicationRecordObservation({ change = {}, observedState = {}, authoritativeVerification = {} } = {}) {
  if (
    authoritativeVerification.containsLiveHexDnsEvidence === true ||
    authoritativeVerification.authoritativeVerification === "observed" ||
    observedState.containsLiveHexDnsEvidence === true ||
    observedState.authoritativeVerification === "observed"
  ) {
    return APPLICATION_DNS_STATUS.DNS_OBSERVED;
  }
  if (String(change.agentStatus ?? observedState.agentStatus ?? "").includes("pending")) {
    return APPLICATION_DNS_STATUS.WAITING_HEXDNS_AGENT;
  }
  if (String(authoritativeVerification.authoritativeVerification ?? observedState.authoritativeVerification ?? "").includes("pending")) {
    return APPLICATION_DNS_STATUS.WAITING_AUTHORITATIVE_VERIFICATION;
  }
  if (
    authoritativeVerification.retryable === true ||
    observedState.retryable === true ||
    change.retryable === true
  ) {
    return APPLICATION_DNS_STATUS.WAITING_AUTHORITATIVE_VERIFICATION;
  }
  return APPLICATION_DNS_STATUS.WAITING_HEXDNS_APPROVAL;
}

function applicationRecordStateEvidence(result = {}) {
  return {
    operation: result.operation,
    request_id: result.requestId,
    change_id: result.changeId,
    delivery_status: result.deliveryStatus,
    agent_status: result.agentStatus,
    applied_status: result.appliedStatus,
    authoritative_verification: result.authoritativeVerification,
    convergence_state: result.convergenceState,
    drift_result: result.driftResult,
    failure_code: result.failureCode,
    retryable: result.retryable === true,
    contains_live_hexdns_evidence: result.containsLiveHexDnsEvidence === true,
    request_accepted_is_live_proof: false,
    generic_record_crud_substitute_allowed: false,
  };
}

async function readExistingIdempotency(pool, storageKey) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existingKey = await client.query("SELECT request_hash, response_body, status_code FROM idempotency_keys WHERE key = $1 FOR UPDATE", [
      storageKey,
    ]);
    await client.query("COMMIT");
    return existingKey.rowCount > 0 ? existingKey.rows[0] : null;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

function normalizeRecordType(value) {
  return String(value ?? "").trim().toUpperCase();
}

function normalizeObservationAssertion(observation = {}) {
  return {
    fqdn: normalizeDnsValue(observation.fqdn),
    record_type: normalizeRecordType(observation.record_type),
    values: normalizeValues(observation.values),
    authoritative: observation.authoritative === true,
  };
}

function normalizeTrustedObservation(observation = {}) {
  const normalized = normalizeObservationAssertion(observation);
  return {
    ...normalized,
    observed_at: validIsoTime(observation.observed_at) ? new Date(observation.observed_at).toISOString() : null,
    source: safeEvidenceLabel(observation.source ?? "trusted_dns_observer"),
    resolver_id: safeEvidenceLabel(observation.resolver_id ?? "hexshield-trusted-observer"),
    evidence_digest: safeEvidenceLabel(observation.evidence_digest ?? ""),
  };
}

async function getTrustedManualDnsObservation({ app, manualRequest, observer }) {
  if (!observer || (typeof observer !== "function" && typeof observer.observe !== "function")) {
    return {
      ok: false,
      statusCode: 503,
      code: "trusted_dns_observer_required",
      error: "trusted DNS observer is required before manual DNS observation can advance activation",
    };
  }
  const context = {
    application_id: app.id,
    generation: app.current_generation,
    fqdn: manualRequest.fqdn,
    record_type: manualRequest.record_type,
    expected_values: [manualRequest.target],
    zone: manualRequest.zone,
  };
  const result = await (typeof observer === "function" ? observer(context) : observer.observe(context));
  if (!result || result.ok === false) {
    return {
      ok: false,
      statusCode: Number(result?.statusCode) || 503,
      code: result?.code ?? "trusted_dns_observer_failed",
      error: result?.error ?? "trusted DNS observer failed",
    };
  }
  const observation = normalizeTrustedObservation(result.observation ?? result);
  return {
    ok: true,
    observation,
    provenance: {
      source: observation.source,
      resolver_id: observation.resolver_id,
      observed_at: observation.observed_at,
      evidence_digest: observation.evidence_digest || requestHash({
        source: observation.source,
        resolver_id: observation.resolver_id,
        fqdn: observation.fqdn,
        record_type: observation.record_type,
        values: observation.values,
        authoritative: observation.authoritative,
      }),
    },
  };
}

function sameDnsValues(left, right) {
  const leftSet = new Set(left);
  const rightSet = new Set(right);
  return leftSet.size === rightSet.size && [...leftSet].every((value) => rightSet.has(value));
}

function validIsoTime(value) {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function safeEvidenceLabel(value) {
  return String(value ?? "").trim().replace(/[^a-zA-Z0-9_.:-]/g, "_").slice(0, 128);
}

function normalizeDnsValue(value) {
  const normalized = String(value ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!DOMAIN_PATTERN.test(normalized) && !IPV4_PATTERN.test(normalized)) {
    return normalized;
  }
  return normalized;
}

function normalizeValues(values) {
  if (!Array.isArray(values)) {
    return [];
  }
  return values.map(normalizeDnsValue).filter((value) => value);
}

function backendUrlHost(url) {
  try {
    return normalizeDnsValue(new URL(url).hostname);
  } catch {
    return "";
  }
}

function deriveZone(fqdn) {
  const labels = String(fqdn).split(".").filter(Boolean);
  return labels.length >= 2 ? labels.slice(-2).join(".") : fqdn;
}

async function findApplication(pool, id) {
  const result = await pool.query("SELECT * FROM applications WHERE id = $1", [id]);
  return result.rowCount === 0 ? null : result.rows[0];
}

async function latestManualDnsRequest(pool, applicationId, generation) {
  const result = await pool.query(
    `SELECT *
     FROM application_activation_events
     WHERE application_id = $1
       AND generation = $2
       AND event_type = 'manual_dns_request'
       AND status = 'DNS_MANUAL_ACTION_REQUIRED'
     ORDER BY created_at DESC
     LIMIT 1`,
    [applicationId, generation],
  );
  return result.rowCount === 0 ? null : result.rows[0];
}

async function latestHexDnsApplicationRecordRequest(pool, applicationId, generation = undefined) {
  const generationFilter = generation === undefined || generation === null
    ? ""
    : "       AND generation = $2\n";
  const params = generation === undefined || generation === null
    ? [applicationId]
    : [applicationId, generation];
  const result = await pool.query(
    `SELECT *
     FROM application_activation_events
     WHERE application_id = $1
${generationFilter}       AND event_type = 'hexdns_application_record_request'
     ORDER BY generation DESC, created_at DESC
     LIMIT 1`,
    params,
  );
  return result.rowCount === 0 ? null : result.rows[0];
}
