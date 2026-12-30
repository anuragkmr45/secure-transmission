import { randomUUID } from "node:crypto";
import { requestHash } from "./db.js";
import { errorBody, validateObjectFields } from "./api-contract.js";
import { normalizePublicCorrelationId, normalizePublicIdempotencyKey, recordIdempotencyConflict, scopedIdempotencyStorageKey } from "./idempotency.js";
import { applicationMutationDigest, authorizeApplicationMutation, recordApplicationMutationDenied } from "./mutation-authorization.js";
import { isSupportedEnvironment } from "../policy/profiles.js";

const DOMAIN_PATTERN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;
const IPV4_PATTERN = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const CONTROL_PLANE_ID_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const BACKEND_TRANSPORT_MODES = new Set(["HTTP_LEGACY", "HTTPS", "MTLS"]);
const TERMINAL_APPLICATION_STATUSES = new Set(["DELETED", "RETIRED"]);

export function validateApplicationInput(input) {
  const fields = validateObjectFields(input, [
    "domain",
    "name",
    "environment",
    "site",
    "gateway_cluster",
    "backend_identity",
    "backend_url",
    "backend_transport_mode",
    "backendTransportMode",
    "health_check_path",
    "healthCheckPath",
    "backend_isolation_mode",
    "backendIsolationMode",
    "approval",
  ]);
  if (!fields.ok) {
    return { ok: false, statusCode: 400, error: fields.error, code: fields.code, field_count: fields.field_count };
  }
  const required = ["domain", "environment", "site", "gateway_cluster", "backend_url"];
  for (const field of required) {
    if (typeof input[field] !== "string" || input[field].trim() === "") {
      return { ok: false, statusCode: 400, error: `${field} is required`, code: "application_field_required" };
    }
  }
  if (!DOMAIN_PATTERN.test(input.domain)) {
    return { ok: false, statusCode: 400, error: "domain must be a valid DNS name", code: "application_domain_invalid" };
  }
  const environment = normalizeEnvironment(input.environment);
  if (!environment.ok) {
    return environment;
  }
  const site = normalizeControlPlaneId(input.site, "site");
  if (!site.ok) {
    return site;
  }
  const gatewayCluster = normalizeControlPlaneId(input.gateway_cluster, "gateway_cluster");
  if (!gatewayCluster.ok) {
    return gatewayCluster;
  }
  const backend = validateBackendConfig(input);
  if (!backend.ok) {
    return backend;
  }
  const healthCheckPath = normalizeHealthCheckPath(input.health_check_path ?? input.healthCheckPath ?? "/");
  if (!healthCheckPath.ok) {
    return healthCheckPath;
  }
  const backendIsolationMode = normalizeBackendIsolationMode(input.backend_isolation_mode ?? input.backendIsolationMode ?? "disabled");
  if (!backendIsolationMode.ok) {
    return backendIsolationMode;
  }
  return {
    ok: true,
    normalized: {
      environment: environment.value,
      site: site.value,
      gateway_cluster: gatewayCluster.value,
      name: normalizeApplicationName(input.name ?? input.domain),
      backend_url: backend.backend_url,
      backend_identity: backend.backend_identity,
      backend_scheme: backend.backend_scheme,
      backend_host: backend.backend_host,
      backend_port: backend.backend_port,
      backend_transport_mode: backend.backend_transport_mode,
      health_check_path: healthCheckPath.value,
      backend_isolation_mode: backendIsolationMode.value,
    },
  };
}

function normalizeEnvironment(value) {
  const normalized = String(value).trim().toLowerCase();
  if (!isSupportedEnvironment(normalized)) {
    return {
      ok: false,
      statusCode: 400,
      error: "environment must be one of dev, lab, stage, or prod",
      code: "application_environment_invalid",
    };
  }
  return { ok: true, value: normalized };
}

function normalizeControlPlaneId(value, field) {
  const normalized = String(value).trim().toLowerCase();
  if (!CONTROL_PLANE_ID_PATTERN.test(normalized)) {
    return {
      ok: false,
      statusCode: 400,
      error: `${field} must be a DNS-label style identifier`,
      code: `${field}_invalid`,
    };
  }
  return { ok: true, value: normalized };
}

export function validateBackendUrl(value, backendIdentity) {
  return validateBackendConfig({
    backend_url: value,
    backend_identity: backendIdentity,
    backend_transport_mode: backendIdentity ? undefined : "HTTP_LEGACY",
  });
}

export function validateBackendConfig(input = {}) {
  let parsed;
  try {
    parsed = new URL(input.backend_url);
  } catch {
    return { ok: false, statusCode: 400, error: "backend_url must be an absolute http or https URL", code: "backend_url_invalid" };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, statusCode: 400, error: "backend_url must use http or https", code: "backend_url_scheme_invalid" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, statusCode: 400, error: "backend_url must not include credentials", code: "backend_url_credentials_forbidden" };
  }
  if (parsed.hash) {
    return { ok: false, statusCode: 400, error: "backend_url must not include a fragment", code: "backend_url_fragment_forbidden" };
  }
  if (parsed.search) {
    return { ok: false, statusCode: 400, error: "backend_url must not include a query string", code: "backend_url_query_forbidden" };
  }
  if (parsed.pathname !== "/" && parsed.pathname !== "") {
    return { ok: false, statusCode: 400, error: "backend_url path must be /", code: "backend_url_path_forbidden" };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!isBackendHost(hostname)) {
    return { ok: false, statusCode: 400, error: "backend_url host must be a DNS name or IPv4 address", code: "backend_url_host_invalid" };
  }
  const protocol = parsed.protocol.slice(0, -1);
  const port = normalizeBackendPort(parsed.port, protocol);
  if (!isValidBackendPort(port)) {
    return { ok: false, statusCode: 400, error: "backend_url port must be between 1 and 65535", code: "backend_url_port_invalid" };
  }
  const requestedMode = normalizeBackendTransportMode(input.backend_transport_mode ?? input.backendTransportMode, protocol);
  if (!requestedMode.ok) {
    return requestedMode;
  }
  if (protocol === "http" && requestedMode.value !== "HTTP_LEGACY") {
    return { ok: false, statusCode: 400, error: "http backends require backend_transport_mode HTTP_LEGACY", code: "backend_transport_mode_required" };
  }
  if (protocol === "https" && requestedMode.value === "HTTP_LEGACY") {
    return { ok: false, statusCode: 400, error: "HTTP_LEGACY mode requires an http backend_url", code: "backend_transport_mode_mismatch" };
  }

  const suppliedIdentity = input.backend_identity ?? input.backendIdentity;
  const backendIdentity = normalizeBackendIdentity(suppliedIdentity, hostname, requestedMode.value);
  if (!backendIdentity.ok) {
    return backendIdentity;
  }
  if (requestedMode.value !== "HTTP_LEGACY" && hostname !== backendIdentity.value) {
    return { ok: false, statusCode: 400, error: "backend_url host must match backend_identity for HTTPS/mTLS backends", code: "backend_url_identity_mismatch" };
  }

  return {
    ok: true,
    value: parsed.toString(),
    backend_url: parsed.toString(),
    backend_identity: backendIdentity.value,
    backend_scheme: protocol,
    backend_host: hostname,
    backend_port: port,
    backend_transport_mode: requestedMode.value,
  };
}

export async function registerApplication(pool, input, headers = {}, { actor = "api", authorization = null } = {}) {
  const validation = validateApplicationInput(input);
  if (!validation.ok) {
    return { statusCode: validation.statusCode, body: errorBody(validation.code, validation.error) };
  }

  const idempotency = normalizePublicIdempotencyKey(headers["idempotency-key"]);
  if (!idempotency.ok) {
    return { statusCode: 400, body: errorBody(idempotency.code, idempotency.error) };
  }

  const normalized = {
    domain: input.domain.toLowerCase(),
    name: validation.normalized.name,
    environment: validation.normalized.environment,
    site: validation.normalized.site,
    gateway_cluster: validation.normalized.gateway_cluster,
    backend_identity: validation.normalized.backend_identity,
    backend_url: validation.normalized.backend_url,
    backend_scheme: validation.normalized.backend_scheme,
    backend_host: validation.normalized.backend_host,
    backend_port: validation.normalized.backend_port,
    backend_transport_mode: validation.normalized.backend_transport_mode,
    health_check_path: validation.normalized.health_check_path,
    backend_isolation_mode: validation.normalized.backend_isolation_mode,
  };
  const action = "applications.register";
  const generation = 1;
  const resource = `application:${normalized.domain}:generation:${generation}`;
  const correlationId = normalizePublicCorrelationId(headers["x-correlation-id"], randomUUID);
  const contentDigest = applicationMutationDigest({
    action,
    application: normalized,
    generation,
    request: normalized,
  });
  const authorizationResult = authorizeApplicationMutation({
    actor,
    authorization,
    action,
    application: normalized,
    generation,
    contentDigest,
    approval: input.approval,
  });
  if (!authorizationResult.ok) {
    await recordApplicationMutationDenied(pool, {
      actor,
      correlationId,
      application: normalized,
      action,
      resource,
      generation,
      contentDigest,
      authorizationResult,
    });
    return { statusCode: 403, body: errorBody(authorizationResult.code, "application mutation is not authorized", { reason: authorizationResult.reason }) };
  }
  const storageKey = scopedIdempotencyStorageKey(idempotency.value, { actor, action, resource });
  const hash = requestHash({
    ...normalized,
    approval_context: authorizationResult.approval_context,
    idempotency_context: {
      actor,
      action,
      resource,
    },
  });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [
      storageKey,
    ]);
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
          action,
          resource,
          generation,
        });
        return { statusCode: 409, body: errorBody("idempotency_key_conflict", "idempotency key was used with a different request") };
      }
      await client.query("COMMIT");
      return { statusCode: row.status_code, body: row.response_body };
    }

    const inserted = await client.query(
      `INSERT INTO applications (
        domain, name, environment, site, gateway_cluster, backend_identity,
        backend_url, backend_scheme, backend_host, backend_port,
        backend_transport_mode, health_check_path, backend_isolation_mode, status
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'VALIDATED')
       RETURNING *`,
      [
        normalized.domain,
        normalized.name,
        normalized.environment,
        normalized.site,
        normalized.gateway_cluster,
        normalized.backend_identity,
        normalized.backend_url,
        normalized.backend_scheme,
        normalized.backend_host,
        normalized.backend_port,
        normalized.backend_transport_mode,
        normalized.health_check_path,
        normalized.backend_isolation_mode,
      ],
    );
    const app = inserted.rows[0];

    await client.query(
      `INSERT INTO application_generations (application_id, generation, desired_state, status)
       VALUES ($1, 1, $2, 'VALIDATED')
       ON CONFLICT (application_id, generation) DO NOTHING`,
      [app.id, normalized],
    );
    const automaticCertificate = await client.query(
      `INSERT INTO certificate_requests (
        application_id, application_generation, profile_id, identity_type,
        identity_id, subject, sans, status, correlation_id, idempotency_key
       )
       VALUES ($1, 1, 'gateway-server', 'dns', $2, $2, $3, 'REQUESTED', $4, $5)
       ON CONFLICT (idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
       RETURNING *`,
      [app.id, app.domain, [app.domain], correlationId, `${idempotency.value}:auto-certificate`],
    );
    await client.query(
      `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
       VALUES ('application.registered', 'application', $1, $2)`,
      [app.id, { application_id: app.id, domain: app.domain, generation: app.current_generation, correlation_id: correlationId }],
    );
    if (automaticCertificate.rowCount > 0) {
      await client.query(
        `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
         VALUES ('certificate.requested', 'certificate_request', $1, $2)`,
        [automaticCertificate.rows[0].id, {
          certificate_request_id: automaticCertificate.rows[0].id,
          application_id: app.id,
          application_generation: app.current_generation,
          correlation_id: correlationId,
        }],
      );
    }
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('application.registered', $1, $2, $3, $4)`,
      [actor, correlationId, app.id, {
        domain: app.domain,
        generation: app.current_generation,
        approval_context: authorizationResult.approval_context,
        content_digest: contentDigest,
      }],
    );
    if (automaticCertificate.rowCount > 0) {
      await client.query(
        `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
         VALUES ('certificate.requested', $1, $2, $3, $4)`,
        [actor, correlationId, app.id, {
          request_id: automaticCertificate.rows[0].id,
          profile_id: "gateway-server",
          subject: app.domain,
          automatic_onboarding: true,
          approval_context: authorizationResult.approval_context,
          content_digest: contentDigest,
        }],
      );
    }

    const body = {
      application: mapApplication(app),
      certificate_request: automaticCertificate.rowCount > 0 ? mapCertificateRequest(automaticCertificate.rows[0]) : null,
      correlation_id: correlationId,
    };
    await client.query("INSERT INTO idempotency_keys (key, request_hash, response_body, status_code) VALUES ($1, $2, $3, 201)", [
      storageKey,
      hash,
      body,
    ]);
    await client.query("COMMIT");
    return { statusCode: 201, body };
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") {
      return { statusCode: 409, body: errorBody("application_domain_conflict", "application domain already exists") };
    }
    throw error;
  } finally {
    client.release();
  }
}

export async function listApplications(pool, { limit = 100, cursor = null } = {}) {
  const pageSize = normalizePageSize(limit);
  const decodedCursor = decodeApplicationCursor(cursor);
  const params = [pageSize + 1];
  let cursorClause = "";
  if (decodedCursor) {
    params.push(decodedCursor.created_at, decodedCursor.id);
    cursorClause = "WHERE (created_at, id) < ($2::timestamptz, $3::uuid)";
  }
  const result = await pool.query(
    `SELECT *
     FROM applications
     ${cursorClause}
     ORDER BY created_at DESC, id DESC
     LIMIT $1`,
    params,
  );
  const hasMore = result.rows.length > pageSize;
  const rows = result.rows.slice(0, pageSize);
  const last = rows.at(-1);
  return {
    applications: rows.map(mapApplication),
    pagination: {
      limit: pageSize,
      has_more: hasMore,
      next_cursor: hasMore && last ? encodeApplicationCursor(last) : null,
    },
  };
}

export async function getApplication(pool, id) {
  const result = await pool.query("SELECT * FROM applications WHERE id = $1", [id]);
  if (result.rowCount === 0) {
    return null;
  }
  return mapApplication(result.rows[0]);
}

export async function updateApplication(pool, applicationId, input = {}, headers = {}, { actor = "api", authorization = null } = {}) {
  const fields = validateObjectFields(input, [
    "name",
    "environment",
    "site",
    "gateway_cluster",
    "backend_identity",
    "backend_url",
    "backend_transport_mode",
    "backendTransportMode",
    "health_check_path",
    "healthCheckPath",
    "backend_isolation_mode",
    "backendIsolationMode",
    "approval",
  ]);
  if (!fields.ok) {
    return { statusCode: 400, body: errorBody(fields.code, fields.error, { field_count: fields.field_count }) };
  }
  const idempotency = normalizePublicIdempotencyKey(headers["idempotency-key"]);
  if (!idempotency.ok) {
    return { statusCode: 400, body: errorBody(idempotency.code, idempotency.error) };
  }
  const app = await findApplicationForMutation(pool, applicationId);
  if (!app) {
    return { statusCode: 404, body: errorBody("application_not_found", "application not found") };
  }
  if (TERMINAL_APPLICATION_STATUSES.has(app.status)) {
    return { statusCode: 409, body: errorBody("application_deleted", "deleted applications cannot be updated") };
  }
  const requestedBackendTransportMode = input.backend_transport_mode ?? input.backendTransportMode ?? app.backend_transport_mode;
  const backendIdentitySupplied = Object.hasOwn(input, "backend_identity");
  const merged = {
    domain: app.domain,
    name: input.name ?? app.name ?? app.domain,
    environment: input.environment ?? app.environment,
    site: input.site ?? app.site,
    gateway_cluster: input.gateway_cluster ?? app.gateway_cluster,
    backend_identity: backendIdentitySupplied || requestedBackendTransportMode !== "HTTP_LEGACY" ? (input.backend_identity ?? app.backend_identity) : undefined,
    backend_url: input.backend_url ?? app.backend_url,
    backend_transport_mode: requestedBackendTransportMode,
    health_check_path: input.health_check_path ?? input.healthCheckPath ?? app.health_check_path ?? "/",
    backend_isolation_mode: input.backend_isolation_mode ?? input.backendIsolationMode ?? app.backend_isolation_mode ?? "disabled",
  };
  const validation = validateApplicationInput(merged);
  if (!validation.ok) {
    return { statusCode: validation.statusCode, body: errorBody(validation.code, validation.error) };
  }
  const normalized = {
    domain: app.domain,
    name: validation.normalized.name,
    environment: validation.normalized.environment,
    site: validation.normalized.site,
    gateway_cluster: validation.normalized.gateway_cluster,
    backend_identity: validation.normalized.backend_identity,
    backend_url: validation.normalized.backend_url,
    backend_scheme: validation.normalized.backend_scheme,
    backend_host: validation.normalized.backend_host,
    backend_port: validation.normalized.backend_port,
    backend_transport_mode: validation.normalized.backend_transport_mode,
    health_check_path: validation.normalized.health_check_path,
    backend_isolation_mode: validation.normalized.backend_isolation_mode,
  };
  return mutateApplicationLifecycle(pool, app, {
    action: "application.update",
    eventTopic: "application.registered",
    eventStatus: "VALIDATED",
    responseStatusCode: 200,
    idempotencyKey: idempotency.value,
    headers,
    actor,
    authorization,
    approval: input.approval,
    updateFields: normalized,
    auditAction: "application.updated",
  });
}

export async function disableApplication(pool, applicationId, input = {}, headers = {}, { actor = "api", authorization = null } = {}) {
  return setApplicationLifecycleStatus(pool, applicationId, input, headers, {
    actor,
    authorization,
    action: "application.disable",
    auditAction: "application.disabled",
    eventTopic: "application.disabled",
    eventStatus: "DISABLED",
    targetStatus: "DISABLED",
  });
}

export async function enableApplication(pool, applicationId, input = {}, headers = {}, { actor = "api", authorization = null } = {}) {
  const app = await findApplicationForMutation(pool, applicationId);
  if (!app) {
    return { statusCode: 404, body: errorBody("application_not_found", "application not found") };
  }
  if (TERMINAL_APPLICATION_STATUSES.has(app.status)) {
    return { statusCode: 409, body: errorBody("application_deleted", "deleted applications cannot be enabled") };
  }
  return setApplicationLifecycleStatus(pool, applicationId, input, headers, {
    actor,
    authorization,
    action: "application.enable",
    auditAction: "application.enabled",
    eventTopic: "application.registered",
    eventStatus: "VALIDATED",
    targetStatus: "VALIDATED",
    prefetchedApplication: app,
  });
}

export async function deleteApplication(pool, applicationId, input = {}, headers = {}, { actor = "api", authorization = null } = {}) {
  return setApplicationLifecycleStatus(pool, applicationId, input, headers, {
    actor,
    authorization,
    action: "application.delete",
    auditAction: "application.deleted",
    eventTopic: "application.deleted",
    eventStatus: "DELETED",
    targetStatus: "DELETED",
  });
}

export async function reconcileApplication(pool, applicationId, input = {}, headers = {}, { actor = "api", authorization = null } = {}) {
  const fields = validateObjectFields(input, ["approval"]);
  if (!fields.ok) {
    return { statusCode: 400, body: errorBody(fields.code, fields.error, { field_count: fields.field_count }) };
  }
  const idempotency = normalizePublicIdempotencyKey(headers["idempotency-key"]);
  if (!idempotency.ok) {
    return { statusCode: 400, body: errorBody(idempotency.code, idempotency.error) };
  }
  const app = await findApplicationForMutation(pool, applicationId);
  if (!app) {
    return { statusCode: 404, body: errorBody("application_not_found", "application not found") };
  }
  const eventTopic = app.status === "DISABLED"
    ? "application.disabled"
    : app.status === "DELETED"
      ? "application.deleted"
      : "application.registered";
  return mutateApplicationLifecycle(pool, app, {
    action: "application.reconcile",
    eventTopic,
    eventStatus: app.status,
    responseStatusCode: 202,
    idempotencyKey: idempotency.value,
    headers,
    actor,
    authorization,
    approval: input.approval,
    auditAction: "application.reconcile_requested",
    generationMode: "current",
  });
}

async function setApplicationLifecycleStatus(pool, applicationId, input, headers, {
  actor,
  authorization,
  action,
  auditAction,
  eventTopic,
  eventStatus,
  targetStatus,
  prefetchedApplication = null,
}) {
  const fields = validateObjectFields(input, ["approval"]);
  if (!fields.ok) {
    return { statusCode: 400, body: errorBody(fields.code, fields.error, { field_count: fields.field_count }) };
  }
  const idempotency = normalizePublicIdempotencyKey(headers["idempotency-key"]);
  if (!idempotency.ok) {
    return { statusCode: 400, body: errorBody(idempotency.code, idempotency.error) };
  }
  const app = prefetchedApplication ?? await findApplicationForMutation(pool, applicationId);
  if (!app) {
    return { statusCode: 404, body: errorBody("application_not_found", "application not found") };
  }
  return mutateApplicationLifecycle(pool, app, {
    action,
    eventTopic,
    eventStatus,
    responseStatusCode: 202,
    idempotencyKey: idempotency.value,
    headers,
    actor,
    authorization,
    approval: input.approval,
    auditAction,
    targetStatus,
  });
}

async function mutateApplicationLifecycle(pool, app, {
  action,
  eventTopic,
  eventStatus,
  responseStatusCode,
  idempotencyKey,
  headers,
  actor,
  authorization,
  approval = null,
  auditAction,
  updateFields = null,
  targetStatus = null,
  generationMode = "next",
}) {
  const generation = generationMode === "current" ? Number(app.current_generation) : Number(app.current_generation) + 1;
  const effective = {
    ...app,
    ...(updateFields ?? {}),
    status: targetStatus ?? eventStatus,
    current_generation: generation,
  };
  const resource = `application:${app.id}:generation:${generation}`;
  const idempotencyResource = `application:${app.id}`;
  const correlationId = normalizePublicCorrelationId(headers["x-correlation-id"], randomUUID);
  const mutationRequest = {
    action,
    update: updateFields,
    status: targetStatus ?? null,
  };
  const contentDigest = applicationMutationDigest({
    action,
    application: effective,
    generation,
    request: mutationRequest,
  });
  const authorizationResult = authorizeApplicationMutation({
    actor,
    authorization,
    action,
    application: effective,
    generation,
    contentDigest,
    approval,
  });
  if (!authorizationResult.ok) {
    await recordApplicationMutationDenied(pool, {
      actor,
      correlationId,
      application: app,
      action,
      resource,
      generation,
      contentDigest,
      authorizationResult,
    });
    return { statusCode: 403, body: errorBody(authorizationResult.code, "application mutation is not authorized", { reason: authorizationResult.reason }) };
  }
  const storageKey = scopedIdempotencyStorageKey(idempotencyKey, { actor, action, resource: idempotencyResource });
  const hash = requestHash({
    application_id: app.id,
    mutation: mutationRequest,
    approval_context: authorizationResult.approval_context,
    idempotency_context: {
      actor,
      action,
      resource: idempotencyResource,
    },
  });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [storageKey]);
    const existingKey = await client.query("SELECT request_hash, response_body, status_code FROM idempotency_keys WHERE key = $1 FOR UPDATE", [storageKey]);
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
          generation,
        });
        return { statusCode: 409, body: errorBody("idempotency_key_conflict", "idempotency key was used with a different request") };
      }
      await client.query("COMMIT");
      return { statusCode: row.status_code, body: row.response_body };
    }
    let updated;
    if (updateFields) {
      updated = await client.query(
        `UPDATE applications
         SET name = $2, environment = $3, site = $4, gateway_cluster = $5,
             backend_identity = $6, backend_url = $7, backend_scheme = $8,
             backend_host = $9, backend_port = $10, backend_transport_mode = $11,
             health_check_path = $12, backend_isolation_mode = $13,
             status = 'VALIDATED', current_generation = $14,
             last_probe_at = NULL, last_probe_status = NULL, last_probe_summary = '{}'::jsonb,
             last_backend_health_at = NULL, last_backend_health_status = NULL, last_backend_health_summary = '{}'::jsonb,
             updated_at = now()
         WHERE id = $1
         RETURNING *`,
        [
          app.id,
          updateFields.name,
          updateFields.environment,
          updateFields.site,
          updateFields.gateway_cluster,
          updateFields.backend_identity,
          updateFields.backend_url,
          updateFields.backend_scheme,
          updateFields.backend_host,
          updateFields.backend_port,
          updateFields.backend_transport_mode,
          updateFields.health_check_path,
          updateFields.backend_isolation_mode,
          generation,
        ],
      );
    } else if (targetStatus && generationMode !== "current") {
      updated = await client.query(
        `UPDATE applications
         SET status = $2, current_generation = $3,
             last_probe_at = NULL, last_probe_status = NULL, last_probe_summary = '{}'::jsonb,
             last_backend_health_at = NULL, last_backend_health_status = NULL, last_backend_health_summary = '{}'::jsonb,
             updated_at = now()
         WHERE id = $1
         RETURNING *`,
        [app.id, targetStatus, generation],
      );
    } else {
      updated = { rows: [app], rowCount: 1 };
    }
    const row = updated.rows[0];
    const previousGatewayCluster = updateFields && updateFields.gateway_cluster !== app.gateway_cluster
      ? app.gateway_cluster
      : null;
    if (generationMode !== "current") {
      await client.query(
        `INSERT INTO application_generations (application_id, generation, desired_state, status)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (application_id, generation) DO UPDATE
         SET desired_state = EXCLUDED.desired_state,
             status = EXCLUDED.status`,
        [app.id, generation, applicationDesiredState(row), eventStatus],
      );
    }
    await client.query(
      `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
       VALUES ($1, 'application', $2, $3)`,
      [eventTopic, app.id, {
        application_id: app.id,
        domain: app.domain,
        generation,
        previous_generation: app.current_generation,
        ...(previousGatewayCluster ? { previous_gateway_cluster: previousGatewayCluster } : {}),
        status: row.status,
        correlation_id: correlationId,
      }],
    );
    const certificateRequeue = eventTopic === "application.registered"
      ? await ensureAutomaticCertificateRequestQueued(client, row, generation, {
          actor,
          correlationId,
          contentDigest,
          approvalContext: authorizationResult.approval_context,
        })
      : { queued: false };
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ($1, $2, $3, $4, $5)`,
      [auditAction, actor, correlationId, app.id, {
        generation,
        previous_generation: app.current_generation,
        previous_gateway_cluster: previousGatewayCluster,
        gateway_cluster: row.gateway_cluster,
        status: row.status,
        event_topic: eventTopic,
        certificate_request_id: certificateRequeue.request_id ?? null,
        certificate_reconcile_queued: certificateRequeue.queued === true,
        approval_context: authorizationResult.approval_context,
        content_digest: contentDigest,
      }],
    );
    const body = {
      application: mapApplication(row),
      reconciliation: {
        queued: true,
        topic: eventTopic,
        generation,
        status: eventStatus,
      },
      certificate_reconcile: {
        queued: certificateRequeue.queued === true,
        request_id: certificateRequeue.request_id ?? null,
        reason: certificateRequeue.reason,
      },
      correlation_id: correlationId,
    };
    await client.query("INSERT INTO idempotency_keys (key, request_hash, response_body, status_code) VALUES ($1, $2, $3, $4)", [
      storageKey,
      hash,
      body,
      responseStatusCode,
    ]);
    await client.query("COMMIT");
    return { statusCode: responseStatusCode, body };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function ensureAutomaticCertificateRequestQueued(client, app, generation, {
  actor,
  correlationId,
  contentDigest,
  approvalContext,
} = {}) {
  const validCertificate = await client.query(
    `SELECT id
     FROM certificate_versions
     WHERE application_id = $1
       AND application_generation = $2
       AND profile_id = 'gateway-server'
       AND identity_id = $3
       AND status IN ('ISSUED', 'DEPLOYED')
       AND not_after > now()
     ORDER BY issued_at DESC
     LIMIT 1`,
    [app.id, generation, app.domain],
  );
  if (validCertificate.rowCount > 0) {
    return { queued: false, reason: "valid_certificate_exists" };
  }

  const request = await upsertAutomaticCertificateRequest(client, app, generation, correlationId);
  const activeOutbox = await client.query(
    `SELECT id
     FROM outbox_events
     WHERE topic = 'certificate.requested'
       AND aggregate_id = $1
       AND status IN ('PENDING', 'PROCESSING', 'FAILED_RETRYABLE')
     LIMIT 1`,
    [request.id],
  );
  if (activeOutbox.rowCount > 0) {
    return { queued: false, request_id: request.id, reason: "certificate_request_already_queued" };
  }

  await client.query(
    `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
     VALUES ('certificate.requested', 'certificate_request', $1, $2)`,
    [request.id, {
      certificate_request_id: request.id,
      application_id: app.id,
      application_generation: generation,
      correlation_id: correlationId,
    }],
  );
  await client.query(
    `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
     VALUES ('certificate.reconcile_requested', $1, $2, $3, $4)`,
    [actor, correlationId, app.id, {
      request_id: request.id,
      profile_id: "gateway-server",
      subject: app.domain,
      generation,
      automatic_onboarding: true,
      approval_context: approvalContext,
      content_digest: contentDigest,
    }],
  );
  return { queued: true, request_id: request.id, reason: "certificate_request_queued" };
}

async function upsertAutomaticCertificateRequest(client, app, generation, correlationId) {
  const existing = await client.query(
    `SELECT *
     FROM certificate_requests
     WHERE application_id = $1
       AND application_generation = $2
       AND profile_id = 'gateway-server'
       AND identity_type = 'dns'
       AND identity_id = $3
       AND status IN ('REQUESTED', 'ISSUING', 'FAILED')
     ORDER BY created_at DESC
     LIMIT 1
     FOR UPDATE`,
    [app.id, generation, app.domain],
  );
  if (existing.rowCount > 0) {
    const request = existing.rows[0];
    if (request.status === "FAILED") {
      const reset = await client.query(
        `UPDATE certificate_requests
         SET status = 'REQUESTED',
             failure_code = NULL,
             failure_reason = NULL,
             updated_at = now()
         WHERE id = $1
         RETURNING *`,
        [request.id],
      );
      return reset.rows[0];
    }
    return request;
  }

  const idempotencyKey = `auto-certificate:${app.id}:generation:${generation}:gateway-server`;
  const result = await client.query(
    `INSERT INTO certificate_requests (
       application_id, application_generation, profile_id, identity_type,
       identity_id, subject, sans, status, correlation_id, idempotency_key
     )
     VALUES ($1, $2, 'gateway-server', 'dns', $3, $3, $4, 'REQUESTED', $5, $6)
     ON CONFLICT (idempotency_key) WHERE idempotency_key IS NOT NULL DO UPDATE
     SET status = CASE
           WHEN certificate_requests.status = 'FAILED' THEN 'REQUESTED'
           ELSE certificate_requests.status
         END,
         failure_code = CASE
           WHEN certificate_requests.status = 'FAILED' THEN NULL
           ELSE certificate_requests.failure_code
         END,
         failure_reason = CASE
           WHEN certificate_requests.status = 'FAILED' THEN NULL
           ELSE certificate_requests.failure_reason
         END,
         updated_at = now()
     RETURNING *`,
    [app.id, generation, app.domain, [app.domain], correlationId, idempotencyKey],
  );
  return result.rows[0];
}

function mapApplication(row) {
  return {
    id: row.id,
    name: row.name ?? row.domain,
    domain: row.domain,
    environment: row.environment,
    site: row.site,
    gateway_cluster: row.gateway_cluster,
    backend_identity: row.backend_identity,
    backend_url: row.backend_url,
    backend_scheme: row.backend_scheme ?? inferBackendUrl(row.backend_url).protocol,
    backend_host: row.backend_host ?? inferBackendUrl(row.backend_url).hostname,
    backend_port: row.backend_port ?? inferBackendUrl(row.backend_url).port,
    backend_transport_mode: row.backend_transport_mode ?? (inferBackendUrl(row.backend_url).protocol === "http" ? "HTTP_LEGACY" : "MTLS"),
    health_check_path: row.health_check_path ?? "/",
    backend_isolation_mode: row.backend_isolation_mode ?? "disabled",
    status: row.status,
    current_generation: row.current_generation,
    last_probe_at: row.last_probe_at,
    last_probe_status: row.last_probe_status,
    last_probe_summary: row.last_probe_summary,
    last_backend_health_at: row.last_backend_health_at,
    last_backend_health_status: row.last_backend_health_status,
    last_backend_health_summary: row.last_backend_health_summary,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function mapCertificateRequest(row) {
  return {
    id: row.id,
    application_id: row.application_id,
    application_generation: row.application_generation,
    profile_id: row.profile_id,
    identity_type: row.identity_type,
    identity_id: row.identity_id,
    subject: row.subject,
    sans: row.sans,
    status: row.status,
    correlation_id: row.correlation_id,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

async function findApplicationForMutation(pool, id) {
  const result = await pool.query("SELECT * FROM applications WHERE id = $1", [id]);
  return result.rowCount === 0 ? null : result.rows[0];
}

function applicationDesiredState(row) {
  return {
    domain: row.domain,
    name: row.name ?? row.domain,
    environment: row.environment,
    site: row.site,
    gateway_cluster: row.gateway_cluster,
    backend_identity: row.backend_identity,
    backend_url: row.backend_url,
    backend_scheme: row.backend_scheme ?? inferBackendUrl(row.backend_url).protocol,
    backend_host: row.backend_host ?? inferBackendUrl(row.backend_url).hostname,
    backend_port: row.backend_port ?? inferBackendUrl(row.backend_url).port,
    backend_transport_mode: row.backend_transport_mode ?? (inferBackendUrl(row.backend_url).protocol === "http" ? "HTTP_LEGACY" : "MTLS"),
    health_check_path: row.health_check_path ?? "/",
    backend_isolation_mode: row.backend_isolation_mode ?? "disabled",
    status: row.status,
    generation: row.current_generation,
  };
}

function isBackendHost(value) {
  return DOMAIN_PATTERN.test(value) || IPV4_PATTERN.test(value);
}

function normalizeBackendPort(port, protocol) {
  if (port) {
    return Number(port);
  }
  return protocol === "http" ? 80 : 443;
}

function isValidBackendPort(port) {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function normalizeBackendTransportMode(value, protocol) {
  const normalized = String(value ?? (protocol === "http" ? "" : "MTLS")).trim().toUpperCase().replaceAll("-", "_");
  if (!normalized) {
    return { ok: false, statusCode: 400, error: "backend_transport_mode is required for http backends", code: "backend_transport_mode_required" };
  }
  if (!BACKEND_TRANSPORT_MODES.has(normalized)) {
    return { ok: false, statusCode: 400, error: "backend_transport_mode must be HTTP_LEGACY, HTTPS, or MTLS", code: "backend_transport_mode_invalid" };
  }
  return { ok: true, value: normalized };
}

function normalizeBackendIdentity(value, hostname, transportMode) {
  const raw = String(value ?? "").trim().toLowerCase();
  if (transportMode === "HTTP_LEGACY") {
    return { ok: true, value: raw || hostname };
  }
  if (!raw) {
    return { ok: false, statusCode: 400, error: "backend_identity is required for HTTPS/mTLS backends", code: "backend_identity_required" };
  }
  if (!DOMAIN_PATTERN.test(raw)) {
    return { ok: false, statusCode: 400, error: "backend_identity must be a valid DNS name for HTTPS/mTLS backends", code: "backend_identity_invalid" };
  }
  return { ok: true, value: raw };
}

function normalizeHealthCheckPath(value) {
  const path = String(value ?? "/").trim();
  if (!path.startsWith("/") || path.includes("#") || path.includes("?") || path.length > 256) {
    return { ok: false, statusCode: 400, error: "health_check_path must be an absolute path without query or fragment", code: "health_check_path_invalid" };
  }
  return { ok: true, value: path };
}

function normalizeBackendIsolationMode(value) {
  const normalized = String(value ?? "disabled").trim().toLowerCase();
  if (!["disabled", "monitor", "enforced"].includes(normalized)) {
    return { ok: false, statusCode: 400, error: "backend_isolation_mode must be disabled, monitor, or enforced", code: "backend_isolation_mode_invalid" };
  }
  if (normalized === "enforced") {
    return { ok: false, statusCode: 400, error: "backend isolation enforcement is reserved for a future firewall integration", code: "backend_isolation_enforcement_unavailable" };
  }
  return { ok: true, value: normalized };
}

function normalizeApplicationName(value) {
  return String(value ?? "").trim().replaceAll(/\s+/g, " ").slice(0, 120) || null;
}

function inferBackendUrl(value) {
  try {
    const parsed = new URL(value);
    return {
      protocol: parsed.protocol.slice(0, -1),
      hostname: parsed.hostname.toLowerCase(),
      port: normalizeBackendPort(parsed.port, parsed.protocol.slice(0, -1)),
    };
  } catch {
    return { protocol: "https", hostname: "", port: 443 };
  }
}

function normalizePageSize(limit) {
  const value = Number(limit);
  if (!Number.isInteger(value) || value < 1 || value > 200) {
    throw Object.assign(new Error("limit must be an integer between 1 and 200"), {
      statusCode: 400,
      code: "pagination_limit_invalid",
    });
  }
  return value;
}

function encodeApplicationCursor(row) {
  return Buffer.from(JSON.stringify({ created_at: row.created_at, id: row.id }), "utf8").toString("base64url");
}

function decodeApplicationCursor(cursor) {
  if (!cursor) {
    return null;
  }
  try {
    const decoded = JSON.parse(Buffer.from(String(cursor), "base64url").toString("utf8"));
    if (!decoded.created_at || !/^[0-9a-f-]{36}$/i.test(decoded.id) || Number.isNaN(Date.parse(decoded.created_at))) {
      throw new Error("invalid cursor");
    }
    return decoded;
  } catch {
    throw Object.assign(new Error("cursor is invalid"), { statusCode: 400, code: "pagination_cursor_invalid" });
  }
}
