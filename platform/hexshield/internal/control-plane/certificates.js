import { randomUUID } from "node:crypto";
import { requestHash } from "./db.js";
import { errorBody, validateObjectFields } from "./api-contract.js";
import { normalizePublicCorrelationId, normalizePublicIdempotencyKey, recordIdempotencyConflict, scopedIdempotencyStorageKey } from "./idempotency.js";
import { applicationMutationDigest, authorizeApplicationMutation, recordApplicationMutationDenied } from "./mutation-authorization.js";

export const CP2_CERTIFICATE_PROFILE = "gateway-server";
export const CP2_CERTIFICATE_STATUS = Object.freeze({
  REQUESTED: "REQUESTED",
  ISSUING: "ISSUING",
  ISSUED: "ISSUED",
  FAILED: "FAILED",
  CANCELLED_APPLICATION_REMOVED: "CANCELLED_APPLICATION_REMOVED",
  RETIRED_AFTER_APPLICATION_REMOVAL: "RETIRED_AFTER_APPLICATION_REMOVAL",
});

const DOMAIN_PATTERN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;

export async function requestApplicationCertificate(pool, applicationId, input = {}, headers = {}, { actor = "api", authorization = null } = {}) {
  const idempotency = normalizePublicIdempotencyKey(headers["idempotency-key"]);
  if (!idempotency.ok) {
    return { statusCode: 400, body: errorBody(idempotency.code, idempotency.error) };
  }

  const fields = validateObjectFields(input, ["profile_id", "profileId", "identity_id", "identityId", "subject", "approval"]);
  if (!fields.ok) {
    return { statusCode: 400, body: errorBody(fields.code, fields.error, { field_count: fields.field_count }) };
  }

  const app = await findApplication(pool, applicationId);
  if (!app) {
    return { statusCode: 404, body: errorBody("application_not_found", "application not found") };
  }

  const profileId = input.profile_id ?? input.profileId ?? CP2_CERTIFICATE_PROFILE;
  const identity = normalizeDnsName(input.identity_id ?? input.identityId ?? input.subject ?? app.domain);
  const validation = validateCertificateRequest({ app, profileId, identity });
  if (!validation.ok) {
    return { statusCode: 400, body: errorBody(validation.code, validation.error) };
  }

  const normalized = {
    application_id: app.id,
    application_generation: app.current_generation,
    profile_id: profileId,
    identity_type: "dns",
    identity_id: identity,
    subject: identity,
    sans: [identity],
  };
  const action = "certificate.request";
  const resource = `application:${app.id}:generation:${app.current_generation}`;
  const correlationId = normalizePublicCorrelationId(headers["x-correlation-id"], randomUUID);
  const contentDigest = applicationMutationDigest({
    action,
    application: app,
    generation: app.current_generation,
    request: normalized,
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
    return { statusCode: 403, body: errorBody(authorizationResult.code, "certificate request is not authorized", { reason: authorizationResult.reason }) };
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

    const inserted = await client.query(
      `INSERT INTO certificate_requests (
        application_id, application_generation, profile_id, identity_type,
        identity_id, subject, sans, status, correlation_id, idempotency_key
       )
       VALUES ($1, $2, $3, 'dns', $4, $5, $6, 'REQUESTED', $7, $8)
       RETURNING *`,
      [
        app.id,
        app.current_generation,
        profileId,
        identity,
        identity,
        [identity],
        correlationId,
        idempotency.value,
      ],
    );
    const request = inserted.rows[0];

    await client.query(
      `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
       VALUES ('certificate.requested', 'certificate_request', $1, $2)`,
      [request.id, { certificate_request_id: request.id, application_id: app.id, correlation_id: correlationId }],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('certificate.requested', $1, $2, $3, $4)`,
      [actor, correlationId, app.id, {
        request_id: request.id,
        profile_id: profileId,
        subject: identity,
        approval_context: authorizationResult.approval_context,
        content_digest: contentDigest,
      }],
    );

    const body = { certificate_request: mapCertificateRequest(request), correlation_id: correlationId };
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

export async function listCertificateCenter(pool) {
  const result = await pool.query(`
    SELECT
      cr.*,
      app.domain AS application_domain,
      cv.id AS certificate_id,
      cv.issuer_id,
      cv.serial_number,
      cv.fingerprint,
      cv.not_before,
      cv.not_after,
      cv.status AS certificate_status,
      cv.issued_at,
      cv.trust_bundle_version
    FROM certificate_requests cr
    JOIN applications app ON app.id = cr.application_id
    LEFT JOIN certificate_versions cv ON cv.request_id = cr.id
    ORDER BY cr.created_at DESC
  `);

  return { certificates: result.rows.map(mapCertificateCenterRow) };
}

export async function findCertificateRequest(pool, requestId) {
  const result = await pool.query(
    `SELECT cr.*, app.domain AS application_domain
     FROM certificate_requests cr
     JOIN applications app ON app.id = cr.application_id
     WHERE cr.id = $1`,
    [requestId],
  );
  return result.rowCount === 0 ? null : result.rows[0];
}

export async function markCertificateRequestIssuing(client, requestId) {
  await client.query(
    "UPDATE certificate_requests SET status = 'ISSUING', updated_at = now() WHERE id = $1 AND status IN ('REQUESTED', 'FAILED')",
    [requestId],
  );
}

export async function markCertificateRequestFailed(client, requestId, { code, reason, details = {}, retryable = false } = {}) {
  const updated = await client.query(
    `UPDATE certificate_requests
     SET status = 'FAILED', failure_code = $2, failure_reason = $3, updated_at = now()
     WHERE id = $1
     RETURNING *`,
    [requestId, code, reason],
  );
  const request = updated.rows?.[0];
  if (!request?.application_id || !request?.application_generation) {
    return;
  }
  const failure = certificateFailureActivationEvidence({ request, code, reason, details, retryable });
  await client.query(
    `INSERT INTO application_activation_events (
      application_id, generation, event_type, status, evidence, correlation_id
     )
     VALUES ($1, $2, 'certificate_failed', 'FAILED', $3, $4)`,
    [
      request.application_id,
      request.application_generation,
      failure,
      request.correlation_id ?? `certificate-failed:${request.id}`,
    ],
  );
}

function certificateFailureActivationEvidence({ request, code, reason, details = {}, retryable = false }) {
  const managerCode = safeEvidenceText(details.managerCode ?? details.manager_code);
  const externalGate = safeEvidenceText(details.externalGate ?? details.external_gate);
  return {
    request_id: request.id,
    application_id: request.application_id,
    generation: request.application_generation,
    profile_id: request.profile_id,
    identity_id: request.identity_id,
    failure: {
      code: safeEvidenceText(code),
      reason: safeEvidenceText(reason),
      retryable: Boolean(retryable),
      manager_code: managerCode,
      external_gate: externalGate,
      blocked_external: Boolean(details.blockedExternal ?? details.blocked_external ?? externalGate),
    },
    raw_private_key_returned: false,
    raw_dns01_value_returned: false,
  };
}

function safeEvidenceText(value) {
  const text = String(value ?? "").trim();
  if (!text) {
    return null;
  }
  return text.replace(/[^a-zA-Z0-9 ._:-]/g, "_").slice(0, 240);
}

export async function retireApplicationCertificatesForRemoval(client, applicationId, {
  actor = "worker",
  correlationId = randomUUID(),
} = {}) {
  const cancelledRequests = await client.query(
    `UPDATE certificate_requests
     SET status = 'CANCELLED_APPLICATION_REMOVED',
         failure_code = NULL,
         failure_reason = NULL,
         updated_at = now()
     WHERE application_id = $1
       AND status IN ('REQUESTED', 'ISSUING', 'FAILED')
     RETURNING id, application_generation, profile_id, identity_id`,
    [applicationId],
  );
  const retiredVersions = await client.query(
    `UPDATE certificate_versions
     SET status = 'RETIRED_AFTER_APPLICATION_REMOVAL'
     WHERE application_id = $1
       AND status IN ('ISSUED', 'DEPLOYED')
     RETURNING id, application_generation, profile_id, identity_id, serial_number`,
    [applicationId],
  );
  const cancelledRenewals = await client.query(
    `UPDATE certificate_renewal_jobs
     SET status = 'CANCELLED_APPLICATION_REMOVED'
     WHERE application_id = $1
       AND status IN ('SCHEDULED', 'FAILED_RETRYABLE', 'ISSUING')
     RETURNING id, certificate_id`,
    [applicationId],
  );
  if (cancelledRequests.rowCount > 0 || retiredVersions.rowCount > 0 || cancelledRenewals.rowCount > 0) {
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('certificate.application_removed_cleanup', $1, $2, $3, $4)`,
      [actor, correlationId, applicationId, {
        cancelled_request_count: cancelledRequests.rowCount,
        retired_certificate_count: retiredVersions.rowCount,
        cancelled_renewal_count: cancelledRenewals.rowCount,
        cancelled_request_ids: cancelledRequests.rows.map((row) => row.id),
        retired_certificate_ids: retiredVersions.rows.map((row) => row.id),
        cancelled_renewal_job_ids: cancelledRenewals.rows.map((row) => row.id),
      }],
    );
  }
  return {
    cancelled_request_count: cancelledRequests.rowCount,
    retired_certificate_count: retiredVersions.rowCount,
    cancelled_renewal_count: cancelledRenewals.rowCount,
  };
}

export async function persistIssuedCertificate(client, request, issued) {
  const runtimeCertificatePath = issued.liveCertificatePath ?? issued.certificatePath;
  const runtimeChainPath = issued.liveChainPath ?? issued.liveCertificatePath ?? issued.chainPath;
  const runtimeKeyReference = issued.liveKeyPath ? `file:${issued.liveKeyPath}` : issued.keyReference;
  await client.query(
    `UPDATE certificate_requests
     SET status = 'ISSUED', key_reference = $2, failure_code = NULL, failure_reason = NULL, updated_at = now()
     WHERE id = $1`,
    [request.id, runtimeKeyReference],
  );
  const inserted = await client.query(
    `INSERT INTO certificate_versions (
      request_id, application_id, application_generation, profile_id,
      identity_type, identity_id, issuer_id, serial_number, fingerprint,
      subject, sans, not_before, not_after, status, key_reference,
      trust_bundle_version, certificate_pem_path, chain_pem_path, issued_at,
      correlation_id
    )
    VALUES ($1, $2, $3, $4, 'dns', $5, $6, $7, $8, $9, $10, $11, $12,
      'ISSUED', $13, $14, $15, $16, $17, $18)
    ON CONFLICT (request_id) DO NOTHING
    RETURNING *`,
    [
      request.id,
      request.application_id,
      request.application_generation,
      request.profile_id,
      request.identity_id,
      issued.issuer,
      issued.serialNumber,
      issued.fingerprint,
      issued.subject,
      issued.sans,
      issued.notBefore,
      issued.notAfter,
      runtimeKeyReference,
      issued.trustBundleVersion,
      runtimeCertificatePath,
      runtimeChainPath,
      issued.issuedAt,
      request.correlation_id,
    ],
  );
  const certificate = inserted.rows[0] ?? (await client.query("SELECT * FROM certificate_versions WHERE request_id = $1", [request.id])).rows[0];
  await scheduleRenewalJob(client, certificate);
  await recordCertificateIssuedActivation(client, request, certificate, issued);
  return mapCertificateVersion(certificate);
}

async function recordCertificateIssuedActivation(client, request, certificate, issued) {
  const evidence = {
    request_id: request.id,
    certificate_id: certificate.id,
    application_id: request.application_id,
    generation: request.application_generation,
    profile_id: request.profile_id,
    identity_id: request.identity_id,
    serial_number: certificate.serial_number,
    fingerprint: certificate.fingerprint,
    not_after: certificate.not_after,
    trust_bundle_version: certificate.trust_bundle_version ?? issued.trustBundleVersion,
    runtime_artifacts_published: Boolean(issued.liveCertificatePath && issued.liveKeyPath),
    gateway_secret_name: `${request.identity_id}/gateway-server`,
    raw_private_key_returned: false,
    raw_dns01_value_returned: false,
  };
  await client.query(
    `INSERT INTO application_activation_events (
      application_id, generation, event_type, status, evidence, correlation_id
     )
     VALUES ($1, $2, 'certificate_issued', 'CERTIFICATE_ISSUED', $3, $4)`,
    [request.application_id, request.application_generation, evidence, request.correlation_id],
  );
  await client.query(
    `UPDATE application_generations
     SET desired_state = desired_state || $3::jsonb,
         status = CASE
           WHEN status IN ('DNS_OBSERVED', 'ACTIVE', 'BACKEND_UNREACHABLE') THEN status
           ELSE 'CERTIFICATE_ISSUED'
         END
     WHERE application_id = $1 AND generation = $2`,
    [
      request.application_id,
      request.application_generation,
      {
        certificate: {
          status: "CERTIFICATE_ISSUED",
          request_id: request.id,
          certificate_id: certificate.id,
          identity_id: request.identity_id,
          gateway_secret_name: `${request.identity_id}/gateway-server`,
          runtime_artifacts_published: evidence.runtime_artifacts_published,
        },
      },
    ],
  );
  await client.query(
    `UPDATE applications
     SET status = CASE
           WHEN status IN ('DNS_OBSERVED', 'ACTIVE', 'BACKEND_UNREACHABLE') THEN status
           ELSE 'CERTIFICATE_ISSUED'
         END,
         updated_at = now()
     WHERE id = $1`,
    [request.application_id],
  );
}

async function scheduleRenewalJob(client, certificate) {
  const dueAt = new Date(certificate.not_after);
  dueAt.setUTCDate(dueAt.getUTCDate() - 30);
  const jitterSeconds = deterministicJitterSeconds(certificate.id);
  dueAt.setUTCSeconds(dueAt.getUTCSeconds() - jitterSeconds);
  await client.query(
    `INSERT INTO certificate_renewal_jobs (certificate_id, application_id, due_at, jitter_seconds)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (certificate_id) DO NOTHING`,
    [certificate.id, certificate.application_id, dueAt.toISOString(), jitterSeconds],
  );
}

async function findApplication(pool, id) {
  const result = await pool.query("SELECT * FROM applications WHERE id = $1", [id]);
  return result.rowCount === 0 ? null : result.rows[0];
}

export function validateCertificateRequest({ app, profileId, identity }) {
  if (profileId !== CP2_CERTIFICATE_PROFILE) {
    return { ok: false, error: "unsupported certificate profile", code: "certificate_profile_invalid" };
  }
  if (!DOMAIN_PATTERN.test(identity)) {
    return { ok: false, error: "identity_id must be a DNS name", code: "certificate_identity_invalid" };
  }
  if (identity !== app.domain) {
    return { ok: false, error: "gateway-server certificate identity must match the application domain", code: "certificate_identity_mismatch" };
  }
  return { ok: true };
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
    failure_code: row.failure_code,
    failure_reason: row.failure_reason,
    correlation_id: row.correlation_id,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function mapCertificateVersion(row) {
  return {
    id: row.id,
    request_id: row.request_id,
    application_id: row.application_id,
    application_generation: row.application_generation,
    profile_id: row.profile_id,
    identity_type: row.identity_type,
    identity_id: row.identity_id,
    issuer_id: row.issuer_id,
    serial_number: row.serial_number,
    fingerprint: row.fingerprint,
    subject: row.subject,
    sans: row.sans,
    not_before: row.not_before,
    not_after: row.not_after,
    status: row.status,
    key_reference: row.key_reference,
    trust_bundle_version: row.trust_bundle_version,
    certificate_pem_path: row.certificate_pem_path,
    chain_pem_path: row.chain_pem_path,
    issued_at: row.issued_at,
    correlation_id: row.correlation_id,
  };
}

function mapCertificateCenterRow(row) {
  const notAfter = row.not_after ? new Date(row.not_after) : null;
  const daysRemaining = notAfter ? Math.ceil((notAfter.getTime() - Date.now()) / (24 * 60 * 60 * 1000)) : null;
  const status = row.certificate_status ?? row.status;
  return {
    request_id: row.id,
    certificate_id: row.certificate_id,
    application_id: row.application_id,
    application_domain: row.application_domain,
    profile: row.profile_id,
    subject: row.subject,
    approved_domain: row.identity_id,
    issuer: row.issuer_id,
    serial_number: row.serial_number,
    fingerprint: row.fingerprint,
    valid_from: row.not_before,
    expiry_date: row.not_after,
    days_remaining: daysRemaining,
    lifecycle_status: status,
    last_issuance_attempt: row.updated_at,
    current_failure: row.failure_code ? { code: row.failure_code, reason: row.failure_reason } : null,
    next_safe_action: nextSafeAction(status),
  };
}

function nextSafeAction(status) {
  if (status === "DEPLOYED") {
    return "Wait for independent probe verification before treating the application as active";
  }
  if (status === "RETIRED_AFTER_RENEWAL") {
    return "No action required; the renewed certificate replaced this version after gateway ACK";
  }
  if (status === "RETIRED_AFTER_APPLICATION_REMOVAL") {
    return "No action required; the application was removed and gateway cleanup should remove the SDS secret";
  }
  if (status === "CANCELLED_APPLICATION_REMOVED") {
    return "No action required; the application was removed before issuance completed";
  }
  if (status === "ISSUED") {
    return "Wait for SDS delivery, Envoy ACK, and independent probe verification";
  }
  if (status === "FAILED") {
    return "Review the redacted failure and retry issuance";
  }
  if (status === "ISSUING") {
    return "Wait for DNS proof and CA validation";
  }
  return "Wait for the worker to issue the certificate";
}

function normalizeDnsName(value) {
  if (typeof value !== "string") {
    return "";
  }
  return value.trim().toLowerCase().replace(/\.$/, "");
}

function deterministicJitterSeconds(value) {
  let hash = 0;
  for (const char of String(value)) {
    hash = (hash * 31 + char.charCodeAt(0)) % 3600;
  }
  return hash;
}
