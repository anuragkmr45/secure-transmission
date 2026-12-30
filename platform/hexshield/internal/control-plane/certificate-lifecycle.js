import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { recordCertificateSdsAckForApplicationGateway } from "./gateway-deployment.js";

export const DEFAULT_RENEW_BEFORE_DAYS = 30;
export const DEFAULT_MAX_JITTER_SECONDS = 3600;
export const DEFAULT_RATE_LIMIT_PER_SCOPE = 5;

export function computeRenewalSchedule(certificate, {
  renewBeforeDays = DEFAULT_RENEW_BEFORE_DAYS,
  maxJitterSeconds = DEFAULT_MAX_JITTER_SECONDS,
} = {}) {
  const notAfter = normalizeDate(certificate?.not_after ?? certificate?.notAfter, "not_after");
  const certificateId = certificate?.id ?? certificate?.certificate_id;
  if (!certificateId) {
    return { ok: false, reason: "CERTIFICATE_ID_REQUIRED" };
  }
  if (renewBeforeDays < 0 || !Number.isFinite(renewBeforeDays)) {
    return { ok: false, reason: "RENEW_BEFORE_DAYS_INVALID" };
  }
  if (maxJitterSeconds < 0 || !Number.isInteger(maxJitterSeconds)) {
    return { ok: false, reason: "MAX_JITTER_SECONDS_INVALID" };
  }
  const jitterSeconds = deterministicJitterSeconds(certificateId, maxJitterSeconds);
  const dueAt = new Date(notAfter.getTime() - renewBeforeDays * 24 * 60 * 60 * 1000 - jitterSeconds * 1000);
  return {
    ok: true,
    certificate_id: certificateId,
    not_after: notAfter.toISOString(),
    due_at: dueAt.toISOString(),
    renew_before_days: renewBeforeDays,
    jitter_seconds: jitterSeconds,
  };
}

export function selectDueRenewalJobs(jobs = [], {
  now = new Date(),
  limit = 10,
  rateLimitPerScope = DEFAULT_RATE_LIMIT_PER_SCOPE,
} = {}) {
  const observedAt = normalizeDate(now, "now");
  const selected = [];
  const skipped = [];
  const seenCertificates = new Set();
  const scopeCounts = new Map();
  const candidates = [...jobs].sort((left, right) => {
    const leftExpired = Boolean(left.certificate_expired ?? left.expired);
    const rightExpired = Boolean(right.certificate_expired ?? right.expired);
    if (leftExpired !== rightExpired) {
      return leftExpired ? -1 : 1;
    }
    return normalizeDate(left.due_at, "due_at").getTime() - normalizeDate(right.due_at, "due_at").getTime();
  });

  for (const job of candidates) {
    if (selected.length >= limit) {
      skipped.push(skip(job, "LIMIT_REACHED"));
      continue;
    }
    if (!["SCHEDULED", "FAILED_RETRYABLE"].includes(job.status ?? "SCHEDULED")) {
      skipped.push(skip(job, "JOB_STATUS_NOT_ELIGIBLE"));
      continue;
    }
    if (normalizeDate(job.due_at, "due_at") > observedAt && !Boolean(job.certificate_expired ?? job.expired)) {
      skipped.push(skip(job, "NOT_DUE"));
      continue;
    }
    const certificateId = job.certificate_id;
    if (seenCertificates.has(certificateId)) {
      skipped.push(skip(job, "DUPLICATE_CERTIFICATE_JOB"));
      continue;
    }
    const scope = job.rate_limit_scope ?? "default";
    const count = scopeCounts.get(scope) ?? 0;
    if (count >= rateLimitPerScope) {
      skipped.push(skip(job, "RATE_LIMITED"));
      continue;
    }
    seenCertificates.add(certificateId);
    scopeCounts.set(scope, count + 1);
    selected.push({
      ...safeJob(job),
      selected_at: observedAt.toISOString(),
      emergency_replacement: Boolean(job.certificate_expired ?? job.expired),
    });
  }

  return {
    ok: true,
    selected,
    skipped,
    selected_count: selected.length,
    skipped_count: skipped.length,
    rate_limit_per_scope: rateLimitPerScope,
    raw_private_key_returned: false,
  };
}

export function buildRenewalRequest({ job, certificate, correlationId } = {}) {
  if (!job?.id || !certificate?.id) {
    return { ok: false, reason: "JOB_AND_CERTIFICATE_REQUIRED" };
  }
  if (job.certificate_id !== certificate.id) {
    return { ok: false, reason: "JOB_CERTIFICATE_MISMATCH" };
  }
  return {
    ok: true,
    topic: "certificate.renewal.requested",
    idempotency_key: `cert-renewal:${job.id}:${certificate.id}`,
    correlation_id: correlationId ?? `cert-renewal:${job.id}`,
    payload: {
      renewal_job_id: job.id,
      previous_certificate_id: certificate.id,
      correlation_id: correlationId ?? `cert-renewal:${job.id}`,
      application_id: certificate.application_id,
      application_generation: certificate.application_generation,
      profile_id: certificate.profile_id,
      identity_type: certificate.identity_type,
      identity_id: certificate.identity_id,
      subject: certificate.subject,
      sans: certificate.sans,
      force_new_private_key: true,
      overlap_required: true,
      previous_not_after: normalizeDate(certificate.not_after, "not_after").toISOString(),
      previous_serial_number: certificate.serial_number,
      previous_fingerprint: certificate.fingerprint,
    },
    evidence: {
      raw_private_key_returned: false,
      raw_dns01_value_returned: false,
      previous_key_reference_returned: false,
    },
  };
}

export async function processRenewalIssuanceEvent(pool, event, { issuer, workerContext } = {}) {
  if (!issuer || typeof issuer.issueRequest !== "function") {
    throw new Error("renewal issuer is required");
  }
  const payload = event?.payload ?? {};
  const validation = validateRenewalEventPayload(payload);
  if (!validation.ok) {
    throw new Error(`renewal event payload invalid: ${validation.reason}`);
  }

  const request = await createRenewalCertificateRequest(pool, payload);
  if (request.idempotent && request.renewal_job_status === "COMPLETED") {
    return safeRenewalIssuanceResult({
      status: "COMPLETED",
      certificate_request_id: request.certificate_request_id,
      idempotent: true,
    });
  }

  try {
    const issued = await issuer.issueRequest(pool, request.certificate_request_id, workerContext);
    await markRenewalJobIssued(pool, {
      payload,
      certificate_request_id: request.certificate_request_id,
      new_certificate_id: issued?.certificate?.id ?? null,
    });
    return safeRenewalIssuanceResult({
      status: "COMPLETED",
      certificate_request_id: request.certificate_request_id,
      new_certificate_id: issued?.certificate?.id ?? null,
      idempotent: Boolean(issued?.idempotent),
    });
  } catch (error) {
    await markRenewalJobFailed(pool, {
      payload,
      certificate_request_id: request.certificate_request_id,
      error,
    });
    throw error;
  }
}

export async function processRenewedCertificateDeploymentEvent(pool, event, { sdsClient } = {}) {
  if (!sdsClient || typeof sdsClient.rotateRenewedCertificate !== "function") {
    const error = new Error("renewed certificate SDS deployment client is required");
    error.code = "renewed_certificate_sds_client_required";
    error.retryable = true;
    throw error;
  }
  const payload = event?.payload ?? {};
  const certificateId = nonEmpty(payload.new_certificate_id, "new_certificate_id");
  const certificate = await findCertificateVersionForDeployment(pool, certificateId);
  if (!certificate) {
    const error = new Error("renewed certificate version was not found");
    error.code = "renewed_certificate_version_not_found";
    error.retryable = true;
    throw error;
  }
  validateRenewedCertificateForDeployment(certificate);
  await assertCertificateApplicationGenerationCurrent(pool, certificate, payload);
  const secretName = gatewaySecretNameForCertificate(certificate, payload);
  const result = await sdsClient.rotateRenewedCertificate(certificate, { gatewaySecretName: secretName });
  if (!(result?.statusCode === 202 || result?.ok === true)) {
    const error = new Error("renewed certificate SDS deployment was not accepted");
    error.code = "renewed_certificate_sds_deployment_not_accepted";
    error.retryable = true;
    throw error;
  }
  await recordRenewedCertificateDeploymentAccepted(pool, { payload, certificate, result });
  return {
    ok: true,
    statusCode: result?.statusCode ?? null,
    certificate_id: certificate.id,
    serial_number: certificate.serial_number,
    sds_version: result?.body?.version ?? result?.version ?? null,
    raw_private_key_returned: false,
    key_reference_returned: false,
  };
}

export async function processRenewedCertificateGatewayAckEvent(pool, event, { sdsClient } = {}) {
  if (!sdsClient || typeof sdsClient.getSdsState !== "function") {
    const error = new Error("renewed certificate SDS state client is required");
    error.code = "renewed_certificate_sds_state_client_required";
    error.retryable = true;
    throw error;
  }
  const payload = event?.payload ?? {};
  const certificateId = nonEmpty(payload.new_certificate_id, "new_certificate_id");
  const expectedVersion = nonEmpty(payload.expected_sds_version, "expected_sds_version");
  const secretName = nonEmpty(payload.gateway_secret_name) ?? "app.hexshield.test/gateway-server";
  const certificate = await findCertificateVersionForDeployment(pool, certificateId);
  if (!certificate) {
    const error = new Error("renewed certificate version was not found for ACK reconciliation");
    error.code = "renewed_certificate_ack_version_not_found";
    error.retryable = true;
    throw error;
  }
  validateRenewedCertificateForDeployment(certificate, { allowedStatuses: ["ISSUED", "DEPLOYED"] });
  await assertCertificateApplicationGenerationCurrent(pool, certificate, payload);
  const stateResult = await sdsClient.getSdsState();
  const state = stateResult?.body ?? stateResult;
  const secret = state?.secrets?.[secretName] ?? null;
  if (secret?.last_ack_version !== expectedVersion) {
    if (typeof sdsClient.rotateRenewedCertificate === "function") {
      await sdsClient.rotateRenewedCertificate(certificate, { gatewaySecretName: secretName });
    }
    const error = new Error("renewed certificate SDS ACK has not been observed");
    error.code = "renewed_certificate_sds_ack_pending";
    error.retryable = true;
    throw error;
  }
  await recordRenewedCertificateGatewayAck(pool, { payload, certificate, expectedVersion, secretName });
  const applicationGatewayAck = await recordCertificateSdsAckForApplicationGateway(pool, {
    applicationId: payload.application_id,
    generation: payload.application_generation,
    gatewaySecretName: secretName,
    expectedSdsVersion: expectedVersion,
    certificateId: certificate.id,
    serialNumber: certificate.serial_number,
    actor: "worker",
    correlationId: payload.correlation_id,
  });
  return {
    ok: true,
    certificate_id: certificate.id,
    serial_number: certificate.serial_number,
    gateway_secret_name: secretName,
    sds_ack_version: expectedVersion,
    application_gateway_ack: applicationGatewayAck,
    deployed_certificate_is_active_proof: false,
    gateway_ack_observed: true,
    raw_private_key_returned: false,
    key_reference_returned: false,
  };
}

function validateRenewedCertificateForDeployment(certificate, { allowedStatuses = ["ISSUED"] } = {}) {
  if (!allowedStatuses.includes(certificate.status)) {
    const error = new Error("renewed certificate must be ISSUED before SDS deployment");
    error.code = "renewed_certificate_not_issued";
    error.retryable = false;
    throw error;
  }
  if (!nonEmpty(certificate.serial_number)) {
    const error = new Error("renewed certificate serial number is required for SDS deployment");
    error.code = "renewed_certificate_serial_required";
    error.retryable = false;
    throw error;
  }
  if (!nonEmpty(certificate.certificate_pem_path)?.startsWith("/")) {
    const error = new Error("renewed certificate path must be absolute for SDS deployment");
    error.code = "renewed_certificate_path_invalid";
    error.retryable = false;
    throw error;
  }
  if (!nonEmpty(certificate.key_reference)?.startsWith("file:/")) {
    const error = new Error("renewed certificate key reference must be a file reference for SDS deployment");
    error.code = "renewed_certificate_key_reference_invalid";
    error.retryable = false;
    throw error;
  }
}

export async function processRenewalSchedulerOnce(pool, {
  now = new Date(),
  limit = 10,
  rateLimitPerScope = DEFAULT_RATE_LIMIT_PER_SCOPE,
} = {}) {
  const observedAt = normalizeDate(now, "now");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT
         rj.id,
         rj.certificate_id,
         rj.application_id,
         rj.due_at,
         rj.status,
         rj.attempts,
         rj.rate_limit_scope,
         (cv.not_after <= $1) AS certificate_expired,
         cv.application_generation,
         cv.profile_id,
         cv.identity_type,
         cv.identity_id,
         cv.subject,
         cv.sans,
         cv.not_after,
         cv.serial_number,
         cv.fingerprint
       FROM certificate_renewal_jobs rj
       JOIN certificate_versions cv ON cv.id = rj.certificate_id
       WHERE rj.status IN ('SCHEDULED', 'FAILED_RETRYABLE')
       ORDER BY cv.not_after ASC, rj.due_at ASC
       LIMIT $2
       FOR UPDATE SKIP LOCKED`,
      [observedAt.toISOString(), limit * 3],
    );
    const selection = selectDueRenewalJobs(result.rows, { now: observedAt, limit, rateLimitPerScope });
    for (const selected of selection.selected) {
      const row = result.rows.find((candidate) => candidate.id === selected.id);
      const renewal = buildRenewalRequest({
        job: selected,
        certificate: certificateFromRenewalRow(row),
        correlationId: `cert-renewal:${selected.id}`,
      });
      if (!renewal.ok) {
        throw new Error(`renewal request build failed: ${renewal.reason}`);
      }
      await client.query(
        `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
         VALUES ($1, 'certificate_renewal_job', $2, $3)`,
        [renewal.topic, selected.id, renewal.payload],
      );
      await client.query(
        `UPDATE certificate_renewal_jobs
         SET status = 'REQUESTED', attempts = attempts + 1
         WHERE id = $1`,
        [selected.id],
      );
      await client.query(
        `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
         VALUES ('certificate.renewal_requested', 'worker', $1, $2, $3)`,
        [
          renewal.correlation_id,
          selected.application_id,
          {
            renewal_job_id: selected.id,
            certificate_id: selected.certificate_id,
            rate_limit_scope: selected.rate_limit_scope,
            emergency_replacement: selected.emergency_replacement,
            raw_private_key_returned: false,
            previous_key_reference_returned: false,
          },
        ],
      );
    }
    await client.query("COMMIT");
    return {
      ok: true,
      selected_count: selection.selected_count,
      skipped_count: selection.skipped_count,
      selected: selection.selected,
      skipped: selection.skipped,
      raw_private_key_returned: false,
      raw_dns01_value_returned: false,
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export function validateRenewalEventPayload(payload = {}) {
  const required = [
    "renewal_job_id",
    "previous_certificate_id",
    "application_id",
    "application_generation",
    "profile_id",
    "identity_type",
    "identity_id",
    "subject",
    "sans",
    "correlation_id",
  ];
  for (const field of required) {
    if (payload[field] === undefined || payload[field] === null || payload[field] === "") {
      return { ok: false, reason: `${field.toUpperCase()}_REQUIRED` };
    }
  }
  if (payload.force_new_private_key !== true) {
    return { ok: false, reason: "FORCE_NEW_PRIVATE_KEY_REQUIRED" };
  }
  if (payload.overlap_required !== true) {
    return { ok: false, reason: "OVERLAP_REQUIRED" };
  }
  if (!Array.isArray(payload.sans) || payload.sans.length === 0) {
    return { ok: false, reason: "SANS_REQUIRED" };
  }
  if (payload.sans.some((san) => typeof san !== "string" || san.length === 0)) {
    return { ok: false, reason: "SANS_INVALID" };
  }
  return { ok: true };
}

export function buildCertificateRevocationPlan(certificate = {}, {
  reason = "operator-requested",
  correlationId = `cert-revocation:${certificate.id ?? certificate.certificate_id ?? "unknown"}`,
  revokedAt = new Date(),
} = {}) {
  const certificateId = certificate.id ?? certificate.certificate_id;
  if (!certificateId) {
    return { ok: false, reason: "CERTIFICATE_ID_REQUIRED" };
  }
  const serialNumber = nonEmpty(certificate.serial_number ?? certificate.serialNumber);
  const fingerprint = nonEmpty(certificate.fingerprint);
  const identity = nonEmpty(certificate.identity_id ?? certificate.identity ?? certificate.subject);
  if (!serialNumber && !fingerprint && !identity) {
    return { ok: false, reason: "REVOCATION_IDENTIFIER_REQUIRED" };
  }
  const observedAt = normalizeDate(revokedAt, "revoked_at").toISOString();
  const entries = [
    { type: "certificate_id", value: String(certificateId), reason, revoked_at: observedAt },
  ];
  if (serialNumber) {
    entries.push({ type: "serial", value: serialNumber, reason, revoked_at: observedAt });
  }
  if (fingerprint) {
    entries.push({ type: "fingerprint", value: fingerprint, reason, revoked_at: observedAt });
  }
  if (identity) {
    entries.push({ type: "identity", value: identity, reason, revoked_at: observedAt });
  }
  return {
    ok: true,
    action: "certificate.revocation.plan",
    certificate_id: String(certificateId),
    correlation_id: correlationId,
    entries,
    global_rotation_required: false,
    raw_private_key_returned: false,
    key_reference_returned: false,
  };
}

export function evaluateCertificateActivationGate(certificate = {}, {
  denylist = [],
  now = new Date(),
} = {}) {
  const observedAt = normalizeDate(now, "now");
  const failures = [];
  const notAfter = certificate.not_after ?? certificate.notAfter;
  if (notAfter && normalizeDate(notAfter, "not_after") <= observedAt) {
    failures.push("certificate_expired");
  }
  const matched = matchDenylist(certificate, denylist);
  if (matched.length > 0) {
    failures.push("certificate_revoked");
  }
  return {
    ok: failures.length === 0,
    status: failures.length === 0 ? "ACTIVATION_ALLOWED" : "ACTIVATION_BLOCKED",
    failures,
    matched_revocations: matched,
    raw_private_key_returned: false,
    key_reference_returned: false,
  };
}

export function buildTrustBundleTransitionPlan({
  currentTrustBundleVersion,
  nextTrustBundleVersion,
  overlapUntil,
  correlationId = "trust-bundle-transition",
} = {}) {
  const current = nonEmpty(currentTrustBundleVersion);
  const next = nonEmpty(nextTrustBundleVersion);
  if (!current || !next) {
    return { ok: false, reason: "TRUST_BUNDLE_VERSIONS_REQUIRED" };
  }
  if (current === next) {
    return { ok: false, reason: "TRUST_BUNDLE_VERSION_MUST_CHANGE" };
  }
  const overlapEnd = normalizeDate(overlapUntil, "overlap_until").toISOString();
  return {
    ok: true,
    action: "trust_bundle.transition.plan",
    correlation_id: correlationId,
    current_trust_bundle_version: current,
    next_trust_bundle_version: next,
    accepted_versions_during_overlap: [current, next],
    final_accepted_versions: [next],
    overlap_until: overlapEnd,
    rollback_allowed_until: overlapEnd,
    raw_private_key_returned: false,
    raw_ca_bytes_returned: false,
  };
}

export function evaluateTrustBundleTransitionGate({
  servedTrustBundleVersion,
  acceptedVersions = [],
  now = new Date(),
  overlapUntil,
} = {}) {
  const served = nonEmpty(servedTrustBundleVersion);
  if (!served) {
    return { ok: false, status: "TRUST_BUNDLE_BLOCKED", failures: ["served_trust_bundle_missing"] };
  }
  const accepted = acceptedVersions.map((value) => nonEmpty(value)).filter(Boolean);
  const failures = [];
  if (!accepted.includes(served)) {
    failures.push("served_trust_bundle_not_accepted");
  }
  if (overlapUntil && normalizeDate(now, "now") > normalizeDate(overlapUntil, "overlap_until") && accepted.length > 1) {
    failures.push("stale_overlap_versions_still_accepted");
  }
  return {
    ok: failures.length === 0,
    status: failures.length === 0 ? "TRUST_BUNDLE_ACCEPTED" : "TRUST_BUNDLE_BLOCKED",
    failures,
    served_trust_bundle_version: served,
    accepted_versions: accepted,
    raw_private_key_returned: false,
    raw_ca_bytes_returned: false,
  };
}

export function deterministicJitterSeconds(value, maxJitterSeconds = DEFAULT_MAX_JITTER_SECONDS) {
  if (maxJitterSeconds === 0) {
    return 0;
  }
  let hash = 0;
  for (const char of String(value)) {
    hash = (hash * 31 + char.charCodeAt(0)) % maxJitterSeconds;
  }
  return hash;
}

async function createRenewalCertificateRequest(pool, payload) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const jobResult = await client.query(
      `SELECT rj.id, rj.status, rj.certificate_id, cv.key_reference
       FROM certificate_renewal_jobs rj
       JOIN certificate_versions cv ON cv.id = rj.certificate_id
       WHERE rj.id = $1
       FOR UPDATE`,
      [payload.renewal_job_id],
    );
    if (jobResult.rowCount === 0) {
      throw new Error("renewal job was not found");
    }
    const job = jobResult.rows[0];
    if (job.certificate_id !== payload.previous_certificate_id) {
      throw new Error("renewal job previous certificate mismatch");
    }
    if (job.status === "COMPLETED") {
      const existingCompleted = await client.query(
        "SELECT id FROM certificate_requests WHERE idempotency_key = $1",
        [renewalRequestIdempotencyKey(payload)],
      );
      await client.query("COMMIT");
      return {
        certificate_request_id: existingCompleted.rows[0]?.id ?? null,
        renewal_job_status: "COMPLETED",
        idempotent: true,
        raw_private_key_returned: false,
        previous_key_reference_returned: false,
      };
    }
    if (!["REQUESTED", "ISSUING", "FAILED_RETRYABLE"].includes(job.status)) {
      throw new Error(`renewal job status is not issuable: ${job.status}`);
    }

    const idempotencyKey = renewalRequestIdempotencyKey(payload);
    const existing = await client.query("SELECT id FROM certificate_requests WHERE idempotency_key = $1 FOR UPDATE", [idempotencyKey]);
    let certificateRequestId = existing.rows[0]?.id;
    let idempotent = Boolean(certificateRequestId);
    if (!certificateRequestId) {
      const inserted = await client.query(
        `INSERT INTO certificate_requests (
          application_id, application_generation, profile_id, identity_type,
          identity_id, subject, sans, status, correlation_id, idempotency_key
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, 'REQUESTED', $8, $9)
        RETURNING id`,
        [
          payload.application_id,
          payload.application_generation,
          payload.profile_id,
          payload.identity_type,
          payload.identity_id,
          payload.subject,
          payload.sans,
          payload.correlation_id,
          idempotencyKey,
        ],
      );
      certificateRequestId = inserted.rows[0].id;
    }
    await client.query("UPDATE certificate_renewal_jobs SET status = 'ISSUING' WHERE id = $1", [payload.renewal_job_id]);
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('certificate.renewal_issuing', 'worker', $1, $2, $3)`,
      [
        payload.correlation_id,
        payload.application_id,
        {
          renewal_job_id: payload.renewal_job_id,
          previous_certificate_id: payload.previous_certificate_id,
          certificate_request_id: certificateRequestId,
          force_new_private_key: true,
          overlap_required: true,
          raw_private_key_returned: false,
          previous_key_reference_returned: false,
        },
      ],
    );
    await client.query("COMMIT");
    return {
      certificate_request_id: certificateRequestId,
      renewal_job_status: "ISSUING",
      idempotent,
      raw_private_key_returned: false,
      previous_key_reference_returned: false,
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function markRenewalJobIssued(pool, { payload, certificate_request_id, new_certificate_id }) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("UPDATE certificate_renewal_jobs SET status = 'COMPLETED' WHERE id = $1", [payload.renewal_job_id]);
    if (new_certificate_id) {
      await client.query(
        `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
         VALUES ($1, 'certificate_version', $2, $3)`,
        [
          "certificate.renewal.deployment_requested",
          new_certificate_id,
          {
            renewal_job_id: payload.renewal_job_id,
            previous_certificate_id: payload.previous_certificate_id,
            new_certificate_id,
            certificate_request_id,
            application_id: payload.application_id,
            application_generation: payload.application_generation,
            correlation_id: payload.correlation_id,
            force_sds_rotation: true,
            require_gateway_ack: true,
            raw_private_key_returned: false,
            key_reference_returned: false,
          },
        ],
      );
    }
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('certificate.renewal_issued', 'worker', $1, $2, $3)`,
      [
        payload.correlation_id,
        payload.application_id,
        {
          renewal_job_id: payload.renewal_job_id,
          previous_certificate_id: payload.previous_certificate_id,
          certificate_request_id,
          new_certificate_id,
          raw_private_key_returned: false,
          previous_key_reference_returned: false,
        },
      ],
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function findCertificateVersionForDeployment(pool, certificateId) {
  const result = await pool.query(
    `SELECT id, application_id, application_generation, status, identity_id, subject,
            serial_number, certificate_pem_path, key_reference, NULL::text AS trust_bundle_path
     FROM certificate_versions
     WHERE id = $1`,
    [certificateId],
  );
  if (result.rowCount === 0) {
    return null;
  }
  return resolveRuntimeCertificateArtifacts(result.rows[0]);
}

async function assertCertificateApplicationGenerationCurrent(pool, certificate = {}, payload = {}) {
  const applicationId = nonEmpty(certificate.application_id) ?? nonEmpty(payload.application_id);
  const applicationGeneration = certificate.application_generation ?? payload.application_generation;
  if (!applicationId || applicationGeneration === null || applicationGeneration === undefined) {
    return;
  }
  const result = await pool.query("SELECT current_generation FROM applications WHERE id = $1", [applicationId]);
  if (result.rowCount === 0) {
    const error = new Error("renewed certificate application was not found");
    error.code = "renewed_certificate_application_not_found";
    error.retryable = false;
    throw error;
  }
  const currentGeneration = Number(result.rows[0].current_generation);
  if (!Number.isInteger(currentGeneration) || currentGeneration !== Number(applicationGeneration)) {
    const error = new Error("renewed certificate application generation is obsolete");
    error.code = "renewed_certificate_application_generation_obsolete";
    error.retryable = false;
    error.current_generation = Number.isInteger(currentGeneration) ? currentGeneration : null;
    error.certificate_generation = Number(applicationGeneration);
    throw error;
  }
}

async function resolveRuntimeCertificateArtifacts(certificate) {
  const identity = nonEmpty(certificate?.identity_id) ?? nonEmpty(certificate?.subject);
  if (!identity) {
    return certificate;
  }
  const artifactRoot = process.env.HEXSHIELD_PKI_ARTIFACT_ROOT ?? "/var/lib/hexshield/pki";
  const manifestPath = join(artifactRoot, "live", identity, "gateway-server.current.json");
  let manifest;
  try {
    manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  } catch {
    return certificate;
  }
  if (
    manifest?.kind !== "hexshield-runtime-artifact-manifest" ||
    manifest?.identity !== identity ||
    manifest?.artifact_name !== "gateway-server" ||
    typeof manifest?.certificate_path !== "string" ||
    typeof manifest?.key_path !== "string" ||
    !manifest.certificate_path.startsWith("/") ||
    !manifest.key_path.startsWith("/")
  ) {
    return certificate;
  }
  return {
    ...certificate,
    certificate_pem_path: manifest.certificate_path,
    key_reference: `file:${manifest.key_path}`,
    trust_bundle_path: null,
  };
}

async function recordRenewedCertificateDeploymentAccepted(pool, { payload, certificate, result }) {
  const sdsVersion = result?.body?.version ?? result?.version ?? null;
  await pool.query(
    `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
     VALUES ('certificate.renewal_deployment_requested', 'worker', $1, $2, $3)`,
    [
      payload.correlation_id ?? null,
      payload.application_id ?? null,
      {
        renewal_job_id: payload.renewal_job_id ?? null,
        previous_certificate_id: payload.previous_certificate_id ?? null,
        new_certificate_id: certificate.id,
        certificate_serial_number: certificate.serial_number,
        sds_version: sdsVersion,
        require_gateway_ack: payload.require_gateway_ack === true,
        raw_private_key_returned: false,
        key_reference_returned: false,
      },
    ],
  );
  if (payload.require_gateway_ack === true && sdsVersion) {
    await pool.query(
      `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
       VALUES ($1, 'certificate_version', $2, $3)`,
      [
        "certificate.renewal.gateway_ack_reconcile_requested",
        certificate.id,
        {
          renewal_job_id: payload.renewal_job_id ?? null,
          previous_certificate_id: payload.previous_certificate_id ?? null,
          new_certificate_id: certificate.id,
          application_id: payload.application_id ?? null,
          application_generation: payload.application_generation ?? null,
          correlation_id: payload.correlation_id ?? null,
          gateway_secret_name: gatewaySecretNameForCertificate(certificate, payload),
          expected_sds_version: sdsVersion,
          request_accepted_is_active_proof: false,
          raw_private_key_returned: false,
          key_reference_returned: false,
        },
      ],
    );
  }
}

function gatewaySecretNameForCertificate(certificate, payload = {}) {
  const explicit = nonEmpty(payload.gateway_secret_name);
  if (explicit) {
    return explicit;
  }
  const identity = nonEmpty(certificate?.identity_id) ?? nonEmpty(certificate?.subject);
  return identity ? `${identity}/gateway-server` : "app.hexshield.test/gateway-server";
}

async function recordRenewedCertificateGatewayAck(pool, { payload, certificate, expectedVersion, secretName }) {
  const client = typeof pool.connect === "function" ? await pool.connect() : pool;
  const transactional = client !== pool;
  try {
    if (transactional) {
      await client.query("BEGIN");
    }
    const deployed = await client.query(
      `UPDATE certificate_versions
       SET status = 'DEPLOYED'
       WHERE id = $1 AND status IN ('ISSUED', 'DEPLOYED')`,
      [certificate.id],
    );
    if (deployed.rowCount === 0) {
      const error = new Error("renewed certificate could not be marked deployed");
      error.code = "renewed_certificate_deploy_status_rejected";
      error.retryable = true;
      throw error;
    }
    const previousCertificateId = nonEmpty(payload.previous_certificate_id);
    let retiredPrevious = false;
    if (previousCertificateId && previousCertificateId !== certificate.id) {
      const retired = await client.query(
        `UPDATE certificate_versions
         SET status = 'RETIRED_AFTER_RENEWAL'
         WHERE id = $1 AND status IN ('ISSUED', 'DEPLOYED', 'RETIRED_AFTER_RENEWAL')`,
        [previousCertificateId],
      );
      retiredPrevious = retired.rowCount > 0;
    }
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('certificate.renewal_gateway_ack_observed', 'worker', $1, $2, $3)`,
      [
        payload.correlation_id ?? null,
        payload.application_id ?? null,
        {
          renewal_job_id: payload.renewal_job_id ?? null,
          previous_certificate_id: previousCertificateId ?? null,
          previous_certificate_retired: retiredPrevious,
          new_certificate_id: certificate.id,
          certificate_serial_number: certificate.serial_number,
          gateway_secret_name: secretName,
          sds_ack_version: expectedVersion,
          new_certificate_status: "DEPLOYED",
          previous_certificate_status: retiredPrevious ? "RETIRED_AFTER_RENEWAL" : null,
          deployed_certificate_is_active_proof: false,
          raw_private_key_returned: false,
          key_reference_returned: false,
        },
      ],
    );
    if (transactional) {
      await client.query("COMMIT");
    }
  } catch (error) {
    if (transactional) {
      await client.query("ROLLBACK").catch(() => {});
    }
    throw error;
  } finally {
    if (transactional) {
      client.release();
    }
  }
}

async function markRenewalJobFailed(pool, { payload, certificate_request_id, error }) {
  const retryable = Boolean(error?.retryable);
  const status = retryable ? "FAILED_RETRYABLE" : "FAILED";
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("UPDATE certificate_renewal_jobs SET status = $2 WHERE id = $1", [payload.renewal_job_id, status]);
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
       VALUES ('certificate.renewal_failed', 'worker', $1, $2, $3)`,
      [
        payload.correlation_id,
        payload.application_id,
        {
          renewal_job_id: payload.renewal_job_id,
          previous_certificate_id: payload.previous_certificate_id,
          certificate_request_id,
          code: error?.code ?? "certificate_renewal_failed",
          retryable,
          raw_private_key_returned: false,
          previous_key_reference_returned: false,
        },
      ],
    );
    await client.query("COMMIT");
  } catch (persistError) {
    await client.query("ROLLBACK").catch(() => {});
    throw persistError;
  } finally {
    client.release();
  }
}

function renewalRequestIdempotencyKey(payload) {
  return `cert-renewal-request:${payload.renewal_job_id}:${payload.previous_certificate_id}`;
}

function matchDenylist(certificate, denylist) {
  return denylist.filter((entry) => {
    if (!entry?.type || entry.value === undefined || entry.value === null) {
      return false;
    }
    const value = String(entry.value);
    if (entry.type === "certificate_id") {
      return value === String(certificate.id ?? certificate.certificate_id ?? "");
    }
    if (entry.type === "serial") {
      return value === String(certificate.serial_number ?? certificate.serialNumber ?? "");
    }
    if (entry.type === "fingerprint") {
      return value === String(certificate.fingerprint ?? "");
    }
    if (entry.type === "identity") {
      return value === String(certificate.identity_id ?? certificate.identity ?? certificate.subject ?? "");
    }
    return false;
  }).map((entry) => ({
    type: entry.type,
    reason: entry.reason ?? null,
    revoked_at: entry.revoked_at ?? null,
  }));
}

function safeRenewalIssuanceResult(result) {
  return {
    ok: true,
    ...result,
    raw_private_key_returned: false,
    previous_key_reference_returned: false,
    raw_dns01_value_returned: false,
  };
}

function nonEmpty(value) {
  const text = String(value ?? "").trim();
  return text.length > 0 ? text : null;
}

function safeJob(job) {
  return {
    id: job.id,
    certificate_id: job.certificate_id,
    application_id: job.application_id,
    due_at: normalizeDate(job.due_at, "due_at").toISOString(),
    status: job.status ?? "SCHEDULED",
    attempts: job.attempts ?? 0,
    rate_limit_scope: job.rate_limit_scope ?? "default",
  };
}

function skip(job, reason) {
  return {
    id: job.id ?? null,
    certificate_id: job.certificate_id ?? null,
    reason,
  };
}

function certificateFromRenewalRow(row) {
  return {
    id: row.certificate_id,
    application_id: row.application_id,
    application_generation: row.application_generation,
    profile_id: row.profile_id,
    identity_type: row.identity_type,
    identity_id: row.identity_id,
    subject: row.subject,
    sans: row.sans,
    not_after: row.not_after,
    serial_number: row.serial_number,
    fingerprint: row.fingerprint,
  };
}

function normalizeDate(value, field) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`${field} must be a valid date`);
  }
  return date;
}
