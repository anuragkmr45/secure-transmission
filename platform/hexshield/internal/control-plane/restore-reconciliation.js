import { createHash, randomUUID, sign, verify } from "node:crypto";

import { evaluateCustodyReference } from "../custody/key-custody.js";

const CHECKPOINT_SCHEMA_VERSION = 1;
const NONTERMINAL_OUTBOX_STATUSES = Object.freeze([
  "PENDING",
  "FAILED_RETRYABLE",
  "PROCESSING",
]);
const RESTORE_SECURITY_DOMAINS = Object.freeze([
  "certificate",
  "trust_bundle",
  "policy_bundle",
]);
const RESTORE_CHECKPOINT_KEY_CLASS = "audit-checkpoint";

export function createSignedRestoreCheckpoint({ payload, keyId, signingKey }) {
  const normalized = normalizeCheckpointPayload(payload);
  const envelope = { key_id: keyId, payload: normalized };
  return {
    ...envelope,
    signature_alg: "Ed25519",
    signature: sign(null, Buffer.from(canonicalJson(envelope)), signingKey).toString("base64url"),
    digest: digest(normalized),
  };
}

export function verifyRestoreCheckpoint({
  checkpoint,
  trustedKeys,
  trustedKeyMetadata,
  environment = "lab",
  now = new Date(),
  maximumAgeSeconds = 24 * 60 * 60,
}) {
  try {
    if (checkpoint?.signature_alg !== "Ed25519") {
      return { ok: false, reason: "RESTORE_CHECKPOINT_ALGORITHM_UNSUPPORTED" };
    }
    const payload = normalizeCheckpointPayload(checkpoint?.payload);
    if (!checkpoint?.key_id || !checkpoint?.signature) {
      return { ok: false, reason: "RESTORE_CHECKPOINT_ENVELOPE_INCOMPLETE" };
    }
    const publicKey = trustedKeys?.[checkpoint.key_id];
    if (!publicKey) {
      return { ok: false, reason: "RESTORE_CHECKPOINT_KEY_UNTRUSTED" };
    }
    const custody = evaluateRestoreCheckpointCustody({
      keyId: checkpoint.key_id,
      trustedKeyMetadata,
      environment,
      now,
    });
    if (!custody.ok) {
      return { ok: false, reason: custody.reason, restore_checkpoint_custody: custody };
    }
    const envelope = { key_id: checkpoint.key_id, payload };
    const valid = verify(
      null,
      Buffer.from(canonicalJson(envelope)),
      publicKey,
      Buffer.from(checkpoint.signature, "base64url"),
    );
    if (!valid) {
      return { ok: false, reason: "RESTORE_CHECKPOINT_SIGNATURE_INVALID" };
    }
    const createdAt = new Date(payload.created_at);
    const ageSeconds = (now.getTime() - createdAt.getTime()) / 1000;
    if (ageSeconds < -60 || ageSeconds > maximumAgeSeconds) {
      return { ok: false, reason: "RESTORE_CHECKPOINT_STALE" };
    }
    const checkpointDigest = digest(payload);
    if (checkpoint.digest && checkpoint.digest !== checkpointDigest) {
      return { ok: false, reason: "RESTORE_CHECKPOINT_DIGEST_MISMATCH" };
    }
    return {
      ok: true,
      payload,
      key_id: checkpoint.key_id,
      digest: checkpointDigest,
      restore_checkpoint_custody: custody,
    };
  } catch {
    return { ok: false, reason: "RESTORE_CHECKPOINT_INVALID" };
  }
}

export function evaluateRestoreCheckpointCustody({
  keyId,
  trustedKeyMetadata,
  environment = "lab",
  now = new Date(),
} = {}) {
  const normalizedEnvironment = normalizeRestoreEnvironment(environment);
  if (typeof keyId !== "string" || keyId.trim().length === 0) {
    return restoreCustodyBlocked("RESTORE_CHECKPOINT_KEY_ID_INVALID");
  }
  const metadata = keyMetadataFor(trustedKeyMetadata, keyId);
  if (!metadata) {
    if (normalizedEnvironment === "production") {
      return restoreCustodyBlocked("RESTORE_CHECKPOINT_CUSTODY_METADATA_REQUIRED");
    }
    return {
      ok: true,
      classification: "LOCAL_TRUSTED_KEY_WITHOUT_CUSTODY_METADATA",
      key_class: RESTORE_CHECKPOINT_KEY_CLASS,
      production_custody_approved: false,
      contains_production_hardware_custody_evidence: false,
      raw_secret_returned: false,
      fallback_used: false,
    };
  }
  if (metadata.key_class !== RESTORE_CHECKPOINT_KEY_CLASS) {
    return restoreCustodyBlocked("RESTORE_CHECKPOINT_KEY_CLASS_INVALID");
  }
  const reference = evaluateCustodyReference({
    provider: metadata.provider,
    environment: normalizedEnvironment,
    path: metadata.path,
    secretName: metadata.secret_name,
    approved: metadata.approved,
    approvalReference: metadata.approval_reference,
    approvalIssuedAt: metadata.approval_issued_at,
    approvalReviewAt: metadata.approval_review_at,
    runtimeAvailable: metadata.runtime_available,
    fixture: metadata.fixture,
    now,
    providerIdentity: metadata.provider_identity,
    expectedProviderIdentity: metadata.expected_provider_identity,
    keyHandle: metadata.key_handle,
    allowedKeyHandles: metadata.allowed_key_handles,
    keyClass: metadata.key_class,
    expectedKeyClass: RESTORE_CHECKPOINT_KEY_CLASS,
    keyVersion: metadata.key_version,
    currentKeyVersion: metadata.current_key_version,
    allowedSecretNames: metadata.allowed_secret_names,
    secretVersion: metadata.secret_version,
    currentSecretVersion: metadata.current_secret_version,
    auditEventRecorded: metadata.audit_event_recorded,
    auditEventId: metadata.audit_event_id,
  });
  if (!reference.ok) {
    return {
      ...safeCustodyReference(reference),
      ok: false,
      reason: reference.reason,
      key_class: RESTORE_CHECKPOINT_KEY_CLASS,
      production_custody_approved: false,
      contains_production_hardware_custody_evidence: false,
    };
  }
  if (
    normalizedEnvironment === "production"
    && reference.classification !== "APPROVED_PRODUCTION_PROVIDER_REFERENCE"
  ) {
    return {
      ...safeCustodyReference(reference),
      ok: false,
      reason: "RESTORE_CHECKPOINT_PRODUCTION_CUSTODY_NOT_APPROVED",
      key_class: RESTORE_CHECKPOINT_KEY_CLASS,
      production_custody_approved: false,
      contains_production_hardware_custody_evidence: false,
    };
  }
  return {
    ...safeCustodyReference(reference),
    ok: true,
    key_class: RESTORE_CHECKPOINT_KEY_CLASS,
    classification: reference.classification,
    production_custody_approved:
      reference.classification === "APPROVED_PRODUCTION_PROVIDER_REFERENCE",
    contains_production_hardware_custody_evidence:
      reference.classification === "APPROVED_PRODUCTION_PROVIDER_REFERENCE",
  };
}

export async function reconcileRestoredState(pool, {
  checkpoint,
  trustedKeys,
  trustedKeyMetadata,
  environment = "lab",
  now = new Date(),
  maximumAgeSeconds,
} = {}) {
  const verified = verifyRestoreCheckpoint({
    checkpoint,
    trustedKeys,
    trustedKeyMetadata,
    environment,
    now,
    maximumAgeSeconds,
  });
  if (!verified.ok) {
    throw restoreError(verified.reason);
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [
      "hexshield_restore_reconciliation",
    ]);
    const guard = await client.query(
      `SELECT restore_required, backup_id
         FROM restore_guard
        WHERE singleton = true
        FOR UPDATE`,
    );
    if (guard.rows[0]?.restore_required !== true) {
      throw restoreError("RESTORE_GUARD_NOT_ARMED");
    }
    const staleControlPlanes = [];
    const staleApplications = [];
    const pendingSecurityDomains = verified.payload.security_domains.map((domain) => ({
      domain: domain.domain,
      subject_id: domain.subject_id,
    }));

    for (const watermark of verified.payload.control_planes) {
      const current = watermark.plane === "secure-transmission"
        ? await client.query(
          `SELECT source_generation AS current_generation
             FROM secure_transmission_provider_state
            WHERE singleton = true
            FOR UPDATE`,
        )
        : await client.query(
          `SELECT current_generation
             FROM xds_sds_node_state
            WHERE plane = $1 AND node_id = $2
            FOR UPDATE`,
          [watermark.plane, watermark.node_id],
        );
      if (
        current.rowCount === 0
        || Number(current.rows[0].current_generation) < watermark.minimum_generation
      ) {
        staleControlPlanes.push({
          plane: watermark.plane,
          node_id: watermark.node_id,
          restored_generation: current.rows[0]?.current_generation ?? null,
          minimum_generation: watermark.minimum_generation,
        });
      }
    }

    for (const watermark of verified.payload.applications) {
      const current = await client.query(
        "SELECT current_generation FROM applications WHERE id = $1 FOR UPDATE",
        [watermark.application_id],
      );
      if (
        current.rowCount > 0
        && Number(current.rows[0].current_generation) < watermark.minimum_generation
      ) {
        staleApplications.push({
          application_id: watermark.application_id,
          restored_generation: Number(current.rows[0].current_generation),
          minimum_generation: watermark.minimum_generation,
        });
      }
    }
    for (const watermark of verified.payload.security_domains) {
      await client.query(
        `INSERT INTO security_domain_restore_watermarks (
           domain, subject_id, checkpoint_digest, expected_state_digest, recovered_at
         ) VALUES ($1, $2, $3, $4, NULL)
         ON CONFLICT (domain, subject_id) DO UPDATE SET
           checkpoint_digest = EXCLUDED.checkpoint_digest,
           expected_state_digest = EXCLUDED.expected_state_digest,
           recovered_at = NULL,
           updated_at = now()`,
        [
          watermark.domain,
          watermark.subject_id,
          verified.digest,
          watermark.state_digest,
        ],
      );
    }

    const status =
      staleControlPlanes.length > 0
        || staleApplications.length > 0
        || pendingSecurityDomains.length > 0
        ? "FORWARD_RECOVERY_REQUIRED"
        : "RECONCILED";
    await client.query(
      `INSERT INTO restore_sessions (
         checkpoint_digest, checkpoint_id, key_id, checkpoint_created_at,
         outbox_cutoff, status, checkpoint_payload
       ) VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (checkpoint_digest) DO UPDATE SET
         status = EXCLUDED.status,
         checkpoint_payload = EXCLUDED.checkpoint_payload,
         reconciled_at = now()`,
      [
        verified.digest,
        verified.payload.checkpoint_id,
        verified.key_id,
        verified.payload.created_at,
        verified.payload.outbox_cutoff,
        status,
        verified.payload,
      ],
    );
    for (const watermark of verified.payload.control_planes) {
      await client.query(
        `INSERT INTO control_plane_restore_watermarks (
           plane, node_id, checkpoint_digest, minimum_generation,
           expected_state_digest, validated_at
         ) VALUES ($1, $2, $3, $4, $5, NULL)
         ON CONFLICT (plane, node_id) DO UPDATE SET
           checkpoint_digest = EXCLUDED.checkpoint_digest,
           minimum_generation = GREATEST(
             control_plane_restore_watermarks.minimum_generation,
             EXCLUDED.minimum_generation
           ),
           expected_state_digest = EXCLUDED.expected_state_digest,
           validated_at = NULL,
           updated_at = now()`,
        [
          watermark.plane,
          watermark.node_id,
          verified.digest,
          watermark.minimum_generation,
          watermark.state_digest,
        ],
      );
      if (watermark.plane === "secure-transmission") {
        if (staleControlPlanes.some(
          (plane) => plane.plane === watermark.plane && plane.node_id === watermark.node_id,
        )) {
          await client.query(
            `UPDATE secure_transmission_provider_state
                SET source_generation = GREATEST(source_generation, $1::bigint + 1),
                    updated_at = now()
              WHERE singleton = true`,
            [watermark.minimum_generation],
          );
        }
        await client.query(
          `UPDATE control_plane_restore_watermarks
              SET validated_at = now(), updated_at = now()
            WHERE plane = 'secure-transmission' AND node_id = $1`,
          [watermark.node_id],
        );
      }
    }
    for (const watermark of verified.payload.applications) {
      const exists = await client.query(
        "SELECT 1 FROM applications WHERE id = $1",
        [watermark.application_id],
      );
      if (exists.rowCount === 0) {
        continue;
      }
      await client.query(
        `INSERT INTO application_restore_watermarks (
           application_id, checkpoint_digest, minimum_generation
         ) VALUES ($1, $2, $3)
         ON CONFLICT (application_id) DO UPDATE SET
           checkpoint_digest = EXCLUDED.checkpoint_digest,
           minimum_generation = GREATEST(
             application_restore_watermarks.minimum_generation,
             EXCLUDED.minimum_generation
           ),
           recovered_generation = NULL,
           updated_at = now()`,
        [watermark.application_id, verified.digest, watermark.minimum_generation],
      );
      if (
        staleApplications.some(
          (application) => application.application_id === watermark.application_id,
        )
      ) {
        await client.query(
          `UPDATE applications
              SET status = 'RESTORE_RECONCILIATION_REQUIRED', updated_at = now()
            WHERE id = $1`,
          [watermark.application_id],
        );
      }
    }

    const quarantined = await client.query(
      `UPDATE outbox_events
          SET status = 'RESTORE_QUARANTINED',
              restore_disposition = 'QUARANTINED_SUPERSEDED',
              restore_checkpoint_digest = $1,
              claim_token = NULL,
              claimed_by = NULL,
              lease_expires_at = NULL,
              next_attempt_at = NULL,
              failure_code = 'RESTORE_RECONCILIATION_REQUIRED',
              failure_metadata = jsonb_build_object(
                'error_code', 'RESTORE_RECONCILIATION_REQUIRED',
                'retryable', false
              ),
              failed_at = now()
        WHERE status = ANY($2::text[])
          AND created_at <= $3`,
      [
        verified.digest,
        NONTERMINAL_OUTBOX_STATUSES,
        verified.payload.outbox_cutoff,
      ],
    );
    await client.query(
      `INSERT INTO audit_events (action, actor, correlation_id, details)
       VALUES ('restore.reconciled', 'restore-controller', $1, $2)`,
      [
        verified.payload.checkpoint_id,
        {
          checkpoint_digest: verified.digest,
          status,
          quarantined_outbox_events: quarantined.rowCount,
          stale_control_planes: staleControlPlanes.map(
            ({ plane, node_id, restored_generation, minimum_generation }) => ({
              plane,
              node_id,
              restored_generation,
              minimum_generation,
            }),
          ),
          stale_applications: staleApplications,
          pending_security_domains: pendingSecurityDomains,
        },
      ],
    );
    await client.query(
      `UPDATE restore_guard
          SET restore_required = $2,
              reconciled_checkpoint_digest = $1,
              updated_at = now()
        WHERE singleton = true`,
      [verified.digest, status === "FORWARD_RECOVERY_REQUIRED"],
    );
    await client.query("COMMIT");
    return {
      ok: true,
      status,
      checkpoint_digest: verified.digest,
      quarantined_outbox_events: quarantined.rowCount,
      stale_control_planes: staleControlPlanes,
      stale_applications: staleApplications,
      pending_security_domains: pendingSecurityDomains,
      production_gate_eligible: false,
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    if (error?.code === "restore_reconciliation_failed") {
      throw error;
    }
    throw restoreError("RESTORE_RECONCILIATION_FAILED", error);
  } finally {
    client.release();
  }
}

export async function armRestoreGuard(
  pool,
  { backupId = `backup-${randomUUID()}` } = {},
) {
  if (typeof backupId !== "string" || backupId.length < 8 || backupId.length > 200) {
    throw restoreError("RESTORE_BACKUP_ID_INVALID");
  }
  await pool.query(
    `UPDATE restore_guard
        SET restore_required = true,
            backup_id = $1,
            armed_at = now(),
            reconciled_checkpoint_digest = NULL,
            updated_at = now()
      WHERE singleton = true`,
    [backupId],
  );
  return { ok: true, backup_id: backupId };
}

export async function clearRestoreGuard(pool, { backupId } = {}) {
  const result = await pool.query(
    `UPDATE restore_guard
        SET restore_required = false, updated_at = now()
      WHERE singleton = true
        AND restore_required = true
        AND backup_id = $1`,
    [backupId],
  );
  if (result.rowCount !== 1) {
    throw restoreError("RESTORE_GUARD_CLEAR_REJECTED");
  }
  return { ok: true };
}

export async function assertRestoreReady(
  pool,
  { allowForwardRecovery = false } = {},
) {
  const readiness = await withQueryTarget(pool, async (target) => {
    await markResolvedRestoreSessions(target);
    return loadRestoreReadiness(target);
  });
  if (readiness.ok) {
    return readiness;
  }
  if (allowForwardRecovery && readiness.forward_recovery_required) {
    return {
      ...readiness,
      ok: true,
      restore_recovery_in_progress: true,
    };
  }
  throw restoreError("RESTORE_RECONCILIATION_REQUIRED");
}

export async function createForwardRecoveryGeneration(
  pool,
  applicationId,
  desiredState,
  { correlationId = `restore-forward-${applicationId}` } = {},
) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT a.current_generation, w.minimum_generation, w.checkpoint_digest,
              w.recovered_generation
         FROM applications a
         JOIN application_restore_watermarks w ON w.application_id = a.id
        WHERE a.id = $1
        FOR UPDATE`,
      [applicationId],
    );
    if (result.rowCount === 0) {
      throw restoreError("RESTORE_APPLICATION_WATERMARK_REQUIRED");
    }
    const watermark = result.rows[0];
    if (
      watermark.recovered_generation != null
      && Number(watermark.recovered_generation) >= Number(watermark.minimum_generation)
    ) {
      await client.query("COMMIT");
      return {
        ok: true,
        application_id: applicationId,
        generation: Number(watermark.recovered_generation),
        checkpoint_digest: watermark.checkpoint_digest,
        replayed: true,
      };
    }
    const generation =
      Math.max(
        Number(watermark.current_generation),
        Number(watermark.minimum_generation),
      ) + 1;
    await client.query(
      `INSERT INTO application_generations (
         application_id, generation, desired_state, status
       ) VALUES ($1, $2, $3, 'VALIDATED')`,
      [applicationId, generation, desiredState],
    );
    await client.query(
      `UPDATE applications
          SET current_generation = $2, status = 'VALIDATED', updated_at = now()
        WHERE id = $1`,
      [applicationId, generation],
    );
    await client.query(
      `UPDATE application_restore_watermarks
          SET recovered_generation = $2, updated_at = now()
        WHERE application_id = $1`,
      [applicationId, generation],
    );
    await client.query(
      `INSERT INTO outbox_events (
         topic, aggregate_type, aggregate_id, payload, restore_disposition
       ) VALUES (
         'application.restore_forward_recovery', 'application', $1, $2,
         'FORWARD_RECOVERY'
       )`,
      [
        applicationId,
        {
          application_id: applicationId,
          generation,
          checkpoint_digest: watermark.checkpoint_digest,
          correlation_id: correlationId,
        },
      ],
    );
    await client.query(
      `INSERT INTO audit_events (
         action, actor, correlation_id, application_id, details
       ) VALUES (
         'restore.forward_generation_created', 'restore-controller', $1, $2, $3
       )`,
      [
        correlationId,
        applicationId,
        {
          generation,
          checkpoint_digest: watermark.checkpoint_digest,
        },
      ],
    );
    await client.query("COMMIT");
    return {
      ok: true,
      application_id: applicationId,
      generation,
      checkpoint_digest: watermark.checkpoint_digest,
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export async function markRestoreSecurityDomainRecovered(
  pool,
  { checkpointDigest, domain, subjectId, stateDocument, stateDigest, now = new Date() } = {},
) {
  if (!sha256(checkpointDigest)) {
    throw restoreError("RESTORE_CHECKPOINT_DIGEST_INVALID");
  }
  const normalizedDomain = normalizeSecurityDomain(domain);
  if (typeof subjectId !== "string" || subjectId.length === 0 || subjectId.length > 200) {
    throw restoreError("RESTORE_SECURITY_DOMAIN_SUBJECT_INVALID");
  }
  validateRestoreSecurityDomainState({
    domain: normalizedDomain,
    subjectId,
    stateDocument,
    now,
  });
  const observedDigest = stateDigest ?? stateDocumentDigest(stateDocument);
  if (!sha256(observedDigest)) {
    throw restoreError("RESTORE_SECURITY_DOMAIN_DIGEST_INVALID");
  }
  const result = await pool.query(
    `UPDATE security_domain_restore_watermarks
        SET recovered_at = now(), updated_at = now()
      WHERE checkpoint_digest = $1
        AND domain = $2
        AND subject_id = $3
        AND expected_state_digest = $4
      RETURNING domain, subject_id, checkpoint_digest`,
    [checkpointDigest, normalizedDomain, subjectId, observedDigest],
  );
  if (result.rowCount !== 1) {
    throw restoreError("RESTORE_SECURITY_DOMAIN_RECOVERY_REJECTED");
  }
  return {
    ok: true,
    checkpoint_digest: checkpointDigest,
    domain: normalizedDomain,
    subject_id: subjectId,
    state_digest: observedDigest,
  };
}

export function stateDocumentDigest(document) {
  return digest(document);
}

function validateRestoreSecurityDomainState({ domain, subjectId, stateDocument, now }) {
  if (!stateDocument || typeof stateDocument !== "object" || Array.isArray(stateDocument)) {
    throw restoreError("RESTORE_SECURITY_DOMAIN_STATE_DOCUMENT_REQUIRED");
  }
  if (domain === "certificate") {
    validateCertificateRestoreState(subjectId, stateDocument, now);
  } else if (domain === "trust_bundle") {
    validateTrustBundleRestoreState(subjectId, stateDocument, now);
  } else if (domain === "policy_bundle") {
    validatePolicyBundleRestoreState(subjectId, stateDocument, now);
  }
}

function validateCertificateRestoreState(subjectId, stateDocument, now) {
  if (!matchesAnyIdentity(subjectId, stateDocument.certificate_id, stateDocument.id, stateDocument.serial_number)) {
    throw restoreError("RESTORE_CERTIFICATE_SUBJECT_MISMATCH");
  }
  const status = normalizedStatus(stateDocument.status);
  if (stateDocument.revoked === true || status === "REVOKED") {
    throw restoreError("RESTORE_CERTIFICATE_REVOKED");
  }
  if (["RETIRED", "WITHDRAWN", "QUARANTINED"].includes(status)) {
    throw restoreError("RESTORE_CERTIFICATE_RETIRED");
  }
  if (!["ISSUED", "ACTIVE", "DEPLOYED", "CURRENT"].includes(status)) {
    throw restoreError("RESTORE_CERTIFICATE_STATE_INVALID");
  }
  const notAfter = Date.parse(String(stateDocument.not_after ?? stateDocument.notAfter ?? ""));
  const observedNow = now instanceof Date ? now.getTime() : Date.parse(now);
  if (!Number.isFinite(notAfter) || !Number.isFinite(observedNow)) {
    throw restoreError("RESTORE_CERTIFICATE_EXPIRY_INVALID");
  }
  if (notAfter <= observedNow) {
    throw restoreError("RESTORE_CERTIFICATE_EXPIRED");
  }
}

function validateTrustBundleRestoreState(subjectId, stateDocument, now) {
  if (!matchesAnyIdentity(subjectId, stateDocument.trust_bundle_version, stateDocument.version, stateDocument.id)) {
    throw restoreError("RESTORE_TRUST_BUNDLE_SUBJECT_MISMATCH");
  }
  const status = normalizedStatus(stateDocument.status);
  if (stateDocument.retired === true || stateDocument.revoked === true || ["RETIRED", "REVOKED", "WITHDRAWN"].includes(status)) {
    throw restoreError("RESTORE_TRUST_BUNDLE_RETIRED");
  }
  if (!["ACTIVE", "CURRENT", "ACCEPTED"].includes(status)) {
    throw restoreError("RESTORE_TRUST_BUNDLE_STATE_INVALID");
  }
  const expiresAt = stateDocument.expires_at ?? stateDocument.expiresAt;
  if (expiresAt !== undefined && expiresAt !== null && expiresAt !== "") {
    const expiry = Date.parse(String(expiresAt));
    const observedNow = now instanceof Date ? now.getTime() : Date.parse(now);
    if (!Number.isFinite(expiry) || !Number.isFinite(observedNow)) {
      throw restoreError("RESTORE_TRUST_BUNDLE_EXPIRY_INVALID");
    }
    if (expiry <= observedNow) {
      throw restoreError("RESTORE_TRUST_BUNDLE_EXPIRED");
    }
  }
}

function validatePolicyBundleRestoreState(subjectId, stateDocument, now) {
  if (!matchesAnyIdentity(subjectId, stateDocument.bundle_version, stateDocument.version, stateDocument.id)) {
    throw restoreError("RESTORE_POLICY_BUNDLE_SUBJECT_MISMATCH");
  }
  const status = normalizedStatus(stateDocument.status);
  if (stateDocument.retired === true || stateDocument.revoked === true || ["RETIRED", "REVOKED", "WITHDRAWN"].includes(status)) {
    throw restoreError("RESTORE_POLICY_BUNDLE_STALE");
  }
  if (!["ACTIVE", "ACCEPTED", "CURRENT"].includes(status)) {
    throw restoreError("RESTORE_POLICY_BUNDLE_STATE_INVALID");
  }
  const expiresAt = stateDocument.expires_at ?? stateDocument.expiresAt;
  if (expiresAt !== undefined && expiresAt !== null && expiresAt !== "") {
    const expiry = Date.parse(String(expiresAt));
    const observedNow = now instanceof Date ? now.getTime() : Date.parse(now);
    if (!Number.isFinite(expiry) || !Number.isFinite(observedNow)) {
      throw restoreError("RESTORE_POLICY_BUNDLE_EXPIRY_INVALID");
    }
    if (expiry <= observedNow) {
      throw restoreError("RESTORE_POLICY_BUNDLE_EXPIRED");
    }
  }
}

function matchesAnyIdentity(expected, ...candidates) {
  return candidates.some((candidate) => String(candidate ?? "").trim() === expected);
}

function normalizedStatus(status) {
  return String(status ?? "").trim().toUpperCase();
}

async function withQueryTarget(pool, callback) {
  if (typeof pool.query === "function") {
    return callback(pool);
  }
  const client = await pool.connect();
  try {
    return await callback(client);
  } finally {
    client.release();
  }
}

async function markResolvedRestoreSessions(target) {
  await target.query(
    `UPDATE restore_sessions session
        SET status = 'RECONCILED',
            reconciled_at = now()
      WHERE session.status = 'FORWARD_RECOVERY_REQUIRED'
        AND NOT EXISTS (
          SELECT 1
            FROM application_restore_watermarks watermark
           WHERE watermark.checkpoint_digest = session.checkpoint_digest
             AND (
               watermark.recovered_generation IS NULL
               OR watermark.recovered_generation < watermark.minimum_generation
             )
        )
        AND NOT EXISTS (
          SELECT 1
            FROM control_plane_restore_watermarks watermark
           WHERE watermark.checkpoint_digest = session.checkpoint_digest
             AND watermark.validated_at IS NULL
        )
        AND NOT EXISTS (
          SELECT 1
            FROM security_domain_restore_watermarks watermark
           WHERE watermark.checkpoint_digest = session.checkpoint_digest
             AND watermark.recovered_at IS NULL
        )`,
  );
}

async function loadRestoreReadiness(target) {
  const guard = await target.query(
    `SELECT restore_required, backup_id, reconciled_checkpoint_digest
       FROM restore_guard
      WHERE singleton = true`,
  );
  const pending = await target.query(
    `SELECT session.checkpoint_digest,
            EXISTS (
              SELECT 1
                FROM application_restore_watermarks watermark
               WHERE watermark.checkpoint_digest = session.checkpoint_digest
                 AND (
                   watermark.recovered_generation IS NULL
                   OR watermark.recovered_generation < watermark.minimum_generation
                 )
            ) AS application_pending,
            EXISTS (
              SELECT 1
                FROM control_plane_restore_watermarks watermark
               WHERE watermark.checkpoint_digest = session.checkpoint_digest
                 AND watermark.validated_at IS NULL
            ) AS control_plane_pending,
            EXISTS (
              SELECT 1
                FROM security_domain_restore_watermarks watermark
               WHERE watermark.checkpoint_digest = session.checkpoint_digest
                 AND watermark.recovered_at IS NULL
            ) AS security_domain_pending
       FROM restore_sessions session
      WHERE session.status IN ('FORWARD_RECOVERY_REQUIRED', 'RECONCILED')
      ORDER BY session.checkpoint_digest`,
  );
  const pendingSessions = pending.rows
    .filter((row) =>
      row.application_pending === true
      || row.control_plane_pending === true
      || row.security_domain_pending === true)
    .map((row) => ({
      checkpoint_digest: row.checkpoint_digest,
      application_pending: row.application_pending === true,
      control_plane_pending: row.control_plane_pending === true,
      security_domain_pending: row.security_domain_pending === true,
    }));
  const restoreRequired = guard.rows[0]?.restore_required === true;
  if (pendingSessions.length > 0) {
    return {
      ok: false,
      restore_guard_armed: restoreRequired,
      forward_recovery_required: true,
      pending_restore_sessions: pendingSessions,
    };
  }
  if (
    pending.rowCount === 0
    && restoreRequired
    && guard.rows[0]?.reconciled_checkpoint_digest == null
  ) {
    return {
      ok: false,
      restore_guard_armed: true,
      forward_recovery_required: false,
      pending_restore_sessions: [],
    };
  }
  if (restoreRequired) {
    await target.query(
      `UPDATE restore_guard
          SET restore_required = false,
              updated_at = now()
        WHERE singleton = true
          AND restore_required = true`,
    );
  }
  return {
    ok: true,
    restore_guard_armed: false,
    forward_recovery_required: false,
    pending_restore_sessions: [],
  };
}

function normalizeCheckpointPayload(payload) {
  if (
    payload?.schema_version !== CHECKPOINT_SCHEMA_VERSION
    || typeof payload.checkpoint_id !== "string"
    || payload.checkpoint_id.length < 8
    || !validDate(payload.created_at)
    || !validDate(payload.outbox_cutoff)
    || !Array.isArray(payload.control_planes)
    || !Array.isArray(payload.applications)
    || (
      payload.security_domains !== undefined
      && !Array.isArray(payload.security_domains)
    )
  ) {
    throw new Error("restore checkpoint payload is invalid");
  }
  const controlPlanes = payload.control_planes.map((watermark) => {
    if (
      !["xds", "sds", "secure-transmission"].includes(watermark?.plane)
      || typeof watermark.node_id !== "string"
      || !positiveInteger(watermark.minimum_generation)
      || !sha256(watermark.state_digest)
    ) {
      throw new Error("restore control-plane watermark is invalid");
    }
    return {
      plane: watermark.plane,
      node_id: watermark.node_id,
      minimum_generation: Number(watermark.minimum_generation),
      state_digest: watermark.state_digest,
    };
  });
  const applications = payload.applications.map((watermark) => {
    if (
      !uuid(watermark?.application_id)
      || !positiveInteger(watermark.minimum_generation)
    ) {
      throw new Error("restore application watermark is invalid");
    }
    return {
      application_id: watermark.application_id,
      minimum_generation: Number(watermark.minimum_generation),
    };
  });
  const securityDomains = (payload.security_domains ?? []).map((watermark) => {
    if (
      !RESTORE_SECURITY_DOMAINS.includes(watermark?.domain)
      || typeof watermark.subject_id !== "string"
      || watermark.subject_id.length === 0
      || watermark.subject_id.length > 200
      || !sha256(watermark.state_digest)
    ) {
      throw new Error("restore security-domain watermark is invalid");
    }
    return {
      domain: watermark.domain,
      subject_id: watermark.subject_id,
      state_digest: watermark.state_digest,
    };
  });
  return {
    schema_version: CHECKPOINT_SCHEMA_VERSION,
    checkpoint_id: payload.checkpoint_id,
    created_at: new Date(payload.created_at).toISOString(),
    outbox_cutoff: new Date(payload.outbox_cutoff).toISOString(),
    control_planes: controlPlanes.sort(
      (left, right) =>
        `${left.plane}:${left.node_id}`.localeCompare(
          `${right.plane}:${right.node_id}`,
        ),
    ),
    applications: applications.sort((left, right) =>
      left.application_id.localeCompare(right.application_id)),
    security_domains: securityDomains.sort((left, right) =>
      `${left.domain}:${left.subject_id}`.localeCompare(
        `${right.domain}:${right.subject_id}`,
      )),
  };
}

function normalizeSecurityDomain(domain) {
  if (!RESTORE_SECURITY_DOMAINS.includes(domain)) {
    throw restoreError("RESTORE_SECURITY_DOMAIN_INVALID");
  }
  return domain;
}

function normalizeRestoreEnvironment(environment) {
  if (environment === "production") {
    return "production";
  }
  return "lab";
}

function keyMetadataFor(metadata, keyId) {
  if (!metadata || typeof metadata !== "object") {
    return null;
  }
  if (metadata[keyId] && typeof metadata[keyId] === "object") {
    return metadata[keyId];
  }
  if (metadata.key_id === keyId || metadata.key_id === undefined) {
    return metadata;
  }
  return null;
}

function safeCustodyReference(reference) {
  const safe = {};
  for (const [key, value] of Object.entries(reference ?? {})) {
    if (["path", "secret", "token", "private_key", "approval_reference"].includes(key)) {
      continue;
    }
    safe[key] = value;
  }
  return safe;
}

function restoreCustodyBlocked(reason) {
  return {
    ok: false,
    reason,
    key_class: RESTORE_CHECKPOINT_KEY_CLASS,
    production_custody_approved: false,
    contains_production_hardware_custody_evidence: false,
    raw_secret_returned: false,
    fallback_used: false,
  };
}

function canonicalJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`;
  }
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function digest(value) {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

function restoreError(code, cause) {
  return Object.assign(
    new Error("restore reconciliation failed closed", cause ? { cause } : {}),
    { code: code.toLowerCase() },
  );
}

function validDate(value) {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function positiveInteger(value) {
  return Number.isInteger(Number(value)) && Number(value) >= 1;
}

function sha256(value) {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

function uuid(value) {
  return (
    typeof value === "string"
    && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
  );
}
