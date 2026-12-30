import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createPool, runMigrations } from "../internal/control-plane/db.js";
import {
  armRestoreGuard,
  assertRestoreReady,
  createForwardRecoveryGeneration,
  createSignedRestoreCheckpoint,
  evaluateRestoreCheckpointCustody,
  markRestoreSecurityDomainRecovered,
  reconcileRestoredState,
  stateDocumentDigest,
  verifyRestoreCheckpoint,
} from "../internal/control-plane/restore-reconciliation.js";
import { processOutboxOnce } from "../internal/control-plane/worker.js";
import { createSdsState } from "../services/sds/server.js";
import {
  createSdsStateStore,
  serializeSdsState,
} from "../services/sds/state-store.js";
import { createXdsState } from "../services/xds/server.js";
import {
  createXdsStateStore,
  serializeXdsState,
} from "../services/xds/state-store.js";

const databaseUrl = process.env.HEXSHIELD_RESTORE_TEST_DATABASE_URL;
const checkpointTime = "2026-07-24T15:00:00.000Z";
const approvalIssuedAt = "2026-07-01T00:00:00Z";
const approvalReviewAt = "2099-07-01T00:00:00Z";
const approvalNow = new Date("2026-07-24T15:01:00.000Z");

test("restore checkpoints reject tamper untrusted keys and stale envelopes", () => {
  const signing = generateKeyPairSync("ed25519");
  const other = generateKeyPairSync("ed25519");
  const checkpoint = createSignedRestoreCheckpoint({
    payload: checkpointPayload({
      applicationId: "11111111-1111-4111-8111-111111111111",
    }),
    keyId: "restore-key-v1",
    signingKey: signing.privateKey,
  });
  const verification = {
    checkpoint,
    trustedKeys: { "restore-key-v1": signing.publicKey },
    now: new Date("2026-07-24T15:01:00.000Z"),
  };

  assert.equal(verifyRestoreCheckpoint(verification).ok, true);
  assert.equal(
    verifyRestoreCheckpoint({
      ...verification,
      checkpoint: {
        ...checkpoint,
        payload: { ...checkpoint.payload, outbox_cutoff: "2026-07-24T16:00:00.000Z" },
      },
    }).reason,
    "RESTORE_CHECKPOINT_SIGNATURE_INVALID",
  );
  assert.equal(
    verifyRestoreCheckpoint({
      ...verification,
      trustedKeys: { "restore-key-v1": other.publicKey },
    }).reason,
    "RESTORE_CHECKPOINT_SIGNATURE_INVALID",
  );
  assert.equal(
    verifyRestoreCheckpoint({
      ...verification,
      now: new Date("2026-07-26T15:00:00.000Z"),
      maximumAgeSeconds: 3600,
    }).reason,
    "RESTORE_CHECKPOINT_STALE",
  );
});

test("restore checkpoints retain a Secure Transmission provider generation floor", () => {
  const signing = generateKeyPairSync("ed25519");
  const checkpoint = createSignedRestoreCheckpoint({
    payload: checkpointPayload({
      applicationId: "11111111-1111-4111-8111-111111111111",
      secureTransmissionDigest: "6".repeat(64),
    }),
    keyId: "restore-key-v1",
    signingKey: signing.privateKey,
  });
  const verified = verifyRestoreCheckpoint({
    checkpoint,
    trustedKeys: { "restore-key-v1": signing.publicKey },
    now: new Date("2026-07-24T15:01:00.000Z"),
  });
  assert.equal(verified.ok, true);
  assert.deepEqual(verified.payload.control_planes.find(({ plane }) => plane === "secure-transmission"), {
    plane: "secure-transmission",
    node_id: "provider",
    minimum_generation: 6,
    state_digest: "6".repeat(64),
  });
});

test("restore checkpoint custody labels lab keys without production approval", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "hexshield-restore-custody-test-"));
  try {
    const keyReference = join(tempDir, "checkpoint-key-reference");
    await writeFile(keyReference, "local-restore-checkpoint-fixture\n", { mode: 0o600 });
    const signing = generateKeyPairSync("ed25519");
    const checkpoint = createSignedRestoreCheckpoint({
      payload: checkpointPayload({
        applicationId: "11111111-1111-4111-8111-111111111111",
      }),
      keyId: "restore-key-v1",
      signingKey: signing.privateKey,
    });
    const verification = verifyRestoreCheckpoint({
      checkpoint,
      trustedKeys: { "restore-key-v1": signing.publicKey },
      trustedKeyMetadata: {
        "restore-key-v1": {
          key_class: "audit-checkpoint",
          provider: "development-protected-filesystem",
          path: keyReference,
        },
      },
      now: new Date("2026-07-24T15:01:00.000Z"),
    });

    assert.equal(verification.ok, true);
    assert.equal(verification.restore_checkpoint_custody.classification, "LOCAL_PROTECTED_FILE");
    assert.equal(verification.restore_checkpoint_custody.production_custody_approved, false);
    assert.equal(
      verification.restore_checkpoint_custody.contains_production_hardware_custody_evidence,
      false,
    );
    assert.doesNotMatch(JSON.stringify(verification), /local-restore-checkpoint-fixture/);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("production restore checkpoints require approved audit-checkpoint custody", () => {
  const signing = generateKeyPairSync("ed25519");
  const checkpoint = createSignedRestoreCheckpoint({
    payload: checkpointPayload({
      applicationId: "11111111-1111-4111-8111-111111111111",
    }),
    keyId: "restore-key-v1",
    signingKey: signing.privateKey,
  });
  const base = {
    checkpoint,
    trustedKeys: { "restore-key-v1": signing.publicKey },
    environment: "production",
    now: new Date("2026-07-24T15:01:00.000Z"),
  };

  assert.equal(
    verifyRestoreCheckpoint(base).reason,
    "RESTORE_CHECKPOINT_CUSTODY_METADATA_REQUIRED",
  );
  assert.equal(
    verifyRestoreCheckpoint({
      ...base,
      trustedKeyMetadata: {
        "restore-key-v1": {
          key_class: "release-signing",
          provider: "hsm",
          approved: true,
          runtime_available: true,
          approval_reference: "CAB-2026-RESTORE-001",
        },
      },
    }).reason,
    "RESTORE_CHECKPOINT_KEY_CLASS_INVALID",
  );
  assert.equal(
    verifyRestoreCheckpoint({
      ...base,
      trustedKeyMetadata: {
        "restore-key-v1": {
          key_class: "audit-checkpoint",
          provider: "softhsm-fixture",
          fixture: true,
        },
      },
    }).reason,
    "SOFTHSM_FIXTURE_NOT_PRODUCTION_CUSTODY",
  );

  const approved = verifyRestoreCheckpoint({
    ...base,
    trustedKeyMetadata: {
      "restore-key-v1": {
        key_class: "audit-checkpoint",
        provider: "hsm",
        approved: true,
        runtime_available: true,
        approval_reference: "CAB-2026-RESTORE-001",
        approval_issued_at: approvalIssuedAt,
        approval_review_at: approvalReviewAt,
        provider_identity: "restore-hsm-a",
        expected_provider_identity: "restore-hsm-a",
        key_handle: "hsm://restore/audit-checkpoint/current",
        allowed_key_handles: ["hsm://restore/audit-checkpoint/current"],
        key_version: "restore-checkpoint-v2",
        current_key_version: "restore-checkpoint-v2",
        audit_event_recorded: true,
        audit_event_id: "audit-restore-checkpoint-v2",
      },
    },
  });
  assert.equal(approved.ok, true);
  assert.equal(
    approved.restore_checkpoint_custody.classification,
    "APPROVED_PRODUCTION_PROVIDER_REFERENCE",
  );
  assert.equal(approved.restore_checkpoint_custody.production_custody_approved, true);
  assert.match(approved.restore_checkpoint_custody.audit_event_fingerprint, /^sha256:[a-f0-9]{16}$/);
  assert.doesNotMatch(JSON.stringify(approved), /CAB-2026-RESTORE-001|restore-hsm-a|hsm:\/\/restore|restore-checkpoint-v2|audit-restore-checkpoint-v2/);
});

test("restore checkpoint custody evaluator fails production closed without fallback", () => {
  const blocked = evaluateRestoreCheckpointCustody({
    keyId: "restore-key-v1",
    environment: "production",
    trustedKeyMetadata: {
      key_id: "restore-key-v1",
      key_class: "audit-checkpoint",
      provider: "hsm",
    },
  });
  assert.equal(blocked.ok, false);
  assert.equal(blocked.reason, "PRODUCTION_PROVIDER_RUNTIME_NOT_APPROVED");
  assert.equal(blocked.fallback_used, false);
  assert.equal(blocked.production_custody_approved, false);
});

test("restore checkpoint custody rejects stale or unscoped production key metadata", () => {
  const missingApprovalDates = evaluateRestoreCheckpointCustody({
    keyId: "restore-key-v1",
    environment: "production",
    now: approvalNow,
    trustedKeyMetadata: {
      key_id: "restore-key-v1",
      key_class: "audit-checkpoint",
      provider: "hsm",
      approved: true,
      runtime_available: true,
      approval_reference: "CAB-2026-RESTORE-001",
    },
  });
  assert.equal(missingApprovalDates.ok, false);
  assert.equal(missingApprovalDates.reason, "PRODUCTION_APPROVAL_DATES_REQUIRED");
  assert.doesNotMatch(JSON.stringify(missingApprovalDates), /CAB-2026-RESTORE-001/);

  const wrongHandle = evaluateRestoreCheckpointCustody({
    keyId: "restore-key-v1",
    environment: "production",
    now: approvalNow,
    trustedKeyMetadata: {
      key_id: "restore-key-v1",
      key_class: "audit-checkpoint",
      provider: "hsm",
      approved: true,
      runtime_available: true,
      approval_reference: "CAB-2026-RESTORE-001",
      approval_issued_at: approvalIssuedAt,
      approval_review_at: approvalReviewAt,
      provider_identity: "restore-hsm-a",
      expected_provider_identity: "restore-hsm-a",
      key_handle: "hsm://restore/wrong/current",
      allowed_key_handles: ["hsm://restore/audit-checkpoint/current"],
      key_version: "restore-checkpoint-v2",
      current_key_version: "restore-checkpoint-v2",
    },
  });
  assert.equal(wrongHandle.ok, false);
  assert.equal(wrongHandle.reason, "PRODUCTION_KEY_HANDLE_UNAUTHORIZED");
  assert.doesNotMatch(JSON.stringify(wrongHandle), /hsm:\/\/restore|CAB-2026-RESTORE-001/);

  const wrongProvider = evaluateRestoreCheckpointCustody({
    keyId: "restore-key-v1",
    environment: "production",
    now: approvalNow,
    trustedKeyMetadata: {
      key_id: "restore-key-v1",
      key_class: "audit-checkpoint",
      provider: "hsm",
      approved: true,
      runtime_available: true,
      approval_reference: "CAB-2026-RESTORE-001",
      approval_issued_at: approvalIssuedAt,
      approval_review_at: approvalReviewAt,
      provider_identity: "restore-hsm-b",
      expected_provider_identity: "restore-hsm-a",
      key_handle: "hsm://restore/audit-checkpoint/current",
      allowed_key_handles: ["hsm://restore/audit-checkpoint/current"],
      key_version: "restore-checkpoint-v2",
      current_key_version: "restore-checkpoint-v2",
    },
  });
  assert.equal(wrongProvider.ok, false);
  assert.equal(wrongProvider.reason, "PRODUCTION_PROVIDER_IDENTITY_MISMATCH");

  const staleVersion = evaluateRestoreCheckpointCustody({
    keyId: "restore-key-v1",
    environment: "production",
    now: approvalNow,
    trustedKeyMetadata: {
      key_id: "restore-key-v1",
      key_class: "audit-checkpoint",
      provider: "hsm",
      approved: true,
      runtime_available: true,
      approval_reference: "CAB-2026-RESTORE-001",
      approval_issued_at: approvalIssuedAt,
      approval_review_at: approvalReviewAt,
      provider_identity: "restore-hsm-a",
      expected_provider_identity: "restore-hsm-a",
      key_handle: "hsm://restore/audit-checkpoint/current",
      allowed_key_handles: ["hsm://restore/audit-checkpoint/current"],
      key_version: "restore-checkpoint-v1",
      current_key_version: "restore-checkpoint-v2",
    },
  });
  assert.equal(staleVersion.ok, false);
  assert.equal(staleVersion.reason, "PRODUCTION_KEY_VERSION_STALE");

  const missingAuditEvent = evaluateRestoreCheckpointCustody({
    keyId: "restore-key-v1",
    environment: "production",
    now: approvalNow,
    trustedKeyMetadata: {
      key_id: "restore-key-v1",
      key_class: "audit-checkpoint",
      provider: "hsm",
      approved: true,
      runtime_available: true,
      approval_reference: "CAB-2026-RESTORE-001",
      approval_issued_at: approvalIssuedAt,
      approval_review_at: approvalReviewAt,
      provider_identity: "restore-hsm-a",
      expected_provider_identity: "restore-hsm-a",
      key_handle: "hsm://restore/audit-checkpoint/current",
      allowed_key_handles: ["hsm://restore/audit-checkpoint/current"],
      key_version: "restore-checkpoint-v2",
      current_key_version: "restore-checkpoint-v2",
    },
  });
  assert.equal(missingAuditEvent.ok, false);
  assert.equal(missingAuditEvent.reason, "PRODUCTION_CUSTODY_AUDIT_EVENT_REQUIRED");
});

test("restore reconciliation enforces production checkpoint custody before database access", async () => {
  const signing = generateKeyPairSync("ed25519");
  const checkpoint = createSignedRestoreCheckpoint({
    payload: checkpointPayload({
      applicationId: "11111111-1111-4111-8111-111111111111",
    }),
    keyId: "restore-key-v1",
    signingKey: signing.privateKey,
  });
  const pool = {
    async connect() {
      throw new Error("database must not be touched before checkpoint custody passes");
    },
  };

  await assert.rejects(
    () =>
      reconcileRestoredState(pool, {
        checkpoint,
        trustedKeys: { "restore-key-v1": signing.publicKey },
        environment: "production",
        now: new Date("2026-07-24T15:01:00.000Z"),
      }),
    (error) =>
      error?.message === "restore reconciliation failed closed" &&
      error?.code === "restore_checkpoint_custody_metadata_required",
  );

  await assert.rejects(
    () =>
      reconcileRestoredState(pool, {
        checkpoint,
        trustedKeys: { "restore-key-v1": signing.publicKey },
        trustedKeyMetadata: {
          "restore-key-v1": {
            key_class: "audit-checkpoint",
            provider: "hsm",
            approved: true,
            runtime_available: true,
            approval_reference: "CAB-2026-RESTORE-001",
            approval_issued_at: approvalIssuedAt,
            approval_review_at: approvalReviewAt,
            provider_identity: "restore-hsm-a",
            expected_provider_identity: "restore-hsm-a",
            key_handle: "hsm://restore/wrong/current",
            allowed_key_handles: ["hsm://restore/audit-checkpoint/current"],
            key_version: "restore-checkpoint-v2",
            current_key_version: "restore-checkpoint-v2",
          },
        },
        environment: "production",
        now: new Date("2026-07-24T15:01:00.000Z"),
      }),
    (error) =>
      error?.message === "restore reconciliation failed closed" &&
      error?.code === "production_key_handle_unauthorized",
  );
});

test("restore readiness remains closed until forward recovery watermarks resolve", async () => {
  const pendingTarget = createReadinessTarget({
    guard: {
      restore_required: true,
      backup_id: "restore-test-generation-4",
      reconciled_checkpoint_digest: "a".repeat(64),
    },
    sessions: [
      {
        checkpoint_digest: "a".repeat(64),
        application_pending: true,
        control_plane_pending: true,
      },
    ],
  });

  await assert.rejects(
    () => assertRestoreReady(pendingTarget),
    /restore reconciliation failed closed/,
  );
  const recovery = await assertRestoreReady(pendingTarget, {
    allowForwardRecovery: true,
  });
  assert.equal(recovery.ok, true);
  assert.equal(recovery.restore_recovery_in_progress, true);
  assert.equal(recovery.pending_restore_sessions.length, 1);
  assert.equal(pendingTarget.guard.restore_required, true);
});

test("restore readiness clears only after reconciled checkpoint watermarks resolve", async () => {
  const resolvedTarget = createReadinessTarget({
    guard: {
      restore_required: true,
      backup_id: "restore-test-generation-4",
      reconciled_checkpoint_digest: "b".repeat(64),
    },
    sessions: [
      {
        checkpoint_digest: "b".repeat(64),
        application_pending: false,
        control_plane_pending: false,
      },
    ],
  });

  const ready = await assertRestoreReady(resolvedTarget);
  assert.equal(ready.ok, true);
  assert.equal(resolvedTarget.guard.restore_required, false);
  assert.equal(resolvedTarget.sessions[0].status, "RECONCILED");

  const armedWithoutCheckpoint = createReadinessTarget({
    guard: {
      restore_required: true,
      backup_id: "restore-test-generation-4",
      reconciled_checkpoint_digest: null,
    },
    sessions: [],
  });
  await assert.rejects(
    () => assertRestoreReady(armedWithoutCheckpoint, { allowForwardRecovery: true }),
    /restore reconciliation failed closed/,
  );
  assert.equal(armedWithoutCheckpoint.guard.restore_required, true);
});

test("restore readiness rejects prematurely reconciled sessions with pending watermarks", async () => {
  const inconsistentTarget = createReadinessTarget({
    guard: {
      restore_required: true,
      backup_id: "restore-test-premature-reconciled",
      reconciled_checkpoint_digest: "e".repeat(64),
    },
    sessions: [
      {
        checkpoint_digest: "e".repeat(64),
        status: "RECONCILED",
        application_pending: false,
        control_plane_pending: false,
        security_domain_pending: true,
      },
    ],
  });

  await assert.rejects(
    () => assertRestoreReady(inconsistentTarget),
    /restore reconciliation failed closed/,
  );
  const recovery = await assertRestoreReady(inconsistentTarget, {
    allowForwardRecovery: true,
  });
  assert.equal(recovery.ok, true);
  assert.equal(recovery.pending_restore_sessions[0].security_domain_pending, true);
  assert.equal(inconsistentTarget.guard.restore_required, true);
});

test("restore readiness remains closed until certificate trust and policy domains recover", async () => {
  const checkpointDigest = "c".repeat(64);
  const pendingTarget = createReadinessTarget({
    guard: {
      restore_required: true,
      backup_id: "restore-test-security-domains",
      reconciled_checkpoint_digest: checkpointDigest,
    },
    sessions: [
      {
        checkpoint_digest: checkpointDigest,
        application_pending: false,
        control_plane_pending: false,
        security_domain_pending: true,
      },
    ],
  });

  await assert.rejects(
    () => assertRestoreReady(pendingTarget),
    /restore reconciliation failed closed/,
  );
  const recovery = await assertRestoreReady(pendingTarget, {
    allowForwardRecovery: true,
  });
  assert.equal(recovery.ok, true);
  assert.equal(recovery.pending_restore_sessions[0].security_domain_pending, true);

  const resolvedTarget = createReadinessTarget({
    guard: {
      restore_required: true,
      backup_id: "restore-test-security-domains",
      reconciled_checkpoint_digest: checkpointDigest,
    },
    sessions: [
      {
        checkpoint_digest: checkpointDigest,
        application_pending: false,
        control_plane_pending: false,
        security_domain_pending: false,
      },
    ],
  });
  assert.equal((await assertRestoreReady(resolvedTarget)).ok, true);
  assert.equal(resolvedTarget.guard.restore_required, false);
});

test("security-domain recovery requires the checkpoint state digest", async () => {
  const checkpointDigest = "d".repeat(64);
  const stateDocument = {
    certificate_id: "cert-restore-1",
    status: "ISSUED",
    not_after: "2026-08-24T15:00:00.000Z",
    trust_bundle_version: "trust-v2",
    revoked: false,
  };
  const expectedDigest = stateDocumentDigest(stateDocument);
  const target = createSecurityDomainTarget({
    checkpointDigest,
    domain: "certificate",
    subjectId: "cert-restore-1",
    expectedDigest,
  });

  await assert.rejects(
    () => markRestoreSecurityDomainRecovered(target, {
      checkpointDigest,
      domain: "certificate",
      subjectId: "cert-restore-1",
      stateDocument: { ...stateDocument, revoked: true },
    }),
    /restore reconciliation failed closed/,
  );
  const recovered = await markRestoreSecurityDomainRecovered(target, {
    checkpointDigest,
    domain: "certificate",
    subjectId: "cert-restore-1",
    stateDocument,
  });
  assert.equal(recovered.ok, true);
  assert.equal(recovered.state_digest, expectedDigest);
  assert.equal(target.watermark.recovered, true);
});

test("security-domain recovery rejects revoked expired retired or stale restored state", async () => {
  const checkpointDigest = "e".repeat(64);
  const now = new Date("2026-08-06T00:00:00.000Z");
  const cases = [
    {
      name: "revoked certificate",
      domain: "certificate",
      subjectId: "cert-restore-2",
      code: "restore_certificate_revoked",
      stateDocument: {
        certificate_id: "cert-restore-2",
        status: "ISSUED",
        not_after: "2026-08-24T15:00:00.000Z",
        revoked: true,
      },
    },
    {
      name: "expired certificate",
      domain: "certificate",
      subjectId: "cert-restore-3",
      code: "restore_certificate_expired",
      stateDocument: {
        certificate_id: "cert-restore-3",
        status: "ISSUED",
        not_after: "2026-08-05T15:00:00.000Z",
        revoked: false,
      },
    },
    {
      name: "retired trust bundle",
      domain: "trust_bundle",
      subjectId: "trust-v7",
      code: "restore_trust_bundle_retired",
      stateDocument: {
        trust_bundle_version: "trust-v7",
        status: "RETIRED",
        retired: true,
      },
    },
    {
      name: "stale policy bundle",
      domain: "policy_bundle",
      subjectId: "policy-v7",
      code: "restore_policy_bundle_stale",
      stateDocument: {
        bundle_version: "policy-v7",
        status: "RETIRED",
        retired: true,
      },
    },
  ];

  for (const scenario of cases) {
    const target = createSecurityDomainTarget({
      checkpointDigest,
      domain: scenario.domain,
      subjectId: scenario.subjectId,
      expectedDigest: stateDocumentDigest(scenario.stateDocument),
    });
    await assert.rejects(
      () => markRestoreSecurityDomainRecovered(target, {
        checkpointDigest,
        domain: scenario.domain,
        subjectId: scenario.subjectId,
        stateDocument: scenario.stateDocument,
        now,
      }),
      (error) => error?.code === scenario.code,
      scenario.name,
    );
    assert.equal(target.watermark.recovered, false);
  }

  const validTrustBundle = {
    trust_bundle_version: "trust-v8",
    status: "ACTIVE",
    expires_at: "2026-09-01T00:00:00.000Z",
  };
  const validPolicyBundle = {
    bundle_version: "policy-v8",
    status: "ACCEPTED",
    expires_at: "2026-09-01T00:00:00.000Z",
  };
  for (const scenario of [
    { domain: "trust_bundle", subjectId: "trust-v8", stateDocument: validTrustBundle },
    { domain: "policy_bundle", subjectId: "policy-v8", stateDocument: validPolicyBundle },
  ]) {
    const target = createSecurityDomainTarget({
      checkpointDigest,
      domain: scenario.domain,
      subjectId: scenario.subjectId,
      expectedDigest: stateDocumentDigest(scenario.stateDocument),
    });
    const result = await markRestoreSecurityDomainRecovered(target, {
      checkpointDigest,
      domain: scenario.domain,
      subjectId: scenario.subjectId,
      stateDocument: scenario.stateDocument,
      now,
    });
    assert.equal(result.ok, true);
    assert.equal(target.watermark.recovered, true);
  }
});

test("older restore is quarantined and only forward generation seven executes", {
  skip: databaseUrl ? false : "HEXSHIELD_RESTORE_TEST_DATABASE_URL is required",
}, async () => {
  const pool = createPool(databaseUrl, {
    purpose: "restore",
    deploymentProfile: "lab",
    allowPlaintextLab: true,
  });
  const xdsStore = createXdsStateStore({ pool });
  const sdsStore = createSdsStateStore({ pool });
  try {
    await runMigrations(pool);
    const application = await pool.query(
      `INSERT INTO applications (
         domain, name, environment, site, gateway_cluster, backend_identity,
         backend_url, backend_scheme, backend_host, backend_port,
         backend_transport_mode, health_check_path, backend_isolation_mode,
         status, current_generation
       ) VALUES (
         'restore.hexshield.test', 'Restore test app', 'test', 'restore', 'gateway-a',
         'backend.hexshield.test', 'https://backend.hexshield.test',
         'https', 'backend.hexshield.test', 443, 'MTLS', '/', 'disabled',
         'VALIDATED', 4
       ) RETURNING id`,
    );
    const applicationId = application.rows[0].id;
    await pool.query(
      `INSERT INTO application_generations (
         application_id, generation, desired_state, status
       ) VALUES ($1, 4, $2, 'VALIDATED')`,
      [applicationId, { domain: "restore.hexshield.test", generation: 4 }],
    );
    const oldEvent = await pool.query(
      `INSERT INTO outbox_events (
         topic, aggregate_type, aggregate_id, payload, created_at
       ) VALUES (
         'application.restore-test', 'application', $1, $2,
         '2026-07-24T14:00:00.000Z'
       ) RETURNING id`,
      [applicationId, { generation: 4 }],
    );
    const restoredXds = createXdsState({ currentGeneration: 4 });
    const restoredSds = createSdsState({ currentGeneration: 4 });
    await xdsStore.save(restoredXds);
    await sdsStore.save(restoredSds);
    await armRestoreGuard(pool, { backupId: "restore-test-generation-4" });
    await assert.rejects(
      () => assertRestoreReady(pool),
      /restore reconciliation failed closed/,
    );
    await assert.rejects(
      () => processOutboxOnce(pool, {
        handlers: {
          "application.restore-test": async () => {
            throw new Error("restored event must not execute before reconciliation");
          },
        },
        workerId: "restore-without-checkpoint",
      }),
      /restore reconciliation failed closed/,
    );

    const liveXds = createXdsState({ currentGeneration: 6 });
    const liveSds = createSdsState({ currentGeneration: 6 });
    const signing = generateKeyPairSync("ed25519");
    const checkpoint = createSignedRestoreCheckpoint({
      payload: checkpointPayload({
        applicationId,
        xdsDigest: stateDocumentDigest(serializeXdsState(liveXds)),
        sdsDigest: stateDocumentDigest(serializeSdsState(liveSds)),
        secureTransmissionDigest: stateDocumentDigest({ source_generation: 6 }),
        securityDomains: [],
      }),
      keyId: "restore-key-v1",
      signingKey: signing.privateKey,
    });
    await assert.rejects(
      () => reconcileRestoredState(pool, {
        checkpoint: {
          ...checkpoint,
          payload: {
            ...checkpoint.payload,
            outbox_cutoff: "2026-07-24T16:00:00.000Z",
          },
        },
        trustedKeys: { "restore-key-v1": signing.publicKey },
        now: new Date("2026-07-24T15:01:00.000Z"),
      }),
      /restore reconciliation failed closed/,
    );
    await assert.rejects(() => assertRestoreReady(pool));

    const reconciled = await reconcileRestoredState(pool, {
      checkpoint,
      trustedKeys: { "restore-key-v1": signing.publicKey },
      now: new Date("2026-07-24T15:01:00.000Z"),
    });
    assert.equal(reconciled.status, "FORWARD_RECOVERY_REQUIRED");
    assert.equal(reconciled.quarantined_outbox_events, 1);
    assert.ok(Number((await pool.query(
      "SELECT source_generation FROM secure_transmission_provider_state WHERE singleton = true",
    )).rows[0].source_generation) > 6);
    await assert.rejects(
      () => assertRestoreReady(pool),
      /restore reconciliation failed closed/,
    );
    await assert.rejects(
      () => xdsStore.load("gateway-a"),
      /restore reconciliation failed closed/,
    );
    await assert.rejects(
      () => sdsStore.load("gateway-a"),
      /restore reconciliation failed closed/,
    );

    let oldEventCalls = 0;
    await assert.rejects(
      () => processOutboxOnce(pool, {
        handlers: {
          "application.restore-test": async () => {
            oldEventCalls += 1;
          },
        },
        workerId: "restore-before-forward",
      }),
      /restore reconciliation failed closed/,
    );
    assert.equal(oldEventCalls, 0);

    const forward = await createForwardRecoveryGeneration(
      pool,
      applicationId,
      { domain: "restore.hexshield.test", generation: 7 },
      { correlationId: "restore-forward-generation-7" },
    );
    assert.equal(forward.generation, 7);
    const replayedForward = await createForwardRecoveryGeneration(
      pool,
      applicationId,
      { domain: "restore.hexshield.test", generation: 7 },
      { correlationId: "restore-forward-generation-7-replay" },
    );
    assert.equal(replayedForward.generation, 7);
    assert.equal(replayedForward.replayed, true);
    const forwardOutbox = await pool.query(
      `SELECT count(*)::int AS count
         FROM outbox_events
        WHERE topic = 'application.restore_forward_recovery'
          AND aggregate_id = $1`,
      [applicationId],
    );
    assert.equal(forwardOutbox.rows[0].count, 1);
    const forwardXds = createXdsState({ currentGeneration: 7 });
    const forwardSds = createSdsState({ currentGeneration: 7 });
    await xdsStore.save(forwardXds);
    await sdsStore.save(forwardSds);
    assert.equal((await assertRestoreReady(pool)).ok, true);
    assert.equal((await xdsStore.load("gateway-a")).current_generation, 7);
    assert.equal((await sdsStore.load("gateway-a")).current_generation, 7);

    let forwardCalls = 0;
    const afterForward = await processOutboxOnce(pool, {
      handlers: {
        "application.restore_forward_recovery": async (event) => {
          forwardCalls += 1;
          assert.equal(event.payload.generation, 7);
        },
      },
      workerId: "restore-after-forward",
    });
    const state = await pool.query(
      `SELECT
         (SELECT status FROM outbox_events WHERE id = $1) AS old_status,
         (SELECT restore_disposition FROM outbox_events WHERE id = $1) AS old_disposition,
         (SELECT current_generation FROM applications WHERE id = $2) AS application_generation,
         (SELECT status FROM restore_sessions WHERE checkpoint_digest = $3) AS restore_status`,
      [oldEvent.rows[0].id, applicationId, forward.checkpoint_digest],
    );

    assert.equal(forwardCalls, 1);
    assert.equal(afterForward.processed, 1);
    assert.deepEqual(state.rows[0], {
      old_status: "RESTORE_QUARANTINED",
      old_disposition: "QUARANTINED_SUPERSEDED",
      application_generation: 7,
      restore_status: "RECONCILED",
    });
  } finally {
    await pool.end();
  }
});

function checkpointPayload({
  applicationId,
  xdsDigest = "1".repeat(64),
  sdsDigest = "2".repeat(64),
  securityDomains = [
    {
      domain: "certificate",
      subject_id: "cert-restore-1",
      state_digest: "3".repeat(64),
    },
    {
      domain: "policy_bundle",
      subject_id: "policy-v6",
      state_digest: "4".repeat(64),
    },
    {
      domain: "trust_bundle",
      subject_id: "trust-v6",
      state_digest: "5".repeat(64),
    },
  ],
  secureTransmissionDigest = null,
}) {
  return {
    schema_version: 1,
    checkpoint_id: "restore-checkpoint-generation-6",
    created_at: checkpointTime,
    outbox_cutoff: checkpointTime,
    control_planes: [
      {
        plane: "xds",
        node_id: "gateway-a",
        minimum_generation: 6,
        state_digest: xdsDigest,
      },
      {
        plane: "sds",
        node_id: "gateway-a",
        minimum_generation: 6,
        state_digest: sdsDigest,
      },
      ...(secureTransmissionDigest ? [{
        plane: "secure-transmission",
        node_id: "provider",
        minimum_generation: 6,
        state_digest: secureTransmissionDigest,
      }] : []),
    ],
    applications: [
      {
        application_id: applicationId,
        minimum_generation: 6,
      },
    ],
    security_domains: securityDomains,
  };
}

function createReadinessTarget({ guard, sessions }) {
  return {
    guard: { ...guard },
    sessions: sessions.map((session) => ({
      status: "FORWARD_RECOVERY_REQUIRED",
      ...session,
    })),
    async query(sql) {
      const text = String(sql).replace(/\s+/g, " ").trim();
      if (text.startsWith("UPDATE restore_sessions")) {
        for (const session of this.sessions) {
          if (
            session.status === "FORWARD_RECOVERY_REQUIRED"
            && session.application_pending !== true
            && session.control_plane_pending !== true
            && session.security_domain_pending !== true
          ) {
            session.status = "RECONCILED";
          }
        }
        return result();
      }
      if (text.includes("FROM restore_guard")) {
        return result([this.guard]);
      }
      if (text.includes("FROM restore_sessions session")) {
        return result(
          this.sessions.filter(
            (session) => ["FORWARD_RECOVERY_REQUIRED", "RECONCILED"].includes(session.status),
          ),
        );
      }
      if (text.startsWith("UPDATE restore_guard")) {
        this.guard.restore_required = false;
        return result();
      }
      throw new Error(`unexpected readiness query: ${text}`);
    },
  };
}

function createSecurityDomainTarget({ checkpointDigest, domain, subjectId, expectedDigest }) {
  return {
    watermark: {
      checkpoint_digest: checkpointDigest,
      domain,
      subject_id: subjectId,
      expected_state_digest: expectedDigest,
      recovered: false,
    },
    async query(sql, params) {
      const text = String(sql).replace(/\s+/g, " ").trim();
      if (!text.startsWith("UPDATE security_domain_restore_watermarks")) {
        throw new Error(`unexpected security-domain query: ${text}`);
      }
      const [actualCheckpointDigest, actualDomain, actualSubjectId, actualDigest] = params;
      if (
        actualCheckpointDigest !== this.watermark.checkpoint_digest
        || actualDomain !== this.watermark.domain
        || actualSubjectId !== this.watermark.subject_id
        || actualDigest !== this.watermark.expected_state_digest
      ) {
        return result();
      }
      this.watermark.recovered = true;
      return result([
        {
          domain: this.watermark.domain,
          subject_id: this.watermark.subject_id,
          checkpoint_digest: this.watermark.checkpoint_digest,
        },
      ]);
    },
  };
}

function result(rows = []) {
  return { rows, rowCount: rows.length };
}
