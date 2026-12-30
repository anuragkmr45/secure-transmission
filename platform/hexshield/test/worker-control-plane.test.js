import assert from "node:assert/strict";
import test from "node:test";

import {
  CONTROL_PLANE_MIGRATIONS,
  createPool,
  runMigrations,
} from "../internal/control-plane/db.js";
import { registerApplication } from "../internal/control-plane/application-registry.js";
import { scopedIdempotencyStorageKey } from "../internal/control-plane/idempotency.js";
import { processOutboxOnce } from "../internal/control-plane/worker.js";
import { createApplicationRegisteredHandler } from "../services/worker/worker.js";

const databaseUrl = process.env.HEXSHIELD_WORKER_TEST_DATABASE_URL;
const workerTestMigrations = Object.freeze([
  ...CONTROL_PLANE_MIGRATIONS.filter(({ version }) => version <= "006_policy_runtime_audit"),
  { version: "009_worker_leases", path: "migrations/009_worker_leases.sql" },
  { version: "012_restore_reconciliation", path: "migrations/012_restore_reconciliation.sql" },
  { version: "013_worker_side_effects", path: "migrations/013_worker_side_effects.sql" },
  { version: "018_application_backend_runtime", path: "migrations/018_application_backend_runtime.sql" },
  { version: "019_application_backend_health", path: "migrations/019_application_backend_health.sql" },
]);

test("worker side-effect fencing prevents duplicate external calls without a database fixture", async () => {
  const helpers = [
    testStaleLeaseCancelsSideEffect,
    testLeaseExpiryRecoverySkipsDuplicateSideEffect,
    testStaleClaimedSideEffectIsReclaimable,
    testCrashAfterSideEffectRecoverySkipsDuplicate,
    testApplicationOnboardingPriorityAvoidsRetryBacklogStarvation,
    testCertificateRetryPriorityAvoidsExpiredRenewalClaimBacklog,
    testCertificateAckPriorityAvoidsDnsRetryBacklogStarvation,
    testWorkerAuditCorrelationRejectsSecretLikePayload,
    testRetryableHandlerCanRequestBoundedRetryPolicy,
  ];
  for (const helper of helpers) {
    await helper(new MemoryWorkerPool());
  }
});

test("worker concurrency, retry, dead-letter, and fencing are durable", {
  skip: databaseUrl ? false : "HEXSHIELD_WORKER_TEST_DATABASE_URL is required",
}, async (t) => {
  const pool = createPool(databaseUrl, {
    purpose: "worker",
    deploymentProfile: "lab",
    allowPlaintextLab: true,
  });
  await runMigrations(pool, workerTestMigrations);
  await pool.query(
    `CREATE TABLE worker_test_effects (
       event_id uuid PRIMARY KEY,
       applied_at timestamptz NOT NULL DEFAULT now()
    )`,
  );

  await t.test("concurrent API idempotency produces one application registration event", async () => {
    const idempotencyKey = `application-${crypto.randomUUID()}`;
    const input = applicationInput(`${crypto.randomUUID()}.hexshield.test`);
    const idempotencyStorageKey = scopedIdempotencyStorageKey(idempotencyKey, {
      actor: "api",
      action: "applications.register",
      resource: `application:${input.domain}:generation:1`,
    });
    const headers = {
      "idempotency-key": idempotencyKey,
      "x-correlation-id": "concurrent-idempotency-test",
    };
    const [first, second] = await Promise.all([
      registerApplication(pool, input, headers),
      registerApplication(pool, input, headers),
    ]);
    const replay = await registerApplication(pool, input, headers);
    const conflicting = await registerApplication(
      pool,
      { ...input, site: "different-site" },
      headers,
    );
    const state = await pool.query(
      `SELECT
         (SELECT count(*)::int FROM applications WHERE domain = $1) AS applications,
         (SELECT count(*)::int FROM outbox_events
         WHERE topic = 'application.registered' AND aggregate_id = $2) AS events,
         (SELECT count(*)::int FROM idempotency_keys WHERE key = $3) AS keys`,
      [input.domain, first.body.application.id, idempotencyStorageKey],
    );

    assert.equal(first.statusCode, 201);
    assert.deepEqual(jsonValue(second), jsonValue(first));
    assert.deepEqual(jsonValue(replay), jsonValue(first));
    assert.equal(conflicting.statusCode, 409);
    assert.equal(conflicting.body.error, "idempotency key was used with a different request");
    assert.deepEqual(state.rows[0], { applications: 1, events: 1, keys: 1 });

    const processed = await processOutboxOnce(pool, {
      handlers: {
        "application.registered": createApplicationRegisteredHandler(pool, {
          backendHealthClient: { enabled: false },
        }),
        "certificate.requested": async () => {},
      },
      workerId: "application-registered-worker",
    });
    const eventState = await pool.query(
      `SELECT status, failure_code
         FROM outbox_events
        WHERE topic = 'application.registered'
          AND aggregate_id = $1`,
      [first.body.application.id],
    );

    assert.equal(processed.processed, 2);
    assert.equal(processed.dead_lettered, 0);
    assert.deepEqual(eventState.rows[0], {
      status: "PROCESSED",
      failure_code: null,
    });
  });

  await t.test("concurrent processors execute one effective handler", async () => {
    const event = await insertEvent(pool, "worker.concurrent");
    let calls = 0;
    let releaseHandler;
    const handlerBlocked = new Promise((resolve) => {
      releaseHandler = resolve;
    });
    let handlerStarted;
    const started = new Promise((resolve) => {
      handlerStarted = resolve;
    });
    const handler = async (_claimed, context) => {
      calls += 1;
      assert.equal(context.idempotencyKey, event.id);
      assert.match(context.fencingToken, /^[0-9a-f-]{36}$/);
      handlerStarted();
      await handlerBlocked;
    };

    const first = processOutboxOnce(pool, {
      handlers: { "worker.concurrent": handler },
      workerId: "worker-a",
    });
    await started;
    const second = await processOutboxOnce(pool, {
      handlers: { "worker.concurrent": handler },
      workerId: "worker-b",
    });
    releaseHandler();
    const firstResult = await first;

    assert.equal(calls, 1);
    assert.equal(firstResult.processed, 1);
    assert.deepEqual(second, { processed: 0 });
    assert.equal((await eventState(pool, event.id)).status, "PROCESSED");
  });

  await t.test("missing handlers dead-letter with redacted actionable metadata", async () => {
    const event = await insertEvent(pool, "worker.missing", {
      correlation_id: "safe-correlation",
      bearer_token: "must-not-appear",
    });
    const result = await processOutboxOnce(pool, { handlers: {}, workerId: "worker-a" });
    const state = await eventState(pool, event.id);
    const audit = await pool.query(
      `SELECT action, correlation_id, details
       FROM audit_events
       WHERE action = 'outbox.dead_lettered'
         AND correlation_id = $1
       ORDER BY created_at DESC
       LIMIT 1`,
      [event.id],
    );

    assert.equal(result.dead_lettered, 1);
    assert.equal(state.status, "DEAD_LETTER");
    assert.equal(state.failure_code, "HANDLER_NOT_REGISTERED");
    assert.deepEqual(state.failure_metadata, {
      error_code: "HANDLER_NOT_REGISTERED",
      topic: "worker.missing",
      attempt: 1,
      retryable: false,
    });
    assert.doesNotMatch(JSON.stringify(state.failure_metadata), /must-not-appear|bearer|token/i);
    assert.equal(audit.rows[0].action, "outbox.dead_lettered");
    assert.equal(audit.rows[0].correlation_id, event.id);
    assert.doesNotMatch(JSON.stringify(audit.rows[0]), /must-not-appear|bearer|token/i);
  });

  await t.test("retryable handler failure keeps a stable idempotency key", async () => {
    const event = await insertEvent(pool, "worker.retry");
    const seen = [];
    const handler = async (_claimed, context) => {
      seen.push(context.idempotencyKey);
      if (seen.length === 1) {
        const error = new Error("sensitive provider detail");
        error.code = "TEMPORARY_PROVIDER_FAILURE";
        error.retryable = true;
        throw error;
      }
    };

    const failed = await processOutboxOnce(pool, {
      handlers: { "worker.retry": handler },
      workerId: "worker-a",
      retryDelayMs: 1,
    });
    assert.equal(failed.failed, 1);
    const failedState = await eventState(pool, event.id);
    assert.equal(failedState.status, "FAILED_RETRYABLE");
    assert.equal(failedState.failure_metadata.handler_error_code, "TEMPORARY_PROVIDER_FAILURE");
    assert.doesNotMatch(JSON.stringify(failedState.failure_metadata), /sensitive provider detail/i);

    await new Promise((resolve) => setTimeout(resolve, 5));
    const retried = await processOutboxOnce(pool, {
      handlers: { "worker.retry": handler },
      workerId: "worker-b",
      retryDelayMs: 1,
    });
    assert.equal(retried.processed, 1);
    assert.deepEqual(seen, [event.id, event.id]);
    assert.equal((await eventState(pool, event.id)).status, "PROCESSED");
  });

  await t.test("expired crash claim is reclaimable and stale fencing cannot finalize", async () => {
    const event = await insertEvent(pool, "worker.crash");
    const staleClaim = await claimWithoutFinalizing(pool, event.id, "crashed-worker");
    await pool.query(
      "UPDATE outbox_events SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
      [event.id],
    );

    let releaseRecovery;
    const recoveryBlocked = new Promise((resolve) => {
      releaseRecovery = resolve;
    });
    let recoveryStarted;
    const started = new Promise((resolve) => {
      recoveryStarted = resolve;
    });
    const recovery = processOutboxOnce(pool, {
      handlers: {
        "worker.crash": async () => {
          recoveryStarted();
          await recoveryBlocked;
        },
      },
      workerId: "recovery-worker",
    });
    await started;
    const staleFinalize = await pool.query(
      `UPDATE outbox_events
       SET status = 'PROCESSED'
       WHERE id = $1 AND status = 'PROCESSING' AND claim_token = $2`,
      [event.id, staleClaim],
    );
    releaseRecovery();
    const result = await recovery;

    assert.equal(result.processed, 1);
    assert.equal(staleFinalize.rowCount, 0);
    assert.equal((await eventState(pool, event.id)).status, "PROCESSED");
  });

  await t.test("stale worker lease cancels before external side effect", async () => {
    const event = await insertEvent(pool, "worker.stale-side-effect");
    let externalCalls = 0;
    const result = await processOutboxOnce(pool, {
      handlers: {
        "worker.stale-side-effect": async (_claimed, context) => {
          await new Promise((resolve) => setTimeout(resolve, 10));
          await context.runSideEffectOnce("external.issue", async () => {
            externalCalls += 1;
          });
        },
      },
      workerId: "stale-worker",
      leaseMs: 1,
    });

    assert.equal(result.lease_lost, 1);
    assert.equal(externalCalls, 0);
    assert.equal((await eventState(pool, event.id)).status, "PROCESSING");
    await pool.query("DELETE FROM outbox_events WHERE id = $1", [event.id]);
  });

  await t.test("lease-expired external side effect is not duplicated by a recovery worker", async () => {
    const event = await insertEvent(pool, "worker.side-effect-race");
    let externalCalls = 0;
    let releaseSideEffect;
    const sideEffectBlocked = new Promise((resolve) => {
      releaseSideEffect = resolve;
    });
    let sideEffectStarted;
    const started = new Promise((resolve) => {
      sideEffectStarted = resolve;
    });

    const first = processOutboxOnce(pool, {
      handlers: {
        "worker.side-effect-race": async (_claimed, context) => {
          await context.runSideEffectOnce("external.issue", async (sideEffect) => {
            assert.equal(sideEffect.idempotencyKey, `${event.id}:external.issue`);
            externalCalls += 1;
            sideEffectStarted();
            await sideEffectBlocked;
          });
        },
      },
      workerId: "side-effect-worker-a",
      leaseMs: 10,
    });
    await started;
    await new Promise((resolve) => setTimeout(resolve, 20));

    const second = await processOutboxOnce(pool, {
      handlers: {
        "worker.side-effect-race": async (_claimed, context) => {
          await context.runSideEffectOnce("external.issue", async () => {
            externalCalls += 1;
          });
        },
      },
      workerId: "side-effect-worker-b",
      retryDelayMs: 1,
    });
    releaseSideEffect();
    const firstResult = await first;
    await new Promise((resolve) => setTimeout(resolve, 5));

    const recovered = await processOutboxOnce(pool, {
      handlers: {
        "worker.side-effect-race": async (_claimed, context) => {
          await context.runSideEffectOnce("external.issue", async () => {
            externalCalls += 1;
          });
        },
      },
      workerId: "side-effect-worker-c",
    });

    assert.equal(second.failed, 1);
    assert.equal(firstResult.lease_lost, 1);
    assert.equal(recovered.processed, 1);
    assert.equal(externalCalls, 1);
    assert.equal((await eventState(pool, event.id)).status, "PROCESSED");
  });

  await t.test("stale claimed side effect is reclaimable after crash before external action", async () => {
    const event = await insertEvent(pool, "worker.stale-claimed-side-effect");
    const staleClaim = await claimWithoutFinalizing(pool, event.id, "crashed-before-side-effect-worker");
    await pool.query(
      `INSERT INTO worker_side_effects (
         event_id, effect_key, status, claim_token, claimed_by, attempts, claimed_at
       )
       VALUES ($1, 'external.issue', 'CLAIMED', $2, 'crashed-before-side-effect-worker', 1, now() - interval '1 second')`,
      [event.id, staleClaim],
    );
    await pool.query(
      "UPDATE outbox_events SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
      [event.id],
    );

    let externalCalls = 0;
    const recovered = await processOutboxOnce(pool, {
      handlers: {
        "worker.stale-claimed-side-effect": async (_claimed, context) => {
          await context.runSideEffectOnce("external.issue", async () => {
            externalCalls += 1;
          });
        },
      },
      workerId: "stale-side-effect-recovery-worker",
      sideEffectClaimStaleMs: 1,
    });
    const effect = await pool.query(
      `SELECT status, attempts
       FROM worker_side_effects
       WHERE event_id = $1 AND effect_key = 'external.issue'`,
      [event.id],
    );

    assert.equal(recovered.processed, 1);
    assert.equal(externalCalls, 1);
    assert.deepEqual(effect.rows[0], { status: "SUCCEEDED", attempts: 2 });
    assert.equal((await eventState(pool, event.id)).status, "PROCESSED");
  });

  await t.test("crash after an external action recovers without repeating the side effect", async () => {
    const event = await insertEvent(pool, "worker.crash-after-action");
    let externalCalls = 0;

    const failed = await processOutboxOnce(pool, {
      handlers: {
        "worker.crash-after-action": async (_claimed, context) => {
          await context.runSideEffectOnce("external.issue", async () => {
            externalCalls += 1;
            await applyIdempotentEffect(pool, context.idempotencyKey);
          });
          const error = new Error("crash after side effect");
          error.retryable = true;
          throw error;
        },
      },
      workerId: "crashed-after-action-worker",
      retryDelayMs: 1,
    });
    await new Promise((resolve) => setTimeout(resolve, 5));

    const recovered = await processOutboxOnce(pool, {
      handlers: {
        "worker.crash-after-action": async (_claimed, context) => {
          await context.runSideEffectOnce("external.issue", async () => {
            externalCalls += 1;
            await applyIdempotentEffect(pool, context.idempotencyKey);
          });
        },
      },
      workerId: "crash-recovery-worker",
    });
    const effects = await pool.query(
      "SELECT count(*)::int AS count FROM worker_test_effects WHERE event_id = $1",
      [event.id],
    );

    assert.equal(failed.failed, 1);
    assert.equal(recovered.processed, 1);
    assert.equal(externalCalls, 1);
    assert.equal(effects.rows[0].count, 1);
    assert.equal((await eventState(pool, event.id)).status, "PROCESSED");
  });

  await t.test("queue saturation is processed in bounded batches without starvation", async () => {
    const events = await insertEvents(pool, "worker.saturation", 1200);
    const handler = async () => {};
    const first = await processOutboxOnce(pool, {
      handlers: { "worker.saturation": handler },
      workerId: "bounded-batch-worker-a",
      limit: 1000,
    });
    const second = await processOutboxOnce(pool, {
      handlers: { "worker.saturation": handler },
      workerId: "bounded-batch-worker-b",
      limit: 1000,
    });
    const states = await pool.query(
      `SELECT status, count(*)::int AS count
       FROM outbox_events
       WHERE id = ANY($1::uuid[])
       GROUP BY status`,
      [events.map((event) => event.id)],
    );

    assert.equal(first.claimed, 1000);
    assert.equal(first.processed, 1000);
    assert.equal(second.claimed, 200);
    assert.equal(second.processed, 200);
    assert.deepEqual(states.rows, [{ status: "PROCESSED", count: 1200 }]);
    await assert.rejects(
      () => processOutboxOnce(pool, { handlers: {}, workerId: "unsafe-batch", limit: 1001 }),
      /between 1 and 1000/,
    );
  });

  await pool.query("DROP TABLE worker_test_effects");
  await pool.end();
});

async function insertEvent(pool, topic, payload = {}) {
  const domain = `${crypto.randomUUID()}.hexshield.test`;
  const application = await pool.query(
    `INSERT INTO applications (
       name, domain, environment, site, gateway_cluster, backend_identity, backend_url,
       backend_scheme, backend_host, backend_port, backend_transport_mode
     ) VALUES ($1, $1, 'test', 'worker-test', 'gateway-a', 'backend.hexshield.test', 'https://backend.hexshield.test',
       'https', 'backend.hexshield.test', 443, 'MTLS')
     RETURNING id`,
    [domain],
  );
  const inserted = await pool.query(
    `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
     VALUES ($1, 'application', $2, $3)
     RETURNING *`,
    [topic, application.rows[0].id, payload],
  );
  return inserted.rows[0];
}

function applicationInput(domain) {
  return {
    domain,
    environment: "lab",
    site: "worker-test",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test",
  };
}

function jsonValue(value) {
  return JSON.parse(JSON.stringify(value));
}

async function eventState(pool, id) {
  const result = await pool.query("SELECT * FROM outbox_events WHERE id = $1", [id]);
  return result.rows[0];
}

async function applyIdempotentEffect(pool, eventId) {
  await pool.query(
    `INSERT INTO worker_test_effects (event_id)
     VALUES ($1)
     ON CONFLICT (event_id) DO NOTHING`,
    [eventId],
  );
}

async function insertEvents(pool, topic, count) {
  const domain = `${crypto.randomUUID()}.hexshield.test`;
  const application = await pool.query(
    `INSERT INTO applications (
       name, domain, environment, site, gateway_cluster, backend_identity, backend_url,
       backend_scheme, backend_host, backend_port, backend_transport_mode
     ) VALUES ($1, $1, 'test', 'worker-test', 'gateway-a', 'backend.hexshield.test', 'https://backend.hexshield.test',
       'https', 'backend.hexshield.test', 443, 'MTLS')
     RETURNING id`,
    [domain],
  );
  const inserted = await pool.query(
    `INSERT INTO outbox_events (topic, aggregate_type, aggregate_id, payload)
     SELECT $1, 'application', $2, '{}'::jsonb
     FROM generate_series(1, $3)
     RETURNING *`,
    [topic, application.rows[0].id, count],
  );
  return inserted.rows;
}

async function claimWithoutFinalizing(pool, id, workerId) {
  const result = await pool.query(
    `UPDATE outbox_events
     SET status = 'PROCESSING',
         attempts = attempts + 1,
         claim_token = gen_random_uuid(),
         claimed_by = $2,
         lease_expires_at = now() + interval '5 minutes'
     WHERE id = $1
     RETURNING claim_token`,
    [id, workerId],
  );
  return result.rows[0].claim_token;
}

async function testStaleLeaseCancelsSideEffect(pool) {
  const event = pool.insertMemoryEvent("memory.stale-side-effect");
  let externalCalls = 0;
  const result = await processOutboxOnce(pool, {
    handlers: {
      "memory.stale-side-effect": async (_claimed, context) => {
        await new Promise((resolve) => setTimeout(resolve, 10));
        await context.runSideEffectOnce("external.issue", async () => {
          externalCalls += 1;
        });
      },
    },
    workerId: "memory-stale-worker",
    leaseMs: 1,
  });

  assert.equal(result.lease_lost, 1);
  assert.equal(externalCalls, 0);
  assert.equal(pool.event(event.id).status, "PROCESSING");
}

async function testLeaseExpiryRecoverySkipsDuplicateSideEffect(pool) {
  const event = pool.insertMemoryEvent("memory.side-effect-race");
  let externalCalls = 0;
  let releaseSideEffect;
  const sideEffectBlocked = new Promise((resolve) => {
    releaseSideEffect = resolve;
  });
  let sideEffectStarted;
  const started = new Promise((resolve) => {
    sideEffectStarted = resolve;
  });

  const first = processOutboxOnce(pool, {
    handlers: {
      "memory.side-effect-race": async (_claimed, context) => {
        await context.runSideEffectOnce("external.issue", async (sideEffect) => {
          assert.equal(sideEffect.idempotencyKey, `${event.id}:external.issue`);
          externalCalls += 1;
          sideEffectStarted();
          await sideEffectBlocked;
        });
      },
    },
    workerId: "memory-worker-a",
    leaseMs: 10,
  });
  await started;
  await new Promise((resolve) => setTimeout(resolve, 20));

  const second = await processOutboxOnce(pool, {
    handlers: {
      "memory.side-effect-race": async (_claimed, context) => {
        await context.runSideEffectOnce("external.issue", async () => {
          externalCalls += 1;
        });
      },
    },
    workerId: "memory-worker-b",
    retryDelayMs: 1,
  });
  releaseSideEffect();
  const firstResult = await first;
  await new Promise((resolve) => setTimeout(resolve, 5));

  const recovered = await processOutboxOnce(pool, {
    handlers: {
      "memory.side-effect-race": async (_claimed, context) => {
        await context.runSideEffectOnce("external.issue", async () => {
          externalCalls += 1;
        });
      },
    },
    workerId: "memory-worker-c",
  });

  assert.equal(second.failed, 1);
  assert.equal(firstResult.lease_lost, 1);
  assert.equal(recovered.processed, 1);
  assert.equal(externalCalls, 1);
  assert.equal(pool.event(event.id).status, "PROCESSED");
}

async function testStaleClaimedSideEffectIsReclaimable(pool) {
  const event = pool.insertMemoryEvent("memory.stale-claimed-side-effect");
  const staleClaim = crypto.randomUUID();
  const state = pool.event(event.id);
  state.status = "PROCESSING";
  state.claim_token = staleClaim;
  state.claimed_by = "memory-crashed-before-side-effect-worker";
  state.attempts = 1;
  state.lease_expires_at = Date.now() - 1000;
  pool.sideEffects.set(sideEffectKey(event.id, "external.issue"), {
    event_id: event.id,
    effect_key: "external.issue",
    status: "CLAIMED",
    claim_token: staleClaim,
    claimed_by: "memory-crashed-before-side-effect-worker",
    attempts: 1,
    claimed_at: Date.now() - 1000,
  });

  let externalCalls = 0;
  const recovered = await processOutboxOnce(pool, {
    handlers: {
      "memory.stale-claimed-side-effect": async (_claimed, context) => {
        await context.runSideEffectOnce("external.issue", async () => {
          externalCalls += 1;
        });
      },
    },
    workerId: "memory-stale-side-effect-recovery-worker",
    sideEffectClaimStaleMs: 1,
  });
  const effect = pool.sideEffects.get(sideEffectKey(event.id, "external.issue"));

  assert.equal(recovered.processed, 1);
  assert.equal(externalCalls, 1);
  assert.equal(effect.status, "SUCCEEDED");
  assert.equal(effect.attempts, 2);
  assert.equal(pool.event(event.id).status, "PROCESSED");
}

async function testCrashAfterSideEffectRecoverySkipsDuplicate(pool) {
  const event = pool.insertMemoryEvent("memory.crash-after-action");
  let externalCalls = 0;
  const failed = await processOutboxOnce(pool, {
    handlers: {
      "memory.crash-after-action": async (_claimed, context) => {
        await context.runSideEffectOnce("external.issue", async () => {
          externalCalls += 1;
        });
        const error = new Error("crash after side effect");
        error.retryable = true;
        throw error;
      },
    },
    workerId: "memory-crashed-worker",
    retryDelayMs: 1,
  });
  await new Promise((resolve) => setTimeout(resolve, 5));

  const recovered = await processOutboxOnce(pool, {
    handlers: {
      "memory.crash-after-action": async (_claimed, context) => {
        await context.runSideEffectOnce("external.issue", async () => {
          externalCalls += 1;
        });
      },
    },
    workerId: "memory-recovery-worker",
  });

  assert.equal(failed.failed, 1);
  assert.equal(recovered.processed, 1);
  assert.equal(externalCalls, 1);
  assert.equal(pool.event(event.id).status, "PROCESSED");
}

async function testApplicationOnboardingPriorityAvoidsRetryBacklogStarvation(pool) {
  const oldRetry = pool.insertMemoryEvent("hexdns.application_record.reconcile");
  oldRetry.created_at = new Date(Date.now() - 10_000);
  oldRetry.status = "FAILED_RETRYABLE";
  oldRetry.next_attempt_at = Date.now() - 1;
  const oldRenewal = pool.insertMemoryEvent("certificate.renewal.requested");
  oldRenewal.created_at = new Date(Date.now() - 9_000);
  const application = pool.insertMemoryEvent("application.registered");
  application.created_at = new Date(Date.now() - 1_000);
  const processedTopics = [];

  const result = await processOutboxOnce(pool, {
    limit: 1,
    handlers: {
      "application.registered": async (event) => {
        processedTopics.push(event.topic);
      },
      "hexdns.application_record.reconcile": async (event) => {
        processedTopics.push(event.topic);
      },
      "certificate.renewal.requested": async (event) => {
        processedTopics.push(event.topic);
      },
    },
    workerId: "memory-application-priority-worker",
  });

  assert.equal(result.processed, 1);
  assert.deepEqual(processedTopics, ["application.registered"]);
  assert.equal(pool.event(application.id).status, "PROCESSED");
  assert.equal(pool.event(oldRetry.id).status, "FAILED_RETRYABLE");
  assert.equal(pool.event(oldRenewal.id).status, "PENDING");
}

async function testCertificateRetryPriorityAvoidsExpiredRenewalClaimBacklog(pool) {
  const expiredRenewal = pool.insertMemoryEvent("certificate.renewal.requested");
  expiredRenewal.status = "PROCESSING";
  expiredRenewal.lease_expires_at = Date.now() - 1;
  expiredRenewal.created_at = new Date(Date.now() - 10_000);
  const certificate = pool.insertMemoryEvent("certificate.requested");
  certificate.status = "FAILED_RETRYABLE";
  certificate.next_attempt_at = Date.now() - 1;
  certificate.created_at = new Date(Date.now() - 1_000);
  const processedTopics = [];

  const result = await processOutboxOnce(pool, {
    limit: 1,
    handlers: {
      "certificate.requested": async (event) => {
        processedTopics.push(event.topic);
      },
      "certificate.renewal.requested": async (event) => {
        processedTopics.push(event.topic);
      },
    },
    workerId: "memory-certificate-priority-worker",
  });

  assert.equal(result.processed, 1);
  assert.deepEqual(processedTopics, ["certificate.requested"]);
  assert.equal(pool.event(certificate.id).status, "PROCESSED");
  assert.equal(pool.event(expiredRenewal.id).status, "PROCESSING");
}

async function testCertificateAckPriorityAvoidsDnsRetryBacklogStarvation(pool) {
  const dnsRetry = pool.insertMemoryEvent("hexdns.application_record.reconcile");
  dnsRetry.status = "FAILED_RETRYABLE";
  dnsRetry.next_attempt_at = Date.now() - 1;
  dnsRetry.created_at = new Date(Date.now() - 10_000);
  const ack = pool.insertMemoryEvent("certificate.renewal.gateway_ack_reconcile_requested");
  ack.created_at = new Date(Date.now() - 1_000);
  const processedTopics = [];

  const result = await processOutboxOnce(pool, {
    limit: 1,
    handlers: {
      "certificate.renewal.gateway_ack_reconcile_requested": async (event) => {
        processedTopics.push(event.topic);
      },
      "hexdns.application_record.reconcile": async (event) => {
        processedTopics.push(event.topic);
      },
    },
    workerId: "memory-certificate-ack-priority-worker",
  });

  assert.equal(result.processed, 1);
  assert.deepEqual(processedTopics, ["certificate.renewal.gateway_ack_reconcile_requested"]);
  assert.equal(pool.event(ack.id).status, "PROCESSED");
  assert.equal(pool.event(dnsRetry.id).status, "FAILED_RETRYABLE");
}

async function testWorkerAuditCorrelationRejectsSecretLikePayload(pool) {
  const unsafeCorrelation = `${"Bearer"} worker-correlation-${"token"}`;
  const event = pool.insertMemoryEvent("memory.secret-correlation", {
    correlation_id: unsafeCorrelation,
  });
  const processed = await processOutboxOnce(pool, {
    handlers: {
      "memory.secret-correlation": async () => {},
    },
    workerId: "memory-correlation-worker",
  });
  const audit = pool.audit.find((entry) => entry.action === "outbox.processed" && entry.application_id === event.aggregate_id);

  assert.equal(processed.processed, 1);
  assert.equal(audit.correlation_id, event.id);
  assert.doesNotMatch(JSON.stringify(pool.audit), /Bearer|worker-correlation-token/i);
}

async function testRetryableHandlerCanRequestBoundedRetryPolicy(pool) {
  const event = pool.insertMemoryEvent("memory.retry-policy");
  const before = Date.now();
  const result = await processOutboxOnce(pool, {
    handlers: {
      "memory.retry-policy": async () => {
        const error = new Error("provider detail must stay out of evidence");
        error.retryable = true;
        error.retryDelayMs = 50;
        error.maxAttempts = 6;
        throw error;
      },
    },
    workerId: "memory-retry-policy-worker",
    retryDelayMs: 1,
    maxAttempts: 1,
  });
  const state = pool.event(event.id);

  assert.equal(result.failed, 1);
  assert.equal(result.dead_lettered, 0);
  assert.equal(state.status, "FAILED_RETRYABLE");
  assert.equal(state.failure_code, "RETRYABLE_HANDLER_FAILURE");
  assert.equal(state.failure_metadata.retryable, true);
  assert.ok(state.next_attempt_at >= before + 45);
  assert.doesNotMatch(JSON.stringify(state.failure_metadata), /provider detail/i);
}

class MemoryWorkerPool {
  constructor() {
    this.events = new Map();
    this.sideEffects = new Map();
    this.inbox = new Set();
    this.audit = [];
  }

  async connect() {
    return {
      query: (sql, params = []) => this.query(sql, params),
      release: () => {},
    };
  }

  insertMemoryEvent(topic, payload = {}) {
    const event = {
      id: crypto.randomUUID(),
      topic,
      aggregate_type: "application",
      aggregate_id: crypto.randomUUID(),
      payload,
      status: "PENDING",
      attempts: 0,
      created_at: new Date(),
      processed_at: null,
      claim_token: null,
      claimed_by: null,
      lease_expires_at: null,
      next_attempt_at: null,
      failure_code: null,
      failure_metadata: {},
    };
    this.events.set(event.id, event);
    return event;
  }

  event(id) {
    return this.events.get(id);
  }

  async query(sql, params = []) {
    const text = String(sql).replace(/\s+/g, " ").trim();
    if (text === "BEGIN" || text === "COMMIT" || text === "ROLLBACK") {
      return result();
    }
    if (text.startsWith("UPDATE restore_sessions")) {
      return result();
    }
    if (text.includes("FROM restore_guard")) {
      return result([{
        restore_required: false,
        backup_id: null,
        reconciled_checkpoint_digest: null,
      }]);
    }
    if (text.includes("FROM restore_sessions session")) {
      return result();
    }
    if (text.includes("WITH claimable AS")) {
      return this.claimEvents(params);
    }
    if (text.includes("FROM outbox_events") && text.includes("lease_expires_at > now()")) {
      return this.assertActiveLease(params);
    }
    if (text.includes("INSERT INTO worker_side_effects")) {
      return this.insertSideEffect(params);
    }
    if (text.includes("FROM worker_side_effects") && text.includes("claimed_at <= now()")) {
      return this.isSideEffectClaimStale(params);
    }
    if (text.includes("SELECT status, claim_token") && text.includes("FROM worker_side_effects")) {
      return this.selectSideEffect(params);
    }
    if (text.includes("SET status = 'CLAIMED'")) {
      return this.reclaimSideEffect(params);
    }
    if (text.includes("SET status = 'SUCCEEDED'")) {
      return this.completeSideEffect(params);
    }
    if (text.includes("SET status = 'FAILED_RETRYABLE'")) {
      return this.failSideEffect(params);
    }
    if (text.includes("SET status = 'PROCESSED'")) {
      return this.finalizeSuccess(params);
    }
    if (text.includes("SET status = $3")) {
      return this.finalizeFailure(params);
    }
    if (text.includes("INSERT INTO worker_inbox")) {
      this.inbox.add(params[0]);
      return result();
    }
    if (text.includes("INSERT INTO audit_events")) {
      this.audit.push({ action: params[0], correlation_id: params[1], application_id: params[2], details: params[3] });
      return result();
    }
    throw new Error(`unhandled memory worker query: ${text.slice(0, 120)}`);
  }

  claimEvents([limit, workerId, leaseMs]) {
    const now = Date.now();
    const rows = [...this.events.values()]
      .filter((event) => (
        (["PENDING", "FAILED_RETRYABLE"].includes(event.status) && (!event.next_attempt_at || event.next_attempt_at <= now))
        || (event.status === "PROCESSING" && event.lease_expires_at <= now)
      ))
      .sort((left, right) => (
        eventTopicPriority(left) - eventTopicPriority(right) ||
        eventClaimPriority(left) - eventClaimPriority(right) ||
        left.created_at - right.created_at ||
        left.id.localeCompare(right.id)
      ))
      .slice(0, limit)
      .map((event) => {
        event.status = "PROCESSING";
        event.attempts += 1;
        event.claim_token = crypto.randomUUID();
        event.claimed_by = workerId;
        event.lease_expires_at = now + leaseMs;
        event.next_attempt_at = null;
        event.failure_code = null;
        event.failure_metadata = {};
        return { ...event };
      });
    return result(rows);
  }

  assertActiveLease([id, claimToken]) {
    const event = this.events.get(id);
    return event?.status === "PROCESSING" && event.claim_token === claimToken && event.lease_expires_at > Date.now()
      ? result([{ ok: 1 }])
      : result([]);
  }

  insertSideEffect([eventId, effectKey, claimToken, claimedBy]) {
    const key = sideEffectKey(eventId, effectKey);
    if (!this.sideEffects.has(key)) {
      this.sideEffects.set(key, {
        event_id: eventId,
        effect_key: effectKey,
        status: "CLAIMED",
        claim_token: claimToken,
        claimed_by: claimedBy,
        attempts: 1,
        claimed_at: Date.now(),
      });
    }
    return result();
  }

  isSideEffectClaimStale([eventId, effectKey, claimToken, staleMs]) {
    const effect = this.sideEffects.get(sideEffectKey(eventId, effectKey));
    return effect?.status === "CLAIMED"
      && effect.claim_token === claimToken
      && effect.claimed_at <= Date.now() - staleMs
      ? result([{ ok: 1 }])
      : result([]);
  }

  selectSideEffect([eventId, effectKey]) {
    return result([this.sideEffects.get(sideEffectKey(eventId, effectKey))]);
  }

  reclaimSideEffect([eventId, effectKey, claimToken, claimedBy]) {
    const effect = this.sideEffects.get(sideEffectKey(eventId, effectKey));
    if (!effect) {
      return result([]);
    }
    effect.status = "CLAIMED";
    effect.claim_token = claimToken;
    effect.claimed_by = claimedBy;
    effect.attempts += 1;
    effect.claimed_at = Date.now();
    return result([{ event_id: eventId }]);
  }

  completeSideEffect([eventId, effectKey, claimToken]) {
    const effect = this.sideEffects.get(sideEffectKey(eventId, effectKey));
    if (effect?.status === "CLAIMED" && effect.claim_token === claimToken) {
      effect.status = "SUCCEEDED";
      return result([{ event_id: eventId }]);
    }
    return result([]);
  }

  failSideEffect([eventId, effectKey, claimToken, failureCode, metadata]) {
    const effect = this.sideEffects.get(sideEffectKey(eventId, effectKey));
    if (effect?.status === "CLAIMED" && effect.claim_token === claimToken) {
      effect.status = "FAILED_RETRYABLE";
      effect.failure_code = failureCode;
      effect.metadata = metadata;
      return result([{ event_id: eventId }]);
    }
    return result([]);
  }

  finalizeSuccess([eventId, claimToken]) {
    const event = this.events.get(eventId);
    if (event?.status === "PROCESSING" && event.claim_token === claimToken && event.lease_expires_at > Date.now()) {
      event.status = "PROCESSED";
      event.processed_at = new Date();
      event.claim_token = null;
      event.claimed_by = null;
      event.lease_expires_at = null;
      event.next_attempt_at = null;
      event.failure_code = null;
      event.failure_metadata = {};
      return result([{ id: eventId }]);
    }
    return result([]);
  }

  finalizeFailure([eventId, claimToken, status, retryDelayMs, code, metadata]) {
    const event = this.events.get(eventId);
    if (event?.status === "PROCESSING" && event.claim_token === claimToken && event.lease_expires_at > Date.now()) {
      event.status = status;
      event.claim_token = null;
      event.claimed_by = null;
      event.lease_expires_at = null;
      event.next_attempt_at = status === "FAILED_RETRYABLE" ? Date.now() + retryDelayMs : null;
      event.failure_code = code;
      event.failure_metadata = metadata;
      return result([{ id: eventId }]);
    }
    return result([]);
  }
}

function sideEffectKey(eventId, effectKey) {
  return `${eventId}:${effectKey}`;
}

function eventClaimPriority(event) {
  if (event.status === "PENDING") {
    return 0;
  }
  if (event.status === "PROCESSING") {
    return 1;
  }
  return 2;
}

function eventTopicPriority(event) {
  if (["application.registered", "application.disabled", "application.deleted"].includes(event.topic)) {
    return 0;
  }
  if (event.topic === "certificate.requested") {
    return 1;
  }
  if (["certificate.renewal.deployment_requested", "certificate.renewal.gateway_ack_reconcile_requested"].includes(event.topic)) {
    return 2;
  }
  if (event.topic === "hexdns.application_record.reconcile") {
    return 3;
  }
  if (event.topic.startsWith("certificate.renewal.")) {
    return 4;
  }
  return 3;
}

function result(rows = []) {
  return { rowCount: rows.length, rows };
}
