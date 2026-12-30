import { randomUUID } from "node:crypto";
import { hostname } from "node:os";
import { normalizePublicCorrelationId } from "./idempotency.js";
import { assertRestoreReady } from "./restore-reconciliation.js";

const DEFAULT_LEASE_MS = 5 * 60 * 1000;
const DEFAULT_RETRY_DELAY_MS = 1000;
const DEFAULT_MAX_ATTEMPTS = 5;
const DEFAULT_SIDE_EFFECT_CLAIM_STALE_MS = 15 * 60 * 1000;
const SIDE_EFFECT_KEY_PATTERN = /^[a-zA-Z0-9._:-]{1,200}$/;

export class WorkerLeaseLostError extends Error {
  constructor(message = "worker lease was lost before the side effect could run") {
    super(message);
    this.name = "WorkerLeaseLostError";
    this.code = "WORKER_LEASE_LOST";
    this.leaseLost = true;
  }
}

export class WorkerSideEffectInProgressError extends Error {
  constructor(effectKey) {
    super("worker side effect is already claimed by another live attempt");
    this.name = "WorkerSideEffectInProgressError";
    this.code = "WORKER_SIDE_EFFECT_IN_PROGRESS";
    this.effectKey = effectKey;
    this.retryable = true;
  }
}

export async function processOutboxOnce(
  pool,
  {
    limit = 10,
    handlers = {},
    workerId = `${hostname()}:${process.pid}:${randomUUID()}`,
    leaseMs = DEFAULT_LEASE_MS,
    retryDelayMs = DEFAULT_RETRY_DELAY_MS,
    maxAttempts = DEFAULT_MAX_ATTEMPTS,
    sideEffectClaimStaleMs = DEFAULT_SIDE_EFFECT_CLAIM_STALE_MS,
  } = {},
) {
  validateOptions({ limit, workerId, leaseMs, retryDelayMs, maxAttempts, sideEffectClaimStaleMs });
  await assertRestoreReady(pool);
  const events = await claimEvents(pool, { limit, workerId, leaseMs });
  if (events.length === 0) {
    return { processed: 0 };
  }

  const result = {
    processed: 0,
    claimed: events.length,
    failed: 0,
    dead_lettered: 0,
    lease_lost: 0,
  };

  for (const event of events) {
    const handler = handlers[event.topic];
    if (typeof handler !== "function") {
      const finalized = await finalizeFailure(pool, event, {
        code: "HANDLER_NOT_REGISTERED",
        retryable: false,
        retryDelayMs,
        maxAttempts,
      });
      recordFinalization(result, finalized);
      continue;
    }

    try {
      await handler(event, createHandlerContext(pool, event, { workerId, sideEffectClaimStaleMs }));
      const finalized = await finalizeSuccess(pool, event);
      if (finalized) {
        result.processed += 1;
      } else {
        result.lease_lost += 1;
      }
    } catch (error) {
      if (isWorkerLeaseLost(error)) {
        result.lease_lost += 1;
        continue;
      }
      const finalized = await finalizeFailure(pool, event, {
        code: error?.retryable === true ? "RETRYABLE_HANDLER_FAILURE" : "HANDLER_EXECUTION_FAILED",
        handlerErrorCode: safeFailureCode(error),
        retryable: error?.retryable === true,
        retryDelayMs: retryDelayMsFromError(error, retryDelayMs),
        maxAttempts: maxAttemptsFromError(error, maxAttempts),
      });
      recordFinalization(result, finalized);
    }
  }

  return result;
}

function createHandlerContext(pool, event, { workerId, sideEffectClaimStaleMs }) {
  return {
    idempotencyKey: event.id,
    fencingToken: event.claim_token,
    workerId,
    attempt: event.attempts,
    assertLeaseActive: () => assertEventLeaseActive(pool, event),
    runSideEffectOnce: (effectKey, callback) => (
      runSideEffectOnce(pool, event, effectKey, callback, { sideEffectClaimStaleMs })
    ),
  };
}

async function runSideEffectOnce(pool, event, effectKey, callback, { sideEffectClaimStaleMs }) {
  validateSideEffectOptions(effectKey, callback);
  const claim = await claimSideEffect(pool, event, effectKey, { sideEffectClaimStaleMs });
  if (claim.status === "SUCCEEDED") {
    return {
      ok: true,
      skipped: true,
      effectKey,
      idempotencyKey: sideEffectIdempotencyKey(event, effectKey),
    };
  }

  const sideEffectContext = {
    effectKey,
    idempotencyKey: sideEffectIdempotencyKey(event, effectKey),
    outboxEventId: event.id,
    fencingToken: event.claim_token,
    workerId: event.claimed_by,
    attempt: event.attempts,
  };

  try {
    await assertEventLeaseActive(pool, event);
    const value = await callback(sideEffectContext);
    await completeSideEffect(pool, event, effectKey);
    return { ok: true, skipped: false, effectKey, value };
  } catch (error) {
    if (!isWorkerLeaseLost(error)) {
      await markSideEffectFailed(pool, event, effectKey, error).catch(() => {});
    }
    throw error;
  }
}

async function claimEvents(pool, { limit, workerId, leaseMs }) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const claimed = await client.query(
      `WITH claimable AS (
         SELECT
           id,
           CASE
             WHEN topic IN ('application.registered', 'application.disabled', 'application.deleted') THEN 0
             WHEN topic = 'certificate.requested' THEN 1
             WHEN topic IN ('certificate.renewal.deployment_requested', 'certificate.renewal.gateway_ack_reconcile_requested') THEN 2
             WHEN topic = 'hexdns.application_record.reconcile' THEN 3
             WHEN topic LIKE 'certificate.renewal.%' THEN 4
             ELSE 3
           END AS topic_priority,
           CASE
             WHEN status = 'PENDING' THEN 0
             WHEN status = 'PROCESSING' THEN 1
             ELSE 2
           END AS status_priority,
           created_at AS claim_created_at
         FROM outbox_events
         WHERE (
           (status IN ('PENDING', 'FAILED_RETRYABLE') AND (next_attempt_at IS NULL OR next_attempt_at <= now()))
           OR (status = 'PROCESSING' AND lease_expires_at <= now())
         )
         ORDER BY topic_priority ASC, status_priority ASC, created_at ASC, id ASC
         LIMIT $1
         FOR UPDATE SKIP LOCKED
       ),
       updated AS (
         UPDATE outbox_events AS event
         SET status = 'PROCESSING',
             attempts = event.attempts + 1,
             claim_token = gen_random_uuid(),
             claimed_by = $2,
             lease_expires_at = now() + ($3::integer * interval '1 millisecond'),
             next_attempt_at = NULL,
             failure_code = NULL,
             failure_metadata = '{}'::jsonb,
             failed_at = NULL
         FROM claimable
         WHERE event.id = claimable.id
         RETURNING event.*, claimable.topic_priority, claimable.status_priority, claimable.claim_created_at
       )
       SELECT *
       FROM updated
       ORDER BY topic_priority ASC, status_priority ASC, claim_created_at ASC, id ASC`,
      [limit, workerId, leaseMs],
    );
    await client.query("COMMIT");
    return claimed.rows;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function claimSideEffect(pool, event, effectKey, { sideEffectClaimStaleMs }) {
  return withTransaction(pool, async (client) => {
    await assertEventLeaseActive(client, event);
    await client.query(
      `INSERT INTO worker_side_effects (
         event_id, effect_key, status, claim_token, claimed_by, attempts
       )
       VALUES ($1, $2, 'CLAIMED', $3, $4, 1)
       ON CONFLICT (event_id, effect_key) DO NOTHING`,
      [event.id, effectKey, event.claim_token, event.claimed_by],
    );
    const existing = await client.query(
      `SELECT status, claim_token, claimed_at
       FROM worker_side_effects
       WHERE event_id = $1 AND effect_key = $2
       FOR UPDATE`,
      [event.id, effectKey],
    );
    const row = existing.rows[0];
    if (row.status === "SUCCEEDED") {
      return { status: "SUCCEEDED" };
    }
    if (row.status === "CLAIMED" && row.claim_token !== event.claim_token) {
      const claimStillLive = await isEventClaimLeaseActive(client, event.id, row.claim_token);
      const staleClaim = await isSideEffectClaimStale(client, event.id, effectKey, row.claim_token, sideEffectClaimStaleMs);
      if (claimStillLive || !staleClaim) {
        throw new WorkerSideEffectInProgressError(effectKey);
      }
    }
    if (row.status === "FAILED_RETRYABLE" || row.claim_token !== event.claim_token) {
      await client.query(
        `UPDATE worker_side_effects
         SET status = 'CLAIMED',
             claim_token = $3,
             claimed_by = $4,
             attempts = attempts + 1,
             claimed_at = now(),
             completed_at = NULL,
             failed_at = NULL,
             failure_code = NULL,
             metadata = '{}'::jsonb
         WHERE event_id = $1 AND effect_key = $2`,
        [event.id, effectKey, event.claim_token, event.claimed_by],
      );
    }
    return { status: "CLAIMED" };
  });
}

async function isEventClaimLeaseActive(queryable, eventId, claimToken) {
  const active = await queryable.query(
    `SELECT 1
     FROM outbox_events
     WHERE id = $1
       AND status = 'PROCESSING'
       AND claim_token = $2
       AND lease_expires_at > now()
     FOR UPDATE`,
    [eventId, claimToken],
  );
  return active.rowCount > 0;
}

async function isSideEffectClaimStale(queryable, eventId, effectKey, claimToken, staleMs) {
  const stale = await queryable.query(
    `SELECT 1
     FROM worker_side_effects
     WHERE event_id = $1
       AND effect_key = $2
       AND status = 'CLAIMED'
       AND claim_token = $3
       AND claimed_at <= now() - ($4::integer * interval '1 millisecond')`,
    [eventId, effectKey, claimToken, staleMs],
  );
  return stale.rowCount > 0;
}

async function assertEventLeaseActive(queryable, event) {
  if (!(await isEventClaimLeaseActive(queryable, event.id, event.claim_token))) {
    throw new WorkerLeaseLostError();
  }
}

async function completeSideEffect(pool, event, effectKey) {
  const completed = await pool.query(
    `UPDATE worker_side_effects
     SET status = 'SUCCEEDED',
         completed_at = now(),
         failed_at = NULL,
         failure_code = NULL,
         metadata = '{}'::jsonb
     WHERE event_id = $1
       AND effect_key = $2
       AND status = 'CLAIMED'
       AND claim_token = $3`,
    [event.id, effectKey, event.claim_token],
  );
  if (completed.rowCount === 0) {
    throw new WorkerLeaseLostError("worker side effect claim was lost before completion could be recorded");
  }
}

async function markSideEffectFailed(pool, event, effectKey, error) {
  await pool.query(
    `UPDATE worker_side_effects
     SET status = 'FAILED_RETRYABLE',
         failed_at = now(),
         failure_code = $4,
         metadata = $5
     WHERE event_id = $1
       AND effect_key = $2
       AND status = 'CLAIMED'
       AND claim_token = $3`,
    [
      event.id,
      effectKey,
      event.claim_token,
      safeFailureCode(error),
      {
        error_code: safeFailureCode(error),
        retryable: error?.retryable === true,
      },
    ],
  );
}

async function finalizeSuccess(pool, event) {
  return withTransaction(pool, async (client) => {
    const finalized = await client.query(
      `UPDATE outbox_events
       SET status = 'PROCESSED',
           processed_at = now(),
           claim_token = NULL,
           claimed_by = NULL,
           lease_expires_at = NULL,
           next_attempt_at = NULL,
           failure_code = NULL,
           failure_metadata = '{}'::jsonb,
           failed_at = NULL
       WHERE id = $1
         AND status = 'PROCESSING'
         AND claim_token = $2
         AND lease_expires_at > now()
       RETURNING id`,
      [event.id, event.claim_token],
    );
    if (finalized.rowCount === 0) {
      return false;
    }

    await client.query(
      `INSERT INTO worker_inbox (event_id, processed_at)
       VALUES ($1, now())
       ON CONFLICT (event_id) DO UPDATE SET processed_at = EXCLUDED.processed_at`,
      [event.id],
    );
    await insertAudit(client, event, "outbox.processed", {
      topic: event.topic,
      event_id: event.id,
      attempt: event.attempts,
    });
    return true;
  });
}

async function finalizeFailure(pool, event, { code, handlerErrorCode = null, retryable, retryDelayMs, maxAttempts }) {
  const deadLettered = !retryable || event.attempts >= maxAttempts;
  const status = deadLettered ? "DEAD_LETTER" : "FAILED_RETRYABLE";
  const metadata = {
    error_code: code,
    ...(handlerErrorCode && handlerErrorCode !== code ? { handler_error_code: handlerErrorCode } : {}),
    topic: safeTopic(event.topic),
    attempt: event.attempts,
    retryable: !deadLettered,
  };

  return withTransaction(pool, async (client) => {
    const finalized = await client.query(
      `UPDATE outbox_events
       SET status = $3,
           claim_token = NULL,
           claimed_by = NULL,
           lease_expires_at = NULL,
           next_attempt_at = CASE
             WHEN $3 = 'FAILED_RETRYABLE' THEN now() + ($4::integer * interval '1 millisecond')
             ELSE NULL
           END,
           failure_code = $5,
           failure_metadata = $6,
           failed_at = now()
       WHERE id = $1
         AND status = 'PROCESSING'
         AND claim_token = $2
         AND lease_expires_at > now()
       RETURNING id`,
      [event.id, event.claim_token, status, retryDelayMs, code, metadata],
    );
    if (finalized.rowCount === 0) {
      return { finalized: false, deadLettered: false };
    }

    await insertAudit(
      client,
      event,
      deadLettered ? "outbox.dead_lettered" : "outbox.retry_scheduled",
      metadata,
      event.id,
    );
    return { finalized: true, deadLettered };
  });
}

async function insertAudit(client, event, action, details, correlationId = safeCorrelationId(event)) {
  await client.query(
    `INSERT INTO audit_events (action, actor, correlation_id, application_id, details)
     VALUES ($1, 'worker', $2, $3, $4)`,
    [action, correlationId, event.aggregate_id, details],
  );
}

async function withTransaction(pool, callback) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await callback(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

function safeCorrelationId(event) {
  return normalizePublicCorrelationId(event.payload?.correlation_id, () => String(event.id ?? randomUUID()));
}

function safeTopic(topic) {
  return typeof topic === "string" && /^[a-z0-9._-]{1,120}$/.test(topic) ? topic : "invalid-topic";
}

function retryDelayMsFromError(error, fallback) {
  if (error?.retryable !== true) {
    return fallback;
  }
  const value = Number(error.retryDelayMs);
  if (!Number.isFinite(value)) {
    return fallback;
  }
  return Math.min(Math.max(Math.trunc(value), 0), 24 * 60 * 60 * 1000);
}

function maxAttemptsFromError(error, fallback) {
  if (error?.retryable !== true) {
    return fallback;
  }
  const value = Number(error.maxAttempts);
  if (!Number.isFinite(value)) {
    return fallback;
  }
  return Math.min(Math.max(Math.trunc(value), 1), 10_000);
}

function safeFailureCode(error) {
  return String(error?.code ?? "handler_side_effect_failed")
    .replace(/[^a-zA-Z0-9._:-]/g, "_")
    .slice(0, 120);
}

function sideEffectIdempotencyKey(event, effectKey) {
  return `${event.id}:${effectKey}`;
}

function isWorkerLeaseLost(error) {
  return error instanceof WorkerLeaseLostError || error?.leaseLost === true || error?.code === "WORKER_LEASE_LOST";
}

function recordFinalization(result, finalized) {
  if (!finalized.finalized) {
    result.lease_lost += 1;
    return;
  }
  result.failed += 1;
  if (finalized.deadLettered) {
    result.dead_lettered += 1;
  }
}

function validateOptions({ limit, workerId, leaseMs, retryDelayMs, maxAttempts, sideEffectClaimStaleMs }) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
    throw new Error("worker limit must be an integer between 1 and 1000");
  }
  if (typeof workerId !== "string" || workerId.length < 1 || workerId.length > 200) {
    throw new Error("workerId must be a non-empty string no longer than 200 characters");
  }
  for (const [name, value] of Object.entries({ leaseMs, retryDelayMs, maxAttempts, sideEffectClaimStaleMs })) {
    if (!Number.isInteger(value) || value < 1) {
      throw new Error(`${name} must be a positive integer`);
    }
  }
}

function validateSideEffectOptions(effectKey, callback) {
  if (!SIDE_EFFECT_KEY_PATTERN.test(String(effectKey ?? ""))) {
    throw new Error("worker side-effect key must be 1-200 safe characters");
  }
  if (typeof callback !== "function") {
    throw new Error("worker side-effect callback must be a function");
  }
}
