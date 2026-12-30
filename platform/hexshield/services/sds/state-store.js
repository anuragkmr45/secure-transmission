import pg from "pg";
import { buildDatabasePoolConfig } from "../../internal/control-plane/db.js";
import {
  assertRestoreReady,
  stateDocumentDigest,
} from "../../internal/control-plane/restore-reconciliation.js";

const { Pool } = pg;

export function createSdsStateStore({
  connectionString = process.env.HEXSHIELD_SDS_STATE_DATABASE_URL,
  pool = null,
  databasePolicy = {},
} = {}) {
  if (!pool && !connectionString) {
    throw Object.assign(new Error("SDS durability requires HEXSHIELD_SDS_STATE_DATABASE_URL"), {
      code: "sds_durability_config_incomplete",
    });
  }

  const databasePolicyEnv = databasePolicy.env ?? process.env;
  const ownedPool = pool ?? new Pool(buildDatabasePoolConfig(connectionString, {
    ...databasePolicy,
    purpose: "sds",
    poolSize: databasePolicy.poolSize ?? databasePolicyEnv.HEXSHIELD_SDS_STATE_DB_POOL_SIZE,
    defaultPoolSize: 2,
  }));

  return {
    async load(nodeId) {
      await assertRestoreReady(ownedPool);
      const result = await ownedPool.query(
        `SELECT state.state_document, state.current_generation,
                watermark.minimum_generation, watermark.expected_state_digest,
                watermark.validated_at
           FROM control_plane_restore_watermarks watermark
           FULL OUTER JOIN xds_sds_node_state state
             ON state.plane = watermark.plane
            AND state.node_id = watermark.node_id
          WHERE COALESCE(state.plane, watermark.plane) = 'sds'
            AND COALESCE(state.node_id, watermark.node_id) = $1`,
        [nodeId],
      );
      const row = result.rows[0];
      if (!row) {
        return null;
      }
      assertRestoreWatermark(row, "sds");
      if (row.minimum_generation != null && row.validated_at == null) {
        await ownedPool.query(
          `UPDATE control_plane_restore_watermarks
              SET validated_at = now(), updated_at = now()
            WHERE plane = 'sds' AND node_id = $1`,
          [nodeId],
        );
      }
      return row.state_document ?? null;
    },

    async save(state) {
      const client = await ownedPool.connect();
      try {
        await client.query("BEGIN");
        await assertRestoreReady(client, { allowForwardRecovery: true });
        const serialized = serializeSdsState(state);
        const watermark = await lockRestoreWatermark(client, "sds", state.allowed_node_id);
        assertCandidateGeneration(state.current_generation, watermark, "sds", serialized);
        await assertMonotonicGeneration(client, "sds", state.allowed_node_id, state.current_generation);
        await client.query(
          `INSERT INTO xds_sds_node_state
             (plane, node_id, current_generation, desired_version, state_document, updated_at)
           VALUES ('sds', $1, $2, $3, $4::jsonb, now())
           ON CONFLICT (plane, node_id) DO UPDATE SET
             current_generation = EXCLUDED.current_generation,
             desired_version = EXCLUDED.desired_version,
             state_document = EXCLUDED.state_document,
             updated_at = now()`,
          [
            state.allowed_node_id,
            state.current_generation,
            desiredSdsVersion(state),
            JSON.stringify(serialized),
          ],
        );
        for (const [name, secret] of Object.entries(state.secrets)) {
          await client.query(
            `INSERT INTO xds_sds_resource_state
               (plane, node_id, resource_name, desired_generation, desired_version,
                delivered_version, ack_version, nack_version, nack_code, last_known_good_version, updated_at)
             VALUES ('sds', $1, $2, $3, $4, $5, $6, $7, $8, $9, now())
             ON CONFLICT (plane, node_id, resource_name) DO UPDATE SET
               desired_generation = EXCLUDED.desired_generation,
               desired_version = EXCLUDED.desired_version,
               delivered_version = EXCLUDED.delivered_version,
               ack_version = EXCLUDED.ack_version,
               nack_version = EXCLUDED.nack_version,
               nack_code = EXCLUDED.nack_code,
               last_known_good_version = EXCLUDED.last_known_good_version,
               updated_at = now()`,
            [
              state.allowed_node_id,
              name,
              state.current_generation,
              state.current_secrets[name]?.version ?? secret.current_version,
              secret.last_served_version,
              secret.last_ack_version,
              secret.last_nack_version,
              secret.last_nack_code == null ? null : String(secret.last_nack_code),
              secret.last_known_good_version,
            ],
          );
        }
        await markWatermarkValidated(client, "sds", state.allowed_node_id);
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        if (
          String(error?.code ?? "").startsWith("sds_restore_")
          || error?.code === "restore_reconciliation_required"
        ) {
          throw error;
        }
        throw Object.assign(new Error("SDS durable state write failed", { cause: error }), {
          code: "sds_durability_unavailable",
        });
      } finally {
        client.release();
      }
    },

    async close() {
      if (!pool) {
        await ownedPool.end();
      }
    },
  };
}

function assertRestoreWatermark(row, plane) {
  if (row.minimum_generation == null) {
    return;
  }
  if (row.state_document == null) {
    throw restoreStateError(plane, "state_missing");
  }
  const currentGeneration = Number(row.current_generation);
  const minimumGeneration = Number(row.minimum_generation);
  if (currentGeneration < minimumGeneration) {
    throw restoreStateError(plane, "generation_stale");
  }
  if (
    row.validated_at == null
    && currentGeneration === minimumGeneration
    && stateDocumentDigest(row.state_document) !== row.expected_state_digest
  ) {
    throw restoreStateError(plane, "state_digest_mismatch");
  }
}

async function lockRestoreWatermark(client, plane, nodeId) {
  const result = await client.query(
    `SELECT minimum_generation, expected_state_digest, validated_at
       FROM control_plane_restore_watermarks
      WHERE plane = $1 AND node_id = $2
      FOR UPDATE`,
    [plane, nodeId],
  );
  return result.rows[0] ?? null;
}

function assertCandidateGeneration(generation, watermark, plane, stateDocument) {
  if (watermark && Number(generation) < Number(watermark.minimum_generation)) {
    throw restoreStateError(plane, "generation_stale");
  }
  if (
    watermark
    && Number(generation) === Number(watermark.minimum_generation)
    && watermark.expected_state_digest != null
    && stateDocumentDigest(stateDocument) !== watermark.expected_state_digest
  ) {
    throw restoreStateError(plane, "state_digest_mismatch");
  }
}

async function assertMonotonicGeneration(client, plane, nodeId, generation) {
  const result = await client.query(
    `SELECT current_generation
       FROM xds_sds_node_state
      WHERE plane = $1 AND node_id = $2
      FOR UPDATE`,
    [plane, nodeId],
  );
  if (
    result.rowCount > 0
    && Number(generation) < Number(result.rows[0].current_generation)
  ) {
    throw restoreStateError(plane, "generation_rollback");
  }
}

async function markWatermarkValidated(client, plane, nodeId) {
  await client.query(
    `UPDATE control_plane_restore_watermarks
        SET validated_at = COALESCE(validated_at, now()), updated_at = now()
      WHERE plane = $1 AND node_id = $2`,
    [plane, nodeId],
  );
}

function restoreStateError(plane, reason) {
  return Object.assign(new Error(`${plane} restore state rejected`), {
    code: `${plane}_restore_${reason}`,
  });
}

export function serializeSdsState(state) {
  return encodeBuffers({
    current_generation: state.current_generation,
    secret_name: state.secret_name,
    trust_bundle_secret_name: state.trust_bundle_secret_name,
    processed_request_ids: [...state.processed_request_ids],
    secret_history: state.secret_history,
    secrets: state.secrets,
    current_secrets: state.current_secrets,
    last_known_good: state.last_known_good,
    issued_responses: state.issued_responses ?? [],
    issued_response_sequence: state.issued_response_sequence ?? 0,
  });
}

export function deserializeSdsState(document) {
  return decodeBuffers(document);
}

function desiredSdsVersion(state) {
  return Object.values(state.current_secrets)
    .map((secret) => secret.version)
    .sort()
    .join("+");
}

function encodeBuffers(value) {
  if (Buffer.isBuffer(value)) {
    return { __hexshield_buffer_base64: value.toString("base64") };
  }
  if (ArrayBuffer.isView(value)) {
    return {
      __hexshield_buffer_base64: Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString("base64"),
    };
  }
  if (Array.isArray(value)) {
    return value.map(encodeBuffers);
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, nested]) => [key, encodeBuffers(nested)]));
  }
  return value;
}

function decodeBuffers(value) {
  if (Array.isArray(value)) {
    return value.map(decodeBuffers);
  }
  if (value && typeof value === "object") {
    if (typeof value.__hexshield_buffer_base64 === "string") {
      return Buffer.from(value.__hexshield_buffer_base64, "base64");
    }
    return Object.fromEntries(Object.entries(value).map(([key, nested]) => [key, decodeBuffers(nested)]));
  }
  return value;
}
