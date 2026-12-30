import pg from "pg";
import { buildDatabasePoolConfig } from "../../internal/control-plane/db.js";
import {
  assertRestoreReady,
  stateDocumentDigest,
} from "../../internal/control-plane/restore-reconciliation.js";

const { Pool } = pg;

export function createXdsStateStore({
  connectionString = process.env.HEXSHIELD_XDS_STATE_DATABASE_URL,
  pool = null,
  databasePolicy = {},
} = {}) {
  if (!pool && !connectionString) {
    throw Object.assign(new Error("xDS durability requires HEXSHIELD_XDS_STATE_DATABASE_URL"), {
      code: "xds_durability_config_incomplete",
    });
  }

  const databasePolicyEnv = databasePolicy.env ?? process.env;
  const ownedPool = pool ?? new Pool(buildDatabasePoolConfig(connectionString, {
    ...databasePolicy,
    purpose: "xds",
    poolSize: databasePolicy.poolSize ?? databasePolicyEnv.HEXSHIELD_XDS_STATE_DB_POOL_SIZE,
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
          WHERE COALESCE(state.plane, watermark.plane) = 'xds'
            AND COALESCE(state.node_id, watermark.node_id) = $1`,
        [nodeId],
      );
      const row = result.rows[0];
      if (!row) {
        return null;
      }
      assertRestoreWatermark(row, "xds");
      if (row.minimum_generation != null && row.validated_at == null) {
        await ownedPool.query(
          `UPDATE control_plane_restore_watermarks
              SET validated_at = now(), updated_at = now()
            WHERE plane = 'xds' AND node_id = $1`,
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
        const serialized = serializeXdsState(state);
        const watermark = await lockRestoreWatermark(client, "xds", state.allowed_node_id);
        assertCandidateGeneration(state.current_generation, watermark, "xds", serialized);
        await assertMonotonicGeneration(client, "xds", state.allowed_node_id, state.current_generation);
        await client.query(
          `INSERT INTO xds_sds_node_state
             (plane, node_id, current_generation, desired_version, state_document, updated_at)
           VALUES ('xds', $1, $2, $3, $4::jsonb, now())
           ON CONFLICT (plane, node_id) DO UPDATE SET
             current_generation = EXCLUDED.current_generation,
             desired_version = EXCLUDED.desired_version,
             state_document = EXCLUDED.state_document,
             updated_at = now()`,
          [
            state.allowed_node_id,
            state.current_generation,
            state.snapshot_version,
            JSON.stringify(serialized),
          ],
        );
        for (const [kind, resource] of Object.entries(state.resources)) {
          await client.query(
            `INSERT INTO xds_sds_resource_state
               (plane, node_id, resource_name, desired_generation, desired_version,
                delivered_version, ack_version, nack_version, nack_code, last_known_good_version, updated_at)
             VALUES ('xds', $1, $2, $3, $4, $5, $6, $7, $8, $9, now())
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
              kind,
              state.current_generation,
              state.snapshot_version,
              resource.last_served_version,
              resource.last_ack_version,
              resource.last_nack_version,
              resource.last_nack_code == null ? null : String(resource.last_nack_code),
              resource.last_known_good_version,
            ],
          );
        }
        await markWatermarkValidated(client, "xds", state.allowed_node_id);
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        if (
          String(error?.code ?? "").startsWith("xds_restore_")
          || error?.code === "restore_reconciliation_required"
        ) {
          throw error;
        }
        throw Object.assign(new Error("xDS durable state write failed", { cause: error }), {
          code: "xds_durability_unavailable",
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

export function serializeXdsState(state) {
  return {
    current_generation: state.current_generation,
    snapshot_version: state.snapshot_version,
    application_domain: state.application_domain,
    backend_identity_policy: state.backend_identity_policy,
    backend_identity: state.backend_identity,
    applications: state.applications ?? [],
    processed_request_ids: [...state.processed_request_ids],
    snapshot_history: state.snapshot_history,
    resources: state.resources,
    last_known_good: state.last_known_good,
    issued_responses: state.issued_responses ?? [],
    issued_response_sequence: state.issued_response_sequence ?? 0,
  };
}
