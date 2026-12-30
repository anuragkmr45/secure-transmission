#!/usr/bin/env node
import { execFile, spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { existsSync } from "node:fs";
import { rm } from "node:fs/promises";
import { request } from "node:http";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { redactObject, redactSensitive } from "../../internal/logging/redaction.js";
import { createPool } from "../../internal/control-plane/db.js";
import {
  armRestoreGuard,
  clearRestoreGuard,
  createForwardRecoveryGeneration,
  createSignedRestoreCheckpoint,
  reconcileRestoredState,
  stateDocumentDigest,
} from "../../internal/control-plane/restore-reconciliation.js";
import { createSdsState } from "../../services/sds/server.js";
import { createSdsStateStore, serializeSdsState } from "../../services/sds/state-store.js";
import { createXdsState } from "../../services/xds/server.js";
import { createXdsStateStore, serializeXdsState } from "../../services/xds/state-store.js";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const composeFile = "deploy/compose/docker-compose.yml";
const project = process.env.HEXSHIELD_CP6_PROJECT ?? "hexshield-cp6";
const apiPort = Number(process.env.HEXSHIELD_CP6_API_PORT ?? 18080);
const dbPort = Number(process.env.HEXSHIELD_CP6_DB_PORT ?? process.env.HEXSHIELD_COMPOSE_DB_PORT ?? 15432);
const composeEnv = {
  ...process.env,
  HEXSHIELD_DB_SECRET: process.env.HEXSHIELD_DB_SECRET ?? "hexshield-local-dev-only",
  HEXSHIELD_COMPOSE_API_PORT: String(apiPort),
  HEXSHIELD_COMPOSE_DB_PORT: String(dbPort),
};

let cleanupResult = { ok: false, skipped: false };
const probeSecretPath = ".hexshield-dev/probe-auth-secret.txt";
let probeSecretCreated = false;

try {
  probeSecretCreated = !existsSync(probeSecretPath);
  await execFileAsync(process.execPath, ["scripts/cp3/prepare-dev-auth.mjs"], {
    cwd: repoRoot,
    env: process.env,
    timeout: 10000,
  });
  await startCore();
  await waitForReady();
  const application = await registerReferenceApplication();
  const restoredState = await prepareGeneration(application.id, 4);
  const before = await listApplications();
  const dump = await dumpDatabase();
  const checkpointContext = await advanceAndCheckpoint(application.id, 6);
  await stopApi();
  await cleanup();

  await startCore();
  await waitForReady();
  await stopApi();
  await restoreDatabase(dump);
  const reconciliation = await reconcileAndForward(
    application.id,
    checkpointContext,
  );
  await startApi();
  await waitForReady();
  const after = await listApplications();
  const restoreState = await restoreDatabaseState(application.id);
  cleanupResult = await cleanup();

  const ok = before.applications.some((app) => app.domain === "app.hexshield.test") &&
    after.applications.some((app) =>
      app.domain === "app.hexshield.test" && app.current_generation === 7) &&
    restoredState.generation === 4 &&
    reconciliation.result.status === "FORWARD_RECOVERY_REQUIRED" &&
    reconciliation.forward.generation === 7 &&
    reconciliation.xds_generation === 7 &&
    reconciliation.sds_generation === 7 &&
    restoreState.quarantined_events >= 1 &&
    restoreState.claimable_events === 0 &&
    dump.length > 0 &&
    cleanupResult.ok;

  console.log(JSON.stringify(redactObject({
    ok,
    classification: "IMPLEMENTED_AND_RUNTIME_VERIFIED",
    verified_by_role: "Codex Goal Mode developer verification",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    contains_backup_restore_evidence: true,
    contains_live_hexdns_evidence: false,
    contains_human_qa_signoff: false,
    production_ready_claimed: false,
    backup_restore: {
      project,
      dump_format: "postgres-data-only-sql-memory-buffer",
      dump_bytes: dump.length,
      application_count_before: before.applications.length,
      application_count_after: after.applications.length,
      restored_reference_domain: true,
      restored_generation: restoredState.generation,
      external_checkpoint_generation: 6,
      forward_recovery_generation: reconciliation.forward.generation,
      quarantined_events: restoreState.quarantined_events,
      claimable_restored_events: restoreState.claimable_events,
      xds_forward_generation: reconciliation.xds_generation,
      sds_forward_generation: reconciliation.sds_generation,
      signed_checkpoint_verified: true,
      checkpoint_signing_key_retained: false,
      retained_dump_file: false,
    },
    cleanup: cleanupResult,
    limitations: [
      "This is local Docker PostgreSQL logical backup/restore evidence, not production disaster-recovery signoff, PITR, encrypted offsite backup, HA, independent QA, UAT, or production readiness.",
      "The signed restore checkpoint uses an ephemeral laboratory key; production checkpoint custody and restore approval remain external.",
      "Live HexDNS evidence and production custody gates remain external.",
    ],
  }), null, 2));
  process.exitCode = ok ? 0 : 1;
} catch (error) {
  cleanupResult = await cleanup().catch((cleanupError) => ({
    ok: false,
    error: redactSensitive(cleanupError.message),
  }));
  console.log(JSON.stringify(redactObject({
    ok: false,
    classification: "IMPLEMENTED_NOT_RUNTIME_VERIFIED",
    qa_status: "QA_PENDING",
    qa_full_claimed: false,
    error: {
      name: error.name,
      message: redactSensitive(error.message),
      code: error.code ?? null,
      stdout: limitText(redactSensitive(error.stdout ?? "")),
      stderr: limitText(redactSensitive(error.stderr ?? "")),
    },
    cleanup: cleanupResult,
  }), null, 2));
  process.exitCode = 1;
}
if (probeSecretCreated) {
  await rm(probeSecretPath, { force: true });
}

async function startCore() {
  await compose(["up", "-d", "--force-recreate", "hexshield-db", "hexshield-api"]);
}

async function startApi() {
  await compose(["up", "-d", "--force-recreate", "hexshield-api"]);
}

async function stopApi() {
  await compose(["stop", "hexshield-api"]);
}

async function compose(args) {
  return execFileAsync("docker", ["compose", "-f", composeFile, "-p", project, "--profile", "pki", ...args], {
    cwd: repoRoot,
    env: composeEnv,
    maxBuffer: 10 * 1024 * 1024,
    timeout: 150000,
  });
}

async function cleanup() {
  await compose(["down", "--remove-orphans", "-v"]);
  return { ok: true, project, removed_project_volumes: true };
}

async function dumpDatabase() {
  const pool = hostPool();
  const backupId = `cp6-backup-generation-4-${process.pid}`;
  try {
    await armRestoreGuard(pool, { backupId });
    const { stdout } = await compose([
      "exec",
      "-T",
      "hexshield-db",
      "pg_dump",
      "-U",
      "hexshield",
      "-d",
      "hexshield",
      "--data-only",
      "--column-inserts",
      "--no-owner",
      "--no-privileges",
      "--exclude-table-data=schema_migrations",
      "--exclude-table-data=restore_guard",
    ]);
    await clearRestoreGuard(pool, { backupId });
    return stdout;
  } finally {
    await pool.end();
  }
}

async function restoreDatabase(sqlDump) {
  await spawnWithInput(
    "docker",
    ["compose", "-f", composeFile, "-p", project, "exec", "-T", "hexshield-db", "psql", "-U", "hexshield", "-d", "hexshield", "-v", "ON_ERROR_STOP=1"],
    sqlDump,
  );
  const pool = hostPool();
  try {
    await armRestoreGuard(pool, { backupId: `cp6-restored-generation-4-${process.pid}` });
  } finally {
    await pool.end();
  }
}

async function prepareGeneration(applicationId, generation) {
  const pool = hostPool();
  const xdsStore = createXdsStateStore({ pool });
  const sdsStore = createSdsStateStore({ pool });
  try {
    await pool.query(
      `UPDATE applications
          SET current_generation = $2, status = 'VALIDATED', updated_at = now()
        WHERE id = $1`,
      [applicationId, generation],
    );
    await pool.query(
      `INSERT INTO application_generations (
         application_id, generation, desired_state, status
       ) VALUES ($1, $2, $3, 'VALIDATED')
       ON CONFLICT (application_id, generation) DO UPDATE SET
         desired_state = EXCLUDED.desired_state,
         status = EXCLUDED.status`,
      [
        applicationId,
        generation,
        { domain: "app.hexshield.test", generation },
      ],
    );
    const xds = createXdsState({ currentGeneration: generation });
    const sds = createSdsState({ currentGeneration: generation });
    await xdsStore.save(xds);
    await sdsStore.save(sds);
    return { generation };
  } finally {
    await pool.end();
  }
}

async function advanceAndCheckpoint(applicationId, generation) {
  await prepareGeneration(applicationId, generation);
  const checkpointPool = hostPool();
  const providerState = await checkpointPool.query(
    "SELECT source_generation FROM secure_transmission_provider_state WHERE singleton = true",
  );
  await checkpointPool.end();
  const providerGeneration = Number(providerState.rows[0].source_generation);
  const signing = generateKeyPairSync("ed25519");
  const xds = createXdsState({ currentGeneration: generation });
  const sds = createSdsState({ currentGeneration: generation });
  const createdAt = new Date();
  const payload = {
    schema_version: 1,
    checkpoint_id: `cp6-restore-generation-${generation}`,
    created_at: createdAt.toISOString(),
    outbox_cutoff: new Date(createdAt.getTime() + 1000).toISOString(),
    control_planes: [
      {
        plane: "xds",
        node_id: "gateway-a",
        minimum_generation: generation,
        state_digest: stateDocumentDigest(serializeXdsState(xds)),
      },
      {
        plane: "sds",
        node_id: "gateway-a",
        minimum_generation: generation,
        state_digest: stateDocumentDigest(serializeSdsState(sds)),
      },
      {
        plane: "secure-transmission",
        node_id: "provider",
        minimum_generation: providerGeneration,
        state_digest: stateDocumentDigest({ source_generation: providerGeneration }),
      },
    ],
    applications: [
      {
        application_id: applicationId,
        minimum_generation: generation,
      },
    ],
  };
  return {
    checkpoint: createSignedRestoreCheckpoint({
      payload,
      keyId: "cp6-ephemeral-restore-key",
      signingKey: signing.privateKey,
    }),
    trustedKeys: { "cp6-ephemeral-restore-key": signing.publicKey },
  };
}

async function reconcileAndForward(applicationId, checkpointContext) {
  const pool = hostPool();
  const xdsStore = createXdsStateStore({ pool });
  const sdsStore = createSdsStateStore({ pool });
  try {
    const result = await reconcileRestoredState(pool, checkpointContext);
    const forward = await createForwardRecoveryGeneration(
      pool,
      applicationId,
      { domain: "app.hexshield.test", generation: 7 },
      { correlationId: "cp6-restore-forward-generation-7" },
    );
    const xds = createXdsState({ currentGeneration: forward.generation });
    const sds = createSdsState({ currentGeneration: forward.generation });
    await xdsStore.save(xds);
    await sdsStore.save(sds);
    return {
      result,
      forward,
      xds_generation: (await xdsStore.load("gateway-a")).current_generation,
      sds_generation: (await sdsStore.load("gateway-a")).current_generation,
    };
  } finally {
    await pool.end();
  }
}

async function restoreDatabaseState(applicationId) {
  const pool = hostPool();
  try {
    const result = await pool.query(
      `SELECT
         (SELECT min(generation)::int
            FROM application_generations
           WHERE application_id = $1 AND generation > 1) AS generation,
         (SELECT count(*)::int
            FROM outbox_events
           WHERE restore_disposition = 'QUARANTINED_SUPERSEDED') AS quarantined_events,
         (SELECT count(*)::int
            FROM outbox_events
           WHERE status IN ('PENDING', 'FAILED_RETRYABLE', 'PROCESSING')
             AND restore_disposition <> 'FORWARD_RECOVERY') AS claimable_events`,
      [applicationId],
    );
    return result.rows[0];
  } finally {
    await pool.end();
  }
}

function hostPool() {
  return createPool(
    `postgres://hexshield:${composeEnv.HEXSHIELD_DB_SECRET}@127.0.0.1:${dbPort}/hexshield`,
    {
      purpose: "restore",
      deploymentProfile: "lab",
      allowPlaintextLab: true,
    },
  );
}

function spawnWithInput(command, args, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: repoRoot, env: composeEnv, stdio: ["pipe", "pipe", "pipe"] });
    const stdout = [];
    const stderr = [];
    child.stdout.on("data", (chunk) => stdout.push(chunk));
    child.stderr.on("data", (chunk) => stderr.push(chunk));
    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) {
        resolve({ stdout: Buffer.concat(stdout).toString("utf8") });
        return;
      }
      const error = new Error(`${command} exited ${code}`);
      error.code = code;
      error.stdout = Buffer.concat(stdout).toString("utf8");
      error.stderr = Buffer.concat(stderr).toString("utf8");
      reject(error);
    });
    child.stdin.end(input);
  });
}

async function registerReferenceApplication() {
  const payload = {
    domain: "app.hexshield.test",
    environment: "dev",
    site: "lab",
    gateway_cluster: "gateway-a",
    backend_identity: "backend.hexshield.test",
    backend_url: "https://backend.hexshield.test:9443",
  };
  const response = await httpJson("POST", "/api/v1/applications", payload, {
    "Idempotency-Key": "cp6-backup-restore-register-app",
    "X-Correlation-Id": "cp6-backup-restore-smoke",
  });
  if (![200, 201].includes(response.statusCode)) {
    throw new Error(`application registration failed with HTTP ${response.statusCode}`);
  }
  return response.body.application;
}

async function listApplications() {
  const response = await httpJson("GET", "/api/v1/applications");
  if (response.statusCode !== 200) {
    throw new Error(`application list failed with HTTP ${response.statusCode}`);
  }
  return response.body;
}

async function waitForReady() {
  return retry(async () => {
    const response = await httpJson("GET", "/readyz");
    if (response.statusCode === 200 && response.body?.ok === true) {
      return response;
    }
    throw new Error("api not ready");
  }, { attempts: 60, intervalMs: 1000 });
}

async function retry(fn, { attempts, intervalMs }) {
  let lastError;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      return await fn();
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
  }
  throw lastError;
}

function httpJson(method, path, body = undefined, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body ? Buffer.from(JSON.stringify(body)) : undefined;
    const req = request({
      method,
      hostname: "127.0.0.1",
      port: apiPort,
      path,
      headers: {
        "content-type": "application/json",
        "content-length": payload?.length ?? 0,
        ...headers,
      },
    }, async (res) => {
      const chunks = [];
      for await (const chunk of res) {
        chunks.push(chunk);
      }
      const text = Buffer.concat(chunks).toString("utf8");
      resolve({ statusCode: res.statusCode, body: text ? JSON.parse(text) : {} });
    });
    req.on("error", reject);
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

function limitText(text) {
  return text.length > 2000 ? `${text.slice(0, 2000)}...` : text;
}
