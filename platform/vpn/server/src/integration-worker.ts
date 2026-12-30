import { mkdir, stat, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPool } from './db.js';
import { PostgresStore } from './store/postgres.js';
import { assertSchemaCompatible } from './schema-compatibility.js';
import { loadIntegrationWorkerConfig, type IntegrationWorkerConfig } from './integration-worker-config.js';
import {
  DurableIntegrationPollingWorker,
  PostgresIntegrationAdapterRepository,
  type DurableIntegrationPollingWorkerResult,
} from './domain/integration-durable-worker.js';
import { IntegrationHttpSnapshotPollClient } from './domain/integration-polling-worker.js';

interface IntegrationWorkerRuntime {
  config: IntegrationWorkerConfig;
  worker: DurableIntegrationPollingWorker;
  close(): Promise<void>;
}

export async function createIntegrationWorkerRuntime(
  config: IntegrationWorkerConfig = loadIntegrationWorkerConfig(),
): Promise<IntegrationWorkerRuntime> {
  const pool = createPool(config.database);
  const store = new PostgresStore(pool);
  await assertSchemaCompatible(store, config.migrationsDir);
  const repository = new PostgresIntegrationAdapterRepository({ pool });
  const client = new IntegrationHttpSnapshotPollClient({ endpoints: config.endpoints });
  const worker = new DurableIntegrationPollingWorker({
    repository,
    client,
    workerId: config.workerId,
    fenceTtlMs: config.fenceTtlMs,
  });
  return {
    config,
    worker,
    async close() {
      await pool.end();
    },
  };
}

export async function runIntegrationWorkerCycle(input: {
  config: Pick<IntegrationWorkerConfig, 'sources' | 'heartbeatFile' | 'workerId'>;
  worker: DurableIntegrationPollingWorker;
  now?: () => Date;
}): Promise<DurableIntegrationPollingWorkerResult[]> {
  const generatedAt = (input.now ?? (() => new Date()))();
  const results = await input.worker.pollAll(input.config.sources);
  await writeHeartbeat(input.config.heartbeatFile, {
    kind: 'secure-transmission.integration-worker-heartbeat.v1',
    generatedAt: generatedAt.toISOString(),
    workerId: input.config.workerId,
    sources: input.config.sources,
    results,
  });
  return results;
}

export function assertIntegrationWorkerCycleSucceeded(
  results: readonly DurableIntegrationPollingWorkerResult[],
): void {
  const failures = results.filter((result) => result.outcome === 'failed');
  if (failures.length === 0) return;
  const summary = failures
    .map((failure) => `${failure.source}:${failure.errorCode ?? 'unknown'}`)
    .join(',');
  throw new Error(`integration worker polling cycle failed: ${summary}`);
}

export async function runIntegrationWorkerLoop(runtime: IntegrationWorkerRuntime): Promise<void> {
  let stopping = false;
  const stop = (signal: string) => {
    stopping = true;
    log(runtime.config, 'warn', { signal }, 'integration worker shutdown requested');
  };
  process.once('SIGTERM', () => stop('SIGTERM'));
  process.once('SIGINT', () => stop('SIGINT'));

  while (!stopping) {
    const startedAt = Date.now();
    const results = await runIntegrationWorkerCycle({ config: runtime.config, worker: runtime.worker });
    log(runtime.config, 'info', { results }, 'integration worker polling cycle completed');
    const elapsedMs = Date.now() - startedAt;
    const remainingMs = Math.max(0, runtime.config.pollIntervalMs - elapsedMs);
    if (remainingMs > 0) await delay(remainingMs, () => stopping);
  }
}

export async function integrationWorkerHealthcheck(path: string, maximumAgeMs: number, now = Date.now()): Promise<void> {
  const metadata = await stat(path);
  if (now - metadata.mtimeMs > maximumAgeMs) {
    throw new Error('integration worker heartbeat is stale');
  }
}

async function main(): Promise<void> {
  const config = loadIntegrationWorkerConfig();
  if (process.argv.includes('--healthcheck')) {
    await integrationWorkerHealthcheck(config.heartbeatFile, config.pollIntervalMs * 3);
    return;
  }
  const runtime = await createIntegrationWorkerRuntime(config);
  try {
    if (process.argv.includes('--once')) {
      const results = await runIntegrationWorkerCycle({ config: runtime.config, worker: runtime.worker });
      log(runtime.config, 'info', { results }, 'integration worker one-shot polling cycle completed');
      assertIntegrationWorkerCycleSucceeded(results);
      return;
    }
    await runIntegrationWorkerLoop(runtime);
  } finally {
    await runtime.close();
  }
}

async function writeHeartbeat(path: string, value: unknown): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8' });
}

async function delay(ms: number, stopping: () => boolean): Promise<void> {
  const bounded = Math.min(ms, 1000);
  let remaining = ms;
  while (remaining > 0 && !stopping()) {
    await new Promise((resolve) => setTimeout(resolve, Math.min(bounded, remaining)));
    remaining -= bounded;
  }
}

function log(
  config: Pick<IntegrationWorkerConfig, 'logLevel'>,
  level: 'info' | 'warn' | 'error',
  details: Record<string, unknown>,
  message: string,
): void {
  const levels = ['info', 'warn', 'error'];
  if (levels.indexOf(level) < levels.indexOf(config.logLevel)) return;
  const line = {
    level,
    message,
    ...details,
    at: new Date().toISOString(),
  };
  const output = `${JSON.stringify(line)}\n`;
  if (level === 'error') process.stderr.write(output);
  else process.stdout.write(output);
}

function isMainModule(): boolean {
  return process.argv[1] === fileURLToPath(import.meta.url);
}

if (isMainModule()) {
  main().catch((error) => {
    process.stderr.write(`${JSON.stringify({
      level: 'error',
      message: 'integration worker failed',
      error: error instanceof Error ? error.message : String(error),
      at: new Date().toISOString(),
    })}\n`);
    process.exit(1);
  });
}
