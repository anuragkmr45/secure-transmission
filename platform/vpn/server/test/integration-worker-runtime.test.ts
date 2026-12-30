import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadIntegrationWorkerConfig } from '../src/integration-worker-config.js';
import {
  assertIntegrationWorkerCycleSucceeded,
  integrationWorkerHealthcheck,
  runIntegrationWorkerCycle,
} from '../src/integration-worker.js';
import type { DurableIntegrationPollingWorker } from '../src/domain/integration-durable-worker.js';

describe('integration worker runtime config', () => {
  it('loads production worker config without API/session/policy private-key material', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'st-integration-worker-'));
    const databasePasswordFile = join(directory, 'database-password');
    const databaseCaFile = join(directory, 'database-ca.crt');
    await writeFile(databasePasswordFile, 'db-password-from-secret-file\n', 'utf8');
    await writeFile(databaseCaFile, certificatePem(), 'utf8');
    const integration = await integrationFiles(directory, ['hexdns-current', 'hexdns-next', 'hexshield-current', 'hexshield-next']);

    const config = loadIntegrationWorkerConfig({
      NODE_ENV: 'production',
      LOG_LEVEL: 'info',
      HOSTNAME: 'integration-worker-0',
      DATABASE_HOST: 'postgres-ha.internal',
      DATABASE_PORT: '5432',
      DATABASE_NAME: 'secure_transmission',
      DATABASE_USER: 'secure_transmission',
      DATABASE_PASSWORD_FILE: databasePasswordFile,
      DATABASE_SSL: 'verify-full',
      DATABASE_SSL_CA_FILE: databaseCaFile,
      DATABASE_SSL_SERVER_NAME: 'postgres-ha.internal',
      DATABASE_POOL_MAX: '5',
      MIGRATIONS_DIR: './migrations',
      INTEGRATION_WORKER_SOURCES: 'hexdns,hexshield',
      INTEGRATION_WORKER_POLL_INTERVAL_MS: '30000',
      INTEGRATION_WORKER_FENCE_TTL_MS: '90000',
      INTEGRATION_HEXDNS_SNAPSHOT_URL: 'https://hexdns.integration.internal/api/v1/integrations/secure-transmission/snapshot',
      INTEGRATION_HEXDNS_SCHEMA_VERSION: '1',
      INTEGRATION_HEXDNS_SIGNING_KEY_IDS: 'hexdns-current,hexdns-next',
      INTEGRATION_HEXDNS_ALGORITHMS: 'Ed25519',
      INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256: 'a'.repeat(64),
      INTEGRATION_HEXSHIELD_SNAPSHOT_URL: 'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot',
      INTEGRATION_HEXSHIELD_SCHEMA_VERSION: '2',
      INTEGRATION_HEXSHIELD_PROJECTION_SCOPE_SHA256: 'b'.repeat(64),
      INTEGRATION_HEXSHIELD_NEXT_PROJECTION_SCOPE_SHA256: 'c'.repeat(64),
      INTEGRATION_HEXSHIELD_SIGNING_KEY_IDS: 'hexshield-current,hexshield-next',
      INTEGRATION_HEXSHIELD_ALGORITHMS: 'Ed25519',
      ...integration,
    });

    expect(config.workerId).toBe('integration-worker-0');
    expect(config.database).toMatchObject({
      host: 'postgres-ha.internal',
      database: 'secure_transmission',
      user: 'secure_transmission',
      max: 5,
      ssl: {
        rejectUnauthorized: true,
        servername: 'postgres-ha.internal',
      },
    });
    expect(config.sources).toEqual(['hexdns', 'hexshield']);
    expect(config.endpoints.map((endpoint) => endpoint.source).sort()).toEqual(['hexdns', 'hexshield']);
    const hexshieldEndpoint = config.endpoints.find((endpoint) => endpoint.source === 'hexshield')!;
    expect(hexshieldEndpoint.schemaVersion).toBe(2);
    expect(hexshieldEndpoint.expectedProjectionScopeSha256).toBe('b'.repeat(64));
    expect(hexshieldEndpoint.nextProjectionScopeSha256).toBe('c'.repeat(64));
    expect('bootstrapPayloadDigestSha256' in hexshieldEndpoint).toBe(false);
    expect(JSON.stringify(config)).not.toMatch(/SESSION_SECRET|POLICY_SIGNING|TUNNEL_ASSERTION|FIREWALL_POLICY/u);
  });

  it('rejects unsafe production worker configuration', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'st-integration-worker-'));
    const databasePasswordFile = join(directory, 'database-password');
    await writeFile(databasePasswordFile, 'db-password-from-secret-file\n', 'utf8');
    const integration = await integrationFiles(directory, ['hexdns-current', 'hexshield-current']);
    const base = {
      NODE_ENV: 'production',
      DATABASE_HOST: 'postgres-ha.internal',
      DATABASE_PASSWORD_FILE: databasePasswordFile,
      DATABASE_SSL: 'disable',
      INTEGRATION_WORKER_SOURCES: 'hexdns,hexshield',
      INTEGRATION_HEXDNS_SNAPSHOT_URL: 'https://hexdns.integration.internal/snapshot',
      INTEGRATION_HEXDNS_SCHEMA_VERSION: '1',
      INTEGRATION_HEXDNS_SIGNING_KEY_IDS: 'hexdns-current',
      INTEGRATION_HEXDNS_ALGORITHMS: 'Ed25519',
      INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256: 'a'.repeat(64),
      INTEGRATION_HEXSHIELD_SNAPSHOT_URL: 'https://hexshield.integration.internal/snapshot',
      INTEGRATION_HEXSHIELD_SCHEMA_VERSION: '2',
      INTEGRATION_HEXSHIELD_PROJECTION_SCOPE_SHA256: 'b'.repeat(64),
      INTEGRATION_HEXSHIELD_SIGNING_KEY_IDS: 'hexshield-current',
      INTEGRATION_HEXSHIELD_ALGORITHMS: 'Ed25519',
      ...integration,
    };

    expect(() => loadIntegrationWorkerConfig({ ...base, DATABASE_URL: 'postgres://user:password@host/db' })).toThrow(/DATABASE_URL/u);
    expect(() => loadIntegrationWorkerConfig({
      ...base,
      DATABASE_SSL: 'verify-full',
    })).toThrow(/DATABASE_SSL_CA_FILE is required for verify-full/u);
    expect(() => loadIntegrationWorkerConfig({ ...base, INTEGRATION_WORKER_SOURCES: 'hexdns' }))
      .toThrow(/must contain exactly hexdns,hexshield/u);
    expect(() => loadIntegrationWorkerConfig({
      ...base,
      INTEGRATION_HEXSHIELD_PROJECTION_SCOPE_SHA256: '',
    })).toThrow(/PROJECTION_SCOPE_SHA256.*required/u);
    expect(() => loadIntegrationWorkerConfig({
      ...base,
      INTEGRATION_HEXSHIELD_NEXT_PROJECTION_SCOPE_SHA256: 'b'.repeat(64),
    })).toThrow(/must differ/u);
    expect(() => loadIntegrationWorkerConfig({ ...base, INTEGRATION_WORKER_ID: 'bad worker id' })).toThrow(/INTEGRATION_WORKER_ID/u);
    expect(() => loadIntegrationWorkerConfig({ ...base, INTEGRATION_HEXDNS_SIGNING_KEY_IDS: 'dup,dup' })).toThrow(/duplicate/u);
    expect(() => loadIntegrationWorkerConfig({
      ...base,
      INTEGRATION_HEXDNS_SCHEMA_VERSION: '2',
    })).toThrow(/must be 1 for HexDNS/u);
    expect(() => loadIntegrationWorkerConfig({
      ...base,
      INTEGRATION_HEXSHIELD_SCHEMA_VERSION: '1',
    })).toThrow(/must be 2 for HexShield/u);
    expect(() => loadIntegrationWorkerConfig({
      ...base,
      INTEGRATION_HEXSHIELD_BOOTSTRAP_PAYLOAD_DIGEST_SHA256: 'b'.repeat(64),
    })).toThrow(/must be unset for full-envelope schema v2/u);
    expect(() => loadIntegrationWorkerConfig({
      ...base,
      INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256: '',
    })).toThrow(/BOOTSTRAP_PAYLOAD_DIGEST_SHA256.*required/u);
    expect(() => loadIntegrationWorkerConfig({
      ...base,
      INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256: 'not-a-digest',
    })).toThrow(/64-character SHA-256/u);
  });

  it('writes a non-secret heartbeat for liveness without requiring network control privileges', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'st-integration-heartbeat-'));
    const heartbeatFile = join(directory, 'heartbeat.json');
    const worker = {
      async pollAll(sources: readonly string[]) {
        return sources.map((source) => ({
          source,
          outcome: 'applied',
          highWaterGeneration: 1,
          gapDetected: false,
          outboxMessageId: `${source}-outbox`,
          errorCode: null,
        }));
      },
    } as unknown as DurableIntegrationPollingWorker;

    const results = await runIntegrationWorkerCycle({
      config: {
        workerId: 'integration-worker-test',
        heartbeatFile,
        sources: ['hexdns', 'hexshield'],
      },
      worker,
      now: () => new Date('2026-07-27T00:00:00.000Z'),
    });

    expect(results).toHaveLength(2);
    const heartbeat = JSON.parse(await readFile(heartbeatFile, 'utf8'));
    expect(heartbeat).toMatchObject({
      kind: 'secure-transmission.integration-worker-heartbeat.v1',
      generatedAt: '2026-07-27T00:00:00.000Z',
      workerId: 'integration-worker-test',
    });
    expect(JSON.stringify(heartbeat)).not.toMatch(/password|token|private|seed|pfx/iu);
    await expect(integrationWorkerHealthcheck(heartbeatFile, 60_000, Date.parse('2026-07-27T00:00:01.000Z'))).resolves.toBeUndefined();
    await expect(integrationWorkerHealthcheck(heartbeatFile, 1, Date.parse('2099-01-01T00:00:00.000Z'))).rejects.toThrow(/stale/u);
  });

  it('makes a one-shot polling failure observable to automation', () => {
    expect(() => assertIntegrationWorkerCycleSucceeded([{
      source: 'hexdns',
      outcome: 'failed',
      highWaterGeneration: null,
      gapDetected: false,
      outboxMessageId: null,
      errorCode: 'INTEGRATION_POLL_FETCH_FAILED',
    }])).toThrow(/hexdns:INTEGRATION_POLL_FETCH_FAILED/u);

    expect(() => assertIntegrationWorkerCycleSucceeded([{
      source: 'hexdns',
      outcome: 'unchanged',
      highWaterGeneration: 7,
      gapDetected: false,
      outboxMessageId: null,
      errorCode: null,
    }])).not.toThrow();
  });

  it('source-locks worker entrypoint to minimal config, schema check, durable repository, and HTTP polling client', async () => {
    const source = await readFile(resolve('src', 'integration-worker.ts'), 'utf8');
    const configSource = await readFile(resolve('src', 'integration-worker-config.ts'), 'utf8');

    expect(source).toMatch(/assertSchemaCompatible/u);
    expect(source).toMatch(/PostgresIntegrationAdapterRepository/u);
    expect(source).toMatch(/IntegrationHttpSnapshotPollClient/u);
    expect(source).toMatch(/runIntegrationWorkerLoop/u);
    expect(source).toMatch(/secure-transmission\.integration-worker-heartbeat\.v1/u);
    expect(configSource).not.toMatch(/must configure both hexdns and hexshield/u);
    expect(configSource).toMatch(/sources\.map\(\(source\) => endpointForSource/u);
    expect(configSource).toMatch(/DATABASE_URL may expose credentials/u);
    expect(configSource).not.toMatch(/SESSION_SECRET_FILE|POLICY_SIGNING_PRIVATE_KEY_FILE|TUNNEL_ASSERTION_PRIVATE_KEY_FILE|FIREWALL_POLICY_SIGNING_PRIVATE_KEY_FILE/u);
  });
});

function certificatePem(): string {
  return [
    '-----BEGIN CERTIFICATE-----',
    'MIIBszCCAVmgAwIBAgIULkQ7w7mQ5lX82Vv6VnQm0l6f2sEwCgYIKoZIzj0EAwIw',
    'EzERMA8GA1UEAwwIc3QtdGVzdDAeFw0yNjAxMDEwMDAwMDBaFw0yNzAxMDEwMDAw',
    'MDBaMBMxETAPBgNVBAMMCHN0LXRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC',
    'AAQ6eVhXcS6f+Dm9WqJ8bS8jdPZt7pI6YuY+g5w8I2sR2e5ZfqH06qH9R32gTq9f',
    'S7i6L6h1hISYVfF7z3sRo1MwUTAdBgNVHQ4EFgQUuHSTAAAAAAAAAAAAAAAAAAAA',
    'AAAAAAAwHwYDVR0jBBgwFoAUuHSTAAAAAAAAAAAAAAAAAAAAAAAAAAAAMA8GA1Ud',
    'EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgL3kAAAAAAAAAAAAAAAAAAAAA',
    'AAAAAAAAAAAAAAAAAAAAAAACIQD7AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    'AAAA==',
    '-----END CERTIFICATE-----',
  ].join('\n');
}

async function integrationFiles(directory: string, keyIds: string[]): Promise<Record<string, string>> {
  const signingDirectory = join(directory, 'signing');
  const { mkdir } = await import('node:fs/promises');
  await mkdir(signingDirectory);
  const paths = {
    token: join(directory, 'api-token'), ca: join(directory, 'integration-ca.pem'),
    cert: join(directory, 'client.crt'), key: join(directory, 'client.key'),
  };
  await writeFile(paths.token, 'scoped-test-token\n');
  await writeFile(paths.ca, certificatePem());
  await writeFile(paths.cert, certificatePem());
  await writeFile(paths.key, 'test-private-key-placeholder');
  for (const id of keyIds) await writeFile(join(signingDirectory, `${id}.pem`), 'test-public-key-placeholder');
  return {
    INTEGRATION_HEXDNS_API_TOKEN_FILE: paths.token,
    INTEGRATION_HEXDNS_CA_FILE: paths.ca,
    INTEGRATION_HEXDNS_CLIENT_CERT_FILE: paths.cert,
    INTEGRATION_HEXDNS_CLIENT_KEY_FILE: paths.key,
    INTEGRATION_HEXDNS_SIGNING_PUBLIC_KEY_DIR: signingDirectory,
    INTEGRATION_HEXSHIELD_API_TOKEN_FILE: paths.token,
    INTEGRATION_HEXSHIELD_CA_FILE: paths.ca,
    INTEGRATION_HEXSHIELD_CLIENT_CERT_FILE: paths.cert,
    INTEGRATION_HEXSHIELD_CLIENT_KEY_FILE: paths.key,
    INTEGRATION_HEXSHIELD_SIGNING_PUBLIC_KEY_DIR: signingDirectory,
  };
}
