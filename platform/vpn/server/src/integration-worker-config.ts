import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { AppConfig } from './config.js';
import { loadDatabaseSslConfiguration } from './database-tls.js';
import type { IntegrationAdapterSource } from './domain/integration-adapter.js';
import type { IntegrationPollingEndpointConfig } from './domain/integration-polling-worker.js';

export interface IntegrationWorkerConfig {
  env: 'development' | 'test' | 'production';
  logLevel: 'info' | 'warn' | 'error';
  database: AppConfig['database'];
  migrationsDir: string;
  workerId: string;
  sources: readonly IntegrationAdapterSource[];
  endpoints: readonly IntegrationPollingEndpointConfig[];
  pollIntervalMs: number;
  fenceTtlMs: number;
  heartbeatFile: string;
}

const WORKER_ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/u;

export function loadIntegrationWorkerConfig(env: NodeJS.ProcessEnv = process.env): IntegrationWorkerConfig {
  const nodeEnv = env.NODE_ENV ?? 'development';
  if (!['development', 'test', 'production'].includes(nodeEnv)) {
    throw new Error('NODE_ENV must be development, test, or production');
  }
  const production = nodeEnv === 'production';
  const sources = parseSources(env.INTEGRATION_WORKER_SOURCES);
  if (production && (sources.length !== 2 || !sources.includes('hexdns') || !sources.includes('hexshield'))) {
    throw new Error('Production INTEGRATION_WORKER_SOURCES must contain exactly hexdns,hexshield');
  }
  const workerId = env.INTEGRATION_WORKER_ID ?? env.HOSTNAME ?? 'integration-worker-local';
  if (!WORKER_ID.test(workerId)) {
    throw new Error('INTEGRATION_WORKER_ID must be a stable worker identifier without whitespace or shell metacharacters');
  }
  const logLevel = env.LOG_LEVEL ?? 'info';
  if (!['info', 'warn', 'error'].includes(logLevel)) {
    throw new Error('LOG_LEVEL must be info, warn, or error');
  }
  const endpoints = sources.map((source) => endpointForSource(env, source, production));
  return {
    env: nodeEnv as IntegrationWorkerConfig['env'],
    logLevel: logLevel as IntegrationWorkerConfig['logLevel'],
    database: loadWorkerDatabaseConfig(env, production),
    migrationsDir: resolve(env.MIGRATIONS_DIR ?? './migrations'),
    workerId,
    sources,
    endpoints,
    pollIntervalMs: parseInteger(env.INTEGRATION_WORKER_POLL_INTERVAL_MS, 30_000, 'INTEGRATION_WORKER_POLL_INTERVAL_MS', 1_000, 300_000),
    fenceTtlMs: parseInteger(env.INTEGRATION_WORKER_FENCE_TTL_MS, 90_000, 'INTEGRATION_WORKER_FENCE_TTL_MS', 5_000, 300_000),
    heartbeatFile: env.INTEGRATION_WORKER_HEARTBEAT_FILE ?? '/tmp/secure-transmission-integration-worker-heartbeat.json',
  };
}

function endpointForSource(env: NodeJS.ProcessEnv, source: IntegrationAdapterSource, production: boolean): IntegrationPollingEndpointConfig {
  const prefix = source === 'hexdns' ? 'INTEGRATION_HEXDNS' : 'INTEGRATION_HEXSHIELD';
  const snapshotUrl = env[`${prefix}_SNAPSHOT_URL`];
  if (!snapshotUrl) throw new Error(`${prefix}_SNAPSHOT_URL is required for ${source} polling`);
  const schemaVersion = parseInteger(
    env[`${prefix}_SCHEMA_VERSION`],
    1,
    `${prefix}_SCHEMA_VERSION`,
    1,
    2,
  ) as 1 | 2;
  if (source === 'hexdns' && schemaVersion !== 1) {
    throw new Error(`${prefix}_SCHEMA_VERSION must be 1 for HexDNS`);
  }
  if (source === 'hexshield' && schemaVersion !== 2) {
    throw new Error(`${prefix}_SCHEMA_VERSION must be 2 for HexShield`);
  }
  const allowedSigningKeyIds = parseList(env[`${prefix}_SIGNING_KEY_IDS`], `${prefix}_SIGNING_KEY_IDS`, {
    minItems: 1,
    maxItems: 16,
    pattern: /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u,
  });
  const endpoint: IntegrationPollingEndpointConfig = {
    source,
    snapshotUrl,
    schemaVersion,
    allowedSigningKeyIds,
    requestTimeoutMs: parseInteger(env[`${prefix}_REQUEST_TIMEOUT_MS`], 5000, `${prefix}_REQUEST_TIMEOUT_MS`, 500, 30_000),
    maxBodyBytes: parseInteger(env[`${prefix}_MAX_BODY_BYTES`], 1024 * 1024, `${prefix}_MAX_BODY_BYTES`, 1024, 10 * 1024 * 1024),
    ...optional('bearerToken', secret(env, `${prefix}_API_TOKEN`, production, { required: production }) ?? undefined),
    ...optional('caPem', file(env, `${prefix}_CA_FILE`, production)),
    ...optional('clientCertificatePem', file(env, `${prefix}_CLIENT_CERT_FILE`, production)),
    ...optional('clientPrivateKeyPem', file(env, `${prefix}_CLIENT_KEY_FILE`, production)),
    signingPublicKeys: signingKeys(env, prefix, production),
    requireCryptographicSignature: production || env[`${prefix}_REQUIRE_CRYPTOGRAPHIC_SIGNATURE`] === 'true',
    ...optional(
      'bootstrapPayloadDigestSha256',
      bootstrapPayloadDigest(
        env,
        `${prefix}_BOOTSTRAP_PAYLOAD_DIGEST_SHA256`,
        production && schemaVersion === 1,
      ),
    ),
    ...optional(
      'expectedProjectionScopeSha256',
      projectionScopeDigest(
        env,
        `${prefix}_PROJECTION_SCOPE_SHA256`,
        production && schemaVersion === 2,
      ),
    ),
    ...optional(
      'nextProjectionScopeSha256',
      projectionScopeDigest(
        env,
        `${prefix}_NEXT_PROJECTION_SCOPE_SHA256`,
        false,
      ),
    ),
  };
  if (schemaVersion === 2 && endpoint.bootstrapPayloadDigestSha256 !== undefined) {
    throw new Error(`${prefix}_BOOTSTRAP_PAYLOAD_DIGEST_SHA256 must be unset for full-envelope schema v2`);
  }
  if (schemaVersion === 1 && (
    endpoint.expectedProjectionScopeSha256 !== undefined
    || endpoint.nextProjectionScopeSha256 !== undefined
  )) {
    throw new Error(`${prefix}_PROJECTION_SCOPE_SHA256 and ${prefix}_NEXT_PROJECTION_SCOPE_SHA256 must be unset for schema v1`);
  }
  if (
    endpoint.nextProjectionScopeSha256 !== undefined
    && endpoint.nextProjectionScopeSha256 === endpoint.expectedProjectionScopeSha256
  ) {
    throw new Error(`${prefix}_NEXT_PROJECTION_SCOPE_SHA256 must differ from the current scope digest`);
  }
  const algorithms = env[`${prefix}_ALGORITHMS`];
  if (algorithms !== undefined && algorithms !== '') {
    endpoint.allowedAlgorithms = parseList(algorithms, `${prefix}_ALGORITHMS`, {
      minItems: 1,
      maxItems: 4,
      pattern: /^(?:Ed25519|ML-DSA-65|Ed25519\+ML-DSA-65|external)$/u,
    }) as NonNullable<IntegrationPollingEndpointConfig['allowedAlgorithms']>;
  }
  return endpoint;
}

function projectionScopeDigest(
  env: NodeJS.ProcessEnv,
  name: string,
  required: boolean,
): string | undefined {
  const value = env[name];
  if (!value) {
    if (required) throw new Error(`${name} is required to pin the commissioned schema-v2 reader scope`);
    return undefined;
  }
  if (!/^[a-fA-F0-9]{64}$/u.test(value)) throw new Error(`${name} must be a 64-character SHA-256 hexadecimal digest`);
  return value.toLowerCase();
}

function bootstrapPayloadDigest(
  env: NodeJS.ProcessEnv,
  name: string,
  required: boolean,
): string | undefined {
  const value = env[name];
  if (!value) {
    if (required) throw new Error(`${name} is required to anchor schema-v1 first bootstrap`);
    return undefined;
  }
  if (!/^[a-fA-F0-9]{64}$/u.test(value)) {
    throw new Error(`${name} must be a 64-character SHA-256 hexadecimal digest`);
  }
  return value.toLowerCase();
}

function optional<K extends string, V>(key: K, value: V | undefined): Partial<Record<K, V>> {
  return value === undefined ? {} : { [key]: value } as Record<K, V>;
}

function signingKeys(env: NodeJS.ProcessEnv, prefix: string, production: boolean): Readonly<Record<string, string>> {
  const ids = parseList(env[`${prefix}_SIGNING_KEY_IDS`], `${prefix}_SIGNING_KEY_IDS`, {
    minItems: 1, maxItems: 16, pattern: /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u,
  });
  const directory = env[`${prefix}_SIGNING_PUBLIC_KEY_DIR`];
  if (!directory) {
    if (production) throw new Error(`${prefix}_SIGNING_PUBLIC_KEY_DIR is required in production`);
    return {};
  }
  return Object.fromEntries(ids.map((id) => [id, readFileSync(resolve(directory, `${id}.pem`), 'utf8')]));
}

function file(env: NodeJS.ProcessEnv, name: string, required: boolean): string | undefined {
  const path = env[name];
  if (!path) {
    if (required) throw new Error(`${name} is required in production`);
    return undefined;
  }
  return readFileSync(path, 'utf8');
}

function parseSources(value: string | undefined): readonly IntegrationAdapterSource[] {
  const sources = parseList(value ?? 'hexdns,hexshield', 'INTEGRATION_WORKER_SOURCES', {
    minItems: 1,
    maxItems: 2,
    pattern: /^(?:hexdns|hexshield)$/u,
  }) as IntegrationAdapterSource[];
  return sources;
}

function loadWorkerDatabaseConfig(env: NodeJS.ProcessEnv, production: boolean): AppConfig['database'] {
  const ssl = loadDatabaseSslConfiguration(env);
  const connectionString = env.DATABASE_URL;
  if (connectionString && production) {
    throw new Error('DATABASE_URL may expose credentials; use DATABASE_* and DATABASE_PASSWORD_FILE in production');
  }
  const database: AppConfig['database'] = {
    max: parseInteger(env.DATABASE_POOL_MAX, 5, 'DATABASE_POOL_MAX', 1, 25),
    ssl,
  };
  if (connectionString) {
    database.connectionString = connectionString;
  } else {
    database.host = env.DATABASE_HOST ?? '127.0.0.1';
    database.port = parseInteger(env.DATABASE_PORT, 5432, 'DATABASE_PORT', 1, 65535);
    database.database = env.DATABASE_NAME ?? 'secure_transmission';
    database.user = env.DATABASE_USER ?? 'secure_transmission';
    database.password = secret(env, 'DATABASE_PASSWORD', production, { required: true }) ?? '';
  }
  return database;
}

function secret(
  env: NodeJS.ProcessEnv,
  name: string,
  production: boolean,
  options: { required: boolean },
): string | null {
  const filePath = env[`${name}_FILE`];
  let value: string | undefined;
  if (filePath) {
    value = readFileSync(filePath, 'utf8').replace(/[\r\n]+$/u, '');
  } else if (env[name]) {
    if (production) throw new Error(`${name} must be provided through ${name}_FILE in production`);
    value = env[name];
  }
  if (!value) {
    if (options.required) throw new Error(`${name}_FILE is required`);
    return null;
  }
  return value;
}

function parseList(
  value: string | undefined,
  name: string,
  options: { minItems: number; maxItems: number; pattern: RegExp },
): string[] {
  const items = (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);
  if (
    items.length < options.minItems
    || items.length > options.maxItems
    || new Set(items).size !== items.length
    || items.some((item) => !options.pattern.test(item))
  ) {
    throw new Error(`${name} contains invalid or duplicate entries`);
  }
  return items;
}

function parseInteger(value: string | undefined, fallback: number, name: string, min: number, max: number): number {
  const parsed = value === undefined || value === '' ? fallback : Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return parsed;
}
