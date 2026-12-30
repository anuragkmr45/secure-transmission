import { spawn, type ChildProcessByStdio } from 'node:child_process';
import { createPublicKey, verify } from 'node:crypto';
import { createServer } from 'node:net';
import type { Readable } from 'node:stream';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { canonicalJson, sha256 } from '../src/audit/canonical.js';
import {
  canonicalIntegrationPayload,
  validateIntegrationEventV1,
  validateIntegrationSnapshotV1,
  validateIntegrationSnapshotV2,
  type IntegrationEventV1,
  type IntegrationSnapshotV1,
  type IntegrationSnapshotV2,
} from '../src/domain/integration-adapter.js';
import { canonicalSnapshotV2SignatureInput } from '../src/domain/integration-polling-worker.js';

const fixturesDir = resolve('contracts', 'integrations', 'fixtures');
type MockServerProcess = ChildProcessByStdio<null, Readable, Readable>;

let mockServer: MockServerProcess | null = null;

afterEach(() => {
  if (mockServer) {
    mockServer.kill();
    mockServer = null;
  }
});

describe('integration contract kit', () => {
  it('invalidates gateway policy caches when a refreshed signed validity deadline changes', async () => {
    const migration = await readFile(
      resolve('migrations', '032_integration_snapshot_refresh_and_policy_expiry.sql'),
      'utf8',
    );
    expect(migration).toMatch(/AFTER UPDATE OF[^\n]*valid_until/u);
    expect(migration).toMatch(/OLD\.valid_until IS DISTINCT FROM NEW\.valid_until/u);
  });

  it('ships deterministic positive snapshot fixtures and a negative no-key-material fixture', async () => {
    const hexshield = await readFixture<IntegrationSnapshotV2>('hexshield-snapshot.v2.json');
    const hexdns = await readFixture<IntegrationSnapshotV1>('hexdns-snapshot.v1.json');
    const forbidden = await readFixture<IntegrationEventV1>('forbidden-key-material-event.v1.json');

    expect(() => validateIntegrationSnapshotV2(hexshield)).not.toThrow();
    expect(() => validateIntegrationSnapshotV2({ ...hexshield, sourceGeneration: 0 })).toThrow(
      /source generation is invalid/u,
    );
    expect(() => validateIntegrationSnapshotV1(hexdns)).not.toThrow();
    expect(hexshield.payloadDigestSha256).toBe(sha256(canonicalJson(hexshield.data)));
    const fixturePublicKey = createPublicKey(await readFile(
      resolve(fixturesDir, 'hexshield-fixture-v2-public.pem'),
      'utf8',
    ));
    expect(verify(
      null,
      Buffer.from(canonicalSnapshotV2SignatureInput(hexshield)),
      fixturePublicKey,
      Buffer.from(hexshield.signature.value!, 'base64url'),
    )).toBe(true);
    expect(hexdns.payloadDigestSha256).toBe(sha256(canonicalIntegrationPayload('hexdns', hexdns.data)));
    expect(() => validateIntegrationEventV1(forbidden)).toThrow(/raw seeds/u);

    const unknownMember = structuredClone(hexshield);
    (unknownMember.data.applications as Record<string, unknown>[])[0]!.unexpected = true;
    const changedDigest = sha256(canonicalJson(unknownMember.data));
    unknownMember.payloadDigestSha256 = changedDigest;
    unknownMember.signature.digestSha256 = changedDigest;
    expect(() => validateIntegrationSnapshotV2(unknownMember)).toThrow(/closed commissioned schema/u);
  });

  it('serves deterministic HexDNS and HexShield snapshots from the mock server', async () => {
    const port = await freePort();
    const child = spawn(process.execPath, [
      resolve('contracts', 'integrations', 'mock-server.mjs'),
      '--port',
      String(port),
    ], {
      cwd: resolve('.'),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    mockServer = child;
    await waitForServer(child);

    const hexshield = await fetchJson(`http://127.0.0.1:${port}/hexshield/snapshot?after_generation=0&schema_version=2`);
    expect(hexshield.source).toBe('hexshield');
    const hexdns = await fetchJson(`http://127.0.0.1:${port}/hexdns/snapshot?after_generation=0&schema_version=1`);
    expect(hexdns.source).toBe('hexdns');

    const rejected = await fetch(`http://127.0.0.1:${port}/hexdns/snapshot?after_generation=0`);
    expect(rejected.status).toBe(422);
  });
});

async function readFixture<T>(name: string): Promise<T> {
  return JSON.parse(await readFile(resolve(fixturesDir, name), 'utf8')) as T;
}

async function fetchJson(url: string): Promise<Record<string, unknown>> {
  const response = await fetch(url);
  expect(response.status).toBe(200);
  expect(response.headers.get('content-type')).toMatch(/^application\/json/u);
  return await response.json() as Record<string, unknown>;
}

async function freePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close();
        reject(new Error('could not allocate TCP port'));
        return;
      }
      const port = address.port;
      server.close(() => resolvePort(port));
    });
  });
}

async function waitForServer(child: MockServerProcess): Promise<void> {
  await new Promise<void>((resolveReady, reject) => {
    const timeout = setTimeout(() => reject(new Error('mock server did not start')), 5000);
    child.stdout.on('data', (chunk: Buffer) => {
      if (chunk.toString('utf8').includes('integration mock server listening')) {
        clearTimeout(timeout);
        resolveReady();
      }
    });
    child.stderr.on('data', (chunk: Buffer) => {
      clearTimeout(timeout);
      reject(new Error(chunk.toString('utf8')));
    });
    child.once('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`mock server exited before readiness: ${code}`));
    });
  });
}
