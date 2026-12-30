import test from 'node:test';
import assert from 'node:assert/strict';
import {
  chmod,
  lstat,
  mkdtemp,
  mkdir,
  readFile,
  readdir,
  rm,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  isUnsafePolicyInboxMetadata,
  PolicyInboxWriter,
  validateGatewayPolicyEnvelope,
} from '../src/policy-delivery.mjs';
import { fakePolicyEnvelope } from './helpers.mjs';

function fakePolicyInboxMetadata(overrides = {}) {
  return {
    dev: 1,
    ino: 2,
    mode: 0o100640,
    size: 128,
    uid: 10001,
    isFile: () => true,
    isSymbolicLink: () => false,
    ...overrides,
  };
}

test('gateway policy envelope validation is exact and leaves signature trust to the reconciler', () => {
  const envelope = fakePolicyEnvelope();
  assert.deepEqual(validateGatewayPolicyEnvelope(envelope), envelope);

  for (const mutate of [
    (value) => { value.extra = true; },
    (value) => { value.algorithm = 'EdDSA'; },
    (value) => { value.format = 'secure-transmission.gateway-policy.v2'; },
    (value) => { value.keyId = '../policy'; },
    (value) => { value.payload += '='; },
    (value) => { value.signature = Buffer.alloc(63).toString('base64url'); },
  ]) {
    const invalid = structuredClone(envelope);
    mutate(invalid);
    assert.throws(
      () => validateGatewayPolicyEnvelope(invalid),
      (error) => error.code === 'INVALID_GATEWAY_POLICY_ENVELOPE' && error.rejected,
    );
  }
});

test('policy inbox metadata predicate allows only service-owned read-only handoff files', () => {
  assert.equal(
    isUnsafePolicyInboxMetadata(fakePolicyInboxMetadata(), {
      maximumResponseBytes: 20_000_000,
      platform: 'linux',
      effectiveUid: 10001,
    }),
    false,
  );
  assert.equal(
    isUnsafePolicyInboxMetadata(
      fakePolicyInboxMetadata({ mode: 0o100660 }),
      {
        maximumResponseBytes: 20_000_000,
        platform: 'linux',
        effectiveUid: 10001,
      },
    ),
    true,
  );
  assert.equal(
    isUnsafePolicyInboxMetadata(
      fakePolicyInboxMetadata({ uid: 10002 }),
      {
        maximumResponseBytes: 20_000_000,
        platform: 'linux',
        effectiveUid: 10001,
      },
    ),
    true,
  );
  assert.equal(
    isUnsafePolicyInboxMetadata(
      fakePolicyInboxMetadata({ size: 20_000_001 }),
      {
        maximumResponseBytes: 20_000_000,
        platform: 'linux',
        effectiveUid: 10001,
      },
    ),
    true,
  );
});

test('the bounded policy response accepts a full 100000-tuple IPv4 snapshot', () => {
  const tuples = Array.from({ length: 100_000 }, (_, index) => ({
    destinationIp: index < 65_535 ? '10.80.0.20' : '10.80.0.21',
    destinationPort: (index % 65_535) + 1,
    protocol: 'tcp',
    sourceIp: '10.64.1.2',
  }));
  const envelope = fakePolicyEnvelope({
    expiresAt: '2026-07-23T05:05:00.000Z',
    gatewayId: 'vpn-gw-01',
    generation: 1,
    issuedAt: '2026-07-23T05:00:00.000Z',
    schemaVersion: 1,
    tuples,
  });
  const responseBytes = Buffer.byteLength(JSON.stringify(envelope), 'utf8');
  assert.ok(responseBytes > 65_536);
  assert.ok(responseBytes < 20_000_000);
  assert.equal(validateGatewayPolicyEnvelope(envelope, 20_000_000).payload, envelope.payload);
});

test('policy inbox startup requires an opened canonical existing envelope', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-policy-canonical-'));
  const inboxFile = join(directory, 'gateway-policy.json');
  try {
    const envelope = fakePolicyEnvelope({ generation: 7 });
    await writeFile(inboxFile, JSON.stringify(envelope, null, 2), 'utf8');
    await chmod(inboxFile, 0o640);

    const prettyWriter = new PolicyInboxWriter({
      runtimeDirectory: directory,
      inboxFile,
      maximumResponseBytes: 20_000_000,
    });
    await assert.rejects(
      () => prettyWriter.initialize(),
      /canonical gateway policy envelope/u,
    );

    await writeFile(inboxFile, JSON.stringify(envelope), 'utf8');
    await chmod(inboxFile, 0o640);
    const canonicalWriter = new PolicyInboxWriter({
      runtimeDirectory: directory,
      inboxFile,
      maximumResponseBytes: 20_000_000,
    });
    await canonicalWriter.initialize();
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('policy inbox uses a complete atomic replacement with no temporary residue', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-policy-inbox-'));
  const inboxFile = join(directory, 'gateway-policy.json');
  try {
    const writer = new PolicyInboxWriter({
      runtimeDirectory: directory,
      inboxFile,
      maximumResponseBytes: 20_000_000,
    });
    await writer.initialize();
    const first = fakePolicyEnvelope({ generation: 1 });
    const second = fakePolicyEnvelope({ generation: 2 });
    await writer.write(first);
    await writer.write(second);

    const metadata = await lstat(inboxFile);
    assert.ok(metadata.isFile());
    assert.equal(metadata.isSymbolicLink(), false);
    const delivered = await readFile(inboxFile, 'utf8');
    assert.equal(delivered, JSON.stringify(second));
    assert.deepEqual(JSON.parse(delivered), second);
    assert.deepEqual(await readdir(directory), ['gateway-policy.json']);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('policy inbox rejects a non-file target and an existing symlink', async (context) => {
  const directory = await mkdtemp(join(tmpdir(), 'st-policy-unsafe-'));
  const inboxFile = join(directory, 'gateway-policy.json');
  try {
    await mkdir(inboxFile);
    const directoryTarget = new PolicyInboxWriter({
      runtimeDirectory: directory,
      inboxFile,
      maximumResponseBytes: 20_000_000,
    });
    await assert.rejects(() => directoryTarget.initialize(), /non-symlink regular file/u);
    await rm(inboxFile, { recursive: true });

    const realFile = join(directory, 'real-policy.json');
    await writeFile(realFile, '{}', 'utf8');
    try {
      await symlink(realFile, inboxFile, 'file');
    } catch (error) {
      if (error?.code === 'EPERM') {
        context.diagnostic('symlink creation is unavailable on this Windows host');
        return;
      }
      throw error;
    }
    const symlinkTarget = new PolicyInboxWriter({
      runtimeDirectory: directory,
      inboxFile,
      maximumResponseBytes: 20_000_000,
    });
    await assert.rejects(() => symlinkTarget.initialize(), /non-symlink regular file/u);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('policy inbox rejects empty or oversized existing files before delivery', async (context) => {
  for (const item of [
    {
      name: 'empty policy inbox',
      contents: '',
      maximumResponseBytes: 20_000_000,
    },
    {
      name: 'oversized policy inbox',
      contents: 'x'.repeat(101),
      maximumResponseBytes: 100,
    },
  ]) {
    await context.test(item.name, async () => {
      const directory = await mkdtemp(join(tmpdir(), 'st-policy-size-'));
      const inboxFile = join(directory, 'gateway-policy.json');
      try {
        await writeFile(inboxFile, item.contents, 'utf8');
        const writer = new PolicyInboxWriter({
          runtimeDirectory: directory,
          inboxFile,
          maximumResponseBytes: item.maximumResponseBytes,
        });
        await assert.rejects(
          () => writer.initialize(),
          /non-symlink regular file/u,
        );
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    });
  }
});

test('a failed inbox attempt does not poison a later safe policy poll', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-policy-retry-'));
  const inboxFile = join(directory, 'gateway-policy.json');
  try {
    const writer = new PolicyInboxWriter({
      runtimeDirectory: directory,
      inboxFile,
      maximumResponseBytes: 20_000_000,
    });
    await writer.initialize();
    await mkdir(inboxFile);
    await assert.rejects(() => writer.write(fakePolicyEnvelope()), /non-symlink regular file/u);
    await rm(inboxFile, { recursive: true });
    const envelope = fakePolicyEnvelope({ generation: 2 });
    await writer.write(envelope);
    assert.deepEqual(JSON.parse(await readFile(inboxFile, 'utf8')), envelope);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
