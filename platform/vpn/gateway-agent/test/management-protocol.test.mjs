import test from 'node:test';
import assert from 'node:assert/strict';
import { ManagementNotificationParser } from '../src/management-protocol.mjs';

test('parses a fragmented CONNECT block atomically', () => {
  const events = [];
  const errors = [];
  const parser = new ManagementNotificationParser({
    blockTimeoutMs: 1000,
    onEvent: (event) => events.push(event),
    onError: (error) => errors.push(error),
  });
  const input = [
    '>CLIENT:CONNECT,7,2',
    '>CLIENT:ENV,username=user',
    '>CLIENT:ENV,password=secret.jwt.material',
    '>CLIENT:ENV,tls_digest_sha256_0=AA',
    '>CLIENT:ENV,END',
    '',
  ].join('\n');
  for (const byte of Buffer.from(input)) parser.feed(Buffer.from([byte]));
  assert.equal(errors.length, 0);
  assert.equal(events.length, 1);
  assert.equal(events[0].type, 'CONNECT');
  assert.equal(events[0].cid, 7);
  assert.equal(events[0].kid, 2);
  assert.equal(events[0].env.get('password'), 'secret.jwt.material');
});

test('parses coalesced REAUTH, ESTABLISHED, ADDRESS, and DISCONNECT events', () => {
  const events = [];
  const parser = new ManagementNotificationParser({
    blockTimeoutMs: 1000,
    onEvent: (event) => events.push(event),
    onError: assert.fail,
  });
  parser.feed([
    '>CLIENT:REAUTH,9,3',
    '>CLIENT:ENV,session_state=Authenticated',
    '>CLIENT:ENV,END',
    '>CLIENT:ESTABLISHED,9',
    '>CLIENT:ENV,trusted_ip=192.0.2.2',
    '>CLIENT:ENV,END',
    '>CLIENT:ADDRESS,9,10.64.1.8,1',
    '>CLIENT:DISCONNECT,9',
    '>CLIENT:ENV,bytes_received=1',
    '>CLIENT:ENV,END',
    '',
  ].join('\r\n'));
  assert.deepEqual(events.map((event) => event.type), ['REAUTH', 'ESTABLISHED', 'ADDRESS', 'DISCONNECT']);
  assert.equal(events[2].address, '10.64.1.8');
  assert.equal(events[2].primary, true);
});

test('rejects malicious duplicate ENV names and never emits a partial block', () => {
  const events = [];
  const errors = [];
  const parser = new ManagementNotificationParser({
    blockTimeoutMs: 1000,
    onEvent: (event) => events.push(event),
    onError: (error) => errors.push(error),
  });
  parser.feed([
    '>CLIENT:CONNECT,1,0',
    '>CLIENT:ENV,password=first',
    '>CLIENT:ENV,password=second',
    '>CLIENT:ENV,END',
    '',
  ].join('\n'));
  assert.equal(events.length, 0);
  assert.equal(errors[0].code, 'INVALID_MANAGEMENT_ENV');
});

test('rejects interleaving within an atomic CLIENT block', () => {
  const errors = [];
  const parser = new ManagementNotificationParser({
    blockTimeoutMs: 1000,
    onEvent: assert.fail,
    onError: (error) => errors.push(error),
  });
  parser.feed('>CLIENT:CONNECT,1,0\n>CLIENT:ADDRESS,1,10.64.1.2,1\n');
  assert.equal(errors[0].code, 'NON_ATOMIC_MANAGEMENT_NOTIFICATION');
});

test('enforces CLIENT block timeout', async () => {
  const errors = [];
  const parser = new ManagementNotificationParser({
    blockTimeoutMs: 100,
    onEvent: assert.fail,
    onError: (error) => errors.push(error),
  });
  parser.feed('>CLIENT:CONNECT,1,0\n');
  await new Promise((resolve) => setTimeout(resolve, 150));
  assert.equal(errors[0].code, 'MANAGEMENT_BLOCK_TIMEOUT');
});

test('rejects oversized lines and non-canonical uint32 identifiers', () => {
  for (const input of [
    `${'x'.repeat(16_385)}\n`,
    '>CLIENT:CONNECT,01,0\n',
    '>CLIENT:CONNECT,4294967296,0\n',
  ]) {
    const errors = [];
    const parser = new ManagementNotificationParser({
      blockTimeoutMs: 1000,
      onEvent: assert.fail,
      onError: (error) => errors.push(error),
    });
    parser.feed(input);
    assert.ok(errors.length === 1);
  }
});

test('management parser limit overrides are exact, bounded, and internally consistent', () => {
  const callbacks = {
    onEvent: assert.fail,
    onError: assert.fail,
  };
  assert.throws(
    () => new ManagementNotificationParser({
      ...callbacks,
      limits: { maxLineBytes: 16_385 },
    }),
    /maxLineBytes must be an integer from 1 through 16384/u,
  );
  assert.throws(
    () => new ManagementNotificationParser({
      ...callbacks,
      limits: { maxChunkBytes: 0 },
    }),
    /maxChunkBytes must be an integer/u,
  );
  assert.throws(
    () => new ManagementNotificationParser({
      ...callbacks,
      limits: { maxLineBytes: 1024, maxBlockBytes: 512 },
    }),
    /maxBlockBytes must be at least maxLineBytes/u,
  );
  assert.throws(
    () => new ManagementNotificationParser({
      ...callbacks,
      limits: { maxSecretBytes: 1 },
    }),
    /unknown management parser limit/u,
  );

  const events = [];
  const parser = new ManagementNotificationParser({
    blockTimeoutMs: 1000,
    onEvent: (event) => events.push(event),
    onError: assert.fail,
    limits: {
      maxChunkBytes: 1024,
      maxBufferedBytes: 1024,
      maxLineBytes: 256,
      maxBlockBytes: 1024,
      maxEnvironmentEntries: 8,
      maxEnvironmentValueBytes: 64,
    },
  });
  parser.feed('>CLIENT:ESTABLISHED,1\n>CLIENT:ENV,END\n');
  assert.equal(events[0].type, 'ESTABLISHED');
});
