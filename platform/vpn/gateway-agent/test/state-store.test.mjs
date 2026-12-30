import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  JsonStateStore,
  emptyState,
  isUnsafeStateFileMetadata,
  validateState,
} from '../src/state-store.mjs';
import { IDS, THUMBPRINT } from './helpers.mjs';

function fakeStateMetadata(overrides = {}) {
  return {
    dev: 1,
    ino: 2,
    mode: 0o100600,
    size: 128,
    uid: 10001,
    isFile: () => true,
    isSymbolicLink: () => false,
    ...overrides,
  };
}

function localSession(overrides = {}) {
  return {
    cid: 7,
    kid: 3,
    brokerSessionId: IDS.session,
    deviceId: IDS.device,
    certificateThumbprint: THUMBPRINT,
    tunnelInstanceId: IDS.tunnel,
    clientNonceSha256: '01'.repeat(32),
    reauthSessionSha256: null,
    tunnelIp: '10.64.1.20',
    authorizationExpiresAt: '2026-07-23T13:00:00.000Z',
    leaseExpiresAt: '2026-07-23T05:03:00.000Z',
    nextHeartbeatAt: '2026-07-23T05:01:00.000Z',
    establishmentDeadline: '2026-07-23T05:00:30.000Z',
    phase: 'authorized',
    brokerTerminationNeeded: false,
    terminationReason: null,
    ...overrides,
  };
}

test('state is atomically persisted and scoped to the configured gateway and pool', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-state-'));
  try {
    const path = join(directory, 'state.json');
    const store = new JsonStateStore({
      path,
      gatewayId: 'vpn-gw-01',
      poolCidr: '10.64.1.0/24',
    });
    const state = emptyState('vpn-gw-01', '10.64.1.0/24');
    state.revocationCursor = 42;
    await store.save(state);
    assert.equal((await store.load()).revocationCursor, 42);
    const serialized = await readFile(path, 'utf8');
    assert.doesNotMatch(serialized, /assertion|password|bearer|private_key/iu);

    const otherGateway = new JsonStateStore({
      path,
      gatewayId: 'vpn-gw-02',
      poolCidr: '10.64.2.0/24',
    });
    await assert.rejects(() => otherGateway.load(), /another gateway/u);

    await writeFile(
      path,
      `${JSON.stringify({
        pendingTerminations: [],
        sessions: [],
        revocationCursor: 42,
        poolCidr: '10.64.1.0/24',
        gatewayId: 'vpn-gw-01',
        version: 1,
      }, null, 2)}\n`,
      'utf8',
    );
    await assert.rejects(
      () => store.load(),
      /canonical on-disk representation/u,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('state validation rejects noncanonical or contradictory local session timestamps', () => {
  const state = emptyState('vpn-gw-01', '10.64.1.0/24');
  const cases = [
    {
      name: 'missing milliseconds',
      session: localSession({ leaseExpiresAt: '2026-07-23T05:03:00Z' }),
    },
    {
      name: 'timezone offset',
      session: localSession({ nextHeartbeatAt: '2026-07-23T10:31:00.000+05:30' }),
    },
    {
      name: 'invalid calendar date',
      session: localSession({ establishmentDeadline: '2026-02-30T05:00:30.000Z' }),
    },
    {
      name: 'lease exceeds authorization',
      session: localSession({
        authorizationExpiresAt: '2026-07-23T05:02:00.000Z',
        leaseExpiresAt: '2026-07-23T05:03:00.000Z',
      }),
    },
    {
      name: 'heartbeat scheduled after lease',
      session: localSession({
        leaseExpiresAt: '2026-07-23T05:03:00.000Z',
        nextHeartbeatAt: '2026-07-23T05:03:00.001Z',
      }),
    },
    {
      name: 'establishment deadline exceeds authorization',
      session: localSession({
        authorizationExpiresAt: '2026-07-23T05:02:00.000Z',
        leaseExpiresAt: '2026-07-23T05:02:00.000Z',
        establishmentDeadline: '2026-07-23T05:02:00.001Z',
      }),
    },
  ];

  for (const item of cases) {
    assert.throws(
      () => validateState(
        { ...state, sessions: [item.session] },
        'vpn-gw-01',
        '10.64.1.0/24',
      ),
      /Local session/u,
      item.name,
    );
  }
});

test('state validation rejects off-pool and replayed local session bindings before runtime trust', () => {
  const state = emptyState('vpn-gw-01', '10.64.1.0/24');
  const secondSession = localSession({
    cid: 8,
    kid: 4,
    brokerSessionId: '55555555-5555-4555-8555-555555555555',
    deviceId: '66666666-6666-4666-8666-666666666666',
    tunnelInstanceId: IDS.tunnel2,
    clientNonceSha256: '02'.repeat(32),
    tunnelIp: '10.64.1.21',
  });
  const cases = [
    {
      name: 'off-pool tunnel IP',
      sessions: [localSession({ tunnelIp: '10.64.2.20' })],
      error: /outside the configured pool/u,
    },
    {
      name: 'network address tunnel IP',
      sessions: [localSession({ tunnelIp: '10.64.1.0' })],
      error: /outside the configured pool/u,
    },
    {
      name: 'broadcast address tunnel IP',
      sessions: [localSession({ tunnelIp: '10.64.1.255' })],
      error: /outside the configured pool/u,
    },
    {
      name: 'duplicate tunnel instance',
      sessions: [localSession(), { ...secondSession, tunnelInstanceId: IDS.tunnel }],
      error: /duplicate session bindings/u,
    },
    {
      name: 'duplicate client nonce',
      sessions: [localSession(), { ...secondSession, clientNonceSha256: '01'.repeat(32) }],
      error: /duplicate session bindings/u,
    },
    {
      name: 'duplicate reauth session',
      sessions: [
        localSession({ reauthSessionSha256: '03'.repeat(32) }),
        { ...secondSession, reauthSessionSha256: '03'.repeat(32) },
      ],
      error: /duplicate session bindings/u,
    },
  ];

  for (const item of cases) {
    assert.throws(
      () => validateState(
        { ...state, sessions: item.sessions },
        'vpn-gw-01',
        '10.64.1.0/24',
      ),
      item.error,
      item.name,
    );
  }
});

test('failed state write does not poison later durable save attempts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-state-retry-'));
  try {
    const stateDirectory = join(directory, 'state');
    const path = join(stateDirectory, 'state.json');
    const store = new JsonStateStore({
      path,
      gatewayId: 'vpn-gw-01',
      poolCidr: '10.64.1.0/24',
    });
    const state = emptyState('vpn-gw-01', '10.64.1.0/24');
    state.revocationCursor = 10;

    await assert.rejects(
      () => store.save(state),
      /ENOENT|Unable to durably persist gateway state/u,
    );

    await mkdir(stateDirectory);
    state.revocationCursor = 11;
    await store.save(state);

    assert.equal((await store.load()).revocationCursor, 11);
    assert.equal(
      await readFile(path, 'utf8'),
      `${JSON.stringify(state)}\n`,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('state file metadata predicate rejects non-private opened state handles', () => {
  assert.equal(
    isUnsafeStateFileMetadata(fakeStateMetadata(), {
      platform: 'linux',
      effectiveUid: 10001,
    }),
    false,
  );
  assert.equal(
    isUnsafeStateFileMetadata(
      fakeStateMetadata({ mode: 0o100640 }),
      {
        platform: 'linux',
        effectiveUid: 10001,
      },
    ),
    true,
  );
  assert.equal(
    isUnsafeStateFileMetadata(
      fakeStateMetadata({ uid: 10002 }),
      {
        platform: 'linux',
        effectiveUid: 10001,
      },
    ),
    true,
  );
});
