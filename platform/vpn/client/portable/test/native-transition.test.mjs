import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { access, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { NativeTransitionLock } from '../src/native-transition.mjs';

const pause = (duration) => new Promise((resolve) => setTimeout(resolve, duration));
async function temporary(operation) {
  const directory = await mkdtemp(join(tmpdir(), 'st-native-transition-'));
  try { await operation(directory); } finally { await rm(directory, { recursive: true, force: true }); }
}
function latch() { let release; return { promise: new Promise((resolve) => { release = resolve; }), release: () => release() }; }
async function ownerFixture(directory, values = {}) {
  const lock = join(directory, 'native-transition.lock'); await mkdir(lock, { mode: 0o700 });
  const owner = { schemaVersion: 1, ownerPid: 2000000000, operationId: randomUUID(), createdAt: new Date().toISOString(), ...values };
  await writeFile(join(lock, 'owner.json'), JSON.stringify(owner), { mode: 0o600 }); return owner;
}

test('two independent native lock instances cannot observe a half-completed transition', async () => temporary(async (directory) => {
  const first = new NativeTransitionLock(directory, { pollIntervalMs: 2 });
  const second = new NativeTransitionLock(directory, { pollIntervalMs: 2 });
  const entered = latch(); const release = latch(); const events = [];
  const writer = first.run(async () => { events.push('kernel-changing'); entered.release(); await release.promise; events.push('acknowledgement-saved'); });
  await entered.promise;
  const reader = second.run(async () => { events.push('inspection'); });
  await pause(15); assert.deepEqual(events, ['kernel-changing']);
  release.release(); await Promise.all([writer, reader]);
  assert.deepEqual(events, ['kernel-changing', 'acknowledgement-saved', 'inspection']);
  assert.deepEqual(await readdir(directory), []);
}));

test('waiting for a live native owner is bounded and does not remove its lock', async () => temporary(async (directory) => {
  const lock = new NativeTransitionLock(directory); const entered = latch(); const release = latch();
  const operation = lock.run(async () => { entered.release(); await release.promise; }); await entered.promise;
  await assert.rejects(new NativeTransitionLock(directory, { timeoutMs: 20, pollIntervalMs: 2 }).run(async () => {}), { code: 'NATIVE_TRANSITION_BUSY' });
  await access(join(directory, 'native-transition.lock', 'owner.json'));
  release.release(); await operation;
}));

test('operation failure releases only its own native transition metadata', async () => temporary(async (directory) => {
  await assert.rejects(new NativeTransitionLock(directory).run(async () => { throw new Error('native failure'); }), /native failure/u);
  assert.deepEqual(await readdir(directory), []);
}));

test('a dead native owner blocks new transitions until explicit serialized recovery', async () => temporary(async (directory) => {
  const owner = await ownerFixture(directory);
  const lock = new NativeTransitionLock(directory, { isProcessAlive: () => false });
  await assert.rejects(lock.run(async () => {}), { code: 'NATIVE_OWNER_DEAD' });
  assert.equal((await lock.recoverDeadOwner()).operationId, owner.operationId);
  await lock.run(async () => {});
  assert.deepEqual(await readdir(directory), []);
}));

test('recovery refuses live owners and missing owner metadata', async () => temporary(async (directory) => {
  await ownerFixture(directory, { ownerPid: process.pid });
  await assert.rejects(new NativeTransitionLock(directory).recoverDeadOwner(), { code: 'NATIVE_OWNER_ALIVE' });
  await rm(join(directory, 'native-transition.lock', 'owner.json'));
  await assert.rejects(new NativeTransitionLock(directory).recoverDeadOwner(), { code: 'NATIVE_OWNER_UNVERIFIED' });
}));

test('an old native owner cannot remove changed owner metadata on exit', async () => temporary(async (directory) => {
  const replacement = { schemaVersion: 1, ownerPid: process.pid, operationId: randomUUID(), createdAt: new Date().toISOString() };
  await assert.rejects(new NativeTransitionLock(directory).run(async () => {
    await writeFile(join(directory, 'native-transition.lock', 'owner.json'), JSON.stringify(replacement), { mode: 0o600 });
  }), { code: 'NATIVE_OWNER_CHANGED' });
  assert.equal(JSON.parse(await readFile(join(directory, 'native-transition.lock', 'owner.json'), 'utf8')).operationId, replacement.operationId);
}));

test('a nonempty native lock with unknown files is retained without recursive cleanup', async () => temporary(async (directory) => {
  await mkdir(join(directory, 'native-transition.lock'), { mode: 0o700 });
  await writeFile(join(directory, 'native-transition.lock', 'unexpected'), 'retain', { mode: 0o600 });
  await assert.rejects(new NativeTransitionLock(directory, { timeoutMs: 10, pollIntervalMs: 2 }).run(async () => {}), { code: 'NATIVE_OWNER_UNVERIFIED' });
  await access(join(directory, 'native-transition.lock', 'unexpected'));
}));
