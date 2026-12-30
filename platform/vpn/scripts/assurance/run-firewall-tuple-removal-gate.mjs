#!/usr/bin/env node
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import {
  FirewallReconciler,
  StateStore,
} from '../../firewall-reconciler/src/index.mjs';
import {
  KEYRING,
  NOW,
  signSnapshot,
  snapshot,
} from '../../firewall-reconciler/test/helpers.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

function readInteger(name, fallback, minimum, maximum) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`${name} must be an integer between ${minimum} and ${maximum}`);
  }
  return value;
}

function sessionIp(index) {
  const third = Math.floor(index / 254);
  const fourth = (index % 254) + 1;
  return `10.64.${third}.${fourth}`;
}

function sessionTuples(index) {
  const sourceIp = sessionIp(index);
  return {
    removed: {
      sourceIp,
      destinationIp: '10.80.0.20',
      protocol: 'tcp',
      destinationPort: 443,
    },
    retained: {
      sourceIp,
      destinationIp: '10.80.0.30',
      protocol: 'tcp',
      destinationPort: 8443,
    },
  };
}

class FakeNftables {
  constructor() {
    this.prepared = [];
    this.applied = [];
  }

  async prepare(candidate) {
    const copy = structuredClone(candidate);
    this.prepared.push(copy);
    return { snapshot: copy };
  }

  async applyPrepared(prepared) {
    this.applied.push(structuredClone(prepared.snapshot));
  }

  async applySnapshot(candidate) {
    await this.applyPrepared(await this.prepare(candidate));
  }
}

class FakeConntrack {
  constructor() {
    this.deleted = [];
  }

  async deleteTuple(tuple) {
    this.deleted.push(structuredClone(tuple));
    return { deleted: true };
  }
}

const targetSessions = readInteger('FIREWALL_TUPLE_REMOVAL_SESSIONS', 300, 1, 2000);
const thresholdMs = readInteger('FIREWALL_TUPLE_REMOVAL_THRESHOLD_MS', 5000, 1, 60_000);
const outputPath =
  process.env.FIREWALL_TUPLE_REMOVAL_EVIDENCE_FILE
  ?? resolve(
    root,
    'firewall-reconciler',
    'test-evidence',
    `firewall-tuple-removal-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

const stateDirectory = await mkdtemp(join(tmpdir(), 'st-fw-removal-'));
try {
  const nftables = new FakeNftables();
  const conntrack = new FakeConntrack();
  const stateStore = new StateStore({ directory: stateDirectory, gatewayId: 'gateway-a' });
  const reconciler = new FirewallReconciler({
    gatewayId: 'gateway-a',
    keyring: KEYRING,
    stateStore,
    nftables,
    conntrack,
    clock: () => NOW,
    maximumTuples: targetSessions * 2,
  });

  const generated = Array.from({ length: targetSessions }, (_, index) => sessionTuples(index));
  const initialTuples = generated.flatMap((item) => [item.removed, item.retained]);
  const retainedTuples = generated.map((item) => item.retained);
  const removedKeys = new Set(generated.map((item) => JSON.stringify(item.removed)));

  const initial = await reconciler.reconcile(
    signSnapshot(snapshot({ generation: 1, tuples: initialTuples })),
  );
  if (initial.status !== 'applied' || initial.tupleCount !== initialTuples.length) {
    throw new Error(`Initial firewall policy did not apply ${initialTuples.length} tuples`);
  }

  const started = performance.now();
  const removal = await reconciler.reconcile(
    signSnapshot(snapshot({ generation: 2, tuples: retainedTuples })),
  );
  const durationMs = performance.now() - started;
  const state = await stateStore.load();
  const deletedKeys = new Set(conntrack.deleted.map((tuple) => JSON.stringify(tuple)));
  const deletedOnlyRemovedTuples =
    deletedKeys.size === removedKeys.size &&
    [...deletedKeys].every((key) => removedKeys.has(key));
  const finalApplied = nftables.applied.at(-1);

  const result = {
    kind: 'secure-transmission.firewall-tuple-removal-result.v1',
    generated_at_utc: new Date().toISOString(),
    target_sessions: targetSessions,
    threshold_ms: thresholdMs,
    duration_ms: Number(durationMs.toFixed(3)),
    initial_tuple_count: initialTuples.length,
    retained_tuple_count: retainedTuples.length,
    removed_tuple_count: removal.removedTupleCount,
    conntrack_deletes: conntrack.deleted.length,
    deleted_only_removed_tuples: deletedOnlyRemovedTuples,
    final_generation: state.appliedGeneration,
    final_tuple_count: state.appliedTuples.length,
    pending_conntrack_deletes: state.pendingConntrackDeletes.length,
    final_kernel_tuple_count: finalApplied?.tuples.length ?? null,
    result:
      durationMs <= thresholdMs
      && removal.status === 'applied'
      && removal.removedTupleCount === targetSessions
      && conntrack.deleted.length === targetSessions
      && deletedOnlyRemovedTuples
      && state.phase === 'applied'
      && state.appliedGeneration === 2
      && state.appliedTuples.length === retainedTuples.length
      && state.pendingConntrackDeletes.length === 0
      && finalApplied?.tuples.length === retainedTuples.length
        ? 'pass'
        : 'fail',
    proof_boundary:
      'In-memory firewall reconciler tuple-removal evidence. This does not replace target nftables, conntrack, kernel, interface, packet, or production 300-client gateway evidence.',
  };

  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ ...result, evidence_file: outputPath }));

  if (result.result !== 'pass') {
    process.exitCode = 1;
  }
} finally {
  await rm(stateDirectory, { recursive: true, force: true });
}
