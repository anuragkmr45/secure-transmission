#!/usr/bin/env node
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import {
  FirewallReconciler,
  StateStore,
  policyPayloadSha256,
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

function tunnelIp(index) {
  const third = Math.floor(index / 254);
  const fourth = (index % 254) + 1;
  return `10.64.${third}.${fourth}`;
}

function policyTuplesForSession(index) {
  const sourceIp = tunnelIp(index);
  return {
    revokedApplicationTuple: {
      sourceIp,
      destinationIp: '10.80.0.20',
      protocol: 'tcp',
      destinationPort: 443,
    },
    stillAllowedApplicationTuple: {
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

const targetSessions = readInteger('REVOKE_TO_FIREWALL_SESSIONS', 300, 1, 2000);
const thresholdMs = readInteger('REVOKE_TO_FIREWALL_THRESHOLD_MS', 5000, 1, 60_000);
const outputPath =
  process.env.REVOKE_TO_FIREWALL_EVIDENCE_FILE
  ?? resolve(
    root,
    'firewall-reconciler',
    'test-evidence',
    `revoke-to-firewall-policy-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

const stateDirectory = await mkdtemp(join(tmpdir(), 'st-revoke-firewall-'));
try {
  const nftables = new FakeNftables();
  const conntrack = new FakeConntrack();
  const stateStore = new StateStore({ directory: stateDirectory, gatewayId: 'gateway-a' });
  const initialPolicyEpoch = 10;
  const postRevokePolicyEpoch = 11;
  const reconciler = new FirewallReconciler({
    gatewayId: 'gateway-a',
    keyring: KEYRING,
    stateStore,
    nftables,
    conntrack,
    clock: () => NOW,
    maximumTuples: targetSessions * 2,
    minimumPolicyEpoch: initialPolicyEpoch,
  });

  const generated = Array.from({ length: targetSessions }, (_, index) => policyTuplesForSession(index));
  const initialTuples = generated.flatMap((item) => [
    item.revokedApplicationTuple,
    item.stillAllowedApplicationTuple,
  ]);
  const postRevokeTuples = generated.map((item) => item.stillAllowedApplicationTuple);
  const revokedKeys = new Set(generated.map((item) => JSON.stringify(item.revokedApplicationTuple)));

  const initialEnvelope = signSnapshot(snapshot({
    generation: 10,
    policyEpoch: initialPolicyEpoch,
    tuples: initialTuples,
  }));
  const postRevokeEnvelope = signSnapshot(snapshot({
    generation: 11,
    policyEpoch: postRevokePolicyEpoch,
    tuples: postRevokeTuples,
  }));
  const staleEpochEnvelope = signSnapshot(snapshot({
    generation: 12,
    policyEpoch: initialPolicyEpoch,
    tuples: postRevokeTuples,
  }));
  const initialPayloadSha256 = policyPayloadSha256(initialEnvelope);
  const postRevokePayloadSha256 = policyPayloadSha256(postRevokeEnvelope);

  const initial = await reconciler.reconcile(initialEnvelope);
  if (initial.status !== 'applied' || initial.tupleCount !== initialTuples.length) {
    throw new Error(`Initial signed firewall policy did not apply ${initialTuples.length} tuples`);
  }

  const started = performance.now();
  const revokeApply = await reconciler.reconcile(postRevokeEnvelope);
  const durationMs = performance.now() - started;
  const staleReplay = await reconciler.reconcile(initialEnvelope);
  const epochFloorStateDirectory = await mkdtemp(join(tmpdir(), 'st-revoke-firewall-epoch-'));
  let staleEpochReplay;
  try {
    const epochFloorReconciler = new FirewallReconciler({
      gatewayId: 'gateway-a',
      keyring: KEYRING,
      stateStore: new StateStore({ directory: epochFloorStateDirectory, gatewayId: 'gateway-a' }),
      nftables: new FakeNftables(),
      conntrack: new FakeConntrack(),
      clock: () => NOW,
      maximumTuples: targetSessions * 2,
      minimumPolicyEpoch: postRevokePolicyEpoch,
    });
    staleEpochReplay = await epochFloorReconciler.reconcile(staleEpochEnvelope);
  } finally {
    await rm(epochFloorStateDirectory, { recursive: true, force: true });
  }

  const state = await stateStore.load();
  const finalApplied = nftables.applied.at(-1);
  const deletedKeys = new Set(conntrack.deleted.map((tuple) => JSON.stringify(tuple)));
  const deletedOnlyRevokedTuples =
    deletedKeys.size === revokedKeys.size &&
    [...deletedKeys].every((key) => revokedKeys.has(key));

  const result = {
    kind: 'secure-transmission.revoke-to-firewall-policy-result.v1',
    generated_at_utc: new Date().toISOString(),
    admin_operation: 'application_policy_removed',
    target_sessions: targetSessions,
    threshold_ms: thresholdMs,
    duration_ms: Number(durationMs.toFixed(3)),
    initial_generation: 10,
    post_revoke_generation: 11,
    initial_policy_epoch: initialPolicyEpoch,
    post_revoke_policy_epoch: postRevokePolicyEpoch,
    initial_payload_sha256: initialPayloadSha256,
    post_revoke_payload_sha256: postRevokePayloadSha256,
    applied_policy_payload_sha256: state.appliedPolicyPayloadSha256,
    initial_tuple_count: initialTuples.length,
    retained_tuple_count: postRevokeTuples.length,
    removed_tuple_count: revokeApply.removedTupleCount,
    conntrack_deletes: conntrack.deleted.length,
    deleted_only_revoked_tuples: deletedOnlyRevokedTuples,
    stale_policy_replay_status: staleReplay.status,
    stale_policy_replay_code: staleReplay.code ?? null,
    stale_policy_epoch_status: staleEpochReplay.status,
    stale_policy_epoch_code: staleEpochReplay.code ?? null,
    final_generation: state.appliedGeneration,
    final_tuple_count: state.appliedTuples.length,
    pending_conntrack_deletes: state.pendingConntrackDeletes.length,
    final_kernel_tuple_count: finalApplied?.tuples.length ?? null,
    result:
      durationMs <= thresholdMs
      && revokeApply.status === 'applied'
      && revokeApply.removedTupleCount === targetSessions
      && conntrack.deleted.length === targetSessions
      && deletedOnlyRevokedTuples
      && staleReplay.status === 'rejected'
      && staleReplay.code === 'REPLAY_ERROR'
      && staleEpochReplay.status === 'rejected'
      && staleEpochReplay.code === 'VALIDATION_ERROR'
      && postRevokePolicyEpoch > initialPolicyEpoch
      && state.phase === 'applied'
      && state.appliedGeneration === 11
      && state.appliedPolicyPayloadSha256 === postRevokePayloadSha256
      && initialPayloadSha256 !== postRevokePayloadSha256
      && state.appliedTuples.length === postRevokeTuples.length
      && state.pendingConntrackDeletes.length === 0
      && finalApplied?.tuples.length === postRevokeTuples.length
        ? 'pass'
        : 'fail',
    proof_boundary:
      'Local in-memory revoke-to-firewall policy handoff evidence. It proves signed generation and policy-epoch advancement, stale-generation replay rejection, stale-policy-epoch rejection, tuple removal, and conntrack cleanup, but does not replace target strongSwan VICI/SA termination, nftables, conntrack, kernel XFRM, NIC, HA, or production 300-client packet-path evidence.',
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
