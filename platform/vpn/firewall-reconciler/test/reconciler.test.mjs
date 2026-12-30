import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import {
  FirewallReconciler,
  ConntrackAdapter,
  NftablesAdapter,
  ReconciliationError,
  StateError,
  StateStore,
  canonicalJson,
  policyPayloadSha256,
} from "../src/index.mjs";
import {
  KEYRING,
  NOW,
  TCP_TUPLE,
  UDP_TUPLE,
  signSnapshot,
  snapshot,
} from "./helpers.mjs";

const IPV6_TUPLE = {
  sourceIp: "fd00:64::10",
  destinationIp: "fd00:80::20",
  protocol: "tcp",
  destinationPort: 8443,
};

const temporaryDirectories = [];
afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) =>
      rm(directory, { recursive: true, force: true }),
    ),
  );
});

class FakeNftables {
  constructor() {
    this.checked = [];
    this.applied = [];
    this.failApplyGeneration = undefined;
    this.onPrepare = undefined;
  }

  async prepare(candidate) {
    const copy = structuredClone(candidate);
    this.checked.push(copy);
    this.onPrepare?.(copy);
    return { snapshot: copy };
  }

  async applyPrepared(prepared) {
    if (prepared.snapshot.generation === this.failApplyGeneration) {
      this.failApplyGeneration = undefined;
      throw new Error("simulated nft apply failure");
    }
    this.applied.push(structuredClone(prepared.snapshot));
  }

  async applySnapshot(candidate) {
    await this.applyPrepared(await this.prepare(candidate));
  }
}

class FakeConntrack {
  constructor() {
    this.deleted = [];
    this.failKeys = new Set();
  }

  async deleteTuple(tuple) {
    this.deleted.push(structuredClone(tuple));
    const key = JSON.stringify(tuple);
    if (this.failKeys.has(key)) throw new Error("simulated conntrack failure");
    return { deleted: true };
  }
}

async function fixture({
  acknowledgementPublisher = null,
  allowIpv6Tuples = false,
  minimumPolicyEpoch = 0,
  keyring = KEYRING,
  maximumTuples = 100_000,
  maximumLifetimeMs = 15 * 60_000,
  futureClockSkewMs = 30_000,
} = {}) {
  const directory = await mkdtemp(path.join(tmpdir(), "st-fw-test-"));
  temporaryDirectories.push(directory);
  const stateStore = new StateStore({ directory, gatewayId: "gateway-a" });
  const nftables = new FakeNftables();
  const conntrack = new FakeConntrack();
  let now = NOW;
  const reconciler = new FirewallReconciler({
    gatewayId: "gateway-a",
    keyring,
    stateStore,
    nftables,
    conntrack,
    clock: () => now,
    maximumTuples,
    maximumLifetimeMs,
    futureClockSkewMs,
    allowIpv6Tuples,
    minimumPolicyEpoch,
    acknowledgementPublisher,
  });
  return {
    directory,
    stateStore,
    nftables,
    conntrack,
    reconciler,
    setNow(value) {
      now = value;
    },
  };
}

async function writeStateFile(context, state) {
  await writeFile(
    path.join(context.directory, "firewall-state.json"),
    `${canonicalJson(state)}\n`,
    { mode: 0o600 },
  );
}

class RecordingAcknowledgementPublisher {
  constructor() {
    this.publications = [];
    this.invalidations = 0;
    this.failApplied = false;
    this.failFailClosedAfter = null;
  }

  async publish(state, kernelAppliedAtMs) {
    this.publications.push({
      state: structuredClone(state),
      kernelAppliedAtMs,
    });
    if (this.failApplied && state.phase === "applied") {
      throw new Error("simulated acknowledgement publication failure");
    }
    if (
      this.failFailClosedAfter !== null &&
      state.phase !== "applied" &&
      this.publications.filter(
        (publication) => publication.state.phase !== "applied",
      ).length > this.failFailClosedAfter
    ) {
      throw new Error("simulated fail-closed acknowledgement publication failure");
    }
  }

  async invalidate() {
    this.invalidations += 1;
  }
}

test("applies a signed snapshot and durably records its generation", async () => {
  const context = await fixture();
  const result = await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  assert.equal(result.status, "applied");
  assert.equal(context.nftables.applied.at(-1).generation, 1);
  const state = await context.stateStore.load();
  assert.equal(state.phase, "applied");
  assert.equal(state.highWaterGeneration, 1);
  assert.deepEqual(state.appliedTuples, [TCP_TUPLE]);
});

test("snapshots trusted signing keys at reconciler construction", async () => {
  const mutableKeyring = new Map([[
    "policy-2026-a",
    {
      keyId: "policy-2026-a",
      publicKey: KEYRING.get("policy-2026-a").publicKey,
      notBeforeMs: Date.parse("2026-01-01T00:00:00.000Z"),
      notAfterMs: Date.parse("2027-01-01T00:00:00.000Z"),
    },
  ]]);
  const context = await fixture({ keyring: mutableKeyring });

  mutableKeyring.set("policy-2026-a", {
    keyId: "policy-2026-a",
    publicKey: { asymmetricKeyType: "rsa" },
    notBeforeMs: Date.parse("2026-01-01T00:00:00.000Z"),
    notAfterMs: Date.parse("2027-01-01T00:00:00.000Z"),
  });

  const result = await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  assert.equal(result.status, "applied");
  assert.deepEqual(context.nftables.applied.at(-1).tuples, [TCP_TUPLE]);
});

test("rejects malformed reconciler policy-verification options at construction", async () => {
  await assert.rejects(
    () => fixture({ allowIpv6Tuples: "false" }),
    /allowIpv6Tuples must be a boolean/u,
  );
  await assert.rejects(
    () => fixture({ minimumPolicyEpoch: 1.5 }),
    /minimumPolicyEpoch must be a non-negative safe integer/u,
  );
  await assert.rejects(
    () => fixture({
      keyring: KEYRING,
      maximumLifetimeMs: "900000",
    }),
    /maximumLifetimeMs must be a positive safe integer/u,
  );
});

test("acknowledges only after exact policy state is durably applied and refreshes liveness on enforce", async () => {
  const acknowledgementPublisher =
    new RecordingAcknowledgementPublisher();
  const context = await fixture({ acknowledgementPublisher });
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  const applied = acknowledgementPublisher.publications.at(-1);
  assert.equal(applied.state.phase, "applied");
  assert.equal(applied.state.appliedGeneration, 1);
  assert.equal(applied.state.appliedPolicyEpoch, 1);
  assert.match(applied.state.appliedPolicyPayloadSha256, /^[a-f0-9]{64}$/);
  const stored = await context.stateStore.load();
  assert.equal(
    stored.appliedPolicyEpoch,
    applied.state.appliedPolicyEpoch,
  );
  assert.equal(
    stored.appliedPolicyPayloadSha256,
    applied.state.appliedPolicyPayloadSha256,
  );

  const publicationCount = acknowledgementPublisher.publications.length;
  context.setNow(NOW + 1000);
  await context.reconciler.enforce();
  assert.equal(
    acknowledgementPublisher.publications.length,
    publicationCount + 1,
  );
  assert.equal(
    acknowledgementPublisher.publications.at(-1).kernelAppliedAtMs,
    NOW + 1000,
  );
});

test("acknowledgement publication failure is fatal after kernel apply instead of reporting false success", async () => {
  const acknowledgementPublisher =
    new RecordingAcknowledgementPublisher();
  acknowledgementPublisher.failApplied = true;
  const context = await fixture({ acknowledgementPublisher });
  await assert.rejects(
    () => context.reconciler.reconcile(
      signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
    ),
    /acknowledgement publication failure/u,
  );
  const state = await context.stateStore.load();
  assert.equal(state.phase, "applied");
  assert.equal(state.appliedGeneration, 1);
  assert.equal(context.nftables.applied.at(-1).generation, 1);
});

test("applied-state persistence failure immediately installs deny-all", async () => {
  const context = await fixture();
  const originalSave = context.stateStore.save.bind(context.stateStore);
  let failNextAppliedSave = true;
  context.stateStore.save = async (state) => {
    if (failNextAppliedSave && state.phase === "applied") {
      failNextAppliedSave = false;
      throw new Error("simulated applied-state save failure");
    }
    return originalSave(state);
  };

  await assert.rejects(
    () => context.reconciler.reconcile(
      signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
    ),
    /candidate applied state could not be persisted; deny-all was installed/u,
  );

  assert.deepEqual(context.nftables.applied.at(-1), {
    generation: 1,
    tuples: [],
  });
  const state = await context.stateStore.load();
  assert.equal(state.phase, "failClosed");
  assert.equal(state.highWaterGeneration, 1);
  assert.equal(state.appliedGeneration, null);
  assert.deepEqual(state.appliedTuples, []);
});

test("retrying an already applied exact policy can recover a missing acknowledgement", async () => {
  const acknowledgementPublisher =
    new RecordingAcknowledgementPublisher();
  acknowledgementPublisher.failApplied = true;
  const context = await fixture({ acknowledgementPublisher });
  const envelope = signSnapshot(snapshot({ tuples: [TCP_TUPLE] }));

  await assert.rejects(
    () => context.reconciler.reconcile(envelope),
    /acknowledgement publication failure/u,
  );
  const baselineApplyCountAfterFailure = context.nftables.applied.length;
  acknowledgementPublisher.failApplied = false;

  const result = await context.reconciler.reconcile(envelope);

  assert.equal(result.status, "applied");
  assert.equal(result.acknowledgementRefreshed, true);
  assert.equal(context.nftables.applied.length, baselineApplyCountAfterFailure + 1);
  assert.deepEqual(context.nftables.applied.at(-1), {
    generation: 1,
    expiresAt: snapshot().expiresAt,
    tuples: [TCP_TUPLE],
  });
  const publication = acknowledgementPublisher.publications.at(-1);
  assert.equal(publication.state.phase, "applied");
  assert.equal(publication.state.appliedGeneration, 1);
  assert.match(publication.state.appliedPolicyPayloadSha256, /^[a-f0-9]{64}$/);
});

test("legacy schema-v1 applied state adopts exact digest and policy epoch only for an identical verified generation", async () => {
  const acknowledgementPublisher =
    new RecordingAcknowledgementPublisher();
  const context = await fixture({ acknowledgementPublisher });
  await writeStateFile(context, {
    schemaVersion: 1,
    gatewayId: "gateway-a",
    highWaterGeneration: 1,
    phase: "applied",
    appliedGeneration: 1,
    appliedExpiresAt: "2026-07-23T06:09:00.000Z",
    appliedTuples: [TCP_TUPLE],
    pendingConntrackDeletes: [],
  });
  const result = await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  assert.equal(result.acknowledgementStateMigrated, true);
  const state = await context.stateStore.load();
  assert.equal(state.appliedPolicyEpoch, 1);
  assert.match(
    state.appliedPolicyPayloadSha256,
    /^[a-f0-9]{64}$/,
  );

  const replay = await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  assert.equal(replay.status, "applied");
  assert.equal(replay.acknowledgementRefreshed, true);
});

test("legacy state cannot adopt a same-generation envelope with changed policy material", async () => {
  const acknowledgementPublisher =
    new RecordingAcknowledgementPublisher();
  const context = await fixture({ acknowledgementPublisher });
  await writeStateFile(context, {
    schemaVersion: 1,
    gatewayId: "gateway-a",
    highWaterGeneration: 1,
    phase: "applied",
    appliedGeneration: 1,
    appliedExpiresAt: "2026-07-23T06:09:00.000Z",
    appliedTuples: [TCP_TUPLE],
    pendingConntrackDeletes: [],
  });
  const result = await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [UDP_TUPLE] })),
  );
  assert.equal(result.code, "REPLAY_ERROR");
  assert.match(result.reason, /unacknowledged applied baseline was forced closed/u);
  const state = await context.stateStore.load();
  assert.equal(state.phase, "failClosed");
  assert.equal(state.highWaterGeneration, 1);
  assert.equal(state.appliedPolicyEpoch, null);
  assert.equal(state.appliedPolicyPayloadSha256, null);
  assert.deepEqual(state.appliedTuples, []);
  assert.deepEqual(context.nftables.applied.at(-1), {
    generation: 1,
    tuples: [],
  });
});

test("legacy schema-v2 digest-bound state adopts only the matching signed policy epoch", async () => {
  const acknowledgementPublisher =
    new RecordingAcknowledgementPublisher();
  const context = await fixture({ acknowledgementPublisher });
  const envelope = signSnapshot(snapshot({ policyEpoch: 9, tuples: [TCP_TUPLE] }));
  const payloadSha256 = policyPayloadSha256(envelope);
  await writeStateFile(context, {
    schemaVersion: 2,
    gatewayId: "gateway-a",
    highWaterGeneration: 1,
    phase: "applied",
    appliedGeneration: 1,
    appliedExpiresAt: "2026-07-23T06:09:00.000Z",
    appliedPolicyPayloadSha256: payloadSha256,
    appliedTuples: [TCP_TUPLE],
    pendingConntrackDeletes: [],
  });
  const result = await context.reconciler.reconcile(envelope);
  assert.equal(result.acknowledgementStateMigrated, true);
  assert.equal((await context.stateStore.load()).appliedPolicyEpoch, 9);

  const mismatched = await fixture({ acknowledgementPublisher });
  await writeStateFile(mismatched, {
    schemaVersion: 2,
    gatewayId: "gateway-a",
    highWaterGeneration: 1,
    phase: "applied",
    appliedGeneration: 1,
    appliedExpiresAt: "2026-07-23T06:09:00.000Z",
    appliedPolicyPayloadSha256: "cd".repeat(32),
    appliedTuples: [TCP_TUPLE],
    pendingConntrackDeletes: [],
  });
  const replay = await mismatched.reconciler.reconcile(envelope);
  assert.equal(replay.code, "REPLAY_ERROR");
  assert.equal((await mismatched.stateStore.load()).appliedPolicyEpoch, null);
});

test("rejects replay without rolling back a current known-good policy", async () => {
  const context = await fixture();
  const envelope = signSnapshot(snapshot({ tuples: [TCP_TUPLE] }));
  await context.reconciler.reconcile(envelope);
  const result = await context.reconciler.reconcile(envelope);
  assert.equal(result.status, "rejected");
  assert.equal(result.code, "REPLAY_ERROR");
  assert.equal(context.nftables.applied.at(-1).tuples.length, 1);
  assert.equal((await context.stateStore.load()).highWaterGeneration, 1);
});

test("rejects signed snapshots below the configured policy epoch without opening traffic", async () => {
  const context = await fixture({ minimumPolicyEpoch: 42 });
  const result = await context.reconciler.reconcile(
    signSnapshot(snapshot({ policyEpoch: 41, tuples: [TCP_TUPLE] })),
  );
  assert.equal(result.status, "rejected");
  assert.equal(result.code, "VALIDATION_ERROR");
  assert.match(result.reason, /snapshot\.policyEpoch/u);
  assert.equal(context.nftables.applied.at(-1).tuples.length, 0);
  assert.equal((await context.stateStore.load()).highWaterGeneration, 0);
});

test("rejects IPv6 tuples by default until IPv6 is commissioned", async () => {
  const context = await fixture();
  const result = await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [IPV6_TUPLE] })),
  );
  assert.equal(result.status, "rejected");
  assert.equal(result.code, "VALIDATION_ERROR");
  assert.match(result.reason, /IPv6 tuple application is not commissioned/u);
  assert.equal(context.nftables.applied.at(-1).tuples.length, 0);
  assert.equal((await context.stateStore.load()).highWaterGeneration, 0);
});

test("can apply IPv6 tuples only when the runtime explicitly commissions them", async () => {
  const context = await fixture({ allowIpv6Tuples: true });
  const result = await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [IPV6_TUPLE] })),
  );
  assert.equal(result.status, "applied");
  assert.equal(context.nftables.applied.at(-1).tuples.length, 1);
  assert.deepEqual((await context.stateStore.load()).appliedTuples, [IPV6_TUPLE]);
});

test("removing a tuple updates rules and deletes its conntrack state", async () => {
  const context = await fixture();
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE, UDP_TUPLE] })),
  );
  const result = await context.reconciler.reconcile(
    signSnapshot(snapshot({ generation: 2, tuples: [UDP_TUPLE] })),
  );
  assert.equal(result.removedTupleCount, 1);
  assert.deepEqual(context.conntrack.deleted, [TCP_TUPLE]);
  assert.deepEqual((await context.stateStore.load()).appliedTuples, [UDP_TUPLE]);
});

test("failed conntrack cleanup is durable but cannot restore removed access", async () => {
  const context = await fixture();
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  context.conntrack.failKeys.add(JSON.stringify(TCP_TUPLE));
  const result = await context.reconciler.reconcile(
    signSnapshot(snapshot({ generation: 2 })),
  );
  assert.equal(result.status, "applied-degraded");
  assert.equal(context.nftables.applied.at(-1).tuples.length, 0);
  assert.deepEqual(
    (await context.stateStore.load()).pendingConntrackDeletes,
    [TCP_TUPLE],
  );
});

test("re-authorized tuples are removed from retained conntrack cleanup", async () => {
  const context = await fixture();
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  context.conntrack.failKeys.add(JSON.stringify(TCP_TUPLE));
  const revoke = await context.reconciler.reconcile(
    signSnapshot(snapshot({ generation: 2 })),
  );
  assert.equal(revoke.status, "applied-degraded");
  assert.deepEqual(
    (await context.stateStore.load()).pendingConntrackDeletes,
    [TCP_TUPLE],
  );

  context.conntrack.failKeys.clear();
  const deletionsAfterRevoke = context.conntrack.deleted.length;
  const regrant = await context.reconciler.reconcile(
    signSnapshot(snapshot({ generation: 3, tuples: [TCP_TUPLE] })),
  );

  assert.equal(regrant.status, "applied");
  assert.equal(regrant.pendingConntrackDeletes, 0);
  assert.equal(context.conntrack.deleted.length, deletionsAfterRevoke + 1);
  const state = await context.stateStore.load();
  assert.deepEqual(state.appliedTuples, [TCP_TUPLE]);
  assert.deepEqual(state.pendingConntrackDeletes, []);

  const deletionsAfterRegrant = context.conntrack.deleted.length;
  await context.reconciler.enforce();
  assert.equal(context.conntrack.deleted.length, deletionsAfterRegrant);
});

test("expired active state is replaced atomically with deny-all", async () => {
  const context = await fixture();
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  context.setNow(Date.parse("2026-07-23T06:10:00.000Z"));
  const result = await context.reconciler.enforce();
  assert.equal(result.status, "fail-closed");
  assert.equal(context.nftables.applied.at(-1).tuples.length, 0);
  assert.equal((await context.stateStore.load()).phase, "failClosed");
});

test("restart rejects persisted grants made incompatible by a stricter runtime configuration", async (t) => {
  for (const scenario of [
    {
      name: "minimum policy epoch was raised",
      initial: {},
      next: { minimumPolicyEpoch: 2 },
      tuples: [TCP_TUPLE],
    },
    {
      name: "IPv6 was disabled",
      initial: { allowIpv6Tuples: true },
      next: { allowIpv6Tuples: false },
      tuples: [IPV6_TUPLE],
    },
    {
      name: "tuple capacity was reduced",
      initial: {},
      next: { maximumTuples: 1 },
      tuples: [TCP_TUPLE, UDP_TUPLE],
    },
  ]) {
    await t.test(scenario.name, async () => {
      const acknowledgementPublisher = new RecordingAcknowledgementPublisher();
      const context = await fixture({
        ...scenario.initial,
        acknowledgementPublisher,
      });
      await context.reconciler.reconcile(
        signSnapshot(snapshot({ tuples: scenario.tuples })),
      );
      const appliedBeforeRestart = context.nftables.applied.length;
      const publicationsBeforeRestart = acknowledgementPublisher.publications.length;
      const restarted = new FirewallReconciler({
        gatewayId: "gateway-a",
        keyring: KEYRING,
        stateStore: context.stateStore,
        nftables: context.nftables,
        conntrack: context.conntrack,
        clock: () => NOW,
        acknowledgementPublisher,
        ...scenario.next,
      });

      const result = await restarted.enforce();

      assert.equal(result.status, "fail-closed");
      assert.equal(result.highWaterGeneration, 1);
      assert.ok(context.nftables.applied.slice(appliedBeforeRestart)
        .every((candidate) => candidate.tuples.length === 0));
      assert.ok(acknowledgementPublisher.publications.slice(publicationsBeforeRestart)
        .every((publication) => publication.state.phase !== "applied"));
      assert.deepEqual((await context.stateStore.load()).appliedTuples, []);
    });
  }
});

test("a configured minimum epoch fails closed for legacy state with no epoch", async () => {
  const context = await fixture({ minimumPolicyEpoch: 2 });
  await writeStateFile(context, {
    schemaVersion: 1,
    gatewayId: "gateway-a",
    highWaterGeneration: 4,
    phase: "applied",
    appliedGeneration: 4,
    appliedExpiresAt: "2026-07-23T06:09:00.000Z",
    appliedTuples: [TCP_TUPLE],
    pendingConntrackDeletes: [],
  });

  const result = await context.reconciler.enforce();

  assert.equal(result.status, "fail-closed");
  assert.equal(result.highWaterGeneration, 4);
  assert.deepEqual(context.nftables.applied.at(-1).tuples, []);
});

test("a baseline expiring during its kernel refresh is denied before reporting enforcement", async () => {
  const acknowledgementPublisher = new RecordingAcknowledgementPublisher();
  const context = await fixture({ acknowledgementPublisher });
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  const publicationsBeforeEnforce = acknowledgementPublisher.publications.length;
  context.nftables.onPrepare = (candidate) => {
    if (candidate.tuples.length > 0) {
      context.setNow(Date.parse("2026-07-23T06:10:00.000Z"));
    }
  };

  const result = await context.reconciler.enforce();

  assert.equal(result.status, "fail-closed");
  assert.deepEqual(context.nftables.applied.at(-1).tuples, []);
  assert.ok(acknowledgementPublisher.publications.slice(publicationsBeforeEnforce)
    .every((publication) => publication.state.phase !== "applied"));
});

test("a rejected candidate cannot retain a baseline that expired during the candidate check", async () => {
  const context = await fixture();
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  context.nftables.onPrepare = (candidate) => {
    if (candidate.generation === 2) {
      context.setNow(Date.parse("2026-07-23T06:10:00.000Z"));
    }
  };

  const result = await context.reconciler.reconcile(signSnapshot(snapshot({
    generation: 2,
    expiresAt: "2026-07-23T06:00:01.000Z",
    tuples: [UDP_TUPLE],
  })));

  assert.equal(result.status, "rejected");
  assert.equal(result.phase, "failClosed");
  assert.equal(result.highWaterGeneration, 1);
  assert.deepEqual(context.nftables.applied.at(-1).tuples, []);
});

test("an invalid enforcement clock cannot keep an active policy open", async () => {
  const context = await fixture();
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  context.setNow(Number.NaN);

  const result = await context.reconciler.enforce();

  assert.equal(result.status, "fail-closed");
  assert.deepEqual(context.nftables.applied.at(-1).tuples, []);
});

test("apply failure advances high-water mark and installs deny-all", async () => {
  const context = await fixture();
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  context.nftables.failApplyGeneration = 2;
  await assert.rejects(
    () =>
      context.reconciler.reconcile(
        signSnapshot(snapshot({ generation: 2, tuples: [UDP_TUPLE] })),
      ),
    ReconciliationError,
  );
  const state = await context.stateStore.load();
  assert.equal(state.highWaterGeneration, 2);
  assert.equal(state.phase, "failClosed");
  assert.equal(context.nftables.applied.at(-1).tuples.length, 0);

  const replay = await context.reconciler.reconcile(
    signSnapshot(snapshot({ generation: 2, tuples: [UDP_TUPLE] })),
  );
  assert.equal(replay.code, "REPLAY_ERROR");
});

test("reserved recovery after fail-closed persistence loss cannot restore access", async () => {
  const context = await fixture();
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );

  const originalSave = context.stateStore.save.bind(context.stateStore);
  let failNextFailClosedSave = true;
  context.stateStore.save = async (state) => {
    if (failNextFailClosedSave && state.phase === "failClosed") {
      failNextFailClosedSave = false;
      throw new Error("simulated fail-closed persistence loss");
    }
    return originalSave(state);
  };
  context.nftables.failApplyGeneration = 2;

  await assert.rejects(
    () =>
      context.reconciler.reconcile(
        signSnapshot(snapshot({ generation: 2, tuples: [UDP_TUPLE] })),
      ),
    /candidate apply failed and deny-all could not be confirmed; durable state remains reserved/u,
  );

  assert.deepEqual(context.nftables.applied.at(-1), {
    generation: 2,
    tuples: [],
  });
  const interrupted = await context.stateStore.load();
  assert.equal(interrupted.phase, "reserved");
  assert.equal(interrupted.highWaterGeneration, 2);
  assert.deepEqual(interrupted.appliedTuples, [TCP_TUPLE]);

  const recovered = await context.reconciler.enforce();

  assert.equal(recovered.status, "fail-closed");
  assert.deepEqual(context.nftables.applied.at(-1), {
    generation: 2,
    tuples: [],
  });
  const state = await context.stateStore.load();
  assert.equal(state.phase, "failClosed");
  assert.equal(state.highWaterGeneration, 2);
  assert.equal(state.appliedGeneration, null);
  assert.deepEqual(state.appliedTuples, []);
  assert.equal(
    context.conntrack.deleted.filter(
      (tuple) => JSON.stringify(tuple) === JSON.stringify(TCP_TUPLE),
    ).length,
    2,
  );
});

test("fail-closed transition publishes a non-applied acknowledgement before deny-all", async () => {
  const acknowledgementPublisher = new RecordingAcknowledgementPublisher();
  acknowledgementPublisher.failFailClosedAfter = 2;
  const context = await fixture({ acknowledgementPublisher });
  await context.reconciler.reconcile(
    signSnapshot(snapshot({ tuples: [TCP_TUPLE] })),
  );
  context.nftables.failApplyGeneration = 2;

  await assert.rejects(
    () =>
      context.reconciler.reconcile(
        signSnapshot(snapshot({ generation: 2, tuples: [UDP_TUPLE] })),
      ),
    ReconciliationError,
  );

  const reservedIndex = acknowledgementPublisher.publications.findIndex(
    (publication) =>
      publication.state.phase === "reserved" &&
      publication.state.highWaterGeneration === 2,
  );
  const finalFailClosedIndex = acknowledgementPublisher.publications.findIndex(
    (publication) =>
      publication.state.phase === "failClosed" &&
      publication.state.highWaterGeneration === 2,
  );
  assert.ok(reservedIndex >= 0);
  assert.ok(finalFailClosedIndex > reservedIndex);
  assert.equal(context.nftables.applied.at(-1).generation, 2);
  assert.deepEqual(context.nftables.applied.at(-1).tuples, []);
  assert.equal((await context.stateStore.load()).phase, "failClosed");
});

test("interrupted reserved state recovers to deny-all", async () => {
  const context = await fixture();
  await writeStateFile(context, {
    schemaVersion: 1,
    gatewayId: "gateway-a",
    highWaterGeneration: 7,
    phase: "reserved",
    appliedGeneration: 6,
    appliedExpiresAt: "2026-07-23T06:09:00.000Z",
    appliedTuples: [TCP_TUPLE],
    pendingConntrackDeletes: [],
  });
  const result = await context.reconciler.enforce();
  assert.equal(result.status, "fail-closed");
  assert.equal((await context.stateStore.load()).highWaterGeneration, 7);
  assert.equal(context.nftables.applied.at(-1).tuples.length, 0);
});

test("enforce fails closed instead of retaining unacknowledgeable legacy applied state", async () => {
  const acknowledgementPublisher =
    new RecordingAcknowledgementPublisher();
  const context = await fixture({ acknowledgementPublisher });
  await writeStateFile(context, {
    schemaVersion: 1,
    gatewayId: "gateway-a",
    highWaterGeneration: 4,
    phase: "applied",
    appliedGeneration: 4,
    appliedExpiresAt: "2026-07-23T06:09:00.000Z",
    appliedTuples: [TCP_TUPLE],
    pendingConntrackDeletes: [],
  });

  const result = await context.reconciler.enforce();

  assert.equal(result.status, "fail-closed");
  assert.equal(result.highWaterGeneration, 4);
  assert.deepEqual(context.nftables.applied.at(-1), {
    generation: 4,
    tuples: [],
  });
  const state = await context.stateStore.load();
  assert.equal(state.phase, "failClosed");
  assert.deepEqual(state.appliedTuples, []);
  const reservedPublication =
    acknowledgementPublisher.publications.find(
      (publication) => publication.state.phase === "reserved",
    );
  assert.deepEqual(reservedPublication.state.appliedTuples, []);
  assert.deepEqual(reservedPublication.state.pendingConntrackDeletes, [
    TCP_TUPLE,
  ]);
  assert.equal(reservedPublication.state.appliedPolicyEpoch, null);
  assert.equal(reservedPublication.state.appliedPolicyPayloadSha256, null);
  const failClosedPublication =
    acknowledgementPublisher.publications.at(-1);
  assert.equal(failClosedPublication.state.phase, "failClosed");
  assert.equal(failClosedPublication.state.highWaterGeneration, 4);
});

test("state store rejects schema-v3 applied state without exact acknowledgement binding", async () => {
  const context = await fixture();
  const corrupted = {
    schemaVersion: 3,
    gatewayId: "gateway-a",
    highWaterGeneration: 4,
    phase: "applied",
    appliedGeneration: 4,
    appliedExpiresAt: "2026-07-23T06:09:00.000Z",
    appliedPolicyEpoch: null,
    appliedPolicyPayloadSha256: null,
    appliedTuples: [TCP_TUPLE],
    pendingConntrackDeletes: [],
  };

  await assert.rejects(
    () => context.stateStore.save(corrupted),
    /schema-v3 applied state requires exact policy epoch and payload digest/u,
  );

  await writeStateFile(context, corrupted);
  await assert.rejects(
    () => context.stateStore.load(),
    /schema-v3 applied state requires exact policy epoch and payload digest/u,
  );
});

test("invalid first snapshot leaves a confirmed deny-all baseline", async () => {
  const context = await fixture();
  const envelope = signSnapshot(snapshot());
  envelope.signature =
    `${envelope.signature.startsWith("A") ? "B" : "A"}${envelope.signature.slice(1)}`;
  const result = await context.reconciler.reconcile(envelope);
  assert.equal(result.status, "rejected");
  assert.equal(context.nftables.applied.at(-1).tuples.length, 0);
});

test("a snapshot expiring during nft check is never reserved or applied", async () => {
  const context = await fixture();
  const expiresAt = "2026-07-23T06:00:01.000Z";
  context.nftables.onPrepare = (candidate) => {
    if (candidate.generation === 1 && candidate.tuples.length === 1) {
      context.setNow(Date.parse(expiresAt));
    }
  };
  const result = await context.reconciler.reconcile(
    signSnapshot(
      snapshot({
        issuedAt: "2026-07-23T05:59:00.000Z",
        expiresAt,
        tuples: [TCP_TUPLE],
      }),
    ),
  );
  assert.equal(result.status, "rejected");
  assert.equal((await context.stateStore.load()).highWaterGeneration, 0);
  assert.equal(context.nftables.applied.at(-1).tuples.length, 0);
});

test("state store independently refuses a high-water rollback", async () => {
  const context = await fixture();
  await context.stateStore.save({
    schemaVersion: 1,
    gatewayId: "gateway-a",
    highWaterGeneration: 9,
    phase: "failClosed",
    appliedGeneration: null,
    appliedExpiresAt: null,
    appliedTuples: [],
    pendingConntrackDeletes: [],
  });
  await assert.rejects(
    () =>
      context.stateStore.save({
        schemaVersion: 1,
        gatewayId: "gateway-a",
        highWaterGeneration: 8,
        phase: "failClosed",
        appliedGeneration: null,
        appliedExpiresAt: null,
        appliedTuples: [],
        pendingConntrackDeletes: [],
      }),
    StateError,
  );
  assert.equal((await context.stateStore.load()).highWaterGeneration, 9);
});

test("corrupt high-water state is never reset and kernel is denied", async () => {
  const context = await fixture();
  await writeFile(
    path.join(context.directory, "firewall-state.json"),
    '{"highWaterGeneration":999}',
    { mode: 0o600 },
  );
  await assert.rejects(() => context.reconciler.enforce(), StateError);
  assert.equal(context.nftables.applied.at(-1).tuples.length, 0);
  assert.equal(
    await readFile(
      path.join(context.directory, "firewall-state.json"),
      "utf8",
    ),
    '{"highWaterGeneration":999}',
  );
});

test("revocation replaces both directions before deleting conntrack and retries cleanup on restart", async () => {
  const context = await fixture();
  const calls = [];
  let fail = true;
  const runner = {
    async run(executable, args, { input } = {}) {
      calls.push({ executable, args, input });
      if (args[0] === "list") return { code: 0, stdout: "table inet lab_vpn\n" };
      if (args[0] === "--delete" && fail) return { code: 1, stderr: "permission denied" };
      return { code: 0 };
    },
  };
  const build = () => new FirewallReconciler({
    gatewayId: "gateway-a", keyring: KEYRING, stateStore: context.stateStore, clock: () => NOW,
    nftables: new NftablesAdapter({ processRunner: runner, firewallConfig: {
      tableName: "lab_vpn", tunnelInterface: "stxfrm0", protectedInterface: "erp0",
    } }),
    conntrack: new ConntrackAdapter({ processRunner: runner }),
  });
  const first = build();
  await first.reconcile(signSnapshot(snapshot({ tuples: [TCP_TUPLE, UDP_TUPLE] })));
  await first.enforce();
  const active = calls.at(-1).input;
  assert.equal(active.match(/meta time < \d+ counter accept/gu)?.length, 4);
  calls.length = 0;
  const result = await first.reconcile(signSnapshot(snapshot({ generation: 2 })));
  assert.equal(result.status, "applied-degraded");
  const replacement = calls.findIndex(c => c.args[0] === "--file" && !c.input.includes("accept"));
  assert.ok(replacement >= 0);
  assert.match(calls[replacement].input, /policy drop/u);
  assert.ok(calls.findIndex(c => c.args[0] === "--delete") > replacement);
  assert.equal((await context.stateStore.load()).pendingConntrackDeletes.length, 2);
  calls.length = 0;
  fail = false;
  await build().enforce();
  assert.deepEqual((await context.stateStore.load()).pendingConntrackDeletes, []);
  assert.equal(calls.filter(c => c.args[0] === "--delete").length, 2);
  assert.ok(calls.every(c => !c.input?.includes("accept")));
});
