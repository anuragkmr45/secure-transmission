import assert from "node:assert/strict";
import { test } from "node:test";
import {
  chmod,
  mkdtemp,
  readFile,
  rm,
  utimes,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  canonicalJson,
  emptyState,
  isUnsafeFirewallStateMetadata,
  StateStore,
  validateStoredState,
} from "../src/index.mjs";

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

test("firewall state store persists and reloads exact canonical private state", async () => {
  const directory = await mkdtemp(join(tmpdir(), "st-firewall-state-"));
  try {
    const store = new StateStore({
      directory,
      gatewayId: "gateway-a",
    });
    const state = emptyState("gateway-a");
    state.highWaterGeneration = 3;
    await store.save(state);

    const raw = await readFile(join(directory, "firewall-state.json"), "utf8");
    assert.equal(raw, `${canonicalJson(state)}\n`);
    assert.deepEqual(await store.load(), state);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("firewall state load rejects noncanonical existing state before high-water trust", async () => {
  const directory = await mkdtemp(join(tmpdir(), "st-firewall-noncanonical-"));
  try {
    const state = emptyState("gateway-a");
    state.highWaterGeneration = 4;
    const stateFile = join(directory, "firewall-state.json");
    await writeFile(stateFile, `${JSON.stringify(state, null, 2)}\n`, "utf8");
    await chmod(stateFile, 0o600);

    const store = new StateStore({
      directory,
      gatewayId: "gateway-a",
    });
    await assert.rejects(
      () => store.load(),
      /canonical on-disk representation/u,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("firewall state rejects partial schema-v3 reserved applied policy bindings", () => {
  const base = {
    schemaVersion: 3,
    gatewayId: "gateway-a",
    highWaterGeneration: 9,
    phase: "reserved",
    appliedGeneration: 8,
    appliedExpiresAt: "2026-07-23T06:09:00.000Z",
    appliedPolicyEpoch: 7,
    appliedPolicyPayloadSha256: "ab".repeat(32),
    appliedTuples: [],
    pendingConntrackDeletes: [],
  };

  assert.equal(
    validateStoredState(base, "gateway-a").appliedPolicyEpoch,
    7,
  );

  for (const override of [
    { appliedExpiresAt: null },
    { appliedPolicyEpoch: null },
    { appliedPolicyPayloadSha256: null },
  ]) {
    assert.throws(
      () => validateStoredState({ ...base, ...override }, "gateway-a"),
      /schema-v3 reserved state with retained applied policy material requires consistent generation, expiry, and policy binding/u,
    );
  }

  const unboundCleanupOnly = {
    ...base,
    appliedPolicyEpoch: null,
    appliedPolicyPayloadSha256: null,
  };
  assert.throws(
    () => validateStoredState(unboundCleanupOnly, "gateway-a"),
    /schema-v3 reserved state with retained applied policy material requires consistent generation, expiry, and policy binding/u,
  );
});

test("firewall state metadata predicate rejects non-private opened state handles", () => {
  assert.equal(
    isUnsafeFirewallStateMetadata(fakeStateMetadata(), {
      platform: "linux",
      effectiveUid: 10001,
    }),
    false,
  );
  assert.equal(
    isUnsafeFirewallStateMetadata(
      fakeStateMetadata({ mode: 0o100640 }),
      {
        platform: "linux",
        effectiveUid: 10001,
      },
    ),
    true,
  );
  assert.equal(
    isUnsafeFirewallStateMetadata(
      fakeStateMetadata({ uid: 10002 }),
      {
        platform: "linux",
        effectiveUid: 10001,
      },
    ),
    true,
  );
  assert.equal(
    isUnsafeFirewallStateMetadata(
      fakeStateMetadata({ size: (20 * 1024 * 1024) + 1 }),
      {
        platform: "linux",
        effectiveUid: 10001,
      },
    ),
    true,
  );
});

test("reconciliation lock recovery removes only stale malformed private lock files", async () => {
  const directory = await mkdtemp(join(tmpdir(), "st-firewall-lock-stale-"));
  try {
    const lockFile = join(directory, "reconcile.lock");
    await writeFile(lockFile, "", "utf8");
    await chmod(lockFile, 0o600);

    const freshStore = new StateStore({
      directory,
      gatewayId: "gateway-a",
      malformedLockStaleMs: 60_000,
    });
    await assert.rejects(
      () => freshStore.withLock(async () => "should-not-run"),
      /incomplete or cannot be validated/u,
    );

    const stale = new Date(Date.now() - 60_000);
    await utimes(lockFile, stale, stale);
    const staleStore = new StateStore({
      directory,
      gatewayId: "gateway-a",
      malformedLockStaleMs: 1,
    });
    assert.equal(
      await staleStore.withLock(async () => "recovered"),
      "recovered",
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("reconciliation lock with a live owner PID blocks a second reconciler", async () => {
  const directory = await mkdtemp(join(tmpdir(), "st-firewall-lock-live-"));
  try {
    const lockFile = join(directory, "reconcile.lock");
    await writeFile(
      lockFile,
      `${JSON.stringify({
        pid: process.pid,
        startedAt: new Date().toISOString(),
      })}\n`,
      "utf8",
    );
    await chmod(lockFile, 0o600);

    const store = new StateStore({
      directory,
      gatewayId: "gateway-a",
      malformedLockStaleMs: 1,
    });
    await assert.rejects(
      () => store.withLock(async () => "should-not-run"),
      new RegExp(`another reconciler process holds the lock \\(pid ${process.pid}\\)`, "u"),
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("reconciliation lock validates canonical exact schema before trusting a live PID", async () => {
  const directory = await mkdtemp(join(tmpdir(), "st-firewall-lock-schema-"));
  try {
    const lockFile = join(directory, "reconcile.lock");
    const store = new StateStore({
      directory,
      gatewayId: "gateway-a",
      malformedLockStaleMs: 60_000,
    });

    const malformedLocks = [
      `${JSON.stringify({
        pid: process.pid,
        startedAt: new Date().toISOString(),
        bypass: true,
      })}\n`,
      `${JSON.stringify({
        startedAt: new Date().toISOString(),
        pid: process.pid,
      }, null, 2)}\n`,
      `${canonicalJson({
        pid: process.pid,
        startedAt: "2999-01-01T00:00:00.000Z",
      })}\n`,
    ];

    for (const raw of malformedLocks) {
      await writeFile(lockFile, raw, "utf8");
      await chmod(lockFile, 0o600);
      await assert.rejects(
        () => store.withLock(async () => "should-not-run"),
        /incomplete or cannot be validated/u,
      );
      assert.equal(await readFile(lockFile, "utf8"), raw);
      await rm(lockFile);
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
