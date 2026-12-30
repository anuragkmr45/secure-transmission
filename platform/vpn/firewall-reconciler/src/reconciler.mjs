import {
  FirewallReconcilerError,
  ReplayError,
  ReconciliationError,
  StateError,
} from "./errors.mjs";
import { compareTuples, normalizeSnapshotOptions, tupleKey } from "./schema.mjs";
import { snapshotTrustedKeyring, verifySignedSnapshot } from "./signed-snapshot.mjs";
import { policyPayloadSha256 } from "./apply-acknowledgement.mjs";

function uniqueTuples(tuples) {
  const byKey = new Map();
  for (const tuple of tuples) byKey.set(tupleKey(tuple), tuple);
  return [...byKey.values()].sort(compareTuples);
}

function removedTuples(previous, next) {
  const nextKeys = new Set(next.map(tupleKey));
  return previous.filter((tuple) => !nextKeys.has(tupleKey(tuple)));
}

function pendingConntrackDeletesForPolicy(previousPendingDeletes, previousApplied, nextApplied) {
  const nextKeys = new Set(nextApplied.map(tupleKey));
  return uniqueTuples([
    ...previousPendingDeletes.filter((tuple) => !nextKeys.has(tupleKey(tuple))),
    ...removedTuples(previousApplied, nextApplied),
  ]);
}

function kernelSnapshot(generation, tuples, expiresAt) {
  return tuples.length ? { generation, tuples, expiresAt } : { generation, tuples };
}

function kernelDeadline(expiresAt) {
  return Math.floor(Date.parse(expiresAt) / 1000) * 1000;
}

export class FirewallReconciler {
  #keyring;

  constructor({
    gatewayId,
    keyring,
    stateStore,
    nftables,
    conntrack,
    clock = () => Date.now(),
    maximumTuples = 100_000,
    maximumLifetimeMs = 15 * 60_000,
    futureClockSkewMs = 30_000,
    allowIpv6Tuples = false,
    minimumPolicyEpoch = 0,
    acknowledgementPublisher = null,
  }) {
    if (typeof clock !== "function") {
      throw new ReconciliationError("clock must be a function");
    }
    const snapshotOptions = normalizeSnapshotOptions({
      expectedGatewayId: gatewayId,
      nowMs: 0,
      maximumTuples,
      maximumLifetimeMs,
      futureClockSkewMs,
      allowIpv6Tuples,
      minimumPolicyEpoch,
    });
    this.gatewayId = snapshotOptions.expectedGatewayId;
    this.#keyring = snapshotTrustedKeyring(keyring);
    this.stateStore = stateStore;
    this.nftables = nftables;
    this.conntrack = conntrack;
    this.clock = clock;
    this.maximumTuples = snapshotOptions.maximumTuples;
    this.maximumLifetimeMs = snapshotOptions.maximumLifetimeMs;
    this.futureClockSkewMs = snapshotOptions.futureClockSkewMs;
    this.allowIpv6Tuples = snapshotOptions.allowIpv6Tuples;
    this.minimumPolicyEpoch = snapshotOptions.minimumPolicyEpoch;
    this.acknowledgementPublisher = acknowledgementPublisher;
  }

  async #publishAcknowledgement(state) {
    if (this.acknowledgementPublisher === null) return;
    if (
      state.phase === "applied" &&
      (state.appliedPolicyPayloadSha256 === null ||
        state.appliedPolicyEpoch === null)
    ) {
      await this.acknowledgementPublisher.invalidate();
      return;
    }
    await this.acknowledgementPublisher.publish(state, this.clock());
  }

  async #invalidateAcknowledgement() {
    if (this.acknowledgementPublisher === null) return;
    await this.acknowledgementPublisher.invalidate();
  }

  async #cleanConntrack(tuples) {
    const failures = [];
    for (const tuple of uniqueTuples(tuples)) {
      try {
        await this.conntrack.deleteTuple(tuple);
      } catch {
        failures.push(tuple);
      }
    }
    return failures;
  }

  #requiresExactAcknowledgementBinding(state) {
    return this.acknowledgementPublisher !== null &&
      state.phase === "applied" &&
      (
        state.appliedPolicyEpoch === null ||
        state.appliedPolicyPayloadSha256 === null
      );
  }

  #invalidActivePolicyReason(state, nowMs) {
    if (state.phase !== "applied") return null;
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      return "active snapshot cannot be checked against an invalid clock";
    }
    if ((state.appliedPolicyEpoch ?? 0) < this.minimumPolicyEpoch) {
      return "active snapshot is below the configured minimum policy epoch";
    }
    if (state.appliedTuples.length > this.maximumTuples) {
      return "active snapshot exceeds the configured tuple limit";
    }
    if (
      !this.allowIpv6Tuples &&
      state.appliedTuples.some((tuple) => tuple.sourceIp.includes(":"))
    ) {
      return "active snapshot contains disabled IPv6 tuples";
    }
    if (kernelDeadline(state.appliedExpiresAt) <= nowMs) {
      return "active snapshot expired";
    }
    return null;
  }

  async #forceFailClosed(state, reason) {
    const hasRetainedAppliedMaterial =
      state.appliedGeneration !== null ||
      state.appliedExpiresAt !== null ||
      state.appliedPolicyEpoch !== null ||
      state.appliedPolicyPayloadSha256 !== null ||
      state.appliedTuples.length !== 0;
    const hasIncompletePolicyBinding =
      hasRetainedAppliedMaterial &&
      (
        state.appliedPolicyEpoch === null ||
        state.appliedPolicyPayloadSha256 === null
      );
    const reserved =
      state.phase === "reserved" && !hasIncompletePolicyBinding
        ? state
        : {
            ...state,
            phase: "reserved",
            ...(hasIncompletePolicyBinding
              ? {
                  appliedGeneration: null,
                  appliedExpiresAt: null,
                  appliedPolicyEpoch: null,
                  appliedPolicyPayloadSha256: null,
                  appliedTuples: [],
                  pendingConntrackDeletes: uniqueTuples([
                    ...state.appliedTuples,
                    ...state.pendingConntrackDeletes,
                  ]),
                }
              : {}),
          };
    if (state.phase !== "reserved" || hasIncompletePolicyBinding) {
      await this.stateStore.save(reserved);
    }
    try {
      await this.#publishAcknowledgement(reserved);
    } catch (acknowledgementError) {
      try {
        await this.#invalidateAcknowledgement();
      } catch {
        // The kernel must still be driven to deny-all even if the
        // acknowledgement channel is unavailable or cannot remove the prior
        // status file. The final fail-closed acknowledgement below remains
        // fatal if it cannot publish after the kernel transition.
      }
    }

    const denyAll = kernelSnapshot(reserved.highWaterGeneration, []);
    const prepared = await this.nftables.prepare(denyAll);
    await this.nftables.applyPrepared(prepared);

    const toDelete = uniqueTuples([
      ...reserved.appliedTuples,
      ...reserved.pendingConntrackDeletes,
    ]);
    const pendingConntrackDeletes = await this.#cleanConntrack(toDelete);
    const failClosed = {
      ...reserved,
      phase: "failClosed",
      appliedGeneration: null,
      appliedExpiresAt: null,
      appliedPolicyEpoch: null,
      appliedPolicyPayloadSha256: null,
      appliedTuples: [],
      pendingConntrackDeletes,
    };
    await this.stateStore.save(failClosed);
    await this.#publishAcknowledgement(failClosed);
    return {
      state: failClosed,
      status: "fail-closed",
      reason,
      pendingConntrackDeletes: pendingConntrackDeletes.length,
    };
  }

  async #establishBaseline(
    state,
    nowMs,
    { allowUnacknowledgedAppliedBaseline = false } = {},
  ) {
    if (state.phase === "reserved") {
      return (await this.#forceFailClosed(state, "interrupted reconciliation"))
        .state;
    }
    if (
      this.#requiresExactAcknowledgementBinding(state) &&
      !allowUnacknowledgedAppliedBaseline
    ) {
      return (
        await this.#forceFailClosed(
          state,
          "applied state lacks exact acknowledgement binding",
        )
      ).state;
    }
    const invalidPolicyReason = this.#invalidActivePolicyReason(state, nowMs);
    if (invalidPolicyReason !== null) {
      return (await this.#forceFailClosed(state, invalidPolicyReason)).state;
    }

    const tuples = state.phase === "applied" ? state.appliedTuples : [];
    const generation =
      state.phase === "applied"
        ? state.appliedGeneration
        : state.highWaterGeneration;
    try {
      await this.nftables.applySnapshot(
        kernelSnapshot(generation ?? 0, tuples, state.appliedExpiresAt),
      );
    } catch (error) {
      await this.#invalidateAcknowledgement();
      throw error;
    }

    if (state.pendingConntrackDeletes.length > 0) {
      const pendingConntrackDeletes = await this.#cleanConntrack(
        state.pendingConntrackDeletes,
      );
      if (
        pendingConntrackDeletes.length !==
        state.pendingConntrackDeletes.length
      ) {
        state = { ...state, pendingConntrackDeletes };
        await this.stateStore.save(state);
      }
    }
    // A kernel transaction or conntrack cleanup may outlive the policy lease.
    // Recheck before renewing its acknowledgement or reporting enforcement.
    const invalidAfterApply = this.#invalidActivePolicyReason(state, this.clock());
    if (invalidAfterApply !== null) {
      return (await this.#forceFailClosed(state, invalidAfterApply)).state;
    }
    await this.#publishAcknowledgement(state);
    return state;
  }

  async #loadAndSecureBaseline(options = {}) {
    let state;
    try {
      state = await this.stateStore.load();
    } catch (error) {
      // A corrupted high-water mark must never be replaced with zero. Install
      // deny-all, preserve the evidence on disk, and require operator repair.
      try {
        await this.nftables.applySnapshot(kernelSnapshot(0, []));
        await this.#invalidateAcknowledgement();
      } catch (nftError) {
        throw new StateError(
          "state is corrupt and deny-all could not be installed",
          { cause: new AggregateError([error, nftError]) },
        );
      }
      throw error;
    }
    return this.#establishBaseline(state, this.clock(), options);
  }

  async reconcile(envelope) {
    return this.stateStore.withLock(async () => {
      let state = await this.#loadAndSecureBaseline({
        allowUnacknowledgedAppliedBaseline: true,
      });
      const nowMs = this.clock();
      let snapshot;
      let payloadSha256;
      try {
        snapshot = verifySignedSnapshot(envelope, this.#keyring, {
          expectedGatewayId: this.gatewayId,
          nowMs,
          maximumTuples: this.maximumTuples,
          maximumLifetimeMs: this.maximumLifetimeMs,
          futureClockSkewMs: this.futureClockSkewMs,
          allowIpv6Tuples: this.allowIpv6Tuples,
          minimumPolicyEpoch: this.minimumPolicyEpoch,
        });
        payloadSha256 = policyPayloadSha256(envelope);
        if (
          this.acknowledgementPublisher !== null &&
          snapshot.generation === state.highWaterGeneration &&
          state.phase === "applied" &&
          state.appliedGeneration === snapshot.generation &&
          state.appliedPolicyPayloadSha256 !== null &&
          state.appliedPolicyEpoch !== null &&
          state.appliedPolicyPayloadSha256 === payloadSha256 &&
          state.appliedPolicyEpoch === snapshot.policyEpoch &&
          state.appliedExpiresAt === snapshot.expiresAt &&
          state.appliedTuples.length === snapshot.tuples.length &&
          state.appliedTuples.every(
            (tuple, index) =>
              tupleKey(tuple) === tupleKey(snapshot.tuples[index]),
          )
        ) {
          // The exact same signed policy is already durably installed. This
          // path lets a retry recover from a previous post-kernel
          // acknowledgement publication failure without needing an unrelated
          // newer policy generation. No changed, older, or unsigned baseline
          // can cross this replay path.
          await this.#publishAcknowledgement(state);
          return {
            status: "applied",
            generation: snapshot.generation,
            tupleCount: snapshot.tuples.length,
            removedTupleCount: 0,
            pendingConntrackDeletes:
              state.pendingConntrackDeletes.length,
            acknowledgementRefreshed: true,
          };
        }
        if (
          snapshot.generation === state.highWaterGeneration &&
          state.phase === "applied" &&
          state.appliedGeneration === snapshot.generation &&
          (state.appliedPolicyPayloadSha256 === null ||
            state.appliedPolicyEpoch === null) &&
          (state.appliedPolicyPayloadSha256 === null ||
            state.appliedPolicyPayloadSha256 === payloadSha256) &&
          (state.appliedPolicyEpoch === null ||
            state.appliedPolicyEpoch === snapshot.policyEpoch) &&
          state.appliedExpiresAt === snapshot.expiresAt &&
          state.appliedTuples.length === snapshot.tuples.length &&
          state.appliedTuples.every(
            (tuple, index) =>
              tupleKey(tuple) === tupleKey(snapshot.tuples[index]),
          )
        ) {
          // Schema-v1 state predates exact payload binding. It may adopt only
          // the already-enforced generation whose expiry and canonical tuple
          // set are byte-for-byte equivalent. No changed or older policy can
          // cross this one-time upgrade path.
          const migrated = {
            ...state,
            appliedPolicyEpoch: snapshot.policyEpoch,
            appliedPolicyPayloadSha256: payloadSha256,
          };
          await this.stateStore.save(migrated);
          await this.#publishAcknowledgement(migrated);
          return {
            status: "applied",
            generation: snapshot.generation,
            tupleCount: snapshot.tuples.length,
            removedTupleCount: 0,
            pendingConntrackDeletes:
              migrated.pendingConntrackDeletes.length,
            acknowledgementStateMigrated: true,
          };
        }
        if (snapshot.generation <= state.highWaterGeneration) {
          throw new ReplayError(
            `generation ${snapshot.generation} is not greater than durable high-water mark ${state.highWaterGeneration}`,
          );
        }
      } catch (error) {
        if (!(error instanceof FirewallReconcilerError)) throw error;
        if (this.#requiresExactAcknowledgementBinding(state)) {
          const failClosed = await this.#forceFailClosed(
            state,
            "unacknowledged applied state rejected",
          );
          return {
            status: "rejected",
            code: error.code,
            reason: `${error.message}; unacknowledged applied baseline was forced closed`,
            phase: failClosed.state.phase,
            highWaterGeneration: failClosed.state.highWaterGeneration,
          };
        }
        // The known-good, non-expired baseline remains enforced. When there
        // is no active policy, #establishBaseline has installed deny-all.
        return {
          status: "rejected",
          code: error.code,
          reason: error.message,
          phase: state.phase,
          highWaterGeneration: state.highWaterGeneration,
        };
      }

      // Kernel syntax and capability validation happens before reserving the
      // generation. No unvalidated command text comes from the snapshot.
      const prepared = await this.nftables.prepare(snapshot);
      if (kernelDeadline(snapshot.expiresAt) <= this.clock()) {
        const invalidBaselineReason = this.#invalidActivePolicyReason(
          state,
          this.clock(),
        );
        if (invalidBaselineReason !== null) {
          state = (await this.#forceFailClosed(state, invalidBaselineReason)).state;
        }
        return {
          status: "rejected",
          code: "VALIDATION_ERROR",
          reason: "snapshot expired while its transaction was being checked",
          phase: state.phase,
          highWaterGeneration: state.highWaterGeneration,
        };
      }
      const priorAppliedTuples =
        state.phase === "applied" ? state.appliedTuples : [];
      const reserved = {
        ...state,
        highWaterGeneration: snapshot.generation,
        phase: "reserved",
      };
      await this.stateStore.save(reserved);

      if (kernelDeadline(snapshot.expiresAt) <= this.clock()) {
        await this.#forceFailClosed(
          reserved,
          "candidate expired after generation reservation",
        );
        throw new ReconciliationError(
          "candidate expired after generation reservation; deny-all was installed",
        );
      }

      try {
        await this.nftables.applyPrepared(prepared);
      } catch (applyError) {
        try {
          await this.#forceFailClosed(reserved, "candidate apply failed");
        } catch (failClosedError) {
          throw new ReconciliationError(
            "candidate apply failed and deny-all could not be confirmed; durable state remains reserved",
            {
              cause: new AggregateError([applyError, failClosedError]),
            },
          );
        }
        throw new ReconciliationError(
          "candidate apply failed; deny-all was installed",
          { cause: applyError },
        );
      }

      const pending = pendingConntrackDeletesForPolicy(
        reserved.pendingConntrackDeletes,
        priorAppliedTuples,
        snapshot.tuples,
      );
      const pendingConntrackDeletes = await this.#cleanConntrack(pending);
      const applied = {
        ...reserved,
        phase: "applied",
        appliedGeneration: snapshot.generation,
        appliedExpiresAt: snapshot.expiresAt,
        appliedPolicyEpoch: snapshot.policyEpoch,
        appliedPolicyPayloadSha256: payloadSha256,
        appliedTuples: snapshot.tuples,
        pendingConntrackDeletes,
      };
      try {
        await this.stateStore.save(applied);
      } catch (saveError) {
        try {
          await this.#forceFailClosed(
            reserved,
            "candidate applied state could not be persisted",
          );
        } catch (failClosedError) {
          throw new ReconciliationError(
            "candidate applied state could not be persisted and deny-all could not be confirmed; durable state remains reserved",
            {
              cause: new AggregateError([saveError, failClosedError]),
            },
          );
        }
        throw new ReconciliationError(
          "candidate applied state could not be persisted; deny-all was installed",
          { cause: saveError },
        );
      }
      if (kernelDeadline(applied.appliedExpiresAt) <= this.clock()) {
        await this.#forceFailClosed(
          applied,
          "candidate expired before acknowledgement publication",
        );
        throw new ReconciliationError(
          "candidate expired before acknowledgement publication; deny-all was installed",
        );
      }
      await this.#publishAcknowledgement(applied);
      return {
        status:
          pendingConntrackDeletes.length === 0 ? "applied" : "applied-degraded",
        generation: snapshot.generation,
        tupleCount: snapshot.tuples.length,
        removedTupleCount: removedTuples(
          priorAppliedTuples,
          snapshot.tuples,
        ).length,
        pendingConntrackDeletes: pendingConntrackDeletes.length,
      };
    });
  }

  async enforce() {
    return this.stateStore.withLock(async () => {
      const state = await this.#loadAndSecureBaseline();
      return {
        status: state.phase === "applied" ? "enforced" : "fail-closed",
        phase: state.phase,
        generation: state.appliedGeneration,
        highWaterGeneration: state.highWaterGeneration,
        tupleCount: state.appliedTuples.length,
        pendingConntrackDeletes: state.pendingConntrackDeletes.length,
      };
    });
  }
}
