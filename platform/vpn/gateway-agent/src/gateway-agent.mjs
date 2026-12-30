import { createHash } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { BrokerError, GatewayAgentError } from './errors.mjs';
import { Ipv4Pool } from './ipv4-pool.mjs';
import {
  applicationIdFromUntrustedAssertion,
  deviceIdFromUntrustedAssertion,
} from './untrusted-jwt.mjs';
import {
  normalizeCertificateThumbprint,
  parseClientUsername,
} from './validation.mjs';

const CONSUMED_ASSERTION_RETENTION_MS = 5 * 60 * 1000;

function sha256HexBytes(value) {
  return createHash('sha256').update(value).digest('hex');
}

// Only the exact acknowledged bytes can establish what was installed.
// Other sessions may share this policy, but this source must have precisely
// one application listener and the protected resolver over UDP and TCP.
function installedGrant(policy, redeemed) {
  const requirement = redeemed.requiredPolicy;
  const bytes = Buffer.from(policy.envelope.payload, 'base64url');
  const payload = JSON.parse(bytes.toString('utf8'));
  if (!requirement || !Number.isSafeInteger(requirement.minimumEpoch) || requirement.minimumEpoch < 1
    || policy.policyEpoch < requirement.minimumEpoch || payload.policyEpoch !== policy.policyEpoch
    || payload.generation !== policy.generation || payload.gatewayId !== redeemed.gatewayId
    || sha256HexBytes(bytes) !== policy.policyPayloadSha256) return false;
  const tuples = payload.tuples.filter(tuple => tuple.sourceIp === redeemed.tunnelIp);
  const expected = new Set([
    'tcp:' + requirement.applicationIp + ':' + requirement.applicationPort,
    'tcp:' + requirement.dnsIp + ':53',
    'udp:' + requirement.dnsIp + ':53',
  ]);
  return tuples.length === 3 && expected.size === 3
    && tuples.every(tuple => expected.delete(tuple.protocol + ':' + tuple.destinationIp + ':' + tuple.destinationPort));
}

function safeExternalAuthSession(value) {
  if (
    typeof value !== 'string'
    || value.length < 8
    || value.length > 1024
    || /[^\x21-\x7e]/u.test(value)
  ) {
    throw new GatewayAgentError('INVALID_AUTH_TOKEN_SESSION', 'Tunnel transport session binding is invalid');
  }
  return sha256HexBytes(Buffer.from(value, 'utf8'));
}

function brokerView(session) {
  return {
    sessionId: session.brokerSessionId,
    deviceId: session.deviceId,
    ...(session.applicationId === undefined ? {} : { applicationId: session.applicationId }),
    certificateThumbprint: session.certificateThumbprint,
    tunnelInstanceId: session.tunnelInstanceId,
    tunnelIp: session.tunnelIp,
    ...(session.transport === undefined ? {} : { transport: session.transport }),
  };
}

export class GatewayAgent {
  #config;
  #management;
  #broker;
  #policyInbox;
  #policyAcknowledgement;
  #stateStore;
  #logger;
  #clock;
  #state = null;
  #pool = null;
  #sessionsByCid = new Map();
  #sessionsByBrokerId = new Map();
  #pendingTerminations = new Map();
  #inflightCids = new Set();
  #heartbeatInflight = new Set();
  #consumedAssertions = new Map();
  #revocationPollInflight = false;
  #policyPollPromise = null;
  #lastRevocationSuccessAt = 0;
  #lastPolicySuccessAt = 0;
  #lastPolicyAcknowledgementAt = 0;
  #lastPolicyAcknowledgement = null;
  #lastDeliveredPolicyGeneration = 0;
  #revocationReady = false;
  #policyReady = false;
  #policyAcknowledgementReady = false;
  #expectedPolicy = null;
  #policyAcknowledgementPollPromise = null;
  #runtimeHeartbeatPromise = null;
  #runtimeHeartbeatReady = false;
  #runtimeDesiredState = null;
  #runtimeEffectiveAccepting = false;
  #runtimeLeaseExpiresAt = 0;
  #runtimeHeartbeatSequence = 0;
  #runtimeControlVersion = 0;
  #timers = [];

  constructor({
    config,
    management,
    broker,
    policyInbox,
    policyAcknowledgement = null,
    stateStore,
    logger,
    clock = () => new Date(),
  }) {
    this.#config = config;
    if (
      (config.policyDelivery.acknowledgement === null)
      !== (policyAcknowledgement === null)
    ) {
      throw new GatewayAgentError(
        'INVALID_FIREWALL_ACKNOWLEDGEMENT_WIRING',
        'Firewall acknowledgement configuration and verifier must be enabled together',
      );
    }
    this.#management = management;
    this.#broker = broker;
    this.#policyInbox = policyInbox;
    this.#policyAcknowledgement = policyAcknowledgement;
    this.#stateStore = stateStore;
    this.#logger = logger;
    this.#clock = clock;
  }

  async initialize() {
    if (this.#state !== null) throw new GatewayAgentError('ALREADY_INITIALIZED', 'Gateway agent is already initialized');
    this.#state = await this.#stateStore.load();
    this.#pool = new Ipv4Pool(this.#config.pool, this.#state.sessions.map((session) => session.tunnelIp));
    for (const session of this.#state.sessions) {
      this.#sessionsByCid.set(session.cid, session);
      this.#sessionsByBrokerId.set(session.brokerSessionId, session);
    }
    for (const item of this.#state.pendingTerminations) {
      this.#pendingTerminations.set(item.sessionId, item.reason);
    }
  }

  async recoverPersistedSessions() {
    this.#requireInitialized();
    const strongSwan = this.#config.tunnelTransport === 'strongswan-ikev2';
    if (strongSwan && !this.#management.inventoryVerified) {
      throw new GatewayAgentError('VICI_INSPECTION_REQUIRED', 'Startup requires a complete strongSwan inventory');
    }
    for (const session of [...this.#sessionsByCid.values()]) {
      // Numeric IDs are not durable identities. StrongSwan has already drained
      // commissioned orphans by current ID and verified the second inventory.
      if (!strongSwan) await this.#management.kill(session.cid);
      if (session.brokerTerminationNeeded) {
        this.#pendingTerminations.set(session.brokerSessionId, 'gateway_shutdown');
      }
      this.#removeSession(session);
    }
    await this.#persist();
    await this.flushPendingTerminations();
    if (strongSwan && this.#pendingTerminations.size !== 0) {
      throw new GatewayAgentError('VICI_RECOVERY_INCOMPLETE', 'Prior grants could not be withdrawn');
    }
  }

  async transportLost() {
    this.#requireInitialized();
    this.stopTimers();
    this.#revocationReady = false;
    this.#policyReady = false;
    this.#policyAcknowledgementReady = false;
    this.#runtimeHeartbeatReady = false;
    for (const session of this.#sessionsByCid.values()) {
      session.phase = 'terminating';
      session.terminationReason = 'transport_failure';
      if (session.brokerTerminationNeeded) this.#pendingTerminations.set(session.brokerSessionId, 'transport_failure');
    }
    await this.#persist();
    // The control socket is gone. Withdraw grants, retain the persisted IDs
    // for recovery, and let the supervisor obtain a new socket and inventory.
    await this.flushPendingTerminations();
    if (this.#config.runtimeHeartbeat !== null) await this.publishRuntimeHeartbeat({ forceUnavailable: true });
  }

  startTimers() {
    this.#requireInitialized();
    if (this.#timers.length !== 0) return;
    const heartbeat = setInterval(() => {
      this.heartbeatTick().catch((error) => this.#fatalAsync('heartbeat_tick_failed', error));
    }, Math.min(this.#config.heartbeatIntervalMs, 5000));
    const revocations = setInterval(() => {
      this.pollRevocations().catch((error) => {
        this.#logger.warn('revocation_poll_unavailable', { error });
      });
    }, this.#config.revocationPollIntervalMs);
    const policy = setInterval(() => {
      this.pollPolicy().catch((error) => {
        this.#logger.warn('gateway_policy_delivery_unavailable', { error });
      });
    }, this.#config.policyDelivery.pollIntervalMs);
    const policyAcknowledgement =
      this.#config.policyDelivery.acknowledgement === null
        ? null
        : setInterval(() => {
            if (this.#policyPollPromise !== null) return;
            this.pollPolicyAcknowledgement().catch(async (error) => {
              this.#logger.error('firewall_policy_acknowledgement_unavailable', {
                error,
              });
              if (this.#config.runtimeHeartbeat !== null) {
                try {
                  await this.publishRuntimeHeartbeat();
                } catch (heartbeatError) {
                  this.#logger.warn(
                    'firewall_failure_runtime_report_failed',
                    { error: heartbeatError },
                  );
                }
              }
              try {
                await this.#terminateAllForStaleKnowledge();
              } catch (terminationError) {
                this.#fatalAsync(
                  'firewall_acknowledgement_failure_drain_failed',
                  terminationError,
                );
              }
            });
          }, this.#config.policyDelivery.acknowledgement?.pollIntervalMs);
    const terminations = setInterval(() => {
      this.flushPendingTerminations().catch((error) => {
        this.#logger.warn('termination_retry_failed', { error });
      });
    }, this.#config.heartbeatIntervalMs);
    const runtimeHeartbeat =
      this.#config.runtimeHeartbeat === null
        ? null
        : setInterval(() => {
            this.publishRuntimeHeartbeat().catch((error) => {
              this.#logger.warn('gateway_runtime_heartbeat_unavailable', {
                error,
              });
            });
          }, this.#config.runtimeHeartbeat.intervalMs);
    const timers = [
      heartbeat,
      revocations,
      policy,
      ...(policyAcknowledgement === null ? [] : [policyAcknowledgement]),
      ...(runtimeHeartbeat === null ? [] : [runtimeHeartbeat]),
      terminations,
    ];
    for (const timer of timers) timer.unref?.();
    this.#timers.push(...timers);
  }

  stopTimers() {
    for (const timer of this.#timers) clearInterval(timer);
    this.#timers = [];
  }

  async shutdown() {
    this.#requireInitialized();
    this.#revocationReady = false;
    this.#policyReady = false;
    this.#policyAcknowledgementReady = false;
    this.#runtimeHeartbeatReady = false;
    this.stopTimers();
    if (this.#config.runtimeHeartbeat !== null) {
      try {
        await this.publishRuntimeHeartbeat({ forceUnavailable: true });
      } catch (error) {
        this.#logger.warn('gateway_runtime_shutdown_report_failed', { error });
      }
    }
    for (const session of [...this.#sessionsByCid.values()]) {
      try {
        await this.#management.kill(session.cid);
      } catch (error) {
        this.#logger.warn('shutdown_client_kill_failed', { cid: session.cid, error });
      }
      if (session.brokerTerminationNeeded) {
        this.#pendingTerminations.set(session.brokerSessionId, 'gateway_shutdown');
      }
      this.#removeSession(session);
    }
    await this.#persist();
    await this.flushPendingTerminations();
    this.#management.close?.();
  }

  async handleNotification(event) {
    this.#requireInitialized();
    switch (event.type) {
      case 'CONNECT':
        return this.#handleConnect(event);
      case 'REAUTH':
        return this.#handleReauth(event);
      case 'ESTABLISHED':
        return this.#handleEstablished(event);
      case 'ADDRESS':
        return this.#handleAddress(event);
      case 'DISCONNECT':
        return this.#handleDisconnect(event);
      default:
        throw new GatewayAgentError('UNSUPPORTED_CLIENT_EVENT', 'Unsupported tunnel transport event');
    }
  }

  async pollRevocations() {
    this.#requireInitialized();
    if (this.#revocationPollInflight) return;
    this.#revocationPollInflight = true;
    let policyChanged = false;
    try {
      const page = await this.#broker.revocations(
        this.#state.revocationCursor,
        this.#config.revocationPageSize,
      );
      for (const event of page.items) {
        const session = this.#sessionsByBrokerId.get(event.sessionId);
        if (session !== undefined) {
          if (session.tunnelIp !== event.tunnelIp) {
            await this.#terminateLocal(
              session,
              'gateway_policy_rejected',
              false,
            );
            throw new GatewayAgentError(
              'REVOCATION_BINDING_MISMATCH',
              'Broker revocation event conflicts with the local session binding',
            );
          }
          const previousPhase = session.phase;
          const previousBrokerTerminationNeeded = session.brokerTerminationNeeded;
          const previousTerminationReason = session.terminationReason;
          session.phase = 'terminating';
          session.brokerTerminationNeeded = false;
          session.terminationReason = 'gateway_policy_rejected';
          try {
            await this.#persist();
          } catch (error) {
            session.phase = previousPhase;
            session.brokerTerminationNeeded = previousBrokerTerminationNeeded;
            session.terminationReason = previousTerminationReason;
            throw error;
          }
          await this.#management.kill(session.cid);
          policyChanged = true;
          this.#logger.warn('session_revoked', {
            gateway_id: this.#config.gatewayId,
            broker_session_id: session.brokerSessionId,
            cid: session.cid,
          });
        } else {
          const conflictingSession = this.#sessionByTunnelIp(event.tunnelIp);
          if (conflictingSession !== null) {
            await this.#terminateLocal(
              conflictingSession,
              'gateway_policy_rejected',
              false,
            );
            throw new GatewayAgentError(
              'REVOCATION_BINDING_MISMATCH',
              'Broker revocation event references an unknown session for a locally assigned tunnel IP',
            );
          }
        }
      }
      const previousRevocationCursor = this.#state.revocationCursor;
      this.#state.revocationCursor = page.nextSequence;
      try {
        await this.#persist();
      } catch (error) {
        this.#state.revocationCursor = previousRevocationCursor;
        throw error;
      }
      this.#lastRevocationSuccessAt = this.#nowMs();
      this.#revocationReady = true;
    } finally {
      this.#revocationPollInflight = false;
    }
    if (policyChanged) await this.#refreshPolicyBestEffort();
  }

  async pollPolicy() {
    this.#requireInitialized();
    if (this.#policyPollPromise !== null) return this.#policyPollPromise;
    const operation = (async () => {
      const policy = await this.#broker.gatewayPolicy();
      if (this.#config.policyDelivery.acknowledgement !== null) {
        this.#policyAcknowledgementReady = false;
      }
      if (policy.modified) await this.#policyInbox.write(policy.envelope);
      this.#lastPolicySuccessAt = this.#nowMs();
      this.#policyReady = true;
      if (this.#config.policyDelivery.acknowledgement !== null) {
        if (
          !Number.isSafeInteger(policy.generation)
          || policy.generation < 1
          || !Number.isSafeInteger(policy.policyEpoch)
          || policy.policyEpoch < 1
          || typeof policy.policyPayloadSha256 !== 'string'
          || !/^[a-f0-9]{64}$/u.test(policy.policyPayloadSha256)
        ) {
          throw new GatewayAgentError(
            'INVALID_GATEWAY_POLICY_BINDING',
            'Broker policy response lacks an exact acknowledgement binding',
          );
        }
        this.#expectedPolicy = {
          generation: policy.generation,
          policyEpoch: policy.policyEpoch,
          policyPayloadSha256: policy.policyPayloadSha256,
        };
        this.#lastPolicyAcknowledgement = null;
        this.#lastPolicyAcknowledgementAt = 0;
        await this.#waitForPolicyAcknowledgement();
      } else {
        this.#policyAcknowledgementReady = true;
      }
      this.#logger.info(policy.modified ? 'gateway_policy_delivered' : 'gateway_policy_unchanged', {
        gateway_id: this.#config.gatewayId,
        generation: policy.generation,
        policy_epoch: policy.policyEpoch,
        delivery_state: policy.modified
          ? (
              this.#config.policyDelivery.acknowledgement === null
                ? 'inbox_persisted_legacy_unacknowledged'
                : 'kernel_apply_acknowledged'
            )
          : (
              this.#config.policyDelivery.acknowledgement === null
                ? 'conditional_poll_fresh_legacy_unacknowledged'
                : 'conditional_poll_and_kernel_ack_fresh'
          ),
      });
      this.#lastDeliveredPolicyGeneration = policy.generation;
      return policy;
    })();
    this.#policyPollPromise = operation;
    try {
      return await operation;
    } finally {
      if (this.#policyPollPromise === operation) this.#policyPollPromise = null;
    }
  }

  async pollPolicyAcknowledgement() {
    this.#requireInitialized();
    if (this.#policyAcknowledgement === null) {
      this.#policyAcknowledgementReady = true;
      return null;
    }
    if (this.#expectedPolicy === null) {
      this.#policyAcknowledgementReady = false;
      throw new GatewayAgentError(
        'FIREWALL_POLICY_EXPECTATION_MISSING',
        'No delivered policy is available for firewall acknowledgement',
      );
    }
    if (this.#policyAcknowledgementPollPromise !== null) {
      return this.#policyAcknowledgementPollPromise;
    }
    const operation = (async () => {
      try {
        const acknowledgement = await this.#policyAcknowledgement.read({
          ...this.#expectedPolicy,
          nowMs: this.#nowMs(),
        });
        const acknowledgementBindsExpectedPolicy =
          acknowledgement?.generation === this.#expectedPolicy.generation
          && acknowledgement?.policyEpoch === this.#expectedPolicy.policyEpoch
          && acknowledgement?.policyPayloadSha256
            === this.#expectedPolicy.policyPayloadSha256;
        if (
          (acknowledgement?.status === 'applied'
            || acknowledgement?.status === 'degraded')
          && !acknowledgementBindsExpectedPolicy
        ) {
          throw new GatewayAgentError(
            'FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH',
            'Firewall acknowledgement reader returned a policy binding that does not exactly match the delivered policy',
          );
        }
        this.#lastPolicyAcknowledgement = acknowledgement;
        this.#lastPolicyAcknowledgementAt = this.#nowMs();
        if (acknowledgement.status !== 'applied') {
          throw new GatewayAgentError(
            'FIREWALL_POLICY_NOT_APPLIED',
            `Firewall reported ${acknowledgement.status} instead of an exact healthy kernel apply`,
          );
        }
        this.#policyAcknowledgementReady = true;
        return acknowledgement;
      } catch (error) {
        this.#policyAcknowledgementReady = false;
        if (error.code !== 'FIREWALL_POLICY_NOT_APPLIED') {
          this.#lastPolicyAcknowledgement = null;
          this.#lastPolicyAcknowledgementAt = 0;
        }
        throw error;
      }
    })();
    this.#policyAcknowledgementPollPromise = operation;
    try {
      return await operation;
    } finally {
      if (this.#policyAcknowledgementPollPromise === operation) {
        this.#policyAcknowledgementPollPromise = null;
      }
    }
  }

  async publishRuntimeHeartbeat({ forceUnavailable = false } = {}) {
    this.#requireInitialized();
    if (this.#config.runtimeHeartbeat === null) return null;
    if (this.#runtimeHeartbeatPromise !== null) {
      return this.#runtimeHeartbeatPromise;
    }
    const operation = (async () => {
      const now = this.#nowMs();
      const acknowledgementFresh =
        this.#isPolicyAcknowledgementBindingFresh(now);
      const brokerPolicyFresh =
        this.#policyReady
        && now >= this.#lastPolicySuccessAt
        && now - this.#lastPolicySuccessAt
          <= this.#config.policyDelivery.maxStalenessMs;
      const revocationFresh = this.#isRevocationKnowledgeFresh(now);
      let reportedState = 'unavailable';
      if (
        !forceUnavailable
        && acknowledgementFresh
        && brokerPolicyFresh
        && revocationFresh
      ) {
        if (this.#lastPolicyAcknowledgement.status === 'applied') {
          reportedState = 'ready';
        } else if (this.#lastPolicyAcknowledgement.status === 'degraded') {
          reportedState = 'degraded';
        }
      }
      const activeSessions = this.#sessionsByCid.size;
      const reservedSessionCapacity =
        activeSessions + this.#inflightCids.size;
      const desiredStateAllowsAcceptance =
        this.#runtimeDesiredState === null
        || this.#runtimeDesiredState === 'active';
      const acceptingNewSessions =
        reportedState === 'ready'
        && desiredStateAllowsAcceptance
        && reservedSessionCapacity
          < this.#config.runtimeHeartbeat.maximumSessions;
      const response = await this.#broker.gatewayHeartbeat({
        reportedState,
        acceptingNewSessions,
        activeSessions,
        maximumSessions: this.#config.runtimeHeartbeat.maximumSessions,
        policyGeneration: this.#expectedPolicy?.generation ?? 0,
        policyEpoch: this.#expectedPolicy?.policyEpoch ?? 0,
        firewallGeneration:
          acknowledgementFresh
          && this.#lastPolicyAcknowledgement.generation !== null
            ? this.#lastPolicyAcknowledgement.generation
            : 0,
      });
      const leaseExpiresAt = Date.parse(response.leaseExpiresAt);
      const responseNow = this.#nowMs();
      if (
        !Number.isFinite(leaseExpiresAt)
        || leaseExpiresAt <= responseNow
        || leaseExpiresAt - responseNow
          > this.#config.runtimeHeartbeat.maximumLeaseMs
      ) {
        throw new GatewayAgentError(
          'INVALID_GATEWAY_RUNTIME_LEASE',
          'Broker returned an invalid or overlong gateway readiness lease',
        );
      }
      if (
        response.gatewayId !== this.#config.gatewayId
        || !['active', 'draining', 'disabled'].includes(response.desiredState)
        || typeof response.effectiveAcceptingNewSessions !== 'boolean'
        || !Number.isSafeInteger(response.heartbeatSequence)
        || response.heartbeatSequence <= this.#runtimeHeartbeatSequence
        || !Number.isSafeInteger(response.controlVersion)
        || response.controlVersion < 1
        || response.controlVersion < this.#runtimeControlVersion
      ) {
        throw new GatewayAgentError(
          'INVALID_GATEWAY_RUNTIME_CONTROL_RESPONSE',
          'Broker returned a mismatched, replayed, or regressed gateway runtime control response',
        );
      }
      if (
        response.effectiveAcceptingNewSessions
        && (
          !acceptingNewSessions
          || response.desiredState !== 'active'
        )
      ) {
        throw new GatewayAgentError(
          'INVALID_GATEWAY_RUNTIME_CONTROL_RESPONSE',
          'Broker returned an accepting control response after the gateway reported it was not accepting',
        );
      }
      this.#runtimeDesiredState = response.desiredState;
      this.#runtimeEffectiveAccepting =
        response.effectiveAcceptingNewSessions;
      this.#runtimeLeaseExpiresAt = leaseExpiresAt;
      this.#runtimeHeartbeatSequence = response.heartbeatSequence;
      this.#runtimeControlVersion = response.controlVersion;
      this.#runtimeHeartbeatReady = true;
      this.#logger.info('gateway_runtime_heartbeat_published', {
        gateway_id: this.#config.gatewayId,
        reported_state: reportedState,
        desired_state: response.desiredState,
        effective_accepting_new_sessions:
          response.effectiveAcceptingNewSessions,
        active_sessions: activeSessions,
        inflight_authorizations: this.#inflightCids.size,
        reserved_session_capacity: reservedSessionCapacity,
        policy_generation: this.#expectedPolicy?.generation ?? 0,
        policy_epoch: this.#expectedPolicy?.policyEpoch ?? 0,
        firewall_generation:
          acknowledgementFresh
          && this.#lastPolicyAcknowledgement.generation !== null
            ? this.#lastPolicyAcknowledgement.generation
            : 0,
        heartbeat_sequence: response.heartbeatSequence,
        control_version: response.controlVersion,
      });
      if (response.desiredState === 'disabled') {
        await this.#terminateAllForStaleKnowledge(
          'gateway_policy_rejected',
        );
      }
      return response;
    })();
    this.#runtimeHeartbeatPromise = operation;
    try {
      return await operation;
    } catch (error) {
      this.#runtimeHeartbeatReady = false;
      this.#runtimeEffectiveAccepting = false;
      this.#runtimeLeaseExpiresAt = 0;
      if (!forceUnavailable) {
        try {
          await this.#terminateAllForStaleKnowledge(
            'gateway_policy_rejected',
          );
        } catch (terminationError) {
          this.#fatalAsync(
            'runtime_heartbeat_failure_drain_failed',
            terminationError,
          );
        }
      }
      throw error;
    } finally {
      if (this.#runtimeHeartbeatPromise === operation) {
        this.#runtimeHeartbeatPromise = null;
      }
    }
  }

  async heartbeatTick() {
    this.#requireInitialized();
    const now = this.#nowMs();
    this.#pruneConsumedAssertions(now);
    const revocationStale = !this.#isRevocationKnowledgeFresh(now);
    const policyStale = !this.#isPolicyDeliveryFresh(now);
    const runtimeStale = !this.#isRuntimeControlFresh(now);
    if (revocationStale || policyStale || runtimeStale) {
      await this.#terminateAllForStaleKnowledge();
      return;
    }

    for (const session of [...this.#sessionsByCid.values()]) {
      if (session.phase === 'terminating' || this.#heartbeatInflight.has(session.brokerSessionId)) continue;
      if (
        now >= Date.parse(session.authorizationExpiresAt)
        || now >= Date.parse(session.leaseExpiresAt)
        || (session.phase === 'authorized' && now >= Date.parse(session.establishmentDeadline))
      ) {
        await this.#terminateLocal(session, 'transport_failure', false);
        continue;
      }
      if (now < Date.parse(session.nextHeartbeatAt)) continue;
      this.#heartbeatInflight.add(session.brokerSessionId);
      try {
        const refreshed = await this.#broker.heartbeat(brokerView(session));
        this.#applyHeartbeat(session, refreshed);
        await this.#persist();
      } catch (error) {
        if (error instanceof BrokerError && error.rejected) {
          await this.#terminateLocal(session, 'gateway_policy_rejected', error.status === 409);
        } else {
          this.#logger.warn('broker_heartbeat_unavailable', {
            broker_session_id: session.brokerSessionId,
            error,
          });
        }
      } finally {
        this.#heartbeatInflight.delete(session.brokerSessionId);
      }
    }
  }

  async flushPendingTerminations() {
    this.#requireInitialized();
    let policyChanged = false;
    for (const [sessionId, reason] of [...this.#pendingTerminations.entries()]) {
      try {
        await this.#broker.terminate(sessionId, reason);
        policyChanged = true;
        this.#pendingTerminations.delete(sessionId);
        const session = this.#sessionsByBrokerId.get(sessionId);
        if (session !== undefined) session.brokerTerminationNeeded = false;
        await this.#persist();
      } catch (error) {
        if (error instanceof BrokerError && error.status === 409) {
          policyChanged = true;
          this.#pendingTerminations.delete(sessionId);
          const session = this.#sessionsByBrokerId.get(sessionId);
          if (session !== undefined) session.brokerTerminationNeeded = false;
          await this.#persist();
          continue;
        }
        this.#logger.warn('broker_termination_deferred', { broker_session_id: sessionId, error });
      }
    }
    if (policyChanged) await this.#refreshPolicyBestEffort();
  }

  snapshotForTest() {
    this.#requireInitialized();
    return structuredClone(this.#stateSnapshot());
  }

  async #handleConnect(event) {
    if (event.kid === null) throw new GatewayAgentError('MISSING_KID', 'CONNECT notification has no KID');
    if (
      !this.#isAuthorizationReady(this.#nowMs())
      || !this.#isRuntimeAcceptingNewSessions(this.#nowMs())
      || this.#inflightCids.has(event.cid)
      || this.#sessionsByCid.has(event.cid)
      || this.#inflightCids.size >= this.#config.maxConcurrentAuthorizations
    ) {
      event.env.clear();
      await this.#management.deny(event.cid, event.kid, 'gateway_not_ready');
      return;
    }
    this.#inflightCids.add(event.cid);
    let tunnelIp = null;
    let createdSession = null;
    let redeemedSession = null;
    const username = event.env.get('username');
    const assertion = event.env.get('password');
    const fingerprint = event.env.get('tls_digest_sha256_0');
    const sessionState = event.env.get('session_state');
    const externalSession = event.env.get('session_id');
    event.env.clear();
    try {
      if (sessionState !== 'Initial') {
        throw new GatewayAgentError('INVALID_INITIAL_SESSION_STATE', 'CONNECT must carry auth-gen-token Initial state');
      }
      const reauthSessionSha256 = safeExternalAuthSession(externalSession);
      const binding = parseClientUsername(username);
      const certificateThumbprint = normalizeCertificateThumbprint(fingerprint);
      const deviceId = deviceIdFromUntrustedAssertion(assertion);
      const applicationId = applicationIdFromUntrustedAssertion(assertion);
      const assertionDigest = sha256HexBytes(Buffer.from(assertion, 'utf8'));
      this.#pruneConsumedAssertions(this.#nowMs());
      if (this.#consumedAssertions.has(assertionDigest)) {
        throw new GatewayAgentError('LOCAL_ASSERTION_REPLAY', 'Tunnel assertion was already submitted by this gateway');
      }
      this.#consumedAssertions.set(assertionDigest, this.#nowMs() + CONSUMED_ASSERTION_RETENTION_MS);
      if (event.tunnelIp === undefined) {
        tunnelIp = this.#pool.allocate();
      } else {
        this.#pool.reserve(event.tunnelIp);
        tunnelIp = event.tunnelIp;
      }
      const redeemed = await this.#broker.redeem({
        assertion,
        deviceId,
        applicationId,
        certificateThumbprint,
        tunnelInstanceId: binding.tunnelInstanceId,
        clientNonce: binding.clientNonce,
        tunnelIp,
        ...(event.transport === undefined ? {} : { transport: event.transport }),
      });
      redeemedSession = redeemed;
      if (redeemed.tunnelIp !== tunnelIp) {
        throw new GatewayAgentError(
          'BROKER_TUNNEL_IP_MISMATCH',
          'Broker redeemed the tunnel assertion for a different tunnel IP',
        );
      }
      this.#requireFreshBrokerLease(redeemed);
      // Redemption mutates broker policy. Wait out any pre-redemption policy
      // request, then fetch and durably deliver a newer snapshot before
      // allowing the tunnel transport to pass application traffic.
      const policy = await this.#pollPolicyAfterBrokerMutation({
        requireAdvancedGeneration: true,
      });
      const strict = this.#config.tunnelTransport === 'strongswan-ikev2' || event.evidence !== undefined;
      if (strict && (this.#policyAcknowledgement === null || !installedGrant(policy, redeemed))) {
        throw new GatewayAgentError('ADMISSION_POLICY_MISMATCH', 'Installed policy does not match this application and resolver');
      }
      if (this.#config.runtimeHeartbeat !== null) {
        await this.publishRuntimeHeartbeat();
      }
      if (!this.#isAuthorizationReady(this.#nowMs())) {
        throw new GatewayAgentError(
          'AUTHORIZATION_KNOWLEDGE_STALE',
          'Gateway authorization knowledge became stale during redemption',
        );
      }
      if (!this.#isRuntimeControlPermittingReservedAuthorization(this.#nowMs())) {
        throw new GatewayAgentError(
          'GATEWAY_RUNTIME_NOT_ACCEPTING',
          'Gateway runtime lease or administrator state no longer permits new sessions',
        );
      }
      const now = this.#nowMs();
      createdSession = {
        cid: event.cid,
        kid: event.kid,
        brokerSessionId: redeemed.sessionId,
        deviceId: redeemed.deviceId,
        applicationId: redeemed.applicationId,
        certificateThumbprint: redeemed.certificateThumbprint,
        tunnelInstanceId: redeemed.tunnelInstanceId,
        clientNonceSha256: sha256HexBytes(Buffer.from(binding.clientNonce, 'base64url')),
        reauthSessionSha256,
        tunnelIp: redeemed.tunnelIp,
        authorizationExpiresAt: redeemed.authorizationExpiresAt,
        leaseExpiresAt: redeemed.leaseExpiresAt,
        nextHeartbeatAt: new Date(now + this.#config.heartbeatIntervalMs).toISOString(),
        establishmentDeadline: new Date(now + this.#config.establishmentTimeoutMs).toISOString(),
        phase: 'authorized',
        brokerTerminationNeeded: true,
        terminationReason: null,
        ...(redeemed.transport === undefined
          ? event.transport === undefined
            ? {}
            : { transport: event.transport }
          : { transport: redeemed.transport }),
      };
      this.#sessionsByCid.set(createdSession.cid, createdSession);
      this.#sessionsByBrokerId.set(createdSession.brokerSessionId, createdSession);
      await this.#persist();
      const { generation, policyEpoch, policyPayloadSha256 } = policy;
      const current = () => {
        const at = this.#nowMs();
        return this.#sessionsByCid.get(createdSession.cid) === createdSession
          && createdSession.phase !== 'terminating' && at < Date.parse(createdSession.leaseExpiresAt)
          && at < Date.parse(createdSession.authorizationExpiresAt) && this.#isAuthorizationReady(at)
          && (this.#config.runtimeHeartbeat === null || this.#runtimeDesiredState === 'active')
          && (!strict || (this.#lastPolicyAcknowledgement?.status === 'applied'
            && this.#lastPolicyAcknowledgement.policyPayloadSha256 === policyPayloadSha256
            && this.#lastPolicyAcknowledgement.policyEpoch === policyEpoch
            && this.#lastPolicyAcknowledgement.generation === generation
            && at < Date.parse(this.#lastPolicyAcknowledgement.policyExpiresAt)));
      };
      if (!current()) throw new GatewayAgentError('ADMISSION_NOT_CURRENT', 'Authorization expired during persistence');
      await this.#management.authorize(event.cid, event.kid, tunnelIp, this.#config.pool.netmask,
        () => current() && createdSession.phase === 'established');
      this.#logger.info('client_authorized', {
        gateway_id: this.#config.gatewayId,
        broker_session_id: createdSession.brokerSessionId,
        cid: event.cid,
        tunnel_ip: tunnelIp,
      });
    } catch (error) {
      if (createdSession !== null) {
        this.#pendingTerminations.set(createdSession.brokerSessionId, 'transport_failure');
        this.#removeSession(createdSession);
        await this.#persist();
        await this.flushPendingTerminations();
      } else if (redeemedSession !== null) {
        this.#pendingTerminations.set(redeemedSession.sessionId, 'transport_failure');
        if (tunnelIp !== null) this.#pool.release(tunnelIp);
        await this.#persist();
        await this.flushPendingTerminations();
      } else if (tunnelIp !== null) {
        this.#pool.release(tunnelIp);
      }
      await this.#management.deny(event.cid, event.kid, 'authorization_failed');
      if (redeemedSession !== null) await this.#refreshPolicyBestEffort();
      this.#logger.warn('client_authorization_denied', {
        gateway_id: this.#config.gatewayId,
        cid: event.cid,
        error,
      });
    } finally {
      this.#inflightCids.delete(event.cid);
    }
  }

  async #handleReauth(event) {
    if (event.kid === null) throw new GatewayAgentError('MISSING_KID', 'REAUTH notification has no KID');
    const username = event.env.get('username');
    const fingerprint = event.env.get('tls_digest_sha256_0');
    const sessionState = event.env.get('session_state');
    const externalSession = event.env.get('session_id');
      // The password at REAUTH is the transport's generated reauthentication token. It is neither
      // parsed nor persisted and is never submitted to the broker.
    event.env.clear();
    const session = this.#sessionsByCid.get(event.cid);
    try {
      if (
        !this.#isAuthorizationReady(this.#nowMs())
        || session === undefined
        || session.phase === 'terminating'
      ) {
        throw new GatewayAgentError('REAUTH_SESSION_NOT_ACTIVE', 'REAUTH has no active local broker session');
      }
      const binding = parseClientUsername(username);
      const thumbprint = normalizeCertificateThumbprint(fingerprint);
      if (
        sessionState !== 'Authenticated'
        || safeExternalAuthSession(externalSession) !== session.reauthSessionSha256
        || binding.tunnelInstanceId !== session.tunnelInstanceId
        || sha256HexBytes(Buffer.from(binding.clientNonce, 'base64url')) !== session.clientNonceSha256
        || thumbprint !== session.certificateThumbprint
      ) {
        throw new GatewayAgentError('REAUTH_BINDING_MISMATCH', 'REAUTH does not match the active local session');
      }
      const refreshed = await this.#broker.heartbeat(brokerView(session));
      this.#requireFreshBrokerLease(refreshed);
      this.#applyHeartbeat(session, refreshed);
      session.kid = event.kid;
      await this.#persist();
      await this.#management.authorize(event.cid, event.kid, session.tunnelIp, this.#config.pool.netmask);
      this.#logger.info('client_reauthorized', {
        broker_session_id: session.brokerSessionId,
        cid: event.cid,
      });
    } catch (error) {
      await this.#management.deny(event.cid, event.kid, 'reauthentication_failed');
      await this.#management.kill(event.cid);
      if (session !== undefined && session.phase !== 'terminating') {
        await this.#terminateLocal(
          session,
          'gateway_policy_rejected',
          error instanceof BrokerError && error.status === 409,
          { alreadyKilled: true },
        );
      }
      this.#logger.warn('client_reauthentication_denied', { cid: event.cid, error });
    }
  }

  async #handleEstablished(event) {
    event.env.clear();
    const session = this.#sessionsByCid.get(event.cid);
    if (session === undefined || session.phase !== 'authorized') {
      await this.#management.kill(event.cid);
      return;
    }
    if (!this.#isAuthorizationReady(this.#nowMs())) {
      await this.#terminateLocal(session, 'transport_failure', false);
      return;
    }
    session.phase = 'established';
    await this.#persist();
    this.#logger.info('client_established', {
      broker_session_id: session.brokerSessionId,
      cid: session.cid,
      tunnel_ip: session.tunnelIp,
    });
  }

  async #handleAddress(event) {
    const session = this.#sessionsByCid.get(event.cid);
    if (
      session === undefined
      || session.phase === 'terminating'
      || !event.primary
      || event.address !== session.tunnelIp
      || (event.netmask !== null && event.netmask !== this.#config.pool.netmask)
    ) {
      await this.#management.kill(event.cid);
      if (session !== undefined && session.phase !== 'terminating') {
        await this.#terminateLocal(session, 'gateway_policy_rejected', false, { alreadyKilled: true });
      }
      return;
    }
    if (!this.#isAuthorizationReady(this.#nowMs())) {
      await this.#terminateLocal(session, 'transport_failure', false);
    }
  }

  async #handleDisconnect(event) {
    event.env.clear();
    const session = this.#sessionsByCid.get(event.cid);
    if (session === undefined) return;
    if (session.brokerTerminationNeeded) {
      this.#pendingTerminations.set(
        session.brokerSessionId,
        session.terminationReason ?? 'client_disconnect',
      );
    }
    this.#removeSession(session);
    await this.#persist();
    await this.flushPendingTerminations();
    this.#logger.info('client_disconnected', {
      broker_session_id: session.brokerSessionId,
      cid: session.cid,
    });
  }

  async #terminateLocal(session, reason, brokerAlreadyTerminated, { alreadyKilled = false } = {}) {
    session.phase = 'terminating';
    session.terminationReason = reason;
    session.brokerTerminationNeeded = !brokerAlreadyTerminated;
    if (!brokerAlreadyTerminated) this.#pendingTerminations.set(session.brokerSessionId, reason);
    await this.#persist();
    if (!alreadyKilled) await this.#management.kill(session.cid);
    if (!brokerAlreadyTerminated) {
      await this.flushPendingTerminations();
    } else {
      await this.#refreshPolicyBestEffort();
    }
  }

  async #terminateAllForStaleKnowledge(reason = 'transport_failure') {
    const sessions = [...this.#sessionsByCid.values()]
      .filter((session) => session.phase !== 'terminating');
    if (sessions.length === 0) return;
    for (const session of sessions) {
      session.phase = 'terminating';
      session.terminationReason = reason;
      session.brokerTerminationNeeded = true;
      this.#pendingTerminations.set(session.brokerSessionId, reason);
    }
    await this.#persist();
    for (const session of sessions) await this.#management.kill(session.cid);
    await this.flushPendingTerminations();
  }

  async #pollPolicyAfterBrokerMutation({
    requireAdvancedGeneration = false,
  } = {}) {
    const previousGeneration = this.#lastDeliveredPolicyGeneration;
    const preceding = this.#policyPollPromise;
    if (preceding !== null) {
      try {
        await preceding;
      } catch {
        // A fresh request below is authoritative for this broker mutation.
      }
    }
    const policy = await this.pollPolicy();
    if (
      requireAdvancedGeneration
      && (
        !policy?.modified
        || !Number.isSafeInteger(policy.generation)
        || policy.generation <= previousGeneration
      )
    ) {
      throw new GatewayAgentError(
        'GATEWAY_POLICY_MUTATION_NOT_MATERIALIZED',
        'Broker mutation did not materialize as an advanced signed firewall policy generation',
      );
    }
    return policy;
  }

  async #refreshPolicyBestEffort() {
    try {
      await this.#pollPolicyAfterBrokerMutation();
    } catch (error) {
      this.#logger.warn('gateway_policy_refresh_deferred', { error });
    }
  }

  #applyHeartbeat(session, refreshed) {
    this.#requireFreshBrokerLease(refreshed);
    session.authorizationExpiresAt = refreshed.authorizationExpiresAt;
    session.leaseExpiresAt = refreshed.leaseExpiresAt;
    session.nextHeartbeatAt = new Date(this.#nowMs() + this.#config.heartbeatIntervalMs).toISOString();
  }

  #requireFreshBrokerLease(session) {
    const now = this.#nowMs();
    if (
      Date.parse(session.leaseExpiresAt) <= now
      || Date.parse(session.authorizationExpiresAt) <= now
      || Date.parse(session.leaseExpiresAt) > Date.parse(session.authorizationExpiresAt)
    ) {
      throw new BrokerError('STALE_BROKER_SESSION', 'Broker session lease is not current', { rejected: true });
    }
  }

  #removeSession(session) {
    this.#sessionsByCid.delete(session.cid);
    this.#sessionsByBrokerId.delete(session.brokerSessionId);
    this.#pool.release(session.tunnelIp);
  }

  #sessionByTunnelIp(tunnelIp) {
    for (const session of this.#sessionsByCid.values()) {
      if (session.tunnelIp === tunnelIp) return session;
    }
    return null;
  }

  #pruneConsumedAssertions(now) {
    for (const [digest, expiresAt] of this.#consumedAssertions) {
      if (expiresAt <= now) this.#consumedAssertions.delete(digest);
    }
    if (this.#consumedAssertions.size > 10_000) {
      const excess = this.#consumedAssertions.size - 10_000;
      for (const digest of [...this.#consumedAssertions.keys()].slice(0, excess)) {
        this.#consumedAssertions.delete(digest);
      }
    }
  }

  #isAuthorizationReady(now) {
    return this.#isRevocationKnowledgeFresh(now)
      && this.#isPolicyDeliveryFresh(now)
      && this.#isRuntimeControlFresh(now);
  }

  #isRuntimeAcceptingNewSessions(now) {
    if (this.#config.runtimeHeartbeat === null) return true;
    return this.#isRuntimeControlFresh(now)
      && this.#runtimeDesiredState === 'active'
      && this.#runtimeEffectiveAccepting
      && this.#sessionsByCid.size + this.#inflightCids.size
        < this.#config.runtimeHeartbeat.maximumSessions;
  }

  #isRuntimeControlPermittingReservedAuthorization(now) {
    if (this.#config.runtimeHeartbeat === null) return true;
    return this.#isRuntimeControlFresh(now)
      && this.#runtimeDesiredState === 'active'
      && this.#sessionsByCid.size + this.#inflightCids.size
        <= this.#config.runtimeHeartbeat.maximumSessions;
  }

  #isRuntimeControlFresh(now) {
    if (this.#config.runtimeHeartbeat === null) return true;
    return this.#runtimeHeartbeatReady
      && (this.#runtimeDesiredState === 'active' || this.#runtimeDesiredState === 'draining')
      && now < this.#runtimeLeaseExpiresAt;
  }

  #isRevocationKnowledgeFresh(now) {
    return this.#revocationReady
      && now >= this.#lastRevocationSuccessAt
      && now - this.#lastRevocationSuccessAt <= this.#config.revocationMaxStalenessMs;
  }

  #isPolicyDeliveryFresh(now) {
    return this.#policyReady
      && now >= this.#lastPolicySuccessAt
      && now - this.#lastPolicySuccessAt <= this.#config.policyDelivery.maxStalenessMs
      && (
        this.#config.policyDelivery.acknowledgement === null
        || (
          this.#policyAcknowledgementReady
          && this.#isPolicyAcknowledgementBindingFresh(now)
        )
      );
  }

  #isPolicyAcknowledgementBindingFresh(now) {
    if (this.#config.policyDelivery.acknowledgement === null) return true;
    if (
      this.#expectedPolicy === null
      || this.#lastPolicyAcknowledgement === null
      || !(now < Date.parse(this.#lastPolicyAcknowledgement.policyExpiresAt))
      || !(now - Date.parse(this.#lastPolicyAcknowledgement.kernelAppliedAt)
        <= this.#config.policyDelivery.acknowledgement.maximumStalenessMs)
      || now < this.#lastPolicyAcknowledgementAt
      || now - this.#lastPolicyAcknowledgementAt
        > this.#config.policyDelivery.acknowledgement.maximumStalenessMs
    ) {
      return false;
    }
    return this.#lastPolicyAcknowledgement.generation
      === this.#expectedPolicy.generation
      && this.#lastPolicyAcknowledgement.policyEpoch
        === this.#expectedPolicy.policyEpoch
      && this.#lastPolicyAcknowledgement.policyPayloadSha256
        === this.#expectedPolicy.policyPayloadSha256;
  }

  async #waitForPolicyAcknowledgement() {
    const acknowledgementConfig =
      this.#config.policyDelivery.acknowledgement;
    if (acknowledgementConfig === null) return;
    const deadline = Date.now() + acknowledgementConfig.waitTimeoutMs;
    let lastError;
    do {
      try {
        await this.pollPolicyAcknowledgement();
        return;
      } catch (error) {
        lastError = error;
      }
      await delay(acknowledgementConfig.pollIntervalMs);
    } while (Date.now() < deadline);
    throw new GatewayAgentError(
      'FIREWALL_POLICY_ACKNOWLEDGEMENT_TIMEOUT',
      'Timed out waiting for an authenticated exact-generation firewall kernel-apply acknowledgement',
      lastError === undefined ? undefined : { cause: lastError },
    );
  }

  #stateSnapshot() {
    return {
      version: 1,
      gatewayId: this.#config.gatewayId,
      poolCidr: this.#config.pool.cidr,
      revocationCursor: this.#state.revocationCursor,
      sessions: [...this.#sessionsByCid.values()],
      pendingTerminations: [...this.#pendingTerminations].map(([sessionId, reason]) => ({ sessionId, reason })),
    };
  }

  async #persist() {
    const snapshot = this.#stateSnapshot();
    await this.#stateStore.save(snapshot);
    this.#state = snapshot;
  }

  #requireInitialized() {
    if (this.#state === null || this.#pool === null) {
      throw new GatewayAgentError('NOT_INITIALIZED', 'Gateway agent is not initialized');
    }
  }

  #nowMs() {
    const value = this.#clock();
    const milliseconds = value instanceof Date ? value.getTime() : Number(value);
    if (!Number.isFinite(milliseconds)) throw new GatewayAgentError('INVALID_CLOCK', 'Clock returned an invalid value');
    return milliseconds;
  }

  #fatalAsync(event, error) {
    this.#logger.error(event, { error });
    this.stopTimers();
    this.#management.close?.();
  }
}
