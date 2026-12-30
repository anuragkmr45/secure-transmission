#!/usr/bin/env node
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path, { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateConfig } from '../../gateway-agent/src/config.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const stateStoreSourceFile = resolve(root, 'gateway-agent', 'src', 'state-store.mjs');
const stateStoreTestFile = resolve(root, 'gateway-agent', 'test', 'state-store.test.mjs');
const gatewayAgentSourceFile = resolve(root, 'gateway-agent', 'src', 'gateway-agent.mjs');
const gatewayAgentTestFile = resolve(root, 'gateway-agent', 'test', 'gateway-agent.test.mjs');
const configSourceFile = resolve(root, 'gateway-agent', 'src', 'config.mjs');
const gatewayAgentHelpersFile = resolve(root, 'gateway-agent', 'test', 'helpers.mjs');
const brokerClientSourceFile = resolve(root, 'gateway-agent', 'src', 'broker-client.mjs');
const brokerClientTestFile = resolve(root, 'gateway-agent', 'test', 'broker-client.test.mjs');
const strongSwanAdapterSourceFile = resolve(root, 'gateway-agent', 'src', 'strongswan-vici-adapter.mjs');
const strongSwanAdapterTestFile = resolve(root, 'gateway-agent', 'test', 'strongswan-adapter.test.mjs');
const configAndCommandsTestFile = resolve(root, 'gateway-agent', 'test', 'config-and-commands.test.mjs');
const authoritativeTunnelSessionsMigrationFile = resolve(root, 'server', 'migrations', '005_authoritative_tunnel_sessions.sql');
const gatewayRuntimeCapacityInvariantMigrationFile = resolve(root, 'server', 'migrations', '014_gateway_runtime_capacity_invariant.sql');
const gatewayRuntimeSafeIntegerMigrationFile = resolve(root, 'server', 'migrations', '015_gateway_runtime_safe_integer_bounds.sql');
const redemptionRevocationTestFile = resolve(root, 'server', 'test', 'postgres-redemption-revocation.test.ts');
const postgresStoreSourceFile = resolve(root, 'server', 'src', 'store', 'postgres.ts');
const gatewayRuntimeTestFile = resolve(root, 'server', 'test', 'postgres-gateway-runtime.test.ts');
const tunnelRoutesSourceFile = resolve(root, 'server', 'src', 'routes', 'tunnel.ts');
const tunnelRoutesTestFile = resolve(root, 'server', 'test', 'tunnel-routes.test.ts');

class GatewayProductionConfigError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'GatewayProductionConfigError';
    this.code = code;
  }
}

function clone(value) {
  return structuredClone(value);
}

function samePath(left, right) {
  return path.posix.normalize(left) === path.posix.normalize(right);
}

function recordKeysMatchExactly(record, requiredKeys, optionalKeys = []) {
  if (record === null || typeof record !== 'object' || Array.isArray(record)) return false;
  const actualKeys = Object.keys(record);
  const expectedKeys = new Set([...requiredKeys, ...optionalKeys]);
  return (
    requiredKeys.every((key) => Object.hasOwn(record, key))
    && actualKeys.every((key) => expectedKeys.has(key))
  );
}

function assertRecordKeysMatchExactly(record, requiredKeys, optionalKeys, label) {
  if (!recordKeysMatchExactly(record, requiredKeys, optionalKeys)) {
    throw new GatewayProductionConfigError(
      'PRODUCTION_CONFIG_KEYS_MISMATCH',
      `production gateway configuration must use the exact ${label} keys`,
    );
  }
}

const topLevelConfigKeys = [
  'version',
  'gatewayId',
  'strongSwan',
  'broker',
  'pool',
  'policyDelivery',
  'stateFile',
  'heartbeatIntervalMs',
  'revocationPollIntervalMs',
  'revocationMaxStalenessMs',
  'revocationPageSize',
  'maxConcurrentAuthorizations',
  'establishmentTimeoutMs',
];
const managementKeys = ['socketPath', 'socketOwnerUid', 'passwordFile', 'blockTimeoutMs'];
const strongSwanKeys = [
  'viciSocketPath',
  'viciSocketOwnerUid',
  'admissionSocketPath',
  'swanctlPath',
  'xfrmInterfaceName',
  'xfrmInterfaceId',
  'classicalSecurityProfileId',
  'pqcSecurityProfileId',
  'eventBlockTimeoutMs',
  'networkAdmission',
];
const networkAdmissionKeys = [
  'listenAddress',
  'listenPort',
  'serverIdentity',
  'serverCertificateFile',
  'serverKeyFile',
  'clientCaFile',
];
const brokerKeys = [
  'baseUrl',
  'serverName',
  'caFile',
  'clientCertificateFile',
  'clientKeyFile',
  'bearerTokenFile',
  'requestTimeoutMs',
];
const poolKeys = ['cidr', 'serverIp', 'reservedIps'];
const policyDeliveryKeys = [
  'runtimeDirectory',
  'inboxFile',
  'pollIntervalMs',
  'maxStalenessMs',
  'maximumResponseBytes',
];
const firewallAcknowledgementKeys = [
  'file',
  'keyringFile',
  'pollIntervalMs',
  'maximumStalenessMs',
  'waitTimeoutMs',
  'futureClockSkewMs',
];
const firewallAcknowledgementSignedEnvelopeV2Keys = [
  'acceptedMlDsa65KeyIds',
  'minimumGenerationExclusive',
  'mlDsa65ProviderCommand',
  'mode',
];
const runtimeHeartbeatKeys = ['intervalMs', 'maximumLeaseMs', 'maximumSessions'];

function assertProductionGatewayConfigKeys(rawConfig) {
  assertRecordKeysMatchExactly(rawConfig, topLevelConfigKeys, ['runtimeHeartbeat'], 'top-level config');
  assertRecordKeysMatchExactly(rawConfig.strongSwan, strongSwanKeys, [], 'strongSwan');
  assertRecordKeysMatchExactly(
    rawConfig.strongSwan.networkAdmission,
    networkAdmissionKeys,
    [],
    'strongSwan.networkAdmission',
  );
  assertRecordKeysMatchExactly(rawConfig.broker, brokerKeys, [], 'broker');
  assertRecordKeysMatchExactly(rawConfig.pool, poolKeys, [], 'pool');
  assertRecordKeysMatchExactly(rawConfig.policyDelivery, policyDeliveryKeys, ['acknowledgement'], 'policyDelivery');
  if (
    rawConfig.policyDelivery !== null
    && typeof rawConfig.policyDelivery === 'object'
    && Object.hasOwn(rawConfig.policyDelivery, 'acknowledgement')
  ) {
    assertRecordKeysMatchExactly(
      rawConfig.policyDelivery.acknowledgement,
      firewallAcknowledgementKeys,
      ['signedEnvelopeV2'],
      'policyDelivery.acknowledgement',
    );
    if (
      rawConfig.policyDelivery.acknowledgement.signedEnvelopeV2 !== undefined
      && rawConfig.policyDelivery.acknowledgement.signedEnvelopeV2 !== null
    ) {
      assertRecordKeysMatchExactly(
        rawConfig.policyDelivery.acknowledgement.signedEnvelopeV2,
        firewallAcknowledgementSignedEnvelopeV2Keys,
        [],
        'policyDelivery.acknowledgement.signedEnvelopeV2',
      );
    }
  }
  if (Object.hasOwn(rawConfig, 'runtimeHeartbeat')) {
    assertRecordKeysMatchExactly(rawConfig.runtimeHeartbeat, runtimeHeartbeatKeys, [], 'runtimeHeartbeat');
  }
}

function validateProductionGatewayConfig(rawConfig) {
  assertProductionGatewayConfigKeys(rawConfig);
  if (
    rawConfig.runtimeHeartbeat !== null
    && typeof rawConfig.runtimeHeartbeat === 'object'
    && Number.isSafeInteger(rawConfig.maxConcurrentAuthorizations)
    && Number.isSafeInteger(rawConfig.runtimeHeartbeat.maximumSessions)
    && rawConfig.maxConcurrentAuthorizations > rawConfig.runtimeHeartbeat.maximumSessions
  ) {
    throw new GatewayProductionConfigError(
      'GATEWAY_ADMISSION_OVERCOMMITTED',
      'production gateway concurrent authorization limit must not exceed runtime session capacity',
    );
  }
  try {
    const brokerBaseUrl = new URL(rawConfig.broker.baseUrl);
    const brokerServerName =
      typeof rawConfig.broker.serverName === 'string'
        ? rawConfig.broker.serverName.toLowerCase()
        : '';
    if (brokerBaseUrl.hostname.toLowerCase() !== brokerServerName) {
      throw new GatewayProductionConfigError(
        'BROKER_SERVER_NAME_MISMATCH',
        'production gateway broker.baseUrl host and broker.serverName must be the same canonical host',
      );
    }
  } catch (error) {
    if (error instanceof GatewayProductionConfigError) throw error;
  }
  const config = validateConfig(rawConfig);
  const acknowledgement = config.policyDelivery.acknowledgement;
  const heartbeat = config.runtimeHeartbeat;

  if (acknowledgement === null) {
    throw new GatewayProductionConfigError(
      'FIREWALL_ACKNOWLEDGEMENT_REQUIRED',
      'production gateway configuration must require signed firewall apply acknowledgements',
    );
  }
  if (acknowledgement.signedEnvelopeV2 === null) {
    throw new GatewayProductionConfigError(
      'FIREWALL_ACK_SIGNED_ENVELOPE_V2_REQUIRED',
      'production gateway configuration must require SignedEnvelopeV2 firewall apply acknowledgements',
    );
  }
  if (acknowledgement.signedEnvelopeV2.mode !== 'ga') {
    throw new GatewayProductionConfigError(
      'FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED',
      'production gateway configuration must reject legacy firewall acknowledgements in SignedEnvelopeV2 GA mode',
    );
  }
  if (heartbeat === null) {
    throw new GatewayProductionConfigError(
      'RUNTIME_HEARTBEAT_REQUIRED',
      'production gateway configuration must publish authenticated runtime readiness heartbeats',
    );
  }
  if (config.policyDelivery.pollIntervalMs > 3000) {
    throw new GatewayProductionConfigError(
      'POLICY_POLL_TOO_SLOW',
      'production gateway policy polling must be at most three seconds',
    );
  }
  if (acknowledgement.maximumStalenessMs > 5000) {
    throw new GatewayProductionConfigError(
      'FIREWALL_ACK_STALENESS_TOO_LOOSE',
      'production firewall acknowledgement freshness must be at most five seconds',
    );
  }
  if (heartbeat.intervalMs > 5000 || heartbeat.maximumLeaseMs > 20_000) {
    throw new GatewayProductionConfigError(
      'RUNTIME_HEARTBEAT_TOO_SLOW',
      'production runtime heartbeat interval and lease must stay within the shipped failure-withdrawal profile',
    );
  }
  if (config.revocationPollIntervalMs > 3000 || config.revocationMaxStalenessMs > 30_000) {
    throw new GatewayProductionConfigError(
      'REVOCATION_FRESHNESS_TOO_LOOSE',
      'production revocation polling must stay within the shipped three-second/30-second profile',
    );
  }
  if (config.maxConcurrentAuthorizations > heartbeat.maximumSessions) {
    throw new GatewayProductionConfigError(
      'GATEWAY_ADMISSION_OVERCOMMITTED',
      'production gateway concurrent authorization limit must not exceed runtime session capacity',
    );
  }
  if (
    samePath(acknowledgement.keyringFile, config.broker.caFile)
    || samePath(acknowledgement.keyringFile, config.broker.clientCertificateFile)
    || samePath(acknowledgement.keyringFile, config.broker.clientKeyFile)
    || samePath(acknowledgement.keyringFile, config.broker.bearerTokenFile)
  ) {
    throw new GatewayProductionConfigError(
      'ACK_KEYRING_REUSES_BROKER_SECRET_PATH',
      'firewall acknowledgement keyring must not reuse any broker trust, identity, or bearer-token file path',
    );
  }

  return {
    gateway_id: config.gatewayId,
    broker_base_url_host: new URL(config.broker.baseUrl).hostname,
    broker_server_name: config.broker.serverName,
    admission_server_identity: config.strongSwan.networkAdmission.serverIdentity,
    policy_poll_interval_ms: config.policyDelivery.pollIntervalMs,
    firewall_ack_signature_algorithm: 'SignedEnvelopeV2',
    firewall_ack_signed_envelope_v2_mode:
      acknowledgement.signedEnvelopeV2.mode,
    firewall_ack_accepted_ml_dsa65_key_ids:
      acknowledgement.signedEnvelopeV2.acceptedMlDsa65KeyIds,
    firewall_ack_minimum_generation_exclusive:
      acknowledgement.signedEnvelopeV2.minimumGenerationExclusive,
    firewall_ack_maximum_staleness_ms: acknowledgement.maximumStalenessMs,
    runtime_heartbeat_interval_ms: heartbeat.intervalMs,
    runtime_heartbeat_maximum_lease_ms: heartbeat.maximumLeaseMs,
    runtime_heartbeat_maximum_sessions: heartbeat.maximumSessions,
    max_concurrent_authorizations: config.maxConcurrentAuthorizations,
    revocation_poll_interval_ms: config.revocationPollIntervalMs,
    revocation_max_staleness_ms: config.revocationMaxStalenessMs,
  };
}

async function loadJson(filename) {
  return JSON.parse(await readFile(filename, 'utf8'));
}

async function expectFailure(name, code, operation) {
  try {
    await operation();
    return { name, expected_code: code, passed: false, actual_code: null };
  } catch (error) {
    return {
      name,
      expected_code: code,
      passed: error?.code === code,
      actual_code: error?.code ?? error?.name ?? 'UNKNOWN_ERROR',
    };
  }
}

async function gatewayRuntimeSourceChecks() {
  const [
    stateStoreSource,
    stateStoreTest,
    gatewayAgentSource,
    gatewayAgentTest,
    configSource,
    gatewayAgentHelpers,
    brokerClientSource,
    brokerClientTest,
    strongSwanAdapterSource,
    strongSwanAdapterTest,
    configAndCommandsTest,
    authoritativeTunnelSessionsMigration,
    gatewayRuntimeCapacityInvariantMigration,
    gatewayRuntimeSafeIntegerMigration,
    redemptionRevocationTest,
    postgresStoreSource,
    gatewayRuntimeTest,
    tunnelRoutesSource,
    tunnelRoutesTest,
  ] = await Promise.all([
    readFile(stateStoreSourceFile, 'utf8'),
    readFile(stateStoreTestFile, 'utf8'),
    readFile(gatewayAgentSourceFile, 'utf8'),
    readFile(gatewayAgentTestFile, 'utf8'),
    readFile(configSourceFile, 'utf8'),
    readFile(gatewayAgentHelpersFile, 'utf8'),
    readFile(brokerClientSourceFile, 'utf8'),
    readFile(brokerClientTestFile, 'utf8'),
    readFile(strongSwanAdapterSourceFile, 'utf8'),
    readFile(strongSwanAdapterTestFile, 'utf8'),
    readFile(configAndCommandsTestFile, 'utf8'),
    readFile(authoritativeTunnelSessionsMigrationFile, 'utf8'),
    readFile(gatewayRuntimeCapacityInvariantMigrationFile, 'utf8'),
    readFile(gatewayRuntimeSafeIntegerMigrationFile, 'utf8'),
    readFile(redemptionRevocationTestFile, 'utf8'),
    readFile(postgresStoreSourceFile, 'utf8'),
    readFile(gatewayRuntimeTestFile, 'utf8'),
    readFile(tunnelRoutesSourceFile, 'utf8'),
    readFile(tunnelRoutesTestFile, 'utf8'),
  ]);
  return [
    {
      name: 'gateway durable state rejects off-pool tunnel IPs before runtime trust',
      passed:
        /parseIpv4Cidr\(poolCidr,\s*'Gateway state pool CIDR'\)/u.test(stateStoreSource)
        && /isUsableHost\(session\.tunnelIp,\s*parsedPool\)/u.test(stateStoreSource)
        && /Gateway state contains a tunnel IP outside the configured pool/u.test(stateStoreSource),
    },
    {
      name: 'gateway durable state rejects replayed tunnel instance and nonce bindings',
      passed:
        /const tunnelInstances = new Set\(\)/u.test(stateStoreSource)
        && /const clientNonces = new Set\(\)/u.test(stateStoreSource)
        && /const reauthSessions = new Set\(\)/u.test(stateStoreSource)
        && /Gateway state contains duplicate session bindings/u.test(stateStoreSource),
    },
    {
      name: 'gateway durable state rejects contradictory heartbeat and establishment chronology',
      passed:
        /Local session next heartbeat cannot exceed its broker lease/u.test(stateStoreSource)
        && /Local session establishment deadline cannot exceed authorization/u.test(stateStoreSource),
    },
    {
      name: 'gateway state regression rejects off-pool and replayed local session bindings before runtime trust',
      passed:
        /state validation rejects off-pool and replayed local session bindings before runtime trust/u.test(stateStoreTest)
        && /10\.64\.2\.20/u.test(stateStoreTest)
        && /duplicate tunnel instance/u.test(stateStoreTest)
        && /duplicate client nonce/u.test(stateStoreTest)
        && /duplicate reauth session/u.test(stateStoreTest),
    },
    {
      name: 'gateway durable state write queue recovers after a failed persistence attempt',
      passed:
        /const operation = this\.#writeTail\s*\n\s*\.catch\(\(\) => undefined\)\s*\n\s*\.then\(\(\) => this\.#writeAtomically\(payload\)\)/u.test(stateStoreSource)
        && /this\.#writeTail = operation\.catch\(\(\) => undefined\)/u.test(stateStoreSource)
        && /failed state write does not poison later durable save attempts/u.test(stateStoreTest)
        && /await assert\.rejects\(\s*\n\s*\(\) => store\.save\(state\)/u.test(stateStoreTest)
        && /assert\.equal\(\(await store\.load\(\)\)\.revocationCursor,\s*11\)/u.test(stateStoreTest),
    },
    {
      name: 'gateway strongSwan control terminates IKE SAs through swanctl without a shell',
      passed:
        /class StrongSwanViciControl/u.test(strongSwanAdapterSource)
        && /async kill\(cid\)/u.test(strongSwanAdapterSource)
        && /--terminate/u.test(strongSwanAdapterSource)
        && /--ike-id/u.test(strongSwanAdapterSource)
        && /runSwanctl/u.test(strongSwanAdapterSource)
        && /strongSwan control terminates IKE SAs through swanctl without a shell/u.test(strongSwanAdapterTest)
        && /args: \['--terminate', '--ike-id', '77'\]/u.test(strongSwanAdapterTest),
    },
    {
      name: 'gateway service-token emergency revocation terminates active sessions immediately',
      passed:
        /CREATE FUNCTION terminate_tunnel_sessions_for_gateway_token\(\) RETURNS trigger/u.test(authoritativeTunnelSessionsMigration)
        && /IF NEW\.revoked_at IS NOT NULL AND OLD\.revoked_at IS NULL AND NEW\.gateway_id IS NOT NULL THEN/u.test(authoritativeTunnelSessionsMigration)
        && /termination_reason = 'gateway_credential_revoked'/u.test(authoritativeTunnelSessionsMigration)
        && /WHERE gateway_service_token_id = NEW\.id AND status = 'active'/u.test(authoritativeTunnelSessionsMigration)
        && /CREATE TRIGGER service_tokens_terminate_tunnel_sessions/u.test(authoritativeTunnelSessionsMigration)
        && /AFTER UPDATE OF revoked_at ON service_tokens/u.test(authoritativeTunnelSessionsMigration)
        && /gateway service-token revocation/u.test(redemptionRevocationTest)
        && /reason: 'gateway_credential_revoked'/u.test(redemptionRevocationTest)
        && /lets \$label terminate the session when redemption commits first/u.test(redemptionRevocationTest)
        && /rejects stale-snapshot redemption when \$label commits first/u.test(redemptionRevocationTest),
    },
    {
      name: 'gateway runtime capacity state is database-enforced as internally consistent',
      passed:
        /ADD CONSTRAINT gateway_runtime_states_capacity_consistency_check/u.test(gatewayRuntimeCapacityInvariantMigration)
        && /CHECK \(active_sessions <= maximum_sessions\) NOT VALID/u.test(gatewayRuntimeCapacityInvariantMigration)
        && /VALIDATE CONSTRAINT gateway_runtime_states_capacity_consistency_check/u.test(gatewayRuntimeCapacityInvariantMigration)
        && /Gateway runtime heartbeats must never persist an impossible active_sessions greater than maximum_sessions capacity state/u.test(gatewayRuntimeCapacityInvariantMigration)
        && /active_sessions: 301,[\s\S]*maximum_sessions: 300,[\s\S]*\}\)\)\.rejects\.toThrow\(\)/u.test(gatewayRuntimeTest),
    },
    {
      name: 'gateway runtime numeric state is database-bounded to JavaScript safe integers',
      passed:
        /gateway_runtime_states_policy_generation_safe_integer_check/u.test(gatewayRuntimeSafeIntegerMigration)
        && /gateway_runtime_states_firewall_generation_safe_integer_check/u.test(gatewayRuntimeSafeIntegerMigration)
        && /gateway_runtime_states_policy_epoch_safe_integer_check/u.test(gatewayRuntimeSafeIntegerMigration)
        && /gateway_runtime_states_heartbeat_sequence_safe_integer_check/u.test(gatewayRuntimeSafeIntegerMigration)
        && /gateway_runtime_states_control_version_safe_integer_check/u.test(gatewayRuntimeSafeIntegerMigration)
        && /<= 9007199254740991/u.test(gatewayRuntimeSafeIntegerMigration)
        && /policy_generation=9007199254740992,[\s\S]*firewall_generation=9007199254740992,[\s\S]*policy_epoch=9007199254740992,[\s\S]*heartbeat_sequence=9007199254740992,[\s\S]*control_version=9007199254740992[\s\S]*rejects\.toThrow\(\)/u.test(gatewayRuntimeTest),
    },
    {
      name: 'gateway runtime heartbeat request is locally validated before broker publication',
      passed:
        /const GATEWAY_RUNTIME_HEARTBEAT_INPUT_KEYS/u.test(brokerClientSource)
        && /const GATEWAY_RUNTIME_MAXIMUM_SESSIONS = 1_000_000/u.test(brokerClientSource)
        && /function validateGatewayHeartbeatInput\(input\)/u.test(brokerClientSource)
        && /const heartbeat = validateGatewayHeartbeatInput\(input\);[\s\S]*#requestJson/u.test(brokerClientSource)
        && /activeSessions must not exceed maximumSessions/u.test(brokerClientSource)
        && /firewallGeneration must not be ahead of policyGeneration/u.test(brokerClientSource)
        && /ready heartbeat input requires an exact applied policy generation and signed policy epoch/u.test(brokerClientSource)
        && /accepting heartbeat input requires ready state, spare capacity, and exact firewall policy application/u.test(brokerClientSource)
        && /gateway runtime heartbeat rejects malformed local readiness before broker publication/u.test(brokerClientTest)
        && /assert\.deepEqual\(calls,\s*\[\]\)/u.test(brokerClientTest)
        && /code: 'INVALID_GATEWAY_RUNTIME_HEARTBEAT_INPUT'/u.test(brokerClientTest),
    },
    {
      name: 'gateway runtime admission reserves in-flight authorizations against maximum session capacity',
      passed:
        /reservedSessionCapacity\s*=\s*\n?\s*activeSessions \+ this\.#inflightCids\.size/u.test(gatewayAgentSource)
        && /this\.#sessionsByCid\.size \+ this\.#inflightCids\.size\s*\n?\s*< this\.#config\.runtimeHeartbeat\.maximumSessions/u.test(gatewayAgentSource)
        && /#isRuntimeControlPermittingReservedAuthorization/u.test(gatewayAgentSource)
        && /<= this\.#config\.runtimeHeartbeat\.maximumSessions/u.test(gatewayAgentSource)
        && /in-flight CONNECT authorizations reserve runtime session capacity before broker redemption completes/u.test(gatewayAgentTest)
        && /runtimeMaximumSessions:\s*2/u.test(gatewayAgentTest)
        && /maxConcurrentAuthorizations:\s*2/u.test(gatewayAgentTest)
        && /gatewayHeartbeats\.at\(-1\)\.acceptingNewSessions,[\s\S]*false/u.test(gatewayAgentTest)
        && /gateway_not_ready/u.test(gatewayAgentTest),
    },
    {
      name: 'gateway configuration caps concurrent authorizations at runtime maximum sessions',
      passed:
        /maxConcurrentAuthorizations > runtimeHeartbeat\.maximumSessions/u.test(configSource)
        && /maxConcurrentAuthorizations must not exceed runtimeHeartbeat\.maximumSessions/u.test(configSource)
        && /maxConcurrentAuthorizations\s*=\s*runtimeHeartbeat \? runtimeMaximumSessions : 512/u.test(gatewayAgentHelpers)
        && /raw\.maxConcurrentAuthorizations\s*=\s*\n?\s*raw\.runtimeHeartbeat\.maximumSessions \+ 1/u.test(configAndCommandsTest),
    },
    {
      name: 'gateway broker URL and TLS server name are bound to one canonical host',
      passed:
        /baseUrl\.hostname\.toLowerCase\(\)\s*!==\s*(?:brokerServerName|serverName)/u.test(configSource)
        && /broker\.serverName must exactly match broker\.baseUrl host after canonical lowercase normalization/u.test(configSource)
        && /raw\.broker\.serverName = 'other-broker\.internal'/u.test(configAndCommandsTest)
        && /uppercaseHost\.broker\.baseUrl = 'https:\/\/BROKER\.INTERNAL\/api\/v1\/'/u.test(configAndCommandsTest)
        && /uppercaseHost\.broker\.serverName = 'Broker\.Internal'/u.test(configAndCommandsTest),
    },
    {
      name: 'gateway service-token revocation withdraws runtime readiness immediately',
      passed:
        /async revokeServiceToken\(id: string\): Promise<boolean>/u.test(postgresStoreSource)
        && /hashtextextended\('gateway-capacity:' \|\| \$1::text, 0\)/u.test(postgresStoreSource)
        && /UPDATE gateway_runtime_states\r?\n\s+SET reported_state='unavailable',/u.test(postgresStoreSource)
        && postgresStoreSource.includes('reported_accepting_new_sessions=false')
        && postgresStoreSource.includes('service_token_id=NULL')
        && postgresStoreSource.includes('last_heartbeat_at=NULL')
        && postgresStoreSource.includes('lease_expires_at=NULL')
        && postgresStoreSource.includes('WHERE service_token_id IN (SELECT id FROM revoked)')
        && /expect\(await store\.revokeServiceToken\(shortToken\.id\)\)\.toBe\(true\)/u.test(gatewayRuntimeTest)
        && gatewayRuntimeTest.includes("reported_state: 'unavailable'")
        && gatewayRuntimeTest.includes('reported_accepting_new_sessions: false')
        && gatewayRuntimeTest.includes('service_token_id: null')
        && gatewayRuntimeTest.includes('last_heartbeat_at: null')
        && gatewayRuntimeTest.includes('lease_expires_at: null')
        && /expect\(await store\.heartbeatGatewayRuntime\(\{[\s\S]*service_token_id: shortToken\.id,[\s\S]*\}\)\)\.toBeNull\(\)/u.test(gatewayRuntimeTest),
    },
    {
      name: 'gateway assertion admission requires current runtime service-token binding',
      passed:
        postgresStoreSource.includes('JOIN service_tokens AS runtime_token ON runtime_token.id=gateway_runtime.service_token_id')
        && postgresStoreSource.includes('runtime_token.gateway_id=gateway_runtime.gateway_id')
        && postgresStoreSource.includes('runtime_token.revoked_at IS NULL')
        && postgresStoreSource.includes('runtime_token.expires_at>now()')
        && /typeof state\.service_token_id !== 'string'/u.test(tunnelRoutesSource)
        && /!CANONICAL_UUID_PATTERN\.test\(state\.service_token_id\)/u.test(tunnelRoutesSource)
        && /denies endpoint discovery and assertion issue when runtime readiness lacks a current service-token binding/u.test(tunnelRoutesTest)
        && /serviceTokenId: null/u.test(tunnelRoutesTest)
        && /serviceTokenId: 'not-a-service-token-id'/u.test(tunnelRoutesTest)
        && /NO_HEALTHY_GATEWAY/u.test(tunnelRoutesTest)
        && /GATEWAY_NOT_ACCEPTING/u.test(tunnelRoutesTest)
        && /UPDATE gateway_runtime_states\s+SET service_token_id=NULL/u.test(gatewayRuntimeTest)
        && /expect\(await testStore\.createTunnelAssertionRecord\(\{[\s\S]*gateway_id: gatewayId,[\s\S]*\}\)\)\.toBeNull\(\)/u.test(gatewayRuntimeTest),
    },
    {
      name: 'gateway assertion redemption requires runtime token-bound readiness',
      passed:
        /AND gateway_runtime\.service_token_id=\$4/u.test(postgresStoreSource)
        && /AND gateway_runtime\.last_heartbeat_at IS NOT NULL/u.test(postgresStoreSource)
        && /AND gateway_runtime\.last_heartbeat_at<=observed\.admission_at/u.test(postgresStoreSource)
        && /AND gateway_runtime\.lease_expires_at>gateway_runtime\.last_heartbeat_at/u.test(postgresStoreSource)
        && /AND gateway_runtime\.lease_expires_at>observed\.admission_at/u.test(postgresStoreSource)
        && /standbyGatewayToken = await testStore\.createServiceToken/u.test(gatewayRuntimeTest)
        && /runtime_token_misbound_redeem/u.test(gatewayRuntimeTest)
        && /gateway_service_token_id: standbyGatewayToken\.id/u.test(gatewayRuntimeTest)
        && /resolves\.toBeNull\(\)/u.test(gatewayRuntimeTest),
    },
    {
      name: 'gateway session heartbeat renewal requires current runtime lease and firewall generation',
      passed:
        /service_tokens AS gateway_token,gateway_runtime_states AS gateway_runtime,observed/u.test(postgresStoreSource)
        && /AND gateway_runtime\.gateway_id=tunnel\.gateway_id/u.test(postgresStoreSource)
        && /AND gateway_runtime\.service_token_id=\$3/u.test(postgresStoreSource)
        && /AND gateway_runtime\.desired_state<>'disabled'/u.test(postgresStoreSource)
        && /AND gateway_runtime\.reported_state='ready'/u.test(postgresStoreSource)
        && /AND gateway_runtime\.lease_expires_at>gateway_runtime\.last_heartbeat_at/u.test(postgresStoreSource)
        && /AND gateway_runtime\.lease_expires_at>observed\.observed_at/u.test(postgresStoreSource)
        && /AND gateway_runtime\.policy_generation=tunnel\.policy_generation/u.test(postgresStoreSource)
        && /AND gateway_runtime\.policy_generation>0/u.test(postgresStoreSource)
        && /AND gateway_runtime\.firewall_generation=gateway_runtime\.policy_generation/u.test(postgresStoreSource)
        && /AND gateway_runtime\.policy_epoch>0/u.test(postgresStoreSource)
        && /AND gateway_runtime\.active_sessions>0/u.test(postgresStoreSource)
        && /AND gateway_runtime\.active_sessions<=gateway_runtime\.maximum_sessions/u.test(postgresStoreSource)
        && /const liveSession = await redeemTunnel\('10\.92\.44\.10'\)/u.test(gatewayRuntimeTest)
        && /SET active_sessions=0,[\s\S]*heartbeat_security_state_rejected/u.test(gatewayRuntimeTest)
        && /SET last_heartbeat_at=clock_timestamp\(\)-make_interval\(secs=>10\),[\s\S]*lease_expires_at=clock_timestamp\(\)-make_interval\(secs=>5\)[\s\S]*heartbeat_security_state_rejected/u.test(gatewayRuntimeTest)
        && /heartbeat_security_state_rejected/u.test(gatewayRuntimeTest),
    },
  ];
}

async function runSelfContainedEvidence() {
  const examplePath = resolve(root, 'gateway-agent', 'config.example.json');
  const good = await loadJson(examplePath);
  const accepted = validateProductionGatewayConfig(good);

  const rejected = [
    await expectFailure('legacy config omits runtime heartbeat and firewall acknowledgement', 'FIREWALL_ACKNOWLEDGEMENT_REQUIRED', async () => {
      const bad = clone(good);
      delete bad.runtimeHeartbeat;
      delete bad.policyDelivery.acknowledgement;
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('runtime heartbeat omitted', 'RUNTIME_HEARTBEAT_REQUIRED', async () => {
      const bad = clone(good);
      delete bad.runtimeHeartbeat;
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('policy polling slower than three seconds', 'POLICY_POLL_TOO_SLOW', async () => {
      const bad = clone(good);
      bad.policyDelivery.pollIntervalMs = 5000;
      bad.policyDelivery.maxStalenessMs = 20_000;
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('firewall acknowledgement staleness is too loose', 'FIREWALL_ACK_STALENESS_TOO_LOOSE', async () => {
      const bad = clone(good);
      bad.policyDelivery.acknowledgement.maximumStalenessMs = 10_000;
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('SignedEnvelopeV2 firewall acknowledgement profile is missing', 'FIREWALL_ACK_SIGNED_ENVELOPE_V2_REQUIRED', async () => {
      const bad = clone(good);
      delete bad.policyDelivery.acknowledgement.signedEnvelopeV2;
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('SignedEnvelopeV2 firewall acknowledgement is not GA', 'FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED', async () => {
      const bad = clone(good);
      bad.policyDelivery.acknowledgement.signedEnvelopeV2.mode = 'migration';
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('SignedEnvelopeV2 ML-DSA provider command is malformed', 'INVALID_CONFIG', async () => {
      const bad = clone(good);
      bad.policyDelivery.acknowledgement.signedEnvelopeV2.mlDsa65ProviderCommand =
        '/usr/local/bin/st-ml-dsa65-provider';
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('runtime heartbeat lease is too slow', 'RUNTIME_HEARTBEAT_TOO_SLOW', async () => {
      const bad = clone(good);
      bad.runtimeHeartbeat.intervalMs = 10_000;
      bad.runtimeHeartbeat.maximumLeaseMs = 30_000;
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('revocation polling is too loose', 'REVOCATION_FRESHNESS_TOO_LOOSE', async () => {
      const bad = clone(good);
      bad.revocationPollIntervalMs = 5000;
      bad.revocationMaxStalenessMs = 60_000;
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('concurrent authorization limit exceeds runtime session capacity', 'GATEWAY_ADMISSION_OVERCOMMITTED', async () => {
      const bad = clone(good);
      bad.maxConcurrentAuthorizations = bad.runtimeHeartbeat.maximumSessions + 1;
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('firewall acknowledgement keyring reuses broker token path', 'ACK_KEYRING_REUSES_BROKER_SECRET_PATH', async () => {
      const bad = clone(good);
      bad.policyDelivery.acknowledgement.keyringFile = bad.broker.bearerTokenFile;
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('broker URL host and TLS server name are split', 'BROKER_SERVER_NAME_MISMATCH', async () => {
      const bad = clone(good);
      bad.broker.serverName = 'other-broker.secure-transmission.internal';
      validateProductionGatewayConfig(bad);
    }),
    await expectFailure('unknown production shortcut keys are rejected', 'PRODUCTION_CONFIG_KEYS_MISMATCH', async () => {
      const bad = clone(good);
      bad.allowDirectBackendRoutes = true;
      bad.broker.acceptInvalidCertificate = true;
      bad.pool.allowOverlappingProtectedSubnet = true;
      bad.policyDelivery.acknowledgement.skipApplyAckValidation = true;
      bad.runtimeHeartbeat.assumeHealthyLocalFirewall = true;
      validateProductionGatewayConfig(bad);
    }),
  ];

  return { accepted, rejected };
}

const outputPath =
  process.env.GATEWAY_PRODUCTION_CONFIG_GUARD_EVIDENCE_FILE
  ?? resolve(
    root,
    'gateway-agent',
    'test-evidence',
    `gateway-production-config-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

try {
  const externalConfig = process.env.GATEWAY_PRODUCTION_CONFIG_FILE;
  const evidence = externalConfig
    ? {
        mode: 'external-config',
        accepted: validateProductionGatewayConfig(await loadJson(externalConfig)),
        rejected: [],
      }
    : {
        mode: 'self-contained-fixtures',
        ...(await runSelfContainedEvidence()),
      };
  const sourceChecks = await gatewayRuntimeSourceChecks();

  const result = {
    kind: 'secure-transmission.gateway-production-config-guard-result.v1',
    generated_at_utc: new Date().toISOString(),
    mode: evidence.mode,
    accepted: evidence.accepted,
    rejected: evidence.rejected,
    source_checks: sourceChecks,
    result:
      evidence.accepted.policy_poll_interval_ms <= 3000
      && evidence.accepted.firewall_ack_signature_algorithm === 'SignedEnvelopeV2'
      && evidence.accepted.firewall_ack_signed_envelope_v2_mode === 'ga'
      && Array.isArray(evidence.accepted.firewall_ack_accepted_ml_dsa65_key_ids)
      && evidence.accepted.firewall_ack_accepted_ml_dsa65_key_ids.length >= 1
      && evidence.accepted.firewall_ack_maximum_staleness_ms <= 5000
      && evidence.accepted.runtime_heartbeat_interval_ms <= 5000
      && evidence.accepted.runtime_heartbeat_maximum_lease_ms <= 20_000
      && evidence.accepted.max_concurrent_authorizations <= evidence.accepted.runtime_heartbeat_maximum_sessions
      && evidence.accepted.revocation_poll_interval_ms <= 3000
      && evidence.accepted.revocation_max_staleness_ms <= 30_000
      && evidence.rejected.every((item) => item.passed)
      && sourceChecks.every((item) => item.passed)
        ? 'pass'
        : 'fail',
    proof_boundary:
      'Local gateway production-configuration guard evidence. It proves production requires signed firewall apply-ACK verification, authenticated runtime heartbeat, bounded policy/revocation freshness, separated broker/ACK trust paths, and broker URL/SNI name binding. It does not replace target-host strongSwan/IPsec, systemd, DAC, broker, or packet-path acceptance evidence.',
  };

  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ ...result, evidence_file: outputPath }));
  if (result.result !== 'pass') process.exitCode = 1;
} catch (error) {
  console.error(`${error.code ?? error.name}: ${error.message}`);
  process.exitCode = 1;
}
