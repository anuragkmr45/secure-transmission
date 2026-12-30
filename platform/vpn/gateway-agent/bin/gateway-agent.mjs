#!/usr/bin/env node
import { loadConfigFile } from '../src/config.mjs';
import { readProtectedFile } from '../src/protected-file.mjs';
import { createBrokerClientFromConfig } from '../src/broker-client.mjs';
import { JsonStateStore } from '../src/state-store.mjs';
import { AdmissionCache } from '../src/admission-cache.mjs';
import { StrongSwanAdmissionServer } from '../src/strongswan-admission-server.mjs';
import { StrongSwanViciControl } from '../src/strongswan-vici-adapter.mjs';
import { GatewayAgent } from '../src/gateway-agent.mjs';
import { SecureLogger } from '../src/secure-logger.mjs';
import { GatewayAgentError } from '../src/errors.mjs';
import { PolicyInboxWriter } from '../src/policy-delivery.mjs';
import {
  PolicyAcknowledgementReader,
  validateApplyAcknowledgementKeyring,
} from '../src/policy-acknowledgement.mjs';
import { commandMlDsa65Provider } from '../../shared/ml-dsa65-command-provider.mjs';

function parseArguments(argv) {
  let configPath = null;
  let checkOnly = false;
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--config' && configPath === null && index + 1 < argv.length) {
      configPath = argv[index + 1];
      index += 1;
    } else if (argument === '--check-config' && !checkOnly) {
      checkOnly = true;
    } else {
      throw new GatewayAgentError('INVALID_ARGUMENTS', 'Usage: gateway-agent --config /absolute/path [--check-config]');
    }
  }
  if (configPath === null) {
    throw new GatewayAgentError('INVALID_ARGUMENTS', 'A single --config /absolute/path argument is required');
  }
  return { configPath, checkOnly };
}

async function run() {
  const major = Number(process.versions.node.split('.')[0]);
  if (!Number.isInteger(major) || major < 22) {
    throw new GatewayAgentError('UNSUPPORTED_NODE', 'Node.js 22 or newer is required');
  }
  const args = parseArguments(process.argv.slice(2));
  const config = await loadConfigFile(args.configPath);
  if (args.checkOnly) {
    process.stdout.write(`configuration valid for gateway ${config.gatewayId}\n`);
    return;
  }
  if (process.platform === 'win32') {
    throw new GatewayAgentError('UNSUPPORTED_PLATFORM', 'The gateway agent runs only on a Unix IPsec gateway');
  }

  const logger = new SecureLogger();
  const broker = await createBrokerClientFromConfig(config);
  let managementPassword = null;
  let OpenVpnManagementClient = null;
  if (config.management !== null) {
    const legacyManagement = await import('../src/management-client.mjs');
    managementPassword = await legacyManagement.loadManagementPasswordFile(
      config.management.passwordFile,
    );
    OpenVpnManagementClient = legacyManagement.OpenVpnManagementClient;
  }
  const stateStore = new JsonStateStore({
    path: config.stateFile,
    gatewayId: config.gatewayId,
    poolCidr: config.pool.cidr,
  });
  const policyInbox = new PolicyInboxWriter(config.policyDelivery);
  await policyInbox.initialize();
  let policyAcknowledgement = null;
  if (config.policyDelivery.acknowledgement !== null) {
    const keyringText = await readProtectedFile(
      config.policyDelivery.acknowledgement.keyringFile,
      {
        name: 'Firewall acknowledgement public-key ring',
        maxBytes: 1_048_576,
      },
    );
    let keyringValue;
    try {
      keyringValue = JSON.parse(keyringText);
    } catch (error) {
      throw new GatewayAgentError(
        'INVALID_FIREWALL_ACKNOWLEDGEMENT_KEYRING',
        'Firewall acknowledgement public-key ring is not valid JSON',
        { cause: error },
      );
    }
    policyAcknowledgement = new PolicyAcknowledgementReader({
      acknowledgementFile:
        config.policyDelivery.acknowledgement.file,
      gatewayId: config.gatewayId,
      keyring: validateApplyAcknowledgementKeyring(keyringValue),
      maximumStalenessMs:
        config.policyDelivery.acknowledgement.maximumStalenessMs,
      futureClockSkewMs:
        config.policyDelivery.acknowledgement.futureClockSkewMs,
      signedEnvelopeV2:
        config.policyDelivery.acknowledgement.signedEnvelopeV2 === null
          ? null
          : {
              mode:
                config.policyDelivery.acknowledgement.signedEnvelopeV2.mode,
              mlDsa65Provider: commandMlDsa65Provider(
                config.policyDelivery.acknowledgement.signedEnvelopeV2
                  .mlDsa65ProviderCommand,
              ),
              acceptedMlDsa65KeyIds:
                config.policyDelivery.acknowledgement.signedEnvelopeV2
                  .acceptedMlDsa65KeyIds,
              minimumGenerationExclusive:
                config.policyDelivery.acknowledgement.signedEnvelopeV2
                  .minimumGenerationExclusive,
            },
    });
  }
  let agent;
  let transportControl = null;
  let admissionServer = null;
  let stopping = false;
  let finish;
  const completed = new Promise((resolve) => {
    finish = resolve;
  });
  const fatal = (error) => {
    if (stopping) return;
    stopping = true;
    logger.error('gateway_agent_fatal', { error });
    agent?.stopTimers();
    transportControl?.close();
    admissionServer?.close().catch(() => undefined);
    process.exitCode = 1;
    if (agent && config.strongSwan !== null) {
      void agent.transportLost().catch(() => logger.error('transport_recovery_deferred')).finally(finish);
    } else finish();
  };
  if (config.strongSwan !== null) {
    const admissionCache = new AdmissionCache();
    admissionServer = new StrongSwanAdmissionServer({
      config: config.strongSwan,
      gatewayId: config.gatewayId,
      admissionCache,
    });
    transportControl = new StrongSwanViciControl({
      config: config.strongSwan,
      admissionCache,
      onEvent: (event) => {
        return agent.handleNotification(event).catch(fatal);
      },
      onFatal: fatal,
      onDenied: (denial) => {
        logger.warn('strongswan_vici_child_up_denied', {
          gateway_id: config.gatewayId,
          ...denial,
        });
      },
    });
  } else {
    transportControl = new OpenVpnManagementClient({
      config: config.management,
      password: managementPassword,
      onEvent: (event) => {
        agent.handleNotification(event).catch(fatal);
      },
      onFatal: fatal,
    });
  }
  agent = new GatewayAgent({
    config,
    management: transportControl,
    broker,
    policyInbox,
    policyAcknowledgement,
    stateStore,
    logger,
  });

  try {
    await agent.initialize();
    await transportControl.connect();
    await agent.recoverPersistedSessions();
    // Revocation knowledge and an authenticated, exact-generation kernel
    // apply acknowledgement are startup gates. The transport is not allowed
    // to report usable sessions until both have succeeded.
    await agent.pollRevocations();
    await agent.pollPolicy();
    if (config.runtimeHeartbeat !== null) {
      await agent.publishRuntimeHeartbeat();
    }
    if (stopping) throw new Error('Transport stopped during startup');
    await transportControl.releaseHold();
    await admissionServer?.listen();
  } catch (error) {
    transportControl.close();
    await admissionServer?.close();
    throw error;
  }
  agent.startTimers();
  logger.info('gateway_agent_ready', {
    gateway_id: config.gatewayId,
    tunnel_transport: config.tunnelTransport,
    pool_cidr: config.pool.cidr,
    firewall_policy_status:
      config.policyDelivery.acknowledgement === null
        ? 'legacy_delivery_only'
        : 'kernel_apply_acknowledged',
    runtime_heartbeat_status:
      config.runtimeHeartbeat === null
        ? 'legacy_disabled'
        : 'lease_acquired',
  });

  const shutdown = async (signal) => {
    if (stopping) return;
    stopping = true;
    logger.info('gateway_agent_stopping', { signal });
    try {
      await agent.shutdown();
    } catch (error) {
      logger.error('gateway_agent_shutdown_failed', { error });
      process.exitCode = 1;
    } finally {
      await admissionServer?.close();
    }
    finish();
  };
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
  process.once('SIGINT', () => void shutdown('SIGINT'));
  await completed;
}

run().catch((error) => {
  const logger = new SecureLogger();
  logger.error('gateway_agent_start_failed', { error });
  process.exitCode = 1;
});
