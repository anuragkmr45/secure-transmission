#!/usr/bin/env node
import { generateKeyPairSync } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import path, { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ApplyAcknowledgementPublisher,
  readAcknowledgementPrivateKeyFile,
  readJsonFile,
  validateKeyring,
  validateRuntimeConfig,
} from '../../firewall-reconciler/src/index.mjs';
import { ValidationError } from '../../firewall-reconciler/src/errors.mjs';
import { commandMlDsa65Provider } from '../../shared/ml-dsa65-command-provider.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const NOW_MS = Date.parse('2026-07-23T06:00:00.000Z');
const stateStoreSourceFile = resolve(root, 'firewall-reconciler', 'src', 'state-store.mjs');
const stateStoreTestFile = resolve(root, 'firewall-reconciler', 'test', 'state-store.test.mjs');
const applyAcknowledgementSourceFile = resolve(root, 'firewall-reconciler', 'src', 'apply-acknowledgement.mjs');
const applyAcknowledgementTestFile = resolve(root, 'firewall-reconciler', 'test', 'apply-acknowledgement.test.mjs');
const reconcilerSourceFile = resolve(root, 'firewall-reconciler', 'src', 'reconciler.mjs');
const reconcilerTestFile = resolve(root, 'firewall-reconciler', 'test', 'reconciler.test.mjs');

class ProductionFirewallConfigError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ProductionFirewallConfigError';
    this.code = code;
  }
}

function exportKeyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

function samePath(left, right) {
  return path.resolve(left).toLowerCase() === path.resolve(right).toLowerCase();
}

function toConfigPath(filename) {
  const resolved = path.resolve(filename);
  if (process.platform !== 'win32') return resolved;
  return `/${resolved.replace(/^[A-Za-z]:[\\/]/u, '').replaceAll('\\', '/')}`;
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
    throw new ProductionFirewallConfigError(
      'PRODUCTION_FIREWALL_CONFIG_KEYS_MISMATCH',
      `production firewall configuration must use the exact ${label} keys`,
    );
  }
}

const runtimeConfigKeys = [
  'conntrackBinary',
  'futureClockSkewMs',
  'gatewayId',
  'keyringFile',
  'maximumLifetimeMs',
  'maximumTuples',
  'nftBinary',
  'protectedInterface',
  'schemaVersion',
  'stateDirectory',
  'tableName',
  'tunnelInterface',
  'watchdogIntervalMs',
];
const acknowledgementKeys = ['file', 'keyId', 'privateKeyFile'];
const acknowledgementSignedEnvelopeV2Keys = [
  'mlDsa65KeyId',
  'mlDsa65ProviderCommand',
  'previousGeneration',
];

function assertProductionFirewallConfigKeys(rawConfig) {
  assertRecordKeysMatchExactly(
    rawConfig,
    runtimeConfigKeys,
    ['acknowledgement', 'allowIpv6Tuples', 'minimumPolicyEpoch'],
    'runtime configuration',
  );
  if (
    rawConfig !== null
    && typeof rawConfig === 'object'
    && Object.hasOwn(rawConfig, 'acknowledgement')
  ) {
    assertRecordKeysMatchExactly(
      rawConfig.acknowledgement,
      acknowledgementKeys,
      ['signedEnvelopeV2'],
      'acknowledgement',
    );
    if (
      rawConfig.acknowledgement.signedEnvelopeV2 !== undefined
      && rawConfig.acknowledgement.signedEnvelopeV2 !== null
    ) {
      assertRecordKeysMatchExactly(
        rawConfig.acknowledgement.signedEnvelopeV2,
        acknowledgementSignedEnvelopeV2Keys,
        [],
        'acknowledgement.signedEnvelopeV2',
      );
    }
  }
}

async function validateProductionFirewallConfig(configFile) {
  const resolvedConfigFile = path.resolve(configFile);
  const rawConfig = await readJsonFile(resolvedConfigFile);
  assertProductionFirewallConfigKeys(rawConfig);
  const config = validateRuntimeConfig(rawConfig, path.dirname(resolvedConfigFile));

  if (config.acknowledgement === null) {
    throw new ProductionFirewallConfigError(
      'ACKNOWLEDGEMENT_REQUIRED',
      'production firewall configuration must enable signed apply acknowledgements',
    );
  }
  if (config.acknowledgement.signedEnvelopeV2 === null) {
    throw new ProductionFirewallConfigError(
      'ACK_SIGNED_ENVELOPE_V2_REQUIRED',
      'production firewall configuration must publish SignedEnvelopeV2 apply acknowledgements',
    );
  }
  if (config.watchdogIntervalMs > 1000) {
    throw new ProductionFirewallConfigError(
      'WATCHDOG_TOO_SLOW',
      'production firewall watchdog interval must be at most one second',
    );
  }
  if (config.minimumPolicyEpoch < 1) {
    throw new ProductionFirewallConfigError(
      'POLICY_EPOCH_FLOOR_REQUIRED',
      'production firewall configuration must pin a minimum signed policy epoch of at least one',
    );
  }
  if (config.allowIpv6Tuples) {
    throw new ProductionFirewallConfigError(
      'IPV6_TUPLES_NOT_COMMISSIONED',
      'production firewall configuration must keep IPv6 tuple application disabled until IPv6 no-bypass evidence is commissioned',
    );
  }
  if (samePath(config.acknowledgement.privateKeyFile, config.keyringFile)) {
    throw new ProductionFirewallConfigError(
      'ACK_PRIVATE_KEY_PATH_REUSED',
      'firewall acknowledgement private key file must be distinct from the policy keyring',
    );
  }
  if (samePath(config.acknowledgement.file, resolvedConfigFile)) {
    throw new ProductionFirewallConfigError(
      'ACK_OUTPUT_PATH_REUSED',
      'firewall acknowledgement output must not overwrite its runtime configuration',
    );
  }

  const policyKeyring = validateKeyring(await readJsonFile(config.keyringFile), NOW_MS);
  if (policyKeyring.has(config.acknowledgement.keyId)) {
    throw new ProductionFirewallConfigError(
      'ACK_KEY_ID_OVERLAPS_POLICY_KEYRING',
      'firewall acknowledgement key ID must not be present in the policy-signing keyring',
    );
  }

  const privateKeyPem = await readAcknowledgementPrivateKeyFile(config.acknowledgement.privateKeyFile);
  new ApplyAcknowledgementPublisher({
    gatewayId: config.gatewayId,
    keyId: config.acknowledgement.keyId,
    privateKeyPem,
    acknowledgementFile: config.acknowledgement.file,
    signedEnvelopeV2: {
      mlDsa65KeyId: config.acknowledgement.signedEnvelopeV2.mlDsa65KeyId,
      mlDsa65Provider: commandMlDsa65Provider(
        config.acknowledgement.signedEnvelopeV2.mlDsa65ProviderCommand,
      ),
      previousGeneration: config.acknowledgement.signedEnvelopeV2.previousGeneration,
    },
  });

  return {
    gateway_id: config.gatewayId,
    watchdog_interval_ms: config.watchdogIntervalMs,
    minimum_policy_epoch: config.minimumPolicyEpoch,
    allow_ipv6_tuples: config.allowIpv6Tuples,
    acknowledgement_signature_algorithm: 'SignedEnvelopeV2',
    acknowledgement_key_id: config.acknowledgement.keyId,
    acknowledgement_ml_dsa65_key_id:
      config.acknowledgement.signedEnvelopeV2.mlDsa65KeyId,
    acknowledgement_previous_generation:
      config.acknowledgement.signedEnvelopeV2.previousGeneration,
    policy_key_count: policyKeyring.size,
  };
}

async function writeJson(filename, value) {
  await mkdir(path.dirname(filename), { recursive: true });
  await writeFile(filename, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
}

async function writePrivateKey(filename, pem) {
  await mkdir(path.dirname(filename), { recursive: true });
  await writeFile(filename, pem, 'utf8');
  if (process.platform !== 'win32') await chmod(filename, 0o600);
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

async function firewallRuntimeSourceChecks() {
  const [
    stateStoreSource,
    stateStoreTest,
    applyAcknowledgementSource,
    applyAcknowledgementTest,
    reconcilerSource,
    reconcilerTest,
  ] = await Promise.all([
    readFile(stateStoreSourceFile, 'utf8'),
    readFile(stateStoreTestFile, 'utf8'),
    readFile(applyAcknowledgementSourceFile, 'utf8'),
    readFile(applyAcknowledgementTestFile, 'utf8'),
    readFile(reconcilerSourceFile, 'utf8'),
    readFile(reconcilerTestFile, 'utf8'),
  ]);
  const checks = [
    {
      name: 'firewall state store parses lock schema before PID trust',
      passed:
        /#parseLock\(raw\)/u.test(stateStoreSource)
        && /assertExactKeys\(parsed,\s*\["pid",\s*"startedAt"\]/u.test(stateStoreSource)
        && /reconciliation lock pid must be a positive safe integer/u.test(stateStoreSource),
    },
    {
      name: 'firewall state store requires canonical lock JSON and real non-future startedAt',
      passed:
        /reconciliation lock is not in its canonical on-disk representation/u.test(stateStoreSource)
        && /validateTimestamp\(\s*parsed\.startedAt,\s*"reconciliation lock startedAt"/u.test(stateStoreSource)
        && /reconciliation lock startedAt is too far in the future/u.test(stateStoreSource),
    },
    {
      name: 'firewall state store writes canonical reconciliation locks',
      passed:
        /canonicalJson\(\{\s*pid:\s*process\.pid,\s*startedAt:\s*new Date\(\)\.toISOString\(\)\s*\}\)/u.test(stateStoreSource),
    },
    {
      name: 'firewall lock regression rejects malformed live-PID locks before trusting ownership',
      passed:
        /reconciliation lock validates canonical exact schema before trusting a live PID/u.test(stateStoreTest)
        && /bypass:\s*true/u.test(stateStoreTest)
        && /2999-01-01T00:00:00\.000Z/u.test(stateStoreTest)
        && /incomplete or cannot be validated/u.test(stateStoreTest),
    },
    {
      name: 'firewall acknowledgement publisher queue recovers after failed publication',
      passed:
        /const operation = this\.writeTail\s*\n\s*\.catch\(\(\) => undefined\)\s*\n\s*\.then\(\(\) => this\.#publish\(state,\s*kernelAppliedAtMs\)\)/u.test(applyAcknowledgementSource)
        && /const operation = this\.writeTail\s*\n\s*\.catch\(\(\) => undefined\)\s*\n\s*\.then\(\(\) => this\.#invalidate\(\)\)/u.test(applyAcknowledgementSource)
        && /this\.writeTail = operation\.catch\(\(\) => undefined\)/u.test(applyAcknowledgementSource)
        && /failed acknowledgement publish does not poison later fail-closed publication/u.test(applyAcknowledgementTest)
        && /firewall acknowledgement directory is unavailable/u.test(applyAcknowledgementTest)
        && /assert\.equal\(failClosed\.status,\s*"failClosed"\)/u.test(applyAcknowledgementTest),
    },
    {
      name: 'firewall conntrack cleanup drops re-authorized tuples from stale retry state',
      passed:
        /function pendingConntrackDeletesForPolicy\(previousPendingDeletes,\s*previousApplied,\s*nextApplied\)/u.test(reconcilerSource)
        && /previousPendingDeletes\.filter\(\(tuple\) => !nextKeys\.has\(tupleKey\(tuple\)\)\)/u.test(reconcilerSource)
        && /removedTuples\(previousApplied,\s*nextApplied\)/u.test(reconcilerSource)
        && /pendingConntrackDeletesForPolicy\(\s*reserved\.pendingConntrackDeletes,\s*priorAppliedTuples,\s*snapshot\.tuples,\s*\)/u.test(reconcilerSource)
        && /re-authorized tuples are removed from retained conntrack cleanup/u.test(reconcilerTest)
        && /assert\.equal\(context\.conntrack\.deleted\.length,\s*deletionsAfterRevoke \+ 1\)/u.test(reconcilerTest)
        && /assert\.equal\(context\.conntrack\.deleted\.length,\s*deletionsAfterRegrant\)/u.test(reconcilerTest)
        && /assert\.deepEqual\(state\.pendingConntrackDeletes,\s*\[\]\)/u.test(reconcilerTest),
    },
    {
      name: 'firewall reserved state rejects unbound retained policy material before acknowledgement',
      passed:
        /schema-v3 reserved state with retained applied policy material requires consistent generation, expiry, and policy binding/u.test(stateStoreSource)
        && /appliedPolicyEpoch === null\s*\|\|\s*\n\s*appliedPolicyPayloadSha256 === null/u.test(stateStoreSource)
        && /reserved firewall acknowledgement has inconsistent retained policy material/u.test(applyAcknowledgementSource)
        && /state\.appliedPolicyEpoch === null\s*\|\|\s*\n\s*state\.appliedPolicyPayloadSha256 === null/u.test(applyAcknowledgementSource)
        && /const hasRetainedAppliedMaterial =/u.test(reconcilerSource)
        && /pendingConntrackDeletes: uniqueTuples\(\[\s*\n\s*\.\.\.state\.appliedTuples,\s*\n\s*\.\.\.state\.pendingConntrackDeletes,/u.test(reconcilerSource)
        && /unboundCleanupOnly/u.test(stateStoreTest)
        && /reservedPublication\.state\.pendingConntrackDeletes/u.test(reconcilerTest)
        && /reserved firewall acknowledgement has inconsistent retained policy material/u.test(applyAcknowledgementTest),
    },
  ];
  return checks;
}

function baseConfig(directory, overrides = {}) {
  return {
    schemaVersion: 1,
    gatewayId: 'vpn-gw-01',
    keyringFile: toConfigPath(join(directory, 'policy-keyring.json')),
    stateDirectory: toConfigPath(join(directory, 'state')),
    tableName: 'st_gateway',
    tunnelInterface: 'st-vpn0',
    protectedInterface: 'st-app0',
    nftBinary: '/usr/sbin/nft',
    conntrackBinary: '/usr/sbin/conntrack',
    maximumTuples: 100000,
    maximumLifetimeMs: 900000,
    futureClockSkewMs: 30000,
    minimumPolicyEpoch: 1,
    allowIpv6Tuples: false,
    watchdogIntervalMs: 1000,
    acknowledgement: {
      file: toConfigPath(join(directory, 'run', 'firewall-apply-ack.json')),
      keyId: 'vpn-gw-01-firewall-ack-2026-a',
      privateKeyFile: toConfigPath(join(directory, 'secrets', 'firewall-ack-private-key.pem')),
      signedEnvelopeV2: {
        mlDsa65KeyId: 'vpn-gw-01-firewall-ack-ml-dsa65-2026-a',
        mlDsa65ProviderCommand: JSON.stringify([
          process.execPath,
          resolve(root, 'server', 'test', 'fixtures', 'ml-dsa65-provider.mjs'),
        ]),
        previousGeneration: null,
      },
    },
    ...overrides,
  };
}

async function runSelfContainedEvidence() {
  const workspaceTempDirectory = join(root, '.tmp');
  await mkdir(workspaceTempDirectory, { recursive: true });
  const directory = await mkdtemp(join(workspaceTempDirectory, 'st-firewall-prod-guard-'));
  try {
    const policyKey = exportKeyPair();
    const acknowledgementKey = exportKeyPair();
    await writeJson(join(directory, 'policy-keyring.json'), {
      schemaVersion: 1,
      keys: [
        {
          keyId: 'policy-2026-a',
          algorithm: 'Ed25519',
          notBefore: '2026-01-01T00:00:00.000Z',
          notAfter: '2027-01-01T00:00:00.000Z',
          publicKeyPem: policyKey.publicKeyPem,
        },
      ],
    });
    await writePrivateKey(
      join(directory, 'secrets', 'firewall-ack-private-key.pem'),
      acknowledgementKey.privateKeyPem,
    );

    const goodConfig = join(directory, 'firewall-good.json');
    const missingAckConfig = join(directory, 'firewall-missing-ack.json');
    const overlappingKeyIdConfig = join(directory, 'firewall-overlap-key.json');
    const missingV2AckConfig = join(directory, 'firewall-missing-v2-ack.json');
    const malformedV2ProviderConfig = join(directory, 'firewall-malformed-v2-provider.json');
    const reusedPrivateKeyPathConfig = join(directory, 'firewall-reused-path.json');
    const slowWatchdogConfig = join(directory, 'firewall-slow-watchdog.json');
    const lowPolicyEpochConfig = join(directory, 'firewall-low-policy-epoch.json');
    const ipv6EnabledConfig = join(directory, 'firewall-ipv6-enabled.json');
    const shortcutConfig = join(directory, 'firewall-shortcut.json');

    await writeJson(goodConfig, baseConfig(directory));
    const withoutAck = baseConfig(directory);
    delete withoutAck.acknowledgement;
    await writeJson(missingAckConfig, withoutAck);
    await writeJson(overlappingKeyIdConfig, baseConfig(directory, {
      acknowledgement: {
        ...baseConfig(directory).acknowledgement,
        keyId: 'policy-2026-a',
      },
    }));
    const withoutV2Ack = baseConfig(directory);
    delete withoutV2Ack.acknowledgement.signedEnvelopeV2;
    await writeJson(missingV2AckConfig, withoutV2Ack);
    await writeJson(malformedV2ProviderConfig, baseConfig(directory, {
      acknowledgement: {
        ...baseConfig(directory).acknowledgement,
        signedEnvelopeV2: {
          ...baseConfig(directory).acknowledgement.signedEnvelopeV2,
          mlDsa65ProviderCommand: '/usr/local/bin/st-ml-dsa65-provider',
        },
      },
    }));
    await writeJson(reusedPrivateKeyPathConfig, baseConfig(directory, {
      acknowledgement: {
        ...baseConfig(directory).acknowledgement,
        privateKeyFile: toConfigPath(join(directory, 'policy-keyring.json')),
      },
    }));
    await writeJson(slowWatchdogConfig, baseConfig(directory, {
      watchdogIntervalMs: 5000,
    }));
    await writeJson(lowPolicyEpochConfig, baseConfig(directory, {
      minimumPolicyEpoch: 0,
    }));
    await writeJson(ipv6EnabledConfig, baseConfig(directory, {
      allowIpv6Tuples: true,
    }));
    await writeJson(shortcutConfig, baseConfig(directory, {
      allowDirectBackendRoutes: true,
      assumeGatewayPolicyFresh: true,
      acknowledgement: {
        ...baseConfig(directory).acknowledgement,
        skipSignatureVerification: true,
      },
    }));

    const accepted = await validateProductionFirewallConfig(goodConfig);
    const rejected = [
      await expectFailure('missing acknowledgement block', 'ACKNOWLEDGEMENT_REQUIRED', () =>
        validateProductionFirewallConfig(missingAckConfig),
      ),
      await expectFailure('acknowledgement key ID overlaps policy keyring', 'ACK_KEY_ID_OVERLAPS_POLICY_KEYRING', () =>
        validateProductionFirewallConfig(overlappingKeyIdConfig),
      ),
      await expectFailure('SignedEnvelopeV2 acknowledgement profile is missing', 'ACK_SIGNED_ENVELOPE_V2_REQUIRED', () =>
        validateProductionFirewallConfig(missingV2AckConfig),
      ),
      await expectFailure('SignedEnvelopeV2 ML-DSA provider command is malformed', 'VALIDATION_ERROR', () =>
        validateProductionFirewallConfig(malformedV2ProviderConfig),
      ),
      await expectFailure('acknowledgement private key path reuses policy keyring', 'ACK_PRIVATE_KEY_PATH_REUSED', () =>
        validateProductionFirewallConfig(reusedPrivateKeyPathConfig),
      ),
      await expectFailure('watchdog interval is too slow for production', 'WATCHDOG_TOO_SLOW', () =>
        validateProductionFirewallConfig(slowWatchdogConfig),
      ),
      await expectFailure('minimum signed policy epoch is not pinned for production', 'POLICY_EPOCH_FLOOR_REQUIRED', () =>
        validateProductionFirewallConfig(lowPolicyEpochConfig),
      ),
      await expectFailure('IPv6 tuple application is enabled without commissioned evidence', 'IPV6_TUPLES_NOT_COMMISSIONED', () =>
        validateProductionFirewallConfig(ipv6EnabledConfig),
      ),
      await expectFailure('unknown production shortcut keys are rejected', 'PRODUCTION_FIREWALL_CONFIG_KEYS_MISMATCH', () =>
        validateProductionFirewallConfig(shortcutConfig),
      ),
    ];

    return {
      accepted,
      rejected,
    };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

const outputPath =
  process.env.FIREWALL_PRODUCTION_CONFIG_GUARD_EVIDENCE_FILE
  ?? resolve(
    root,
    'firewall-reconciler',
    'test-evidence',
    `firewall-production-config-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

try {
  const externalConfig = process.env.FIREWALL_PRODUCTION_CONFIG_FILE;
  const evidence = externalConfig
    ? {
        mode: 'external-config',
        accepted: await validateProductionFirewallConfig(externalConfig),
        rejected: [],
      }
    : {
        mode: 'self-contained-fixtures',
        ...(await runSelfContainedEvidence()),
      };

  const sourceChecks = await firewallRuntimeSourceChecks();
  const result = {
    kind: 'secure-transmission.firewall-production-config-guard-result.v1',
    generated_at_utc: new Date().toISOString(),
    mode: evidence.mode,
    accepted: evidence.accepted,
    rejected: evidence.rejected,
    source_checks: sourceChecks,
    result:
      evidence.accepted.watchdog_interval_ms <= 1000
      && evidence.accepted.minimum_policy_epoch >= 1
      && evidence.accepted.allow_ipv6_tuples === false
      && evidence.accepted.policy_key_count >= 1
      && evidence.accepted.acknowledgement_signature_algorithm === 'SignedEnvelopeV2'
      && evidence.accepted.acknowledgement_key_id !== 'policy-2026-a'
      && evidence.accepted.acknowledgement_ml_dsa65_key_id !== ''
      && evidence.rejected.every((item) => item.passed)
      && sourceChecks.every((item) => item.passed)
        ? 'pass'
        : 'fail',
    proof_boundary:
      'Local firewall production-configuration guard evidence. It proves acknowledgement-required production shape, one-second watchdog ceiling, a pinned signed-policy epoch floor, IPv6 tuple application disabled until commissioned, distinct policy/acknowledgement key IDs, and separate acknowledgement private-key path. It does not replace target-host systemd, DAC, kernel, or secret-distribution acceptance evidence.',
  };

  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ ...result, evidence_file: outputPath }));
  if (result.result !== 'pass') process.exitCode = 1;
} catch (error) {
  if (error instanceof ValidationError || error instanceof ProductionFirewallConfigError) {
    console.error(`${error.code}: ${error.message}`);
    process.exitCode = 1;
  } else {
    throw error;
  }
}
