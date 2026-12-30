import { readFile } from 'node:fs/promises';
import { posix as posixPath } from 'node:path';
import { parseMlDsa65ProviderCommandSpec } from '../../shared/ml-dsa65-command-provider.mjs';
import {
  GATEWAY_ID_PATTERN,
  ipv4ToInteger,
  isUsableHost,
  parseIpv4Cidr,
  requireAbsolutePosixPath,
  requireExactKeys,
  requireInteger,
  requirePlainObject,
  requireString,
} from './validation.mjs';
import { GatewayAgentError } from './errors.mjs';

const DNS_NAME_PATTERN = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/u;
const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;

function deepFreeze(value) {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
}

function parseBroker(value) {
  requirePlainObject(value, 'broker');
  requireExactKeys(value, [
    'baseUrl',
    'serverName',
    'caFile',
    'clientCertificateFile',
    'clientKeyFile',
    'bearerTokenFile',
    'requestTimeoutMs',
  ], [], 'broker');
  requireString(value.baseUrl, 'broker.baseUrl', { min: 12, max: 2048 });
  let baseUrl;
  try {
    baseUrl = new URL(value.baseUrl);
  } catch {
    throw new GatewayAgentError('INVALID_CONFIG', 'broker.baseUrl must be an HTTPS URL');
  }
  if (
    baseUrl.protocol !== 'https:'
    || baseUrl.username
    || baseUrl.password
    || baseUrl.search
    || baseUrl.hash
    || baseUrl.pathname !== '/api/v1/'
  ) {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'broker.baseUrl must be an HTTPS /api/v1/ base URL without credentials, query, or fragment',
    );
  }
  const serverName = requireString(
    value.serverName,
    'broker.serverName',
    { min: 1, max: 253, pattern: DNS_NAME_PATTERN },
  ).toLowerCase();
  if (baseUrl.hostname.toLowerCase() !== serverName) {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'broker.serverName must exactly match broker.baseUrl host after canonical lowercase normalization',
    );
  }
  return {
    baseUrl: baseUrl.href,
    serverName,
    caFile: requireAbsolutePosixPath(value.caFile, 'broker.caFile'),
    clientCertificateFile: requireAbsolutePosixPath(
      value.clientCertificateFile,
      'broker.clientCertificateFile',
    ),
    clientKeyFile: requireAbsolutePosixPath(value.clientKeyFile, 'broker.clientKeyFile'),
    bearerTokenFile: requireAbsolutePosixPath(value.bearerTokenFile, 'broker.bearerTokenFile'),
    requestTimeoutMs: requireInteger(value.requestTimeoutMs, 'broker.requestTimeoutMs', 1000, 30_000),
  };
}

function parseManagement(value) {
  requirePlainObject(value, 'management');
  requireExactKeys(value, ['socketPath', 'socketOwnerUid', 'passwordFile', 'blockTimeoutMs'], [], 'management');
  const socketPath = requireAbsolutePosixPath(value.socketPath, 'management.socketPath', 100);
  return {
    socketPath,
    socketOwnerUid: requireInteger(value.socketOwnerUid, 'management.socketOwnerUid', 0, 4_294_967_295),
    passwordFile: requireAbsolutePosixPath(value.passwordFile, 'management.passwordFile'),
    blockTimeoutMs: requireInteger(value.blockTimeoutMs, 'management.blockTimeoutMs', 1000, 15_000),
  };
}

function parseStrongSwan(value) {
  requirePlainObject(value, 'strongSwan');
  requireExactKeys(value, [
    'viciSocketPath',
    'viciSocketOwnerUid',
    'admissionSocketPath',
    'swanctlPath',
    'xfrmInterfaceName',
    'xfrmInterfaceId',
    'classicalSecurityProfileId',
    'pqcSecurityProfileId',
    'eventBlockTimeoutMs',
  ], ['networkAdmission'], 'strongSwan');
  const xfrmInterfaceName = requireString(
    value.xfrmInterfaceName,
    'strongSwan.xfrmInterfaceName',
    { min: 1, max: 15, pattern: /^[A-Za-z0-9_.:-]+$/u },
  );
  let networkAdmission = null;
  if (value.networkAdmission !== undefined && value.networkAdmission !== null) {
    requirePlainObject(value.networkAdmission, 'strongSwan.networkAdmission');
    requireExactKeys(value.networkAdmission, [
      'listenAddress',
      'listenPort',
      'serverIdentity',
      'serverCertificateFile',
      'serverKeyFile',
      'clientCaFile',
    ], [], 'strongSwan.networkAdmission');
    const listenAddress = requireString(
      value.networkAdmission.listenAddress,
      'strongSwan.networkAdmission.listenAddress',
      { min: 7, max: 15 },
    );
    ipv4ToInteger(listenAddress, 'strongSwan.networkAdmission.listenAddress');
    const rawServerIdentity = requireString(
      value.networkAdmission.serverIdentity,
      'strongSwan.networkAdmission.serverIdentity',
      { min: 1, max: 253 },
    );
    let serverIdentity;
    if (/^[0-9.]+$/u.test(rawServerIdentity)) {
      ipv4ToInteger(
        rawServerIdentity,
        'strongSwan.networkAdmission.serverIdentity',
      );
      serverIdentity = rawServerIdentity;
    } else if (!DNS_NAME_PATTERN.test(rawServerIdentity)) {
      throw new GatewayAgentError(
        'INVALID_CONFIG',
        'strongSwan.networkAdmission.serverIdentity must be one exact IPv4 address or DNS name without wildcards',
      );
    } else {
      serverIdentity = rawServerIdentity.toLowerCase();
    }
    networkAdmission = Object.freeze({
      listenAddress,
      listenPort: requireInteger(
        value.networkAdmission.listenPort,
        'strongSwan.networkAdmission.listenPort',
        1,
        65_535,
      ),
      serverIdentity,
      serverCertificateFile: requireAbsolutePosixPath(
        value.networkAdmission.serverCertificateFile,
        'strongSwan.networkAdmission.serverCertificateFile',
      ),
      serverKeyFile: requireAbsolutePosixPath(
        value.networkAdmission.serverKeyFile,
        'strongSwan.networkAdmission.serverKeyFile',
      ),
      clientCaFile: requireAbsolutePosixPath(
        value.networkAdmission.clientCaFile,
        'strongSwan.networkAdmission.clientCaFile',
      ),
    });
  }
  return {
    viciSocketPath: requireAbsolutePosixPath(value.viciSocketPath, 'strongSwan.viciSocketPath', 120),
    viciSocketOwnerUid: requireInteger(value.viciSocketOwnerUid, 'strongSwan.viciSocketOwnerUid', 0, 4_294_967_295),
    admissionSocketPath: requireAbsolutePosixPath(value.admissionSocketPath, 'strongSwan.admissionSocketPath', 120),
    swanctlPath: requireAbsolutePosixPath(value.swanctlPath, 'strongSwan.swanctlPath'),
    xfrmInterfaceName,
    xfrmInterfaceId: requireInteger(value.xfrmInterfaceId, 'strongSwan.xfrmInterfaceId', 0, 4_294_967_295),
    classicalSecurityProfileId: requireString(
      value.classicalSecurityProfileId,
      'strongSwan.classicalSecurityProfileId',
      { min: 3, max: 100, pattern: IDENTIFIER_PATTERN },
    ),
    pqcSecurityProfileId: requireString(
      value.pqcSecurityProfileId,
      'strongSwan.pqcSecurityProfileId',
      { min: 3, max: 100, pattern: IDENTIFIER_PATTERN },
    ),
    eventBlockTimeoutMs: requireInteger(value.eventBlockTimeoutMs, 'strongSwan.eventBlockTimeoutMs', 1000, 15_000),
    networkAdmission,
  };
}

function parsePool(value) {
  requirePlainObject(value, 'pool');
  requireExactKeys(value, ['cidr', 'serverIp', 'reservedIps'], [], 'pool');
  const cidr = parseIpv4Cidr(value.cidr, 'pool.cidr');
  const serverIpInteger = ipv4ToInteger(value.serverIp, 'pool.serverIp');
  if (!isUsableHost(serverIpInteger, cidr)) {
    throw new GatewayAgentError('INVALID_CONFIG', 'pool.serverIp must be a usable host inside pool.cidr');
  }
  if (!Array.isArray(value.reservedIps) || value.reservedIps.length > 1024) {
    throw new GatewayAgentError('INVALID_CONFIG', 'pool.reservedIps must contain at most 1024 addresses');
  }
  const reserved = new Set([value.serverIp]);
  for (const ip of value.reservedIps) {
    const integer = ipv4ToInteger(ip, 'pool.reservedIps entry');
    if (!isUsableHost(integer, cidr)) {
      throw new GatewayAgentError('INVALID_CONFIG', 'Every reserved IP must be a usable host inside pool.cidr');
    }
    if (reserved.has(ip)) throw new GatewayAgentError('INVALID_CONFIG', 'pool.reservedIps must be unique');
    reserved.add(ip);
  }
  return {
    cidr: cidr.text,
    prefix: cidr.prefix,
    network: cidr.network.toString(),
    broadcast: cidr.broadcast.toString(),
    netmask: cidr.netmask,
    serverIp: value.serverIp,
    reservedIps: [...reserved].sort(),
  };
}

function parsePolicyDelivery(value) {
  requirePlainObject(value, 'policyDelivery');
  requireExactKeys(value, [
    'runtimeDirectory',
    'inboxFile',
    'pollIntervalMs',
    'maxStalenessMs',
    'maximumResponseBytes',
  ], ['acknowledgement'], 'policyDelivery');
  const runtimeDirectory = requireAbsolutePosixPath(
    value.runtimeDirectory,
    'policyDelivery.runtimeDirectory',
  );
  const inboxFile = requireAbsolutePosixPath(value.inboxFile, 'policyDelivery.inboxFile');
  if (
    posixPath.normalize(runtimeDirectory) !== runtimeDirectory
    || posixPath.normalize(inboxFile) !== inboxFile
    || posixPath.dirname(inboxFile) !== runtimeDirectory
    || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json$/u.test(posixPath.basename(inboxFile))
  ) {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'policyDelivery.inboxFile must be one normalized JSON file directly inside runtimeDirectory',
    );
  }
  const pollIntervalMs = requireInteger(
    value.pollIntervalMs,
    'policyDelivery.pollIntervalMs',
    1000,
    60_000,
  );
  const maxStalenessMs = requireInteger(
    value.maxStalenessMs,
    'policyDelivery.maxStalenessMs',
    10_000,
    300_000,
  );
  if (maxStalenessMs < pollIntervalMs * 2) {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'policyDelivery.maxStalenessMs must allow at least two policy poll intervals',
    );
  }
  let acknowledgement = null;
  if (
    value.acknowledgement !== undefined
    && value.acknowledgement !== null
  ) {
    requirePlainObject(value.acknowledgement, 'policyDelivery.acknowledgement');
    const hasSignedEnvelopeV2 = Object.hasOwn(
      value.acknowledgement,
      'signedEnvelopeV2',
    );
    requireExactKeys(value.acknowledgement, [
      'file',
      'keyringFile',
      'pollIntervalMs',
      'maximumStalenessMs',
      'waitTimeoutMs',
      'futureClockSkewMs',
    ], hasSignedEnvelopeV2 ? ['signedEnvelopeV2'] : [], 'policyDelivery.acknowledgement');
    const file = requireAbsolutePosixPath(
      value.acknowledgement.file,
      'policyDelivery.acknowledgement.file',
    );
    const keyringFile = requireAbsolutePosixPath(
      value.acknowledgement.keyringFile,
      'policyDelivery.acknowledgement.keyringFile',
    );
    if (
      posixPath.normalize(file) !== file
      || posixPath.normalize(keyringFile) !== keyringFile
      || file === inboxFile
      || file.startsWith(`${runtimeDirectory}/`)
    ) {
      throw new GatewayAgentError(
        'INVALID_CONFIG',
        'policyDelivery.acknowledgement.file must be outside the gateway-agent-owned policy runtime directory',
      );
    }
    const acknowledgementPollIntervalMs = requireInteger(
      value.acknowledgement.pollIntervalMs,
      'policyDelivery.acknowledgement.pollIntervalMs',
      100,
      5000,
    );
    const acknowledgementMaximumStalenessMs = requireInteger(
      value.acknowledgement.maximumStalenessMs,
      'policyDelivery.acknowledgement.maximumStalenessMs',
      1000,
      30_000,
    );
    if (
      acknowledgementMaximumStalenessMs
      < acknowledgementPollIntervalMs * 3
    ) {
      throw new GatewayAgentError(
        'INVALID_CONFIG',
        'Firewall acknowledgement maximumStalenessMs must allow at least three acknowledgement poll intervals',
      );
    }
    acknowledgement = {
      file,
      keyringFile,
      pollIntervalMs: acknowledgementPollIntervalMs,
      maximumStalenessMs: acknowledgementMaximumStalenessMs,
      waitTimeoutMs: requireInteger(
        value.acknowledgement.waitTimeoutMs,
        'policyDelivery.acknowledgement.waitTimeoutMs',
        1000,
        30_000,
      ),
      futureClockSkewMs: requireInteger(
        value.acknowledgement.futureClockSkewMs,
        'policyDelivery.acknowledgement.futureClockSkewMs',
        0,
        30_000,
      ),
      signedEnvelopeV2: hasSignedEnvelopeV2
        ? parseAcknowledgementSignedEnvelopeV2(
            value.acknowledgement.signedEnvelopeV2,
          )
        : null,
    };
  }
  return {
    runtimeDirectory,
    inboxFile,
    pollIntervalMs,
    maxStalenessMs,
    maximumResponseBytes: requireInteger(
      value.maximumResponseBytes,
      'policyDelivery.maximumResponseBytes',
      16_000_000,
      20_000_000,
    ),
    acknowledgement,
  };
}

function parseAcknowledgementSignedEnvelopeV2(value) {
  requirePlainObject(
    value,
    'policyDelivery.acknowledgement.signedEnvelopeV2',
  );
  requireExactKeys(
    value,
    [
      'acceptedMlDsa65KeyIds',
      'minimumGenerationExclusive',
      'mlDsa65ProviderCommand',
      'mode',
    ],
    [],
    'policyDelivery.acknowledgement.signedEnvelopeV2',
  );
  if (value.mode !== 'migration' && value.mode !== 'ga') {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'policyDelivery.acknowledgement.signedEnvelopeV2.mode must be migration or ga',
    );
  }
  const mlDsa65ProviderCommand = requireString(
    value.mlDsa65ProviderCommand,
    'policyDelivery.acknowledgement.signedEnvelopeV2.mlDsa65ProviderCommand',
    { min: 1, max: 4096 },
  );
  try {
    parseMlDsa65ProviderCommandSpec(mlDsa65ProviderCommand);
  } catch (error) {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'policyDelivery.acknowledgement.signedEnvelopeV2.mlDsa65ProviderCommand must be a JSON string array',
      { cause: error },
    );
  }
  if (
    !Array.isArray(value.acceptedMlDsa65KeyIds)
    || value.acceptedMlDsa65KeyIds.length < 1
    || value.acceptedMlDsa65KeyIds.length > 16
    || value.acceptedMlDsa65KeyIds.some((keyId) =>
      typeof keyId !== 'string' || !IDENTIFIER_PATTERN.test(keyId))
  ) {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'policyDelivery.acknowledgement.signedEnvelopeV2.acceptedMlDsa65KeyIds is invalid',
    );
  }
  return Object.freeze({
    mode: value.mode,
    mlDsa65ProviderCommand,
    acceptedMlDsa65KeyIds: Object.freeze([
      ...value.acceptedMlDsa65KeyIds,
    ]),
    minimumGenerationExclusive: requireInteger(
      value.minimumGenerationExclusive,
      'policyDelivery.acknowledgement.signedEnvelopeV2.minimumGenerationExclusive',
      0,
      Number.MAX_SAFE_INTEGER,
    ),
  });
}

function parseRuntimeHeartbeat(value) {
  requirePlainObject(value, 'runtimeHeartbeat');
  requireExactKeys(
    value,
    ['intervalMs', 'maximumLeaseMs', 'maximumSessions'],
    [],
    'runtimeHeartbeat',
  );
  const intervalMs = requireInteger(
    value.intervalMs,
    'runtimeHeartbeat.intervalMs',
    1000,
    30_000,
  );
  const maximumLeaseMs = requireInteger(
    value.maximumLeaseMs,
    'runtimeHeartbeat.maximumLeaseMs',
    5000,
    120_000,
  );
  if (maximumLeaseMs < intervalMs * 2) {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'runtimeHeartbeat.maximumLeaseMs must allow at least two heartbeat intervals',
    );
  }
  return {
    intervalMs,
    maximumLeaseMs,
    maximumSessions: requireInteger(
      value.maximumSessions,
      'runtimeHeartbeat.maximumSessions',
      1,
      1_000_000,
    ),
  };
}

export function validateConfig(value) {
  requirePlainObject(value, 'config');
  const required = [
    'version',
    'gatewayId',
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
  requireExactKeys(value, required, ['management', 'runtimeHeartbeat', 'strongSwan'], 'config');
  if (value.version !== 1) throw new GatewayAgentError('INVALID_CONFIG', 'config.version must be 1');
  requireString(value.gatewayId, 'gatewayId', { min: 3, max: 100, pattern: GATEWAY_ID_PATTERN });
  const heartbeatIntervalMs = requireInteger(
    value.heartbeatIntervalMs,
    'heartbeatIntervalMs',
    5000,
    120_000,
  );
  const revocationPollIntervalMs = requireInteger(
    value.revocationPollIntervalMs,
    'revocationPollIntervalMs',
    1000,
    30_000,
  );
  const revocationMaxStalenessMs = requireInteger(
    value.revocationMaxStalenessMs,
    'revocationMaxStalenessMs',
    10_000,
    300_000,
  );
  if (revocationMaxStalenessMs < revocationPollIntervalMs * 2) {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'revocationMaxStalenessMs must allow at least two revocation poll intervals',
    );
  }
  const management = value.management === undefined ? null : parseManagement(value.management);
  const strongSwan = value.strongSwan === undefined ? null : parseStrongSwan(value.strongSwan);
  if ((management === null) === (strongSwan === null)) {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'Exactly one tunnel transport configuration is required: strongSwan or legacy management',
    );
  }
  const broker = parseBroker(value.broker);
  if (strongSwan !== null && strongSwan.networkAdmission !== null) {
    const credentialPaths = [
      ['broker.caFile', broker.caFile],
      ['broker.clientCertificateFile', broker.clientCertificateFile],
      ['broker.clientKeyFile', broker.clientKeyFile],
      ['broker.bearerTokenFile', broker.bearerTokenFile],
      [
        'strongSwan.networkAdmission.serverCertificateFile',
        strongSwan.networkAdmission.serverCertificateFile,
      ],
      [
        'strongSwan.networkAdmission.serverKeyFile',
        strongSwan.networkAdmission.serverKeyFile,
      ],
      [
        'strongSwan.networkAdmission.clientCaFile',
        strongSwan.networkAdmission.clientCaFile,
      ],
    ];
    const labelsByPath = new Map();
    for (const [label, path] of credentialPaths) {
      const previous = labelsByPath.get(path);
      if (previous !== undefined) {
        throw new GatewayAgentError(
          'INVALID_CONFIG',
          `${label} must not reuse the credential file configured by ${previous}`,
        );
      }
      labelsByPath.set(path, label);
    }
  }
  const pool = parsePool(value.pool);
  const policyDelivery = parsePolicyDelivery(value.policyDelivery);
  const maxConcurrentAuthorizations = requireInteger(
    value.maxConcurrentAuthorizations,
    'maxConcurrentAuthorizations',
    1,
    2000,
  );
  const runtimeHeartbeat =
    value.runtimeHeartbeat === undefined || value.runtimeHeartbeat === null
      ? null
      : parseRuntimeHeartbeat(value.runtimeHeartbeat);
  if (strongSwan !== null && policyDelivery.acknowledgement === null) {
    throw new GatewayAgentError('INVALID_CONFIG', 'strongSwan requires authenticated firewall policyDelivery.acknowledgement');
  }
  if (
    runtimeHeartbeat !== null
    && policyDelivery.acknowledgement === null
  ) {
    throw new GatewayAgentError(
      'INVALID_CONFIG',
      'runtimeHeartbeat requires authenticated firewall policy acknowledgement',
    );
  }
  if (runtimeHeartbeat !== null) {
    const allocatableAddresses =
      BigInt(pool.broadcast)
      - BigInt(pool.network)
      - 1n
      - BigInt(pool.reservedIps.length);
    if (BigInt(runtimeHeartbeat.maximumSessions) > allocatableAddresses) {
      throw new GatewayAgentError(
        'INVALID_CONFIG',
        'runtimeHeartbeat.maximumSessions exceeds the allocatable tunnel address pool',
      );
    }
    if (maxConcurrentAuthorizations > runtimeHeartbeat.maximumSessions) {
      throw new GatewayAgentError(
        'INVALID_CONFIG',
        'maxConcurrentAuthorizations must not exceed runtimeHeartbeat.maximumSessions',
      );
    }
  }
  return deepFreeze({
    version: 1,
    gatewayId: value.gatewayId,
    tunnelTransport: strongSwan === null ? 'legacy-openvpn-management' : 'strongswan-ikev2',
    management,
    strongSwan,
    broker,
    pool,
    policyDelivery,
    runtimeHeartbeat,
    stateFile: requireAbsolutePosixPath(value.stateFile, 'stateFile'),
    heartbeatIntervalMs,
    revocationPollIntervalMs,
    revocationMaxStalenessMs,
    revocationPageSize: requireInteger(value.revocationPageSize, 'revocationPageSize', 1, 1000),
    maxConcurrentAuthorizations,
    establishmentTimeoutMs: requireInteger(value.establishmentTimeoutMs, 'establishmentTimeoutMs', 5000, 120_000),
  });
}

export async function loadConfigFile(path) {
  requireAbsolutePosixPath(path, 'config path');
  let text;
  try {
    text = await readFile(path, { encoding: 'utf8' });
  } catch (error) {
    throw new GatewayAgentError('CONFIG_READ_FAILED', 'Unable to read gateway agent configuration', { cause: error });
  }
  if (Buffer.byteLength(text, 'utf8') > 65_536) {
    throw new GatewayAgentError('INVALID_CONFIG', 'Configuration exceeds 64 KiB');
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new GatewayAgentError('INVALID_CONFIG', 'Configuration is not valid JSON', { cause: error });
  }
  return validateConfig(parsed);
}
