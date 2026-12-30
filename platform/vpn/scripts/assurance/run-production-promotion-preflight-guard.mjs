import { createHash } from 'node:crypto';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    siteValuesPath: undefined,
    dossierPath: undefined,
    externalAccessContractPath: undefined,
    offlineLockPath: undefined,
    manifestPath: undefined,
    siteWorkbookPath: undefined,
    outputPath: undefined,
    requireNoSentinels: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--site-values') {
      index += 1;
      if (!argv[index]) throw new Error('--site-values requires a path');
      options.siteValuesPath = resolve(argv[index]);
    } else if (arg === '--dossier') {
      index += 1;
      if (!argv[index]) throw new Error('--dossier requires a path');
      options.dossierPath = resolve(argv[index]);
    } else if (arg === '--external-access-contract') {
      index += 1;
      if (!argv[index]) throw new Error('--external-access-contract requires a path');
      options.externalAccessContractPath = resolve(argv[index]);
    } else if (arg === '--offline-lock') {
      index += 1;
      if (!argv[index]) throw new Error('--offline-lock requires a path');
      options.offlineLockPath = resolve(argv[index]);
    } else if (arg === '--manifest') {
      index += 1;
      if (!argv[index]) throw new Error('--manifest requires a path');
      options.manifestPath = resolve(argv[index]);
    } else if (arg === '--site-workbook') {
      index += 1;
      if (!argv[index]) throw new Error('--site-workbook requires a path');
      options.siteWorkbookPath = resolve(argv[index]);
    } else if (arg === '--output') {
      index += 1;
      if (!argv[index]) throw new Error('--output requires a path');
      options.outputPath = resolve(argv[index]);
    } else if (arg === '--require-no-sentinels') {
      options.requireNoSentinels = true;
    } else if (!arg.startsWith('--') && options.outputPath === undefined) {
      options.outputPath = resolve(arg);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  return options;
}

const options = parseArgs(process.argv.slice(2));

const files = {
  siteValuesExample: resolve(root, 'deploy', 'kubernetes', 'site-values.example.yaml'),
  dossierExample: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json'),
  externalAccessContractExample: resolve(root, 'deploy', 'kubernetes', 'external-access', 'external-access-commissioning.example.json'),
  offlineLockExample: resolve(root, 'deploy', 'kubernetes', 'offline', 'artifacts.lock.example.tsv'),
  chartValues: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.yaml'),
  chartSchema: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.schema.json'),
  chartHelpers: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', '_helpers.tpl'),
  apiDeployment: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'api-deployment.yaml'),
  webDeployment: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'web-deployment.yaml'),
  validateSiteValues: resolve(root, 'deploy', 'kubernetes', 'validation', 'validate-site-values.sh'),
  installChart: resolve(root, 'deploy', 'kubernetes', 'offline', 'install-chart.sh'),
  productionGuard: resolve(root, 'deploy', 'kubernetes', 'validation', 'validate-production-guard.ps1'),
  productionDossierGuard: resolve(root, 'scripts', 'assurance', 'run-production-acceptance-dossier-guard.mjs'),
  productionDossierContract: resolve(root, 'scripts', 'assurance', 'production-dossier-contract.mjs'),
  localProofPack: resolve(root, 'scripts', 'assurance', 'run-local-proof-pack.ps1'),
  localProofPackSummaryVerifier: resolve(root, 'scripts', 'assurance', 'verify-local-proof-pack-summary.mjs'),
  manifestWriter: resolve(root, 'scripts', 'assurance', 'write-demo-evidence-manifest.ps1'),
  manifestVerifier: resolve(root, 'scripts', 'assurance', 'verify-demo-evidence-manifest.ps1'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
};
const sourceFileKeys = [
  'siteValuesExample',
  'dossierExample',
  'externalAccessContractExample',
  'offlineLockExample',
  'chartValues',
  'chartSchema',
  'chartHelpers',
  'apiDeployment',
  'webDeployment',
  'validateSiteValues',
  'installChart',
  'productionGuard',
  'productionDossierGuard',
  'productionDossierContract',
  'localProofPack',
  'localProofPackSummaryVerifier',
  'manifestWriter',
  'manifestVerifier',
  'kubernetesReadme',
  'endToEndGuide',
  'status',
];
const siteModeCheckedFileKeys = [
  ...sourceFileKeys,
  'siteValues',
  'dossier',
  'externalAccessContract',
  'offlineLock',
  'manifest',
  'siteWorkbook',
];
const contractSummaryKeys = [
  'source_requirements',
  'synthetic_binding_checks',
  'synthetic_negative_cases',
  'site_mode_enabled',
  'site_mode_checks',
];
const siteModeSummaryKeys = [
  'site_values',
  'dossier',
  'external_access_contract',
  'offline_lock',
  'manifest',
  'site_workbook',
  'manifest_sha256',
  'require_no_sentinels',
];

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `production-promotion-preflight-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function sha256Text(text) {
  return createHash('sha256').update(text).digest('hex');
}

function topLevelValue(yamlSource, key) {
  const pattern = new RegExp(`^${key}:\\s*(.+?)\\s*$`, 'mu');
  const match = pattern.exec(yamlSource);
  if (!match) return undefined;
  return match[1].replace(/^['"]|['"]$/gu, '');
}

function sectionSource(yamlSource, section) {
  const pattern = new RegExp(`^${section}:\\s*$([\\s\\S]*?)(?=^[A-Za-z0-9_]+:|(?![\\s\\S]))`, 'mu');
  return pattern.exec(yamlSource)?.[1] ?? '';
}

function sectionScalar(yamlSource, section, key) {
  const source = sectionSource(yamlSource, section);
  const pattern = new RegExp(`^\\s{2}${key}:\\s*(.+?)\\s*$`, 'mu');
  const match = pattern.exec(source);
  if (!match) return undefined;
  return match[1].replace(/^['"]|['"]$/gu, '');
}

function sectionKeyValues(yamlSource, section) {
  const source = sectionSource(yamlSource, section);
  const values = new Map();
  for (const match of source.matchAll(/^ {2}([A-Za-z0-9_]+):\s*(.+?)\s*$/gmu)) {
    values.set(match[1], match[2].replace(/^['"]|['"]$/gu, ''));
  }
  return values;
}

function sectionList(yamlSource, section, key) {
  const source = sectionSource(yamlSource, section);
  const pattern = new RegExp(`^\\s{2}${key}:\\s*$([\\s\\S]*?)(?=^\\s{2}[A-Za-z0-9_]+:|^[A-Za-z0-9_]+:|(?![\\s\\S]))`, 'mu');
  const match = pattern.exec(source);
  if (!match) return [];
  return [...match[1].matchAll(/^ {4}-\s*(.+?)\s*$/gmu)].map((item) => item[1].replace(/^['"]|['"]$/gu, ''));
}

function parseInteger(value) {
  if (typeof value !== 'string' || !/^\d+$/u.test(value)) return undefined;
  return Number.parseInt(value, 10);
}

function uniqueValues(values) {
  return new Set(values).size === values.length;
}

function sameSet(actual, expected) {
  return Array.isArray(actual)
    && actual.length === expected.length
    && expected.every((value) => actual.includes(value));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return record !== null
    && typeof record === 'object'
    && !Array.isArray(record)
    && sameSet(Object.keys(record), expectedKeys);
}

function mappedIds(entries) {
  return entries.map((entry) => entry.split('=', 1)[0]).filter(Boolean);
}

function hasSentinel(source) {
  return /CHANGE_ME|PENDING_ACCEPTANCE|REPLACE_WITH_/u.test(source);
}

function isSha256(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
}

function isCanonicalSha256Digest(value) {
  return typeof value === 'string' && /^sha256:[a-f0-9]{64}$/u.test(value);
}

function imageDigestFromReference(value) {
  if (typeof value !== 'string') return undefined;
  const match = /@((?:sha256):[a-f0-9]{64})$/u.exec(value);
  return match?.[1];
}

function parseOfflineLockRows(lockSource) {
  const rows = new Map();
  const errors = [];
  const lines = lockSource.split(/\r?\n/u);
  for (const [index, line] of lines.entries()) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue;
    const fields = line.split('\t');
    if (fields.length !== 6) {
      errors.push(`line ${index + 1} has ${fields.length} fields`);
      continue;
    }
    const [kind, name, path, sha256, runtimeReference, canonicalDigest] = fields;
    const key = `${kind}:${name}`;
    if (rows.has(key)) {
      errors.push(`duplicate ${key}`);
      continue;
    }
    rows.set(key, { kind, name, path, sha256, runtimeReference, canonicalDigest });
  }
  return { rows, errors };
}

function projectImageLockBinding(siteValuesSource, offlineLockSource) {
  const siteImages = sectionKeyValues(siteValuesSource, 'images');
  const { rows, errors } = parseOfflineLockRows(offlineLockSource);
  const expectedImages = [
    ['api', 'secure-transmission-api'],
    ['web', 'secure-transmission-web'],
    ['firewall', 'secure-transmission-firewall'],
    ['gateway', 'secure-transmission-gateway'],
  ];
  const details = expectedImages.map(([siteKey, lockName]) => {
    const siteReference = siteImages.get(siteKey);
    const lockRow = rows.get(`image:${lockName}`);
    const siteDigest = imageDigestFromReference(siteReference);
    return {
      site_key: siteKey,
      lock_name: lockName,
      site_reference: siteReference,
      locked_runtime_reference: lockRow?.runtimeReference,
      site_digest: siteDigest,
      locked_canonical_digest: lockRow?.canonicalDigest,
      matches_runtime_reference: Boolean(lockRow) && siteReference === lockRow.runtimeReference,
      matches_canonical_digest: Boolean(lockRow) && siteDigest === lockRow.canonicalDigest,
    };
  });
  const passed =
    errors.length === 0 &&
    details.every(
      (entry) =>
        typeof entry.site_reference === 'string' &&
        isCanonicalSha256Digest(entry.site_digest) &&
        isCanonicalSha256Digest(entry.locked_canonical_digest) &&
        entry.matches_runtime_reference &&
        entry.matches_canonical_digest,
    );
  return { passed, details, errors };
}

function parseManifest(manifestSource) {
  try {
    return JSON.parse(manifestSource);
  } catch {
    return undefined;
  }
}

function parseJson(source) {
  try {
    return JSON.parse(source);
  } catch {
    return undefined;
  }
}

function parseSiteWorkbook(source) {
  return parseJson(source?.replace(/^\uFEFF/u, '') ?? '');
}

function ipv4ToNumber(value) {
  if (isIP(value) !== 4) return null;
  return value
    .split('.')
    .map(Number)
    .reduce((result, octet) => ((result << 8) | octet) >>> 0, 0);
}

function ipv6ToBigInt(value) {
  if (isIP(value) !== 6 || value.includes('.')) return null;
  const parts = value.toLowerCase().split('::');
  if (parts.length > 2) return null;
  const parseHextets = (part) => {
    if (part === '') return [];
    return part.split(':').map((item) => (/^[0-9a-f]{1,4}$/u.test(item) ? Number.parseInt(item, 16) : -1));
  };
  const left = parseHextets(parts[0] ?? '');
  const right = parseHextets(parts[1] ?? '');
  if (left.includes(-1) || right.includes(-1)) return null;
  const omitted = parts.length === 2 ? 8 - left.length - right.length : 0;
  if (omitted < 0 || (parts.length === 1 && left.length !== 8)) return null;
  const hextets = [...left, ...Array.from({ length: omitted }, () => 0), ...right];
  if (hextets.length !== 8) return null;
  return hextets.reduce((result, hextet) => (result << 16n) | BigInt(hextet), 0n);
}

function isCanonicalCidr(value) {
  if (typeof value !== 'string' || !value.includes('/')) return false;
  const [address, prefixText, ...extra] = value.split('/');
  if (!address || !prefixText || extra.length > 0) return false;
  const family = isIP(address);
  const maximumPrefix = family === 4 ? 32 : family === 6 ? 128 : 0;
  const prefix = Number(prefixText);
  if (maximumPrefix === 0 || !Number.isInteger(prefix) || prefix < 0 || prefix > maximumPrefix) {
    return false;
  }
  if (family === 4) {
    const numeric = ipv4ToNumber(address);
    if (numeric === null) return false;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return ((numeric & mask) >>> 0) === numeric;
  }
  const numeric = ipv6ToBigInt(address);
  if (numeric === null || prefix === 128) return numeric !== null;
  const hostBits = 128n - BigInt(prefix);
  const hostMask = (1n << hostBits) - 1n;
  return (numeric & hostMask) === 0n;
}

function parseCidr(value) {
  if (typeof value !== 'string' || !value.includes('/')) return null;
  const [address, prefixText, ...extra] = value.split('/');
  if (!address || !prefixText || extra.length > 0) return null;
  const family = isIP(address);
  const prefix = Number(prefixText);
  const maximumPrefix = family === 4 ? 32 : family === 6 ? 128 : 0;
  if (maximumPrefix === 0 || !Number.isInteger(prefix) || prefix < 0 || prefix > maximumPrefix) {
    return null;
  }
  return { address, family, prefix };
}

function isAllSourcesCidr(value) {
  if (!isCanonicalCidr(value)) return false;
  return value === '0.0.0.0/0' || value === '::/0';
}

function isNarrowAdminCidr(value) {
  const parsed = parseCidr(value);
  if (!parsed || !isCanonicalCidr(value)) return false;
  if ((parsed.family === 4 && parsed.prefix === 0) || (parsed.family === 6 && parsed.prefix === 0)) return false;
  return parsed.family === 4 ? parsed.prefix >= 24 : parsed.prefix >= 64;
}

function ipv4InRange(value, base, prefix) {
  const numeric = ipv4ToNumber(value);
  const baseNumeric = ipv4ToNumber(base);
  if (numeric === null || baseNumeric === null) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((numeric & mask) >>> 0) === ((baseNumeric & mask) >>> 0);
}

function ipv6InRange(value, base, prefix) {
  const numeric = ipv6ToBigInt(value);
  const baseNumeric = ipv6ToBigInt(base);
  if (numeric === null || baseNumeric === null) return false;
  const hostBits = 128n - BigInt(prefix);
  const mask = ((1n << 128n) - 1n) ^ ((1n << hostBits) - 1n);
  return (numeric & mask) === (baseNumeric & mask);
}

function isUsableUnicastAdminSourceCidr(value) {
  const parsed = parseCidr(value);
  if (!parsed || !isNarrowAdminCidr(value)) return false;
  if (parsed.family === 4) {
    return ![
      ['0.0.0.0', 8],
      ['127.0.0.0', 8],
      ['169.254.0.0', 16],
      ['224.0.0.0', 4],
      ['240.0.0.0', 4],
    ].some(([base, prefix]) => ipv4InRange(parsed.address, base, prefix));
  }
  return ![
    ['::', 128],
    ['::1', 128],
    ['fe80::', 10],
    ['ff00::', 8],
  ].some(([base, prefix]) => ipv6InRange(parsed.address, base, prefix));
}

function sameStringSet(left, right) {
  return Array.isArray(left) && Array.isArray(right) && left.length === right.length && left.every((value) => right.includes(value));
}

function workbookGatewayIds(workbook) {
  return Array.isArray(workbook?.trust_services?.vpn_gateway?.instances)
    ? workbook.trust_services.vpn_gateway.instances.map((entry) => entry?.id).filter((value) => typeof value === 'string')
    : [];
}

function workbookGatewayEndpoints(workbook) {
  return Array.isArray(workbook?.trust_services?.vpn_gateway?.instances)
    ? workbook.trust_services.vpn_gateway.instances
        .filter((entry) => typeof entry?.id === 'string' && typeof entry?.endpoint === 'string')
        .map((entry) => `${entry.id}=${entry.endpoint}`)
    : [];
}

function workbookFirewallPairedGatewayIds(workbook) {
  return Array.isArray(workbook?.integrations?.firewall?.instances)
    ? workbook.integrations.firewall.instances.map((entry) => entry?.paired_gateway_id).filter((value) => typeof value === 'string')
    : [];
}

async function resolveManifestPath(manifestPath) {
  const manifestStats = await stat(manifestPath);
  if (!manifestStats.isDirectory()) return manifestPath;

  const directManifestPath = join(manifestPath, 'manifest.json');
  try {
    if ((await stat(directManifestPath)).isFile()) return directManifestPath;
  } catch {
    // Fall through to proof-pack embedded manifest lookup.
  }

  const proofPackManifestPath = join(manifestPath, 'demo-evidence-manifest', 'manifest.json');
  try {
    if ((await stat(proofPackManifestPath)).isFile()) return proofPackManifestPath;
  } catch {
    // Let the caller fail with the conventional path below.
  }

  return directManifestPath;
}

function buildSyntheticBinding() {
  const manifestSource = `${JSON.stringify({
    kind: 'secure-transmission.demo-evidence-manifest.v1',
    generated_at_utc: '2026-07-24T00:00:00Z',
    artifact_count: 40,
    proof_boundary: 'synthetic local preflight fixture',
  }, null, 2)}\n`;
  const manifestSha256 = sha256Text(manifestSource);
  const acceptanceEvidenceId = 'ACCEPTANCE-CHANGE-RECORD-2026-07-24';
  const imageDigests = {
    api: `sha256:${'1'.repeat(64)}`,
    web: `sha256:${'2'.repeat(64)}`,
    firewall: `sha256:${'3'.repeat(64)}`,
    gateway: `sha256:${'4'.repeat(64)}`,
  };
  const imageReferences = {
    api: `registry.internal.example/secure-transmission/api@${imageDigests.api}`,
    web: `registry.internal.example/secure-transmission/web@${imageDigests.web}`,
    firewall: `registry.internal.example/secure-transmission/firewall@${imageDigests.firewall}`,
    gateway: `registry.internal.example/secure-transmission/gateway@${imageDigests.gateway}`,
  };
  const siteValuesSource = `deploymentStage: production
acceptanceEvidenceId: ${acceptanceEvidenceId}
acceptanceEvidenceManifestSha256: ${manifestSha256}
images:
  api: ${imageReferences.api}
  web: ${imageReferences.web}
  firewall: ${imageReferences.firewall}
  gateway: ${imageReferences.gateway}
sitePrerequisites:
  externalApiLoadBalancerReady: true
  cniNetworkPolicyEnforcementValidated: true
  postgresHAReady: true
  caHAReady: true
  idpMfaHAReady: true
  dnsNtpHAReady: true
  offlineRegistryReady: true
  noBypassRoutingValidated: true
public:
  adminPortalAllowedCidrs:
    - 192.0.2.0/24
database:
  host: postgres-ha.internal.example
  sslMode: verify-full
  sslServerName: postgres-ha.internal.example
tunnelBroker:
  gatewayIds:
    - vpn-gw-a
    - vpn-gw-b
    - vpn-gw-c
    - vpn-gw-d
  gatewayPools:
    - vpn-gw-a=10.250.0.0/24
    - vpn-gw-b=10.250.1.0/24
    - vpn-gw-c=10.250.2.0/24
    - vpn-gw-d=10.250.3.0/24
  gatewayEndpoints:
    - vpn-gw-a=ikev2://10.10.10.11:500
    - vpn-gw-b=ikev2://10.10.10.12:500
    - vpn-gw-c=ikev2://10.10.10.13:500
    - vpn-gw-d=ikev2://10.10.10.14:500
capacity:
  acceptanceConcurrentSessions: 300
  minimumGatewayNodes: 4
  sessionsPerGatewayNode: 100
  maxConcurrentAuthorizationsPerGateway: 100
  requireNPlusOne: true
dataPlane:
  kubernetesManaged: false
  nodeResidentSystemdFirewallInstalled: true
`;
  const offlineLockSource = [
    ['image', 'secure-transmission-api', 'images/secure-transmission-api.oci.tar', 'a'.repeat(64), imageReferences.api, imageDigests.api],
    ['image', 'secure-transmission-web', 'images/secure-transmission-web.oci.tar', 'b'.repeat(64), imageReferences.web, imageDigests.web],
    ['image', 'secure-transmission-firewall', 'images/secure-transmission-firewall.oci.tar', 'c'.repeat(64), imageReferences.firewall, imageDigests.firewall],
    ['image', 'secure-transmission-gateway', 'images/secure-transmission-gateway.oci.tar', 'd'.repeat(64), imageReferences.gateway, imageDigests.gateway],
  ].map((row) => row.join('\t')).join('\n') + '\n';
  const externalAccessContract = {
    kind: 'secure-transmission.external-access-commissioning.v1',
    portalBrokerLoadBalancer: {
      mode: 'l4-tcp-tls-passthrough',
      preserveSni: true,
      tlsTermination: false,
      reencryptTls: false,
      rejectsUnapprovedSourceCidrs: true,
      allowedSourceCidrs: ['192.0.2.0/24'],
    },
    protectedApplicationNoBypass: {
      applicationVipRouting: 'behind-gateway-firewall-only',
      backendAllowedSource: 'protected-gateway-firewall-path-only',
      requiresBackendFirewallDefaultDrop: true,
      requiresBackendHostFirewallDefaultDrop: true,
      requiresLoadBalancerSourceIpPreservation: true,
      requiresPhysicalOrUpstreamAclEvidence: true,
      requiresNegativeConnectionTests: true,
    },
  };
  const siteWorkbook = {
    schema_version: 1,
    site: {
      id: 'proof-pack-onprem-site',
      environment: 'production',
      maintenance_window: 'Sun 02:00-04:00Z',
      air_gap_import_process: 'offline-media-chain-proof',
    },
    network: {
      management_cidrs: ['192.0.2.0/24'],
    },
    availability: {
      mode: 'external_failure_domains',
      failure_domains: ['zone-a', 'zone-b', 'zone-c'],
    },
    database: {
      mode: 'external_ha_postgresql',
      tls_mode: 'verify-full',
      tls_server_name: 'postgres-ha.internal.example',
    },
    trust_services: {
      vpn_gateway: {
        sessions_per_instance: 100,
        instances: [
          { id: 'vpn-gw-a', endpoint: 'ikev2://10.10.10.11:500', failure_domain: 'zone-a' },
          { id: 'vpn-gw-b', endpoint: 'ikev2://10.10.10.12:500', failure_domain: 'zone-b' },
          { id: 'vpn-gw-c', endpoint: 'ikev2://10.10.10.13:500', failure_domain: 'zone-c' },
          { id: 'vpn-gw-d', endpoint: 'ikev2://10.10.10.14:500', failure_domain: 'zone-a' },
        ],
      },
    },
    integrations: {
      firewall: {
        instances: [
          { id: 'fw-a', paired_gateway_id: 'vpn-gw-a', endpoint: 'fw-a.example.test', failure_domain: 'zone-a' },
          { id: 'fw-b', paired_gateway_id: 'vpn-gw-b', endpoint: 'fw-b.example.test', failure_domain: 'zone-b' },
          { id: 'fw-c', paired_gateway_id: 'vpn-gw-c', endpoint: 'fw-c.example.test', failure_domain: 'zone-c' },
          { id: 'fw-d', paired_gateway_id: 'vpn-gw-d', endpoint: 'fw-d.example.test', failure_domain: 'zone-a' },
        ],
      },
    },
  };
  const dossier = {
    site: {
      deploymentStage: 'production',
      acceptanceEvidenceId,
      acceptanceEvidenceManifestSha256: manifestSha256,
    },
    releaseCandidate: {
      demoEvidenceManifestSha256: manifestSha256,
    },
    productionPromotionInvariantsRequired: {
      helmAcceptanceEvidenceIdMatchesDossier: true,
      helmAcceptanceEvidenceManifestSha256MatchesDossier: true,
      nodeResidentSystemdFirewallOnly: true,
    },
    retainedProductionDossierArtifacts: [
      'approved-site-values.yaml',
      'production-render-output.yaml',
      'demo-evidence-manifest.json',
      'external-access-commissioning.site.json',
      'production-promotion-preflight-guard.json',
    ],
  };
  const externalAccessContractSource = `${JSON.stringify(externalAccessContract, null, 2)}\n`;
  const siteWorkbookSource = `${JSON.stringify(siteWorkbook, null, 2)}\n`;
  return { siteValuesSource, dossier, externalAccessContractSource, offlineLockSource, manifestSource, siteWorkbookSource, manifestSha256, acceptanceEvidenceId };
}

function validateBinding({ siteValuesSource, dossier, externalAccessContractSource, offlineLockSource, manifestSource, siteWorkbookSource, requireNoSentinels }) {
  const actualManifestSha256 = sha256Text(manifestSource);
  const manifest = parseManifest(manifestSource);
  const externalAccessContract = parseJson(externalAccessContractSource);
  const siteWorkbook = siteWorkbookSource === undefined ? undefined : parseSiteWorkbook(siteWorkbookSource);
  const siteDeploymentStage = topLevelValue(siteValuesSource, 'deploymentStage');
  const siteAcceptanceEvidenceId = topLevelValue(siteValuesSource, 'acceptanceEvidenceId');
  const siteManifestSha256 = topLevelValue(siteValuesSource, 'acceptanceEvidenceManifestSha256');
  const siteKubernetesManaged = sectionScalar(siteValuesSource, 'dataPlane', 'kubernetesManaged');
  const siteNodeResident = sectionScalar(siteValuesSource, 'dataPlane', 'nodeResidentSystemdFirewallInstalled');
  const sitePrerequisites = sectionKeyValues(siteValuesSource, 'sitePrerequisites');
  const siteAdminPortalAllowedCidrs = sectionList(siteValuesSource, 'public', 'adminPortalAllowedCidrs');
  const siteDatabaseSslMode = sectionScalar(siteValuesSource, 'database', 'sslMode');
  const siteDatabaseSslServerName = sectionScalar(siteValuesSource, 'database', 'sslServerName');
  const imageLockBinding = projectImageLockBinding(siteValuesSource, offlineLockSource);
  const externalAllowedSourceCidrs = externalAccessContract?.portalBrokerLoadBalancer?.allowedSourceCidrs ?? [];
  const gatewayIds = sectionList(siteValuesSource, 'tunnelBroker', 'gatewayIds');
  const gatewayPools = sectionList(siteValuesSource, 'tunnelBroker', 'gatewayPools');
  const gatewayEndpoints = sectionList(siteValuesSource, 'tunnelBroker', 'gatewayEndpoints');
  const gatewayPoolIds = mappedIds(gatewayPools);
  const gatewayEndpointIds = mappedIds(gatewayEndpoints);
  const workbookGatewayIdList = workbookGatewayIds(siteWorkbook);
  const workbookGatewayEndpointList = workbookGatewayEndpoints(siteWorkbook);
  const workbookFirewallGatewayIds = workbookFirewallPairedGatewayIds(siteWorkbook);
  const workbookManagementCidrs = siteWorkbook?.network?.management_cidrs ?? [];
  const minimumGatewayNodes = parseInteger(sectionScalar(siteValuesSource, 'capacity', 'minimumGatewayNodes'));
  const sessionsPerGatewayNode = parseInteger(sectionScalar(siteValuesSource, 'capacity', 'sessionsPerGatewayNode'));
  const maxConcurrentAuthorizationsPerGateway = parseInteger(sectionScalar(siteValuesSource, 'capacity', 'maxConcurrentAuthorizationsPerGateway'));
  const acceptanceConcurrentSessions = parseInteger(sectionScalar(siteValuesSource, 'capacity', 'acceptanceConcurrentSessions'));
  const requireNPlusOne = sectionScalar(siteValuesSource, 'capacity', 'requireNPlusOne');
  const survivingGatewayCapacity =
    minimumGatewayNodes === undefined || sessionsPerGatewayNode === undefined
      ? undefined
      : (minimumGatewayNodes - 1) * sessionsPerGatewayNode;
  const requiredPrerequisites = [
    'externalApiLoadBalancerReady',
    'cniNetworkPolicyEnforcementValidated',
    'postgresHAReady',
    'caHAReady',
    'idpMfaHAReady',
    'dnsNtpHAReady',
    'offlineRegistryReady',
    'noBypassRoutingValidated',
  ];
  const retainedArtifacts = dossier.retainedProductionDossierArtifacts ?? [];

  return [
    check('site values are production stage', siteDeploymentStage === 'production', { siteDeploymentStage }),
    check('site values carry a non-pending acceptanceEvidenceId', typeof siteAcceptanceEvidenceId === 'string' && siteAcceptanceEvidenceId.length >= 12 && siteAcceptanceEvidenceId !== 'PENDING_ACCEPTANCE', { siteAcceptanceEvidenceId }),
    check('site values acceptanceEvidenceId matches production dossier', siteAcceptanceEvidenceId === dossier.site?.acceptanceEvidenceId),
    check('site values carry a lowercase verified manifest SHA-256', isSha256(siteManifestSha256), { siteManifestSha256 }),
    check('supplied manifest has the expected evidence kind', manifest?.kind === 'secure-transmission.demo-evidence-manifest.v1', { manifestKind: manifest?.kind }),
    check('supplied manifest records at least forty retained artifact hashes', Number.isInteger(manifest?.artifact_count) && manifest.artifact_count >= 40, { artifact_count: manifest?.artifact_count }),
    check('site values manifest SHA matches the supplied manifest file', siteManifestSha256 === actualManifestSha256, { expected: actualManifestSha256, actual: siteManifestSha256 }),
    check('production dossier site manifest SHA matches the supplied manifest file', dossier.site?.acceptanceEvidenceManifestSha256 === actualManifestSha256),
    check('production dossier releaseCandidate demoEvidenceManifestSha256 matches the supplied manifest file', dossier.releaseCandidate?.demoEvidenceManifestSha256 === actualManifestSha256),
    check('production dossier manifest SHA matches Helm site values', dossier.site?.acceptanceEvidenceManifestSha256 === siteManifestSha256),
    check('production dossier requires acceptance ID and manifest SHA Helm invariants', dossier.productionPromotionInvariantsRequired?.helmAcceptanceEvidenceIdMatchesDossier === true && dossier.productionPromotionInvariantsRequired?.helmAcceptanceEvidenceManifestSha256MatchesDossier === true),
    check('production site image references match offline lock runtime references and canonical digests', imageLockBinding.passed, imageLockBinding),
    check('production site values acknowledge all on-prem prerequisite gates', requiredPrerequisites.every((name) => sitePrerequisites.get(name) === 'true'), { requiredPrerequisites, acknowledgedPrerequisites: Object.fromEntries(sitePrerequisites) }),
    check('production site values pin verify-full PostgreSQL certificate identity validation', siteDatabaseSslMode === 'verify-full' && typeof siteDatabaseSslServerName === 'string' && siteDatabaseSslServerName.length > 0, { siteDatabaseSslMode, siteDatabaseSslServerName }),
    check('completed external-access contract has expected kind', externalAccessContract?.kind === 'secure-transmission.external-access-commissioning.v1', { externalAccessKind: externalAccessContract?.kind }),
    check('completed external-access contract keeps portal/broker L4 TLS pass-through and source rejection', externalAccessContract?.portalBrokerLoadBalancer?.mode === 'l4-tcp-tls-passthrough' && externalAccessContract?.portalBrokerLoadBalancer?.preserveSni === true && externalAccessContract?.portalBrokerLoadBalancer?.tlsTermination === false && externalAccessContract?.portalBrokerLoadBalancer?.reencryptTls === false && externalAccessContract?.portalBrokerLoadBalancer?.rejectsUnapprovedSourceCidrs === true),
    check('completed external-access source CIDRs are canonical, unique, and match Helm site values', externalAllowedSourceCidrs.length > 0 && new Set(externalAllowedSourceCidrs).size === externalAllowedSourceCidrs.length && externalAllowedSourceCidrs.every(isCanonicalCidr) && sameStringSet(externalAllowedSourceCidrs, siteAdminPortalAllowedCidrs), { externalAllowedSourceCidrs, siteAdminPortalAllowedCidrs }),
    check('completed external-access source CIDRs do not include all-sources wildcards', externalAllowedSourceCidrs.length > 0 && externalAllowedSourceCidrs.every((cidr) => !isAllSourcesCidr(cidr)), { externalAllowedSourceCidrs }),
    check('completed external-access, Helm, and workbook admin CIDRs are narrow usable unicast ranges', externalAllowedSourceCidrs.length > 0 && siteAdminPortalAllowedCidrs.length > 0 && externalAllowedSourceCidrs.every(isUsableUnicastAdminSourceCidr) && siteAdminPortalAllowedCidrs.every(isUsableUnicastAdminSourceCidr) && (siteWorkbook === undefined || (workbookManagementCidrs.length > 0 && workbookManagementCidrs.every(isUsableUnicastAdminSourceCidr))), { externalAllowedSourceCidrs, siteAdminPortalAllowedCidrs, workbookManagementCidrs }),
    check('site workbook, external-access contract, and Helm admin CIDRs match exactly', siteWorkbook === undefined || (workbookManagementCidrs.length > 0 && workbookManagementCidrs.every(isUsableUnicastAdminSourceCidr) && sameStringSet(workbookManagementCidrs, siteAdminPortalAllowedCidrs) && sameStringSet(workbookManagementCidrs, externalAllowedSourceCidrs)), { workbookManagementCidrs, siteAdminPortalAllowedCidrs, externalAllowedSourceCidrs }),
    check('completed external-access contract retains protected-application no-bypass controls', externalAccessContract?.protectedApplicationNoBypass?.applicationVipRouting === 'behind-gateway-firewall-only' && externalAccessContract?.protectedApplicationNoBypass?.backendAllowedSource === 'protected-gateway-firewall-path-only' && externalAccessContract?.protectedApplicationNoBypass?.requiresBackendFirewallDefaultDrop === true && externalAccessContract?.protectedApplicationNoBypass?.requiresBackendHostFirewallDefaultDrop === true && externalAccessContract?.protectedApplicationNoBypass?.requiresLoadBalancerSourceIpPreservation === true && externalAccessContract?.protectedApplicationNoBypass?.requiresPhysicalOrUpstreamAclEvidence === true && externalAccessContract?.protectedApplicationNoBypass?.requiresNegativeConnectionTests === true),
    check('production site values define at least four unique tunnel gateways', gatewayIds.length >= 4 && uniqueValues(gatewayIds), { gatewayIds }),
    check('production site values bind gateway pools and endpoints to the same gateway IDs', gatewayPools.length === gatewayIds.length && gatewayEndpoints.length === gatewayIds.length && gatewayIds.every((id) => gatewayPoolIds.includes(id) && gatewayEndpointIds.includes(id)), { gatewayIds, gatewayPoolIds, gatewayEndpointIds }),
    check('site workbook VPN gateway fleet matches Helm gateway IDs and endpoints', siteWorkbook === undefined || (sameStringSet(workbookGatewayIdList, gatewayIds) && sameStringSet(workbookGatewayEndpointList, gatewayEndpoints)), { workbookGatewayIdList, gatewayIds, workbookGatewayEndpointList, gatewayEndpoints }),
    check('site workbook firewall fleet is paired one-to-one with Helm VPN gateways', siteWorkbook === undefined || (workbookFirewallGatewayIds.length === gatewayIds.length && uniqueValues(workbookFirewallGatewayIds) && gatewayIds.every((id) => workbookFirewallGatewayIds.includes(id))), { workbookFirewallGatewayIds, gatewayIds }),
    check('production site values preserve 300-session N+1 gateway capacity', requireNPlusOne === 'true' && minimumGatewayNodes >= 4 && sessionsPerGatewayNode >= 100 && maxConcurrentAuthorizationsPerGateway >= 1 && maxConcurrentAuthorizationsPerGateway <= sessionsPerGatewayNode && acceptanceConcurrentSessions >= 300 && survivingGatewayCapacity >= acceptanceConcurrentSessions, { requireNPlusOne, minimumGatewayNodes, sessionsPerGatewayNode, maxConcurrentAuthorizationsPerGateway, acceptanceConcurrentSessions, survivingGatewayCapacity }),
    check('site workbook preserves external HA database, verify-full identity, failure-domain, and gateway-capacity invariants', siteWorkbook === undefined || (siteWorkbook.availability?.mode === 'external_failure_domains' && Array.isArray(siteWorkbook.availability?.failure_domains) && new Set(siteWorkbook.availability.failure_domains).size >= 3 && siteWorkbook.database?.mode === 'external_ha_postgresql' && siteWorkbook.database?.tls_mode === 'verify-full' && typeof siteWorkbook.database?.tls_server_name === 'string' && siteWorkbook.database.tls_server_name.length > 0 && siteWorkbook.database.tls_server_name === siteDatabaseSslServerName && siteWorkbook.trust_services?.vpn_gateway?.sessions_per_instance >= 100 && (workbookGatewayIdList.length - 1) * siteWorkbook.trust_services.vpn_gateway.sessions_per_instance >= 300), {
      availabilityMode: siteWorkbook?.availability?.mode,
      failureDomains: siteWorkbook?.availability?.failure_domains,
      databaseMode: siteWorkbook?.database?.mode,
      databaseTlsMode: siteWorkbook?.database?.tls_mode,
      databaseTlsServerName: siteWorkbook?.database?.tls_server_name,
      siteDatabaseSslMode,
      siteDatabaseSslServerName,
      workbookSurvivingCapacity:
        siteWorkbook?.trust_services?.vpn_gateway?.sessions_per_instance === undefined
          ? undefined
          : (workbookGatewayIdList.length - 1) * siteWorkbook.trust_services.vpn_gateway.sessions_per_instance,
    }),
    check('production site values use node-resident systemd data plane', siteKubernetesManaged === 'false' && siteNodeResident === 'true', { siteKubernetesManaged, siteNodeResident }),
    check('production dossier retains site values, render, manifest, external-access contract, and preflight guard artifacts', ['approved-site-values.yaml', 'production-render-output.yaml', 'demo-evidence-manifest.json', 'external-access-commissioning.site.json', 'production-promotion-preflight-guard.json'].every((artifact) => retainedArtifacts.includes(artifact))),
    check('completed production site inputs contain no sentinels when required', !requireNoSentinels || (!hasSentinel(siteValuesSource) && !hasSentinel(JSON.stringify(dossier)) && !hasSentinel(externalAccessContractSource) && !hasSentinel(offlineLockSource) && !hasSentinel(siteWorkbookSource ?? ''))),
  ];
}

function mutateBinding(binding, mutation) {
  const copy = {
    siteValuesSource: binding.siteValuesSource,
    dossier: JSON.parse(JSON.stringify(binding.dossier)),
    externalAccessContractSource: binding.externalAccessContractSource,
    offlineLockSource: binding.offlineLockSource,
    manifestSource: binding.manifestSource,
    siteWorkbookSource: binding.siteWorkbookSource,
  };
  mutation(copy);
  return copy;
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  siteValuesExample,
  dossierExampleSource,
  externalAccessContractExample,
  offlineLockExample,
  chartValues,
  chartSchema,
  chartHelpers,
  apiDeployment,
  webDeployment,
  validateSiteValues,
  installChart,
  productionGuard,
  productionDossierGuard,
  productionDossierContract,
  localProofPack,
  localProofPackSummaryVerifier,
  manifestWriter,
  manifestVerifier,
  kubernetesReadme,
  endToEndGuide,
  status,
] = await Promise.all([
  readFile(files.siteValuesExample, 'utf8'),
  readFile(files.dossierExample, 'utf8'),
  readFile(files.externalAccessContractExample, 'utf8'),
  readFile(files.offlineLockExample, 'utf8'),
  readFile(files.chartValues, 'utf8'),
  readFile(files.chartSchema, 'utf8'),
  readFile(files.chartHelpers, 'utf8'),
  readFile(files.apiDeployment, 'utf8'),
  readFile(files.webDeployment, 'utf8'),
  readFile(files.validateSiteValues, 'utf8'),
  readFile(files.installChart, 'utf8'),
  readFile(files.productionGuard, 'utf8'),
  readFile(files.productionDossierGuard, 'utf8'),
  readFile(files.productionDossierContract, 'utf8'),
  readFile(files.localProofPack, 'utf8'),
  readFile(files.localProofPackSummaryVerifier, 'utf8'),
  readFile(files.manifestWriter, 'utf8'),
  readFile(files.manifestVerifier, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.status, 'utf8'),
]);

let dossierExample;
try {
  dossierExample = JSON.parse(dossierExampleSource);
} catch (error) {
  throw new Error(`production dossier example is not valid JSON: ${error.message}`);
}

const synthetic = buildSyntheticBinding();
const syntheticPositiveChecks = validateBinding({ ...synthetic, requireNoSentinels: true });
const syntheticSiteHashMismatchChecks = validateBinding({
  ...mutateBinding(synthetic, (binding) => {
    binding.siteValuesSource = binding.siteValuesSource.replace(synthetic.manifestSha256, 'b'.repeat(64));
  }),
  requireNoSentinels: true,
});
const syntheticDossierHashMismatchChecks = validateBinding({
  ...mutateBinding(synthetic, (binding) => {
    binding.dossier.site.acceptanceEvidenceManifestSha256 = 'c'.repeat(64);
  }),
  requireNoSentinels: true,
});
const syntheticPendingEvidenceChecks = validateBinding({
  ...mutateBinding(synthetic, (binding) => {
    binding.siteValuesSource = binding.siteValuesSource.replace(synthetic.acceptanceEvidenceId, 'PENDING_ACCEPTANCE');
  }),
  requireNoSentinels: true,
});
const syntheticManifestArtifactCountChecks = validateBinding({
  ...mutateBinding(synthetic, (binding) => {
    const manifest = parseManifest(binding.manifestSource);
    manifest.artifact_count = 1;
    binding.manifestSource = `${JSON.stringify(manifest, null, 2)}\n`;
  }),
  requireNoSentinels: true,
});
const syntheticSitePrerequisiteChecks = validateBinding({
  ...mutateBinding(synthetic, (binding) => {
    binding.siteValuesSource = binding.siteValuesSource.replace('externalApiLoadBalancerReady: true', 'externalApiLoadBalancerReady: false');
  }),
  requireNoSentinels: true,
});
const syntheticGatewayCapacityChecks = validateBinding({
  ...mutateBinding(synthetic, (binding) => {
    binding.siteValuesSource = binding.siteValuesSource.replace('minimumGatewayNodes: 4', 'minimumGatewayNodes: 3');
  }),
  requireNoSentinels: true,
});
const syntheticExternalAccessCidrDriftChecks = validateBinding({
  ...mutateBinding(synthetic, (binding) => {
    const contract = parseJson(binding.externalAccessContractSource);
    contract.portalBrokerLoadBalancer.allowedSourceCidrs = ['198.51.100.0/24'];
    binding.externalAccessContractSource = `${JSON.stringify(contract, null, 2)}\n`;
  }),
  requireNoSentinels: true,
});
const syntheticSpecialUseAdminCidrChecks = validateBinding({
  ...mutateBinding(synthetic, (binding) => {
    binding.siteValuesSource = binding.siteValuesSource.replace(/192\.0\.2\.0\/24/gu, '127.0.0.0/24');
    const contract = parseJson(binding.externalAccessContractSource);
    contract.portalBrokerLoadBalancer.allowedSourceCidrs = ['127.0.0.0/24'];
    binding.externalAccessContractSource = `${JSON.stringify(contract, null, 2)}\n`;
    const workbook = parseSiteWorkbook(binding.siteWorkbookSource);
    workbook.network.management_cidrs = ['127.0.0.0/24'];
    binding.siteWorkbookSource = `${JSON.stringify(workbook, null, 2)}\n`;
  }),
  requireNoSentinels: true,
});
const syntheticSiteWorkbookGatewayDriftChecks = validateBinding({
  ...mutateBinding(synthetic, (binding) => {
    const workbook = parseSiteWorkbook(binding.siteWorkbookSource);
    workbook.trust_services.vpn_gateway.instances[3].id = 'vpn-gw-not-in-helm';
    binding.siteWorkbookSource = `${JSON.stringify(workbook, null, 2)}\n`;
  }),
  requireNoSentinels: true,
});
const syntheticImageLockDriftChecks = validateBinding({
  ...mutateBinding(synthetic, (binding) => {
    binding.offlineLockSource = binding.offlineLockSource.replace(`sha256:${'1'.repeat(64)}`, `sha256:${'9'.repeat(64)}`);
  }),
  requireNoSentinels: true,
});

const checks = [
  check('checked source-file keys exactly match the production-promotion preflight source contract', recordKeysMatchExactly(files, sourceFileKeys)),
  check('site values example exposes acceptanceEvidenceManifestSha256', /acceptanceEvidenceManifestSha256:\s+CHANGE_ME_64_HEX_AFTER_ACCEPTANCE_MANIFEST/u.test(siteValuesExample)),
  check('production dossier example binds acceptanceEvidenceManifestSha256 and the Helm invariant', typeof dossierExample.site?.acceptanceEvidenceManifestSha256 === 'string' && dossierExample.productionPromotionInvariantsRequired?.helmAcceptanceEvidenceManifestSha256MatchesDossier === true),
  check('production dossier retains completed external-access contract artifact', (dossierExample.retainedProductionDossierArtifacts ?? []).includes('external-access-commissioning.site.json')),
  check('external-access example exposes portal/broker allowedSourceCidrs', /allowedSourceCidrs/u.test(externalAccessContractExample) && /rejectsUnapprovedSourceCidrs/u.test(externalAccessContractExample)),
  check('production dossier retains the production preflight guard artifact', (dossierExample.retainedProductionDossierArtifacts ?? []).includes('production-promotion-preflight-guard.json')),
  check('chart values and schema require acceptance evidence manifest SHA', /acceptanceEvidenceManifestSha256/u.test(chartValues) && /"acceptanceEvidenceManifestSha256"/u.test(chartSchema) && /\^\[a-f0-9\]\{64\}\$/u.test(chartSchema)),
  check('chart templates annotate API and web pods with evidence ID and manifest SHA', /secure-transmission\.acceptanceAnnotations/u.test(chartHelpers) && /acceptance-evidence-id/u.test(chartHelpers) && /acceptance-evidence-manifest-sha256/u.test(chartHelpers) && /secure-transmission\.acceptanceAnnotations/u.test(apiDeployment) && /secure-transmission\.acceptanceAnnotations/u.test(webDeployment)),
  check('chart production validation rejects placeholder manifest SHA', /production requires a non-placeholder acceptance evidence manifest SHA-256/u.test(chartHelpers)),
  check('offline lock example records project workload images by runtime reference', /image\tsecure-transmission-api/u.test(offlineLockExample) && /image\tsecure-transmission-web/u.test(offlineLockExample) && /image\tsecure-transmission-firewall/u.test(offlineLockExample) && /image\tsecure-transmission-gateway/u.test(offlineLockExample)),
  check('Bash validators compare production site value to supplied manifest SHA, require cross-platform full proof-pack summary verification for proof-pack directory inputs including hardened verifier custody, completed external-access contract, render safety, offline image lock, and site invariants', /ACCEPTANCE_EVIDENCE_MANIFEST/u.test(validateSiteValues) && /resolve_acceptance_manifest/u.test(validateSiteValues) && /demo-evidence-manifest\/manifest\.json/u.test(validateSiteValues) && /verify-local-proof-pack-summary\.mjs/u.test(validateSiteValues) && /--summary "\$\{candidate\}\/summary\.json"/u.test(validateSiteValues) && /proof-pack directory summary\.json must pass cross-platform proof-pack summary verification/u.test(validateSiteValues) && /acceptance_manifest="\$\(resolve_acceptance_manifest "\$\{acceptance_manifest\}"\)" \|\| exit \$\?/u.test(validateSiteValues) && /sha256sum "\$\{acceptance_manifest\}"/u.test(validateSiteValues) && /EXTERNAL_ACCESS_CONTRACT/u.test(validateSiteValues) && /validate_external_access_contract/u.test(validateSiteValues) && /run-external-access-contract-guard\.mjs/u.test(validateSiteValues) && /--contract "\$\{contract\}"/u.test(validateSiteValues) && /--require-no-sentinels/u.test(validateSiteValues) && /validate_production_site_invariants/u.test(validateSiteValues) && /sitePrerequisites/u.test(validateSiteValues) && /production requires at least four tunnelBroker\.gatewayIds/u.test(validateSiteValues) && /surviving gateway capacity/u.test(validateSiteValues) && /ACCEPTANCE_EVIDENCE_MANIFEST/u.test(installChart) && /resolve_acceptance_manifest/u.test(installChart) && /demo-evidence-manifest\/manifest\.json/u.test(installChart) && /verify-local-proof-pack-summary\.mjs/u.test(installChart) && /--summary "\$\{candidate\}\/summary\.json"/u.test(installChart) && /proof-pack directory summary\.json must pass cross-platform proof-pack summary verification/u.test(installChart) && /acceptance_manifest="\$\(resolve_acceptance_manifest "\$\{acceptance_manifest\}"\)" \|\| exit \$\?/u.test(installChart) && /sha256sum "\$\{acceptance_manifest\}"/u.test(installChart) && /EXTERNAL_ACCESS_CONTRACT/u.test(installChart) && /validate_external_access_contract/u.test(installChart) && /run-external-access-contract-guard\.mjs/u.test(installChart) && /--contract "\$\{contract\}"/u.test(installChart) && /--require-no-sentinels/u.test(installChart) && /validate_production_site_invariants/u.test(installChart) && /sitePrerequisites/u.test(installChart) && /production requires at least four tunnelBroker\.gatewayIds/u.test(installChart) && /surviving gateway capacity/u.test(installChart) && /require_site_image_matches_lock/u.test(installChart) && /must exactly match locked runtime reference/u.test(installChart) && /must match locked canonical digest/u.test(installChart) && /"\$\{helm_bin\}" lint "\$\{bundle\}\/\$\{chart_archive\}"/u.test(installChart) && /"\$\{helm_bin\}" template secure-transmission "\$\{bundle\}\/\$\{chart_archive\}"/u.test(installChart) && /externalIPs is forbidden/u.test(installChart) && /immutable @sha256 digest/u.test(installChart) && /Hash-binding the embedded manifest/u.test(localProofPackSummaryVerifier) && /workstation-specific path/u.test(localProofPackSummaryVerifier) && /fileRecord\(expectedEmbeddedManifestPath, 'local proof-pack manifest', summary\.manifest\.sha256\)/u.test(localProofPackSummaryVerifier) && /Kubernetes HA render summary did not retain 300-session N\+1 surviving capacity/u.test(localProofPackSummaryVerifier) && /max_concurrent_authorizations_per_gateway/u.test(localProofPackSummaryVerifier) && /Kubernetes HA render summary allowed per-gateway CONNECT authorization overcommit/u.test(localProofPackSummaryVerifier) && /suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check/u.test(localProofPackSummaryVerifier) && /Kubernetes production guard summary retained production hostNetwork pods/u.test(localProofPackSummaryVerifier) && /service configuration rejects unsafe executable inventory paths before runtime digest or WFP application-ID use/u.test(localProofPackSummaryVerifier) && /tunnel and IPsec promotion requires approved IKEv2\/IPsec, negotiated IKE profile, target packet path, no non-IPsec fallback/u.test(localProofPackSummaryVerifier) && /Windows client dotnet acceptance summary did not retain the pinned SDK version/u.test(localProofPackSummaryVerifier) && /On-prem site workbook guard summary did not retain N\+1 300-session surviving capacity/u.test(localProofPackSummaryVerifier) && /firewall reserved state rejects unbound retained policy material before acknowledgement/u.test(localProofPackSummaryVerifier) && /Production dossier verification-suite proof retained failing source checks/u.test(localProofPackSummaryVerifier) && /requiredProductionDossierVerificationSuiteProofCheckedFiles/u.test(localProofPackSummaryVerifier) && /staticGuardEvidenceVerifier/u.test(localProofPackSummaryVerifier) && /did not retain the .* checked file/u.test(localProofPackSummaryVerifier) && /suite invokes hardened exact-contract dossier verifiers and retains their source locks/u.test(localProofPackSummaryVerifier) && /resolveProofPackLocalFile/u.test(localProofPackSummaryVerifier) && /hash-binding the embedded file/u.test(localProofPackSummaryVerifier)),
  check('PowerShell production render guard proves placeholder manifest hash rejection', /placeholder_manifest_hash_exit/u.test(productionGuard) && /--set-string/u.test(productionGuard)),
  check('production dossier guard records acceptance_evidence_manifest_sha256 and uses shared invariant contract', /acceptance_evidence_manifest_sha256/u.test(productionDossierGuard) && /helmAcceptanceEvidenceManifestSha256MatchesDossier/u.test(productionDossierContract)),
  check('local proof pack runs production promotion preflight before manifest generation', /run-production-promotion-preflight-guard\.mjs/u.test(localProofPack)),
  check('manifest writer and verifier retain production promotion preflight evidence and artifact-count drift rejection', /production_promotion_preflight_guard/u.test(manifestWriter) && /production_promotion_preflight_guard/u.test(manifestVerifier) && /Get-ManifestArtifactRecordCount/u.test(manifestWriter) && /artifact_count/u.test(manifestWriter) && /Manifest artifact_count/u.test(manifestVerifier) && /independently verified artifact count/u.test(manifestVerifier)),
  check('Helm production validation enforces on-prem prerequisites, 300-session N+1 capacity, and gateway admission caps', /sitePrerequisites/u.test(chartHelpers) && /capacity is below the 300-session N\+1 acceptance target/u.test(chartHelpers) && /capacity\.maxConcurrentAuthorizationsPerGateway must not exceed capacity\.sessionsPerGatewayNode/u.test(chartHelpers) && /minimumGatewayNodes/u.test(chartSchema) && /acceptanceConcurrentSessions/u.test(chartSchema) && /maxConcurrentAuthorizationsPerGateway/u.test(chartSchema)),
  check('operator docs describe manifest-hash production promotion binding', /acceptanceEvidenceManifestSha256/u.test(kubernetesReadme) && /acceptanceEvidenceManifestSha256/u.test(endToEndGuide)),
  check('status page records production promotion preflight guard', /production promotion preflight/u.test(status)),
  check('synthetic positive preflight binding passes all checks', syntheticPositiveChecks.every((item) => item.passed), syntheticPositiveChecks.filter((item) => !item.passed)),
  check('synthetic preflight rejects site-values manifest hash mismatch', syntheticSiteHashMismatchChecks.some((item) => item.name === 'site values manifest SHA matches the supplied manifest file' && !item.passed)),
  check('synthetic preflight rejects dossier manifest hash mismatch', syntheticDossierHashMismatchChecks.some((item) => item.name === 'production dossier site manifest SHA matches the supplied manifest file' && !item.passed)),
  check('synthetic preflight rejects pending evidence ID', syntheticPendingEvidenceChecks.some((item) => item.name === 'site values carry a non-pending acceptanceEvidenceId' && !item.passed)),
  check('synthetic preflight rejects manifest artifact_count drift', syntheticManifestArtifactCountChecks.some((item) => item.name === 'supplied manifest records at least forty retained artifact hashes' && !item.passed)),
  check('synthetic preflight rejects incomplete on-prem prerequisites', syntheticSitePrerequisiteChecks.some((item) => item.name === 'production site values acknowledge all on-prem prerequisite gates' && !item.passed)),
  check('synthetic preflight rejects insufficient 300-session N+1 gateway capacity', syntheticGatewayCapacityChecks.some((item) => item.name === 'production site values preserve 300-session N+1 gateway capacity' && !item.passed)),
  check('synthetic preflight rejects external-access/site-values admin CIDR drift', syntheticExternalAccessCidrDriftChecks.some((item) => item.name === 'completed external-access source CIDRs are canonical, unique, and match Helm site values' && !item.passed)),
  check('synthetic preflight rejects special-use admin CIDRs even when site values, workbook, and external-access agree', syntheticSpecialUseAdminCidrChecks.some((item) => item.name === 'completed external-access, Helm, and workbook admin CIDRs are narrow usable unicast ranges' && !item.passed)),
  check('synthetic preflight rejects site-values/offline-lock image drift', syntheticImageLockDriftChecks.some((item) => item.name === 'production site image references match offline lock runtime references and canonical digests' && !item.passed)),
  check('synthetic preflight rejects site-workbook/Helm gateway drift', syntheticSiteWorkbookGatewayDriftChecks.some((item) => item.name === 'site workbook VPN gateway fleet matches Helm gateway IDs and endpoints' && !item.passed)),
];

const siteModeEnabled = Boolean(options.siteValuesPath || options.dossierPath || options.externalAccessContractPath || options.offlineLockPath || options.manifestPath || options.siteWorkbookPath);
let siteModeChecks = [];
let siteModeSummary = undefined;
if (siteModeEnabled) {
  if (!options.siteValuesPath || !options.dossierPath || !options.externalAccessContractPath || !options.offlineLockPath || !options.manifestPath || !options.siteWorkbookPath) {
    throw new Error('site mode requires --site-values, --dossier, --external-access-contract, --offline-lock, --manifest, and --site-workbook together');
  }
  options.manifestPath = await resolveManifestPath(options.manifestPath);
  const [siteValuesSource, dossierSource, externalAccessContractSource, offlineLockSource, manifestSource, siteWorkbookSource] = await Promise.all([
    readFile(options.siteValuesPath, 'utf8'),
    readFile(options.dossierPath, 'utf8'),
    readFile(options.externalAccessContractPath, 'utf8'),
    readFile(options.offlineLockPath, 'utf8'),
    readFile(options.manifestPath, 'utf8'),
    readFile(options.siteWorkbookPath, 'utf8'),
  ]);
  let dossier;
  try {
    dossier = JSON.parse(dossierSource);
  } catch (error) {
    throw new Error(`site production dossier is not valid JSON: ${error.message}`);
  }
  siteModeChecks = validateBinding({
    siteValuesSource,
    dossier,
    externalAccessContractSource,
    offlineLockSource,
    manifestSource,
    siteWorkbookSource,
    requireNoSentinels: options.requireNoSentinels,
  }).map((item) => ({ ...item, name: `site mode: ${item.name}` }));
  checks.push(...siteModeChecks);
  siteModeSummary = {
    site_values: options.siteValuesPath,
    dossier: options.dossierPath,
    external_access_contract: options.externalAccessContractPath,
    offline_lock: options.offlineLockPath,
    manifest: options.manifestPath,
    site_workbook: options.siteWorkbookPath,
    manifest_sha256: sha256Text(manifestSource),
    require_no_sentinels: options.requireNoSentinels,
  };
}

const checkedFiles = {
  ...files,
  ...(options.siteValuesPath ? { siteValues: options.siteValuesPath } : {}),
  ...(options.dossierPath ? { dossier: options.dossierPath } : {}),
  ...(options.externalAccessContractPath ? { externalAccessContract: options.externalAccessContractPath } : {}),
  ...(options.offlineLockPath ? { offlineLock: options.offlineLockPath } : {}),
  ...(options.manifestPath ? { manifest: options.manifestPath } : {}),
  ...(options.siteWorkbookPath ? { siteWorkbook: options.siteWorkbookPath } : {}),
};
const contractSummary = {
  source_requirements: sourceFileKeys.length,
  synthetic_binding_checks: syntheticPositiveChecks.length,
  synthetic_negative_cases: 10,
  site_mode_enabled: siteModeEnabled,
  site_mode_checks: siteModeChecks.length,
};
checks.push(
  check(
    'emitted checked_files keys exactly match the production-promotion preflight evidence contract',
    recordKeysMatchExactly(checkedFiles, siteModeEnabled ? siteModeCheckedFileKeys : sourceFileKeys),
  ),
);
checks.push(
  check(
    'contract summary keys exactly match the production-promotion preflight evidence contract',
    recordKeysMatchExactly(contractSummary, contractSummaryKeys),
  ),
);
if (siteModeEnabled) {
  checks.push(
    check(
      'site-mode summary keys exactly match the production-promotion preflight evidence contract',
      recordKeysMatchExactly(siteModeSummary, siteModeSummaryKeys),
    ),
  );
}

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.production-promotion-preflight-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: checkedFiles,
  contract_summary: contractSummary,
  site_mode: siteModeSummary,
  checks,
  result,
  proof_boundary:
    'Static and cross-platform production-promotion preflight evidence. It proves the release package now has a Windows/Linux runnable guard for binding production Helm site values, the commissioned on-prem site workbook, the completed external-access contract, the offline artifact lock project image references, production acceptance dossier IDs, and the verified evidence manifest SHA-256 before install. It does not replace live on-prem owner signatures, target-host packet evidence, load-balancer/source-IP proof, or signed manifest custody.',
  evidence_file: outputPath,
};

await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(evidence, null, 2)}\n`);

if (result !== 'pass') {
  console.error(JSON.stringify(evidence, null, 2));
  process.exitCode = 1;
} else {
  console.log(JSON.stringify(evidence));
}
