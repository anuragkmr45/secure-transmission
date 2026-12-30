#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'admin-control-plane-acceptance.example.json'),
    outputPath: undefined,
    requireNoSentinels: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--contract') {
      index += 1;
      if (!argv[index]) throw new Error('--contract requires a path');
      options.contractPath = resolve(argv[index]);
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
  contract: options.contractPath,
  nginxTemplate: resolve(root, 'deploy', 'nginx', 'site.conf.template'),
  nginxEntrypoint: resolve(root, 'deploy', 'nginx', 'entrypoint.sh'),
  compose: resolve(root, 'compose.yaml'),
  preflight: resolve(root, 'scripts', 'operations', 'preflight.sh'),
  common: resolve(root, 'scripts', 'lib', 'common.sh'),
  demoWindows: resolve(root, 'scripts', 'demo', 'demo-windows.ps1'),
  helmValues: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.yaml'),
  helmSchema: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.schema.json'),
  helmWebDeployment: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'web-deployment.yaml'),
  helmWebService: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'web-service.yaml'),
  helmNetworkPolicies: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'networkpolicies.yaml'),
  ciValues: resolve(root, 'deploy', 'kubernetes', 'validation', 'ci-values.yaml'),
  siteValuesExample: resolve(root, 'deploy', 'kubernetes', 'site-values.example.yaml'),
  config: resolve(root, 'server', 'src', 'config.ts'),
  authSessionMigration: resolve(root, 'server', 'migrations', '012_admin_device_bound_sessions.sql'),
  authGuard: resolve(root, 'server', 'src', 'http', 'auth-guard.ts'),
  authRoutes: resolve(root, 'server', 'src', 'routes', 'auth.ts'),
  registryRoutes: resolve(root, 'server', 'src', 'routes', 'registry.ts'),
  registryValidationTests: resolve(root, 'server', 'test', 'registry-validation.test.ts'),
  auditService: resolve(root, 'server', 'src', 'audit', 'service.ts'),
  postgresStore: resolve(root, 'server', 'src', 'store', 'postgres.ts'),
  openapi: resolve(root, 'server', 'openapi.yaml'),
  oidcTests: resolve(root, 'server', 'test', 'oidc-session-bridge.test.ts'),
  authGuardTests: resolve(root, 'server', 'test', 'auth-guard.test.ts'),
  webStaticTests: resolve(root, 'web', 'tests', 'static-security.test.mjs'),
  rootReadme: resolve(root, 'README.md'),
  productCharter: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  networkArchitecture: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  securityZones: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  acceptance: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `admin-control-plane-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed) {
  return { name, passed: Boolean(passed) };
}

function allTrue(object, keys) {
  return keys.every((key) => object?.[key] === true);
}

function exactStringSet(values, expected) {
  return (
    Array.isArray(values) &&
    values.length === expected.length &&
    expected.every((value) => values.includes(value)) &&
    values.every((value) => expected.includes(value))
  );
}

function recordKeysMatchExactly(record, names) {
  return (
    record !== null &&
    typeof record === 'object' &&
    !Array.isArray(record) &&
    exactStringSet(Object.keys(record), names)
  );
}

function countTrue(object) {
  return Object.values(object ?? {}).filter(Boolean).length;
}

function hasUniqueValues(values) {
  return new Set(values).size === values.length;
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

function parseCidr(value) {
  if (typeof value !== 'string' || !value.includes('/')) return undefined;
  const [address, prefixText, ...extra] = value.split('/');
  if (!address || !prefixText || extra.length > 0) return undefined;
  const family = isIP(address);
  const maximumPrefix = family === 4 ? 32 : family === 6 ? 128 : 0;
  const prefix = Number(prefixText);
  if (maximumPrefix === 0 || !Number.isInteger(prefix) || prefix < 0 || prefix > maximumPrefix) return undefined;
  return { address, family, prefix, maximumPrefix };
}

function isCanonicalCidr(value) {
  const parsed = parseCidr(value);
  if (!parsed) return false;
  if (parsed.family === 4) {
    const numeric = ipv4ToNumber(parsed.address);
    if (numeric === null) return false;
    const mask = parsed.prefix === 0 ? 0 : (0xffffffff << (32 - parsed.prefix)) >>> 0;
    return ((numeric & mask) >>> 0) === numeric;
  }
  const numeric = ipv6ToBigInt(parsed.address);
  if (numeric === null || parsed.prefix === 128) return numeric !== null;
  const hostBits = 128n - BigInt(parsed.prefix);
  const hostMask = (1n << hostBits) - 1n;
  return (numeric & hostMask) === 0n;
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

function hasNonEmptyUniqueStrings(values) {
  return Array.isArray(values) && values.length > 0 && values.every((value) => typeof value === 'string' && value.trim().length > 0) && hasUniqueValues(values);
}

const forbiddenSecretArtifactPattern =
  /(?:pfx|pkcs12|pkcs-12|private[-_ ]?key|client[-_ ]?bundle|password[-_ ]?bundle|secret[-_ ]?bundle|raw[-_ ]?key|raw[-_ ]?seed|secret|exported[-_ ]?key)/iu;

function isForbiddenSecretArtifactName(value) {
  return typeof value === 'string' && forbiddenSecretArtifactPattern.test(value);
}

const outputPath = options.outputPath ?? defaultOutputPath();
const entries = await Promise.all(Object.entries(files).map(async ([name, path]) => [name, await readFile(path, 'utf8')]));
const source = Object.fromEntries(entries);

let contract;
try {
  contract = JSON.parse(source.contract);
} catch (error) {
  throw new Error(`admin control-plane acceptance contract is not valid JSON: ${error.message}`);
}

const topLevelContractKeys = [
  'kind',
  'site',
  'administratorAccessAcceptanceRequired',
  'commissionedAdministratorSources',
  'kubernetesIngressAcceptanceRequired',
  'administratorDeviceAcceptanceRequired',
  'retainedEvidenceArtifacts',
];
const siteKeys = ['name', 'acceptanceEvidenceId', 'acceptedAtUtc'];
const administratorAccessKeys = [
  'dedicatedAdminJumpHostsOrManagementVlanOnly',
  'adminPortalSourceCidrsAreExplicitAndNotInternetWide',
  'normalClientVlansDeniedAdminPortal',
  'vpnClientTunnelUsersDeniedAdminPortalUnlessAlsoAdminDevice',
  'adminPortalUsesHttpsTls13Only',
  'adminPortalAndBrokerUseDistinctSniNames',
  'noSniAndUnknownSniRejected',
  'metricsEndpointRestrictedToMonitoringCidr',
  'adminSessionsRequireNamedUserAndMfa',
  'privilegedAdminActionsRequireReauthentication',
  'csrfAndOriginEnforcedForBrowserMutations',
  'allAdminMutationsAuditedAndHashChained',
];
const kubernetesIngressKeys = [
  'helmValueAdminPortalAllowedCidrsConfigured',
  'chartSchemaRequiresAtLeastOneAdminPortalCidr',
  'webDeploymentInjectsAdminPortalAllowCidrEnv',
  'nginxGeneratesAllowDenyIncludeAtStartup',
  'nginxIncludesAdminAllowListOnPortalServerOnly',
  'brokerMtlsServerDoesNotUseAdminBrowserAllowList',
  'webNetworkPolicyIngressLimitedToCommissionedCidrsAndNodes',
  'apiPodIngressOnlyFromWebPods',
  'apiAndDatabasePortsNotPublishedExternally',
  'renderedProductionValuesRejectBroadAdminCidr',
];
const administratorDeviceKeys = [
  'adminDeviceInventoryRetained',
  'adminDeviceCertificateOrEndpointPostureVerified',
  'adminWorkstationDiskEncryptionAndEdrVerified',
  'adminBrowserTrustStorePinnedToSiteCa',
  'adminBreakGlassDeviceSeparatelyApproved',
  'adminDeviceLossRevocationDrillRetained',
  'adminAccessNegativeTestsFromClientZonesRetained',
  'adminAccessPositiveTestsFromJumpHostRetained',
];
const commissionedAdministratorSourceKeys = [
  'adminPortalAllowedCidrs',
  'adminJumpHostIds',
  'administratorDeviceIds',
  'sourceCidrsAreCanonicalAndNarrow',
  'sourceCidrsMatchKubernetesSiteValues',
  'sourceCidrsMatchExternalAccessContract',
  'allSourcesHaveRetainedPositiveAndNegativeTests',
];
const retainedEvidenceArtifactNames = [
  'admin-jump-host-inventory.csv',
  'admin-portal-allowed-cidrs-change-record.json',
  'admin-portal-lb-source-ip-preservation-test.json',
  'normal-client-to-admin-portal-denied.pcap',
  'vpn-client-to-admin-portal-denied.pcap',
  'admin-jump-host-to-admin-portal-allowed.pcap',
  'no-sni-and-unknown-sni-rejection-report.json',
  'metrics-cidr-negative-test.json',
  'admin-oidc-mfa-reauthentication-report.json',
  'csrf-origin-negative-tests.json',
  'admin-mutation-audit-chain-verification.json',
  'admin-device-posture-report.json',
  'admin-device-certificate-or-edr-report.json',
  'admin-device-loss-revocation-drill.json',
  'break-glass-admin-device-approval.pdf',
  'signed-admin-control-plane-acceptance-report.pdf',
];
const commissionedAdministratorSources = contract.commissionedAdministratorSources ?? {};
const commissionedAdminCidrs = commissionedAdministratorSources.adminPortalAllowedCidrs ?? [];
const commissionedAdminJumpHostIds = commissionedAdministratorSources.adminJumpHostIds ?? [];
const commissionedAdministratorDeviceIds = commissionedAdministratorSources.administratorDeviceIds ?? [];
const retainedEvidenceArtifacts = contract.retainedEvidenceArtifacts ?? [];
const forbiddenSecretBundleRetainedArtifacts = retainedEvidenceArtifacts.filter(isForbiddenSecretArtifactName);

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.admin-control-plane-acceptance.v1'),
  check('contract top-level keys exactly match the admin control-plane contract', recordKeysMatchExactly(contract, topLevelContractKeys)),
  check('site acceptance keys exactly match the admin control-plane contract', recordKeysMatchExactly(contract.site, siteKeys)),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !source.contract.includes('CHANGE_ME')),
  check('administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence', allTrue(contract.administratorAccessAcceptanceRequired, administratorAccessKeys)),
  check('administrator access acceptance keys exactly match the admin control-plane contract', recordKeysMatchExactly(contract.administratorAccessAcceptanceRequired, administratorAccessKeys)),
  check('contract records exact commissioned admin portal source CIDRs that are canonical, unique, and narrow', hasNonEmptyUniqueStrings(commissionedAdminCidrs) && commissionedAdminCidrs.every(isNarrowAdminCidr),),
  check('contract forbids loopback, link-local, multicast, reserved, or unspecified admin source CIDRs', hasNonEmptyUniqueStrings(commissionedAdminCidrs) && commissionedAdminCidrs.every(isUsableUnicastAdminSourceCidr)),
  check('commissioned administrator source keys exactly match the admin control-plane contract', recordKeysMatchExactly(contract.commissionedAdministratorSources, commissionedAdministratorSourceKeys)),
  check('contract records exact commissioned admin jump hosts and administrator devices', hasNonEmptyUniqueStrings(commissionedAdminJumpHostIds) && hasNonEmptyUniqueStrings(commissionedAdministratorDeviceIds)),
  check('commissioned admin sources are explicitly tied to Kubernetes values, external-access contract, and retained tests', commissionedAdministratorSources.sourceCidrsAreCanonicalAndNarrow === true && commissionedAdministratorSources.sourceCidrsMatchKubernetesSiteValues === true && commissionedAdministratorSources.sourceCidrsMatchExternalAccessContract === true && commissionedAdministratorSources.allSourcesHaveRetainedPositiveAndNegativeTests === true),
  check('Kubernetes ingress acceptance requires Helm, NGINX, NetworkPolicy, and no broad admin CIDR evidence', allTrue(contract.kubernetesIngressAcceptanceRequired, kubernetesIngressKeys)),
  check('Kubernetes ingress acceptance keys exactly match the admin control-plane contract', recordKeysMatchExactly(contract.kubernetesIngressAcceptanceRequired, kubernetesIngressKeys)),
  check('administrator device acceptance requires inventory, posture, trust, break-glass, loss, and positive/negative tests', allTrue(contract.administratorDeviceAcceptanceRequired, administratorDeviceKeys)),
  check('administrator device acceptance keys exactly match the admin control-plane contract', recordKeysMatchExactly(contract.administratorDeviceAcceptanceRequired, administratorDeviceKeys)),
  check(
    'retained evidence names every admin source, positive/negative access, SNI, metrics, MFA, CSRF, audit, device, revocation, break-glass, and signed acceptance artifact exactly once',
    retainedEvidenceArtifactNames.every((name) => contract.retainedEvidenceArtifacts?.includes(name)) &&
      hasUniqueValues(contract.retainedEvidenceArtifacts ?? []),
  ),
  check('retained evidence artifacts exactly match the admin control-plane contract', exactStringSet(contract.retainedEvidenceArtifacts, retainedEvidenceArtifactNames)),
  check('retained admin evidence artifact names do not imply secret material or client bundles', forbiddenSecretBundleRetainedArtifacts.length === 0),
  check('NGINX gates dashboard and general API while the distinct LAN listener exposes only the bounded access journey', /listen \$\{ADMIN_PORTAL_LISTEN_PORT\} ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\};[\s\S]*?location = \/index\.html \{[\s\S]*?admin-portal-allow\.conf;[\s\S]*?location \/api\/ \{[\s\S]*?proxy_set_header X-Forwarded-Port \$\{ADMIN_PORTAL_PUBLIC_PORT\};[\s\S]*?proxy-api\.conf;/u.test(source.nginxTemplate) && /listen 8443 ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\};[\s\S]*?include \/tmp\/nginx\/edge-real-ip\.conf;[\s\S]*?location \^~ \/api\/v1\/access\/ \{[\s\S]*?proxy-api\.conf;[\s\S]*?location \/ \{\s*return 404;/u.test(source.nginxTemplate) && /listen \$\{ADMIN_PORTAL_LISTEN_PORT\} ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\} default_server;[\s\S]*?ssl_reject_handshake on;/u.test(source.nginxTemplate) && /server_name \$\{PUBLIC_FQDN\}/u.test(source.nginxTemplate) && /server_name \$\{TUNNEL_BROKER_FQDN\}/u.test(source.nginxTemplate) && /include \/tmp\/nginx\/mtls-server\.conf;/u.test(source.nginxTemplate)),
  check('NGINX entrypoint validates ADMIN_PORTAL_ALLOW_CIDRS and emits allow plus deny-all directives', /ADMIN_PORTAL_ALLOW_CIDRS/u.test(source.nginxEntrypoint) && /admin-portal-allow\.conf/u.test(source.nginxEntrypoint) && /allow %s;\\n/u.test(source.nginxEntrypoint) && /deny all;\\n/u.test(source.nginxEntrypoint) && /invalid IPv4 CIDR/u.test(source.nginxEntrypoint) && /EDGE_PROXY_PROTOCOL_ENABLED:-false/u.test(source.nginxEntrypoint) && /set_real_ip_from %s/u.test(source.nginxEntrypoint) && /real_ip_header proxy_protocol/u.test(source.nginxEntrypoint) && /must not trust all IPv4 sources/u.test(source.nginxEntrypoint)),
  check('Compose and Windows demo split access and management listeners and require one exact management device', /ADMIN_PORTAL_BASE_URL: \$\{ADMIN_PORTAL_BASE_URL:\?ADMIN_PORTAL_BASE_URL is required\}/u.test(source.compose) && /ADMIN_PORTAL_LISTEN_PORT: "8446"/u.test(source.compose) && /target: 8446[\s\S]*?published: \$\{ADMIN_PORTAL_PORT:-8446\}/u.test(source.compose) && /first setup\/start requires -ManagementDeviceIp/u.test(source.demoWindows) && /\$demoPortalCidrs = "10\.83\.0\.1\/32,\$ManagementDeviceIp\/32"/u.test(source.demoWindows) && /ADMIN_PORTAL_BASE_URL=https:\/\/\$\{PublicFqdn\}:\$\{adminPortalPort\}/u.test(source.demoWindows) && /ADMIN_PORTAL_ALLOW_CIDRS=\$demoPortalCidrs/u.test(source.demoWindows) && /Administrator dashboard \(only \$ManagementDeviceIp\)/u.test(source.demoWindows)),
  check('production preflight requires admin portal CIDRs and rejects internet-wide admin source', /ADMIN_PORTAL_ALLOW_CIDRS/u.test(source.preflight) && /0\.0\.0\.0\/0/u.test(source.preflight) && /must not allow all IPv4 sources/u.test(source.preflight) && /ADMIN_PORTAL_ALLOW_CIDRS/u.test(source.common)),
  check('Helm values/schema require explicit admin portal CIDR list', /adminPortalAllowedCidrs:/u.test(source.helmValues) && /CHANGE_ME_ADMIN_JUMP_HOST_CIDR/u.test(source.helmValues) && /"adminPortalAllowedCidrs"/u.test(source.helmSchema) && /"minItems": 1/u.test(source.helmSchema)),
  check('Helm presents only the CIDR-restricted administrator listener as the production web service', /ADMIN_PORTAL_ALLOW_CIDRS/u.test(source.helmWebDeployment) && /join "," \.Values\.public\.adminPortalAllowedCidrs/u.test(source.helmWebDeployment) && /ADMIN_PORTAL_LISTEN_PORT[\s\S]*?value: "8446"/u.test(source.helmWebDeployment) && /ADMIN_PORTAL_PUBLIC_PORT[\s\S]*?\.Values\.public\.httpsPort/u.test(source.helmWebDeployment) && /name: admin-https\s+containerPort: 8446/u.test(source.helmWebDeployment) && /name: broker-https\s+containerPort: \{\{ \.Values\.tunnelBroker\.listenPort \}\}/u.test(source.helmWebDeployment) && /targetPort: admin-https/u.test(source.helmWebService) && /name: secure-transmission-broker[\s\S]*?targetPort: broker-https/u.test(source.helmWebService) && /name: allow-web-ingress[\s\S]*?- port: 8446\s+protocol: TCP[\s\S]*?- port: \{\{ \.Values\.tunnelBroker\.listenPort \}\}/u.test(source.helmNetworkPolicies)),
  check('site and CI values carry admin portal CIDRs', /adminPortalAllowedCidrs:/u.test(source.siteValuesExample) && /CHANGE_ME_ADMIN_JUMP_HOST_OR_MGMT_VLAN_CIDR/u.test(source.siteValuesExample) && /adminPortalAllowedCidrs:/u.test(source.ciValues) && /10\.20\.10\.0\/24/u.test(source.ciValues)),
  check('NetworkPolicy keeps web ingress CIDR-scoped and API ingress web-pod only', /allow-web-ingress/u.test(source.helmNetworkPolicies) && /ingressAllowedCidrs/u.test(source.helmNetworkPolicies) && /allow-api-ingress/u.test(source.helmNetworkPolicies) && /app\.kubernetes\.io\/component: web/u.test(source.helmNetworkPolicies) && /app\.kubernetes\.io\/component: api/u.test(source.helmNetworkPolicies)),
  check('server routes require named administrator sessions and privileged reauthentication', /function requireAdminSession/u.test(source.authRoutes) && /ADMIN_SESSION_REQUIRED/u.test(source.authRoutes) && /REAUTHENTICATION_REQUIRED/u.test(source.authRoutes) && /function requireAdminSession/u.test(source.registryRoutes) && /actor\.roles\.includes\('admin'\)/u.test(source.registryRoutes) && /function requireFreshAdminSession/u.test(source.registryRoutes) && /function requireFreshPrivilegedSession/u.test(source.registryRoutes) && /MAX_PRIVILEGED_MFA_AGE_MS/u.test(source.registryRoutes) && /MFA_FRESHNESS_REQUIRED/u.test(source.registryRoutes)),
  check('server registry rejects malformed device certificate validity timestamps before device writes', /export function validateCertificate/u.test(source.registryRoutes) && /function parseFiniteTimestampMs/u.test(source.registryRoutes) && /Number\.isFinite\(timestamp\)/u.test(source.registryRoutes) && /Certificate validity timestamps must be well-formed finite instants/u.test(source.registryRoutes) && /createDevice/u.test(source.registryRoutes) && /replaceDevice/u.test(source.registryRoutes) && /fails closed on malformed certificate validity timestamps before device writes/u.test(source.registryValidationTests) && /certificate_not_before: 'not-a-timestamp'/u.test(source.registryValidationTests) && /certificate_not_after: 'not-a-timestamp'/u.test(source.registryValidationTests)),
  check('server defensively validates service-token records before touching usage', /const serviceTokenExpiresAtMs = record \? Date\.parse\(record\.expires_at\) : NaN/u.test(source.authGuard) && /!record\?\.active/u.test(source.authGuard) && /record\.revoked_at !== null/u.test(source.authGuard) && /!Number\.isFinite\(serviceTokenExpiresAtMs\)/u.test(source.authGuard) && /serviceTokenExpiresAtMs <= Date\.now\(\)/u.test(source.authGuard) && /touchServiceToken\(record\.id\)/u.test(source.authGuard) && /accepts an active unexpired service token and records usage/u.test(source.authGuardTests) && /defensively rejects stale service token records returned by a store adapter/u.test(source.authGuardTests)),
  check('server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass', /OIDC_SESSION_REQUIRE_ADMIN_DEVICE/u.test(source.config) && /OIDC_SESSION_ADMIN_DEVICE_IDS/u.test(source.config) && /requiredForAdminSessions/u.test(source.config) && /admin_device_id text/u.test(source.authSessionMigration) && /requiresAdminDeviceBoundSession/u.test(source.authGuard) && /admin_device_id: record\.session\.admin_device_id/u.test(source.authGuard) && /record\.session\.identity_id !== record\.identity\.id/u.test(source.authGuard) && /record\.session\.auth_epoch !== record\.identity_auth_epoch/u.test(source.authGuard) && /record\.identity\.status !== 'active'/u.test(source.authGuard) && /record\.session\.revoked_at !== null/u.test(source.authGuard) && /const sessionExpiresAtMs = Date\.parse\(record\.session\.expires_at\)/u.test(source.authGuard) && /!Number\.isFinite\(sessionExpiresAtMs\)/u.test(source.authGuard) && /sessionExpiresAtMs <= Date\.now\(\)/u.test(source.authGuard) && /ADMIN_DEVICE_SESSION_REQUIRED/u.test(source.authGuard) && /ADMIN_DEVICE_SESSION_NOT_COMMISSIONED/u.test(source.authGuard) && /allowedDeviceIds\.includes\(principal\.admin_device_id\)/u.test(source.authGuard) && /requiresAdminDeviceBoundSession/u.test(source.authRoutes) && /OIDC_ADMIN_DEVICE_REQUIRED/u.test(source.authRoutes) && /OIDC_ADMIN_DEVICE_NOT_COMMISSIONED/u.test(source.authRoutes) && /admin_device_binding_required/u.test(source.authRoutes) && /Password login cannot satisfy this production control|password login cannot satisfy this production control/u.test(source.authRoutes) && /binds administrator OIDC sessions to a commissioned admin device claim/u.test(source.oidcTests) && /rejects administrator OIDC sessions without the required admin device claim/u.test(source.oidcTests) && /rejects delegated policy administrator OIDC sessions without the required admin device claim/u.test(source.oidcTests) && /binds delegated policy administrator OIDC sessions to a commissioned admin device claim/u.test(source.oidcTests) && /rejects an administrator session when the bound admin device is no longer commissioned/u.test(source.authGuardTests) && /rejects delegated policy administrators without an admin-device binding/u.test(source.authGuardTests) && /defensively rejects stale session records returned by a store adapter/u.test(source.authGuardTests) && /defensively rejects sessions whose auth epoch no longer matches the identity/u.test(source.authGuardTests) && /not-a-timestamp/u.test(source.authGuardTests) && /defensively rejects sessions whose identity binding does not match/u.test(source.authGuardTests)),
  check('server/browser contract documents admin-only routes, CSRF, metrics restriction, and broker separation', /Named administrator/u.test(source.openapi) && /X-CSRF-Token/u.test(source.openapi) && /Requires metrics:read/u.test(source.openapi) && /dedicated broker SNI/u.test(source.openapi)),
  check('audit implementation and portal tests retain admin action traceability and SNI separation', /mutateForPrincipal/u.test(source.auditService) && /verifyAudit/u.test(source.auditService) && /previous_hash/u.test(source.postgresStore) && /event_hash/u.test(source.postgresStore) && /administrator can centrally control every registered device state/u.test(source.webStaticTests) && /default TLS virtual server rejects no-SNI/u.test(source.webStaticTests) && /dedicated mTLS SNI/u.test(source.webStaticTests)),
  check('runbooks require management VLAN or jump host only for administration', /management VLAN/i.test(source.networkArchitecture) && /direct management from user VLANs/i.test(source.networkArchitecture) && /Only admin jump hosts can manage infrastructure/u.test(source.securityZones)),
  check('acceptance docs require management access negative tests and audit evidence', /Management access checked/u.test(source.acceptance) && /Normal client to management \| Denied/u.test(source.acceptance) && /Every executed test must record/u.test(source.acceptance)),
  check('product charter requires approved admin devices, named MFA administrators, management-network access, audit, second approval, and no single admin-PC dependency', /Production administration requires an approved admin device, named admin\s+identity, MFA, RBAC, management-network access, and audit/u.test(source.productCharter) && /global grants, trust-anchor changes, and break-glass actions require a\s+second approval/u.test(source.productCharter) && /multiple approved admin devices/u.test(source.productCharter) && /not make one physical PC a new single point of failure/u.test(source.productCharter)),
  check('end-to-end and Kubernetes runbooks mention admin portal source allow-list and admin jump host evidence', /admin portal source allow-list/u.test(source.endToEndGuide) && /admin jump host/u.test(source.endToEndGuide) && /admin portal source allow-list/u.test(source.kubernetesReadme)),
  check('status and README keep admin source restriction and audit boundary visible', /admin portal source allow-list/u.test(source.status) && /administrator device\/jump-host/u.test(source.status) && /admin portal source allow-list/u.test(source.rootReadme) && /Named administrator sessions/u.test(source.rootReadme)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.admin-control-plane-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    administrator_access_requirements: countTrue(contract.administratorAccessAcceptanceRequired),
    commissioned_admin_source_cidrs: commissionedAdminCidrs.length,
    commissioned_admin_source_cidr_values: commissionedAdminCidrs,
    commissioned_admin_jump_hosts: commissionedAdminJumpHostIds.length,
    commissioned_admin_jump_host_ids: commissionedAdminJumpHostIds,
    commissioned_administrator_devices: commissionedAdministratorDeviceIds.length,
    commissioned_administrator_device_ids: commissionedAdministratorDeviceIds,
    kubernetes_ingress_requirements: countTrue(contract.kubernetesIngressAcceptanceRequired),
    administrator_device_requirements: countTrue(contract.administratorDeviceAcceptanceRequired),
    retained_evidence_artifacts: contract.retainedEvidenceArtifacts?.length ?? 0,
    unique_retained_evidence_artifacts: new Set(contract.retainedEvidenceArtifacts ?? []).size,
    forbidden_secret_bundle_retained_artifacts: forbiddenSecretBundleRetainedArtifacts.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local admin control-plane acceptance evidence. It proves the shipped contract, NGINX/Helm/preflight source, server session source, tests, OpenAPI, and runbooks retain production requirements for exact commissioned administrator jump-host or management-VLAN source CIDRs, exact admin jump-host/device inventory, defensive rejection of malformed device certificate validity timestamps before registry writes, defensive rejection of inactive, expired, malformed-expiry, or revoked service-token records before usage is touched, optional OIDC admin-device session binding to commissioned administrator-device IDs for both full and delegated administrator roles, per-request rejection of missing or decommissioned administrator-device session bindings plus stale, stale-auth-epoch, malformed-expiry, revoked, inactive-identity, or identity-mismatched session records returned by any store adapter, rejection of password-admin bypass when that binding is required, explicit non-internet-wide usable unicast admin portal source CIDRs that reject loopback, link-local, multicast, reserved, or unspecified ranges, normal-client negative tests, MFA/reauthenticated named admin sessions, CSRF/origin browser mutation protection, metrics restriction, broker/admin SNI separation, hash-chained admin audit evidence, and rejection of retained admin evidence artifact names that imply PFX/PKCS#12/private-key/client-bundle/password-bundle/secret-bundle/raw-key/seed/exported-key material. It does not replace live load-balancer source-IP preservation, commissioned admin workstation posture, SIEM/WORM export, physical management-network ACLs, or signed customer acceptance evidence.',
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
