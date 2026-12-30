import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'external-access', 'external-access-commissioning.example.json'),
    outputPath: undefined,
    requireNoSentinels: false,
    siteValuesPath: undefined,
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
    } else if (arg === '--site-values') {
      index += 1;
      if (!argv[index]) throw new Error('--site-values requires a path');
      options.siteValuesPath = resolve(argv[index]);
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
  dataplaneService: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'dataplane-service.yaml'),
  notes: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'NOTES.txt'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  productCharter: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  siteValues: options.siteValuesPath,
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `external-access-contract-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function hasUniqueValues(items, selector) {
  const values = items.map(selector);
  return new Set(values).size === values.length;
}

function includesAll(values, required) {
  return required.every((value) => values.includes(value));
}

function hasOnlyUniqueValues(values) {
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

function isAllSourcesCidr(value) {
  if (!isCanonicalCidr(value)) return false;
  return value === '0.0.0.0/0' || value === '::/0';
}

function extractPublicAdminPortalAllowedCidrs(valuesSource) {
  if (typeof valuesSource !== 'string') return [];
  const lines = valuesSource.split(/\r?\n/u);
  const publicIndex = lines.findIndex((line) => /^public:\s*(?:#.*)?$/u.test(line));
  if (publicIndex < 0) return [];
  const publicLines = [];
  for (const line of lines.slice(publicIndex + 1)) {
    if (/^\S/u.test(line)) break;
    publicLines.push(line);
  }
  const allowedIndex = publicLines.findIndex((line) => /^\s{2}adminPortalAllowedCidrs:\s*(.*)$/u.test(line));
  if (allowedIndex < 0) return [];
  const inlineMatch = publicLines[allowedIndex].match(/^\s{2}adminPortalAllowedCidrs:\s*\[(?<items>[^\]]*)\]\s*(?:#.*)?$/u);
  if (inlineMatch?.groups?.items !== undefined) {
    return inlineMatch.groups.items
      .split(',')
      .map((item) => item.trim().replace(/^['"]|['"]$/gu, ''))
      .filter(Boolean);
  }
  const values = [];
  for (const line of publicLines.slice(allowedIndex + 1)) {
    const itemMatch = line.match(/^\s{4}-\s*(?<item>[^#]+?)\s*(?:#.*)?$/u);
    if (itemMatch?.groups?.item !== undefined) {
      values.push(itemMatch.groups.item.trim().replace(/^['"]|['"]$/gu, ''));
      continue;
    }
    if (/^\s{2}\S/u.test(line)) break;
  }
  return values;
}

function sameStringSet(left, right) {
  return Array.isArray(left) && Array.isArray(right) && left.length === right.length && left.every((value) => right.includes(value));
}

function exactStringSet(actual, expected) {
  if (!Array.isArray(actual) || actual.length !== expected.length) {
    return false;
  }
  const expectedSet = new Set(expected);
  return actual.every((item) => typeof item === 'string' && expectedSet.has(item));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return exactStringSet(Object.keys(record ?? {}).sort(), [...expectedKeys].sort());
}

function recordsKeysMatchExactly(records, expectedKeys) {
  return Array.isArray(records) && records.every((record) => recordKeysMatchExactly(record, expectedKeys));
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [contractSource, dataplaneService, notes, kubernetesReadme, endToEndGuide, productCharter, siteValuesSource] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.dataplaneService, 'utf8'),
  readFile(files.notes, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.productCharter, 'utf8'),
  files.siteValues === undefined ? Promise.resolve(undefined) : readFile(files.siteValues, 'utf8'),
]);

let contract;
try {
  contract = JSON.parse(contractSource);
} catch (error) {
  throw new Error(`external access contract is not valid JSON: ${error.message}`);
}

const gatewayEndpoints = contract.gatewayAdvertisement?.endpoints ?? [];
const controlPlaneBackends = contract.apiLoadBalancer?.controlPlaneBackends ?? [];
const deniedNetworks = contract.protectedApplicationNoBypass?.directRoutesDeniedFrom ?? [];
const directAccessTestMatrix = contract.protectedApplicationNoBypass?.directAccessTestMatrix ?? [];
const retainedNoBypassEvidenceArtifacts = contract.retainedNoBypassEvidenceArtifacts ?? [];
const allowedSourceCidrs = contract.portalBrokerLoadBalancer?.allowedSourceCidrs ?? [];
const gatewayHealth = contract.gatewayAdvertisement?.healthSignals ?? {};
const requiredNoBypassSourceClasses = [
  'lan-client-network',
  'admin-network',
  'kubernetes-pod-network',
  'kubernetes-node-network',
  'non-tunnel-client-network',
  'backup-monitoring-network',
  'identity-dns-network',
];
const requiredNoBypassDestinations = ['protected-application-vip', 'protected-application-backend'];
const expectedRetainedNoBypassEvidenceArtifacts = [
  'source-destination-direct-denial-matrix.csv',
  'protected-vip-denial-packet-captures.tar.zst',
  'backend-denial-packet-captures.tar.zst',
  'router-switch-acl-export.txt',
  'backend-route-table-export.txt',
  'backend-host-firewall-default-drop-report.json',
  'load-balancer-source-ip-preservation-report.json',
  'gateway-firewall-allow-path-positive-test.json',
  'denied-attempt-firewall-log-correlation.json',
  'signed-physical-no-bypass-acceptance-report.pdf',
];
const secretMaterialEvidenceNamePattern =
  /(?:^|[-_.])(pfx|pkcs12|private[-_.]?key|password|passwd|pwd|secret|token|credential|firewall[-_.]?credential|vpn[-_.]?credential|bundle[-_.]?password|client[-_.]?bundle|raw[-_.]?capture[-_.]?key|tls[-_.]?key)(?:[-_.]|$)/iu;
const noBypassMatrixKeys = new Set(
  directAccessTestMatrix
    .filter((row) => row.expected === 'deny')
    .map((row) => `${row.sourceClass}->${row.destination}`),
);
const directAccessMatrixKeys = directAccessTestMatrix.map((row) => `${row.sourceClass}->${row.destination}`);
const retainedNoBypassArtifactSet = new Set(retainedNoBypassEvidenceArtifacts);
const forbiddenSecretMaterialEvidenceArtifacts = retainedNoBypassEvidenceArtifacts.filter((artifact) =>
  secretMaterialEvidenceNamePattern.test(artifact),
);
const siteValuesAdminPortalAllowedCidrs = extractPublicAdminPortalAllowedCidrs(siteValuesSource);
const contractKeys = [
  'kind',
  'site',
  'apiLoadBalancer',
  'portalBrokerLoadBalancer',
  'gatewayAdvertisement',
  'protectedApplicationNoBypass',
  'evidenceRequiredBeforeProduction',
  'retainedNoBypassEvidenceArtifacts',
];
const apiLoadBalancerKeys = ['mode', 'fqdn', 'port', 'healthCheck', 'controlPlaneBackends'];
const apiLoadBalancerHealthCheckKeys = ['requiresAllControlPlanesRegistered', 'minimumHealthyControlPlanes', 'removesUnhealthyControlPlane'];
const controlPlaneBackendKeys = ['node', 'zone', 'address', 'port'];
const portalBrokerLoadBalancerKeys = [
  'mode',
  'preserveSni',
  'tlsTermination',
  'reencryptTls',
  'brokerClientCertificateValidationAt',
  'requiresTwoReadyWebEndpointsBeforePublish',
  'rejectsWrongSni',
  'rejectsUnapprovedSourceCidrs',
  'allowedSourceCidrs',
  'webBackends',
];
const webBackendKeys = ['nodeSelector', 'portSource'];
const requiredWebBackendPortSources = ['controlIngress.nodePort', 'tunnelBroker.ingress.nodePort'];
const gatewayAdvertisementKeys = [
  'mode',
  'sharedUdpVipAllowed',
  'minimumGatewayEndpoints',
  'requiresGatewayIdBoundAssertions',
  'requiresReadyLocalEndpoint',
  'publishNotReadyAddresses',
  'healthSignals',
  'endpoints',
];
const gatewayHealthSignalKeys = [
  'gatewayAgentHealthy',
  'ikev2ListenerHealthy',
  'natTraversalListenerHealthy',
  'xfrmHealthy',
  'localFirewallHealthy',
  'firewallLeaseFresh',
  'protectedInterfaceHealthy',
];
const gatewayEndpointKeys = ['gatewayId', 'zone', 'address', 'port', 'natTraversalPort', 'protocol'];
const protectedApplicationNoBypassKeys = [
  'applicationVipRouting',
  'backendAllowedSource',
  'directRoutesDeniedFrom',
  'directAccessTestMatrix',
  'requiresBackendFirewallDefaultDrop',
  'requiresBackendHostFirewallDefaultDrop',
  'requiresBackendDefaultGatewayViaProtectedFirewall',
  'requiresNoDirectStaticRoutesToBackends',
  'requiresLoadBalancerSourceIpPreservation',
  'requiresPhysicalOrUpstreamAclEvidence',
  'requiresNegativeConnectionTests',
  'requiresPacketCaptureForDeniedAttempts',
  'requiresFirewallLogCorrelationForDeniedAttempts',
];
const directAccessTestMatrixRowKeys = ['sourceClass', 'destination', 'expected'];
const evidenceRequiredBeforeProductionKeys = [
  'apiLoadBalancerFailover',
  'portalBrokerSniAndSourceRejection',
  'gatewayEndpointWithdrawalOnUnhealthyLocalFirewall',
  'gatewayEndpointWithdrawalOnUnhealthyTunnel',
  'protectedVipDirectAccessDenied',
  'backendDirectAccessDenied',
  'sourceIpPreservationVerified',
  'backendRouteTableNoBypassVerified',
  'backendHostFirewallDefaultDropVerified',
  'nPlusOneGatewayCapacity',
];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.external-access-commissioning.v1'),
  check('contract top-level keys exactly match the external access contract', recordKeysMatchExactly(contract, contractKeys)),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('API load balancer keys exactly match the external access contract', recordKeysMatchExactly(contract.apiLoadBalancer, apiLoadBalancerKeys)),
  check('API load balancer is a redundant TCP VIP on 6443', contract.apiLoadBalancer?.mode === 'redundant-tcp-vip' && contract.apiLoadBalancer?.port === 6443),
  check('API load balancer health-check keys exactly match the external access contract', recordKeysMatchExactly(contract.apiLoadBalancer?.healthCheck, apiLoadBalancerHealthCheckKeys)),
  check('API load balancer records three control-plane backends', controlPlaneBackends.length === 3),
  check('API load balancer backend keys exactly match the external access contract', recordsKeysMatchExactly(controlPlaneBackends, controlPlaneBackendKeys)),
  check('API load balancer spans three control-plane zones', new Set(controlPlaneBackends.map((backend) => backend.zone)).size >= 3),
  check('API load balancer removes unhealthy control planes', contract.apiLoadBalancer?.healthCheck?.removesUnhealthyControlPlane === true),
  check('portal/broker load balancer keys exactly match the external access contract', recordKeysMatchExactly(contract.portalBrokerLoadBalancer, portalBrokerLoadBalancerKeys)),
  check('portal/broker load balancer uses L4 TLS pass-through', contract.portalBrokerLoadBalancer?.mode === 'l4-tcp-tls-passthrough'),
  check('portal/broker load balancer preserves SNI', contract.portalBrokerLoadBalancer?.preserveSni === true),
  check('portal/broker load balancer does not terminate TLS', contract.portalBrokerLoadBalancer?.tlsTermination === false && contract.portalBrokerLoadBalancer?.reencryptTls === false),
  check('broker client certificate validation remains at NGINX', contract.portalBrokerLoadBalancer?.brokerClientCertificateValidationAt === 'nginx'),
  check('portal/broker publish waits for two Ready web endpoints', contract.portalBrokerLoadBalancer?.requiresTwoReadyWebEndpointsBeforePublish === true),
  check('portal/broker rejects wrong SNI and unapproved source CIDRs', contract.portalBrokerLoadBalancer?.rejectsWrongSni === true && contract.portalBrokerLoadBalancer?.rejectsUnapprovedSourceCidrs === true),
  check('portal/broker web backend keys exactly match the external access contract', recordsKeysMatchExactly(contract.portalBrokerLoadBalancer?.webBackends, webBackendKeys)),
  check(
    'portal and broker use distinct chart NodePort sources',
    exactStringSet(
      (contract.portalBrokerLoadBalancer?.webBackends ?? []).map((backend) => backend.portSource),
      requiredWebBackendPortSources,
    ),
  ),
  check(
    'completed site contract requires canonical unique portal/broker allowed source CIDRs',
    !options.requireNoSentinels ||
      (Array.isArray(allowedSourceCidrs) &&
        allowedSourceCidrs.length > 0 &&
        hasOnlyUniqueValues(allowedSourceCidrs) &&
        allowedSourceCidrs.every(isCanonicalCidr)),
  ),
  check(
    'completed site contract forbids all-sources portal/broker allowed source CIDRs',
    !options.requireNoSentinels ||
      (Array.isArray(allowedSourceCidrs) &&
        allowedSourceCidrs.length > 0 &&
        allowedSourceCidrs.every((cidr) => !isAllSourcesCidr(cidr))),
  ),
  check(
    'completed site contract binds portal/broker source CIDRs to Kubernetes site values',
    !options.requireNoSentinels || sameStringSet(allowedSourceCidrs, siteValuesAdminPortalAllowedCidrs),
    options.requireNoSentinels && !sameStringSet(allowedSourceCidrs, siteValuesAdminPortalAllowedCidrs)
      ? { allowedSourceCidrs, siteValuesAdminPortalAllowedCidrs, siteValuesPath: files.siteValues }
      : undefined,
  ),
  check('gateway advertisement mode is per-gateway endpoints', contract.gatewayAdvertisement?.mode === 'per-gateway-endpoints'),
  check('gateway advertisement keys exactly match the external access contract', recordKeysMatchExactly(contract.gatewayAdvertisement, gatewayAdvertisementKeys)),
  check('shared UDP VIP is explicitly forbidden', contract.gatewayAdvertisement?.sharedUdpVipAllowed === false),
  check('gateway contract requires at least four endpoints', contract.gatewayAdvertisement?.minimumGatewayEndpoints >= 4 && gatewayEndpoints.length >= 4),
  check('gateway assertions remain gateway-ID bound', contract.gatewayAdvertisement?.requiresGatewayIdBoundAssertions === true),
  check('gateway advertisement requires Ready local endpoint', contract.gatewayAdvertisement?.requiresReadyLocalEndpoint === true),
  check('gateway advertisement forbids publishNotReadyAddresses', contract.gatewayAdvertisement?.publishNotReadyAddresses === false),
  check('gateway endpoint keys exactly match the external access contract', recordsKeysMatchExactly(gatewayEndpoints, gatewayEndpointKeys)),
  check('gateway endpoint gateway IDs are unique', hasUniqueValues(gatewayEndpoints, (endpoint) => endpoint.gatewayId)),
  check('gateway endpoint addresses are unique', hasUniqueValues(gatewayEndpoints, (endpoint) => endpoint.address)),
  check('gateway endpoints span at least three zones', new Set(gatewayEndpoints.map((endpoint) => endpoint.zone)).size >= 3),
  check('gateway endpoints are IKEv2/IPsec listeners with NAT-T', gatewayEndpoints.every((endpoint) => endpoint.protocol === 'ikev2' && endpoint.port === 500 && endpoint.natTraversalPort === 4500)),
  check('gateway health signal keys exactly match the external access contract', recordKeysMatchExactly(gatewayHealth, gatewayHealthSignalKeys)),
  check('gateway advertisement health includes local firewall, IKEv2 listener, NAT-T listener, XFRM, lease, and interface', ['gatewayAgentHealthy', 'ikev2ListenerHealthy', 'natTraversalListenerHealthy', 'xfrmHealthy', 'localFirewallHealthy', 'firewallLeaseFresh', 'protectedInterfaceHealthy'].every((key) => gatewayHealth[key] === true)),
  check('protected application no-bypass keys exactly match the external access contract', recordKeysMatchExactly(contract.protectedApplicationNoBypass, protectedApplicationNoBypassKeys)),
  check('protected application VIPs route only behind gateway/firewall', contract.protectedApplicationNoBypass?.applicationVipRouting === 'behind-gateway-firewall-only'),
  check('backends allow only protected gateway/firewall path', contract.protectedApplicationNoBypass?.backendAllowedSource === 'protected-gateway-firewall-path-only'),
  check('direct access is denied from all non-tunnel and infrastructure network classes', includesAll(deniedNetworks, requiredNoBypassSourceClasses)),
  check(
    'direct-denial test matrix covers every source class against VIP and backend destinations',
    requiredNoBypassSourceClasses.every((sourceClass) =>
      requiredNoBypassDestinations.every((destination) => noBypassMatrixKeys.has(`${sourceClass}->${destination}`)),
    ),
  ),
  check('direct-denial test matrix row keys exactly match the external access contract', recordsKeysMatchExactly(directAccessTestMatrix, directAccessTestMatrixRowKeys)),
  check(
    'direct-denial test matrix has no duplicate, contradictory, unknown, or non-deny rows',
    directAccessTestMatrix.length === requiredNoBypassSourceClasses.length * requiredNoBypassDestinations.length &&
      hasOnlyUniqueValues(directAccessMatrixKeys) &&
      directAccessTestMatrix.every(
        (row) =>
          row.expected === 'deny' &&
          requiredNoBypassSourceClasses.includes(row.sourceClass) &&
          requiredNoBypassDestinations.includes(row.destination),
      ),
  ),
  check(
    'backend default drop, route, source-IP preservation, physical ACL, packet capture, and firewall-log evidence are required',
    contract.protectedApplicationNoBypass?.requiresBackendFirewallDefaultDrop === true &&
      contract.protectedApplicationNoBypass?.requiresBackendHostFirewallDefaultDrop === true &&
      contract.protectedApplicationNoBypass?.requiresBackendDefaultGatewayViaProtectedFirewall === true &&
      contract.protectedApplicationNoBypass?.requiresNoDirectStaticRoutesToBackends === true &&
      contract.protectedApplicationNoBypass?.requiresLoadBalancerSourceIpPreservation === true &&
      contract.protectedApplicationNoBypass?.requiresPhysicalOrUpstreamAclEvidence === true &&
      contract.protectedApplicationNoBypass?.requiresNegativeConnectionTests === true &&
      contract.protectedApplicationNoBypass?.requiresPacketCaptureForDeniedAttempts === true &&
      contract.protectedApplicationNoBypass?.requiresFirewallLogCorrelationForDeniedAttempts === true,
  ),
  check(
    'retained no-bypass artifacts exactly match the approved matrix, packet capture, ACL, route, backend firewall, source-IP, positive-path, log, and signed-report artifact set',
    retainedNoBypassEvidenceArtifacts.length === expectedRetainedNoBypassEvidenceArtifacts.length &&
      retainedNoBypassEvidenceArtifacts.length === retainedNoBypassArtifactSet.size &&
      expectedRetainedNoBypassEvidenceArtifacts.every((artifact) => retainedNoBypassArtifactSet.has(artifact)),
  ),
  check(
    'retained no-bypass artifact names do not imply retained secret material or client bundles',
    forbiddenSecretMaterialEvidenceArtifacts.length === 0,
    forbiddenSecretMaterialEvidenceArtifacts.length === 0 ? undefined : { forbiddenSecretMaterialEvidenceArtifacts },
  ),
  check('production evidence keys exactly match the external access contract', recordKeysMatchExactly(contract.evidenceRequiredBeforeProduction, evidenceRequiredBeforeProductionKeys)),
  check('production evidence requires gateway withdrawal on firewall failure', contract.evidenceRequiredBeforeProduction?.gatewayEndpointWithdrawalOnUnhealthyLocalFirewall === true),
  check(
    'production evidence requires protected VIP/backend direct denial, source-IP preservation, backend routes, and host firewall default-drop',
    contract.evidenceRequiredBeforeProduction?.protectedVipDirectAccessDenied === true &&
      contract.evidenceRequiredBeforeProduction?.backendDirectAccessDenied === true &&
      contract.evidenceRequiredBeforeProduction?.sourceIpPreservationVerified === true &&
      contract.evidenceRequiredBeforeProduction?.backendRouteTableNoBypassVerified === true &&
      contract.evidenceRequiredBeforeProduction?.backendHostFirewallDefaultDropVerified === true,
  ),
  check('Helm gateway Service keeps externalTrafficPolicy Local', /^\s*externalTrafficPolicy:\s+Local\s*$/mu.test(dataplaneService)),
  check('Helm gateway Service forbids one arbitrarily balanced VIP', /per-node endpoints only; never one arbitrarily balanced VIP/u.test(dataplaneService)),
  check('Helm notes warn load balancer advertises only Ready local endpoints', /external gateway load balancer must advertise only Ready local endpoints/u.test(notes)),
  check('Kubernetes runbook forbids arbitrary UDP VIP', /one ordinary UDP VIP that may arbitrarily select any gateway is invalid/u.test(kubernetesReadme)),
  check('Kubernetes runbook requires gateway health adapter to include firewall, IKEv2/NAT-T, XFRM, and protected-interface checks', /combine gateway, IKEv2\/NAT-T listener, XFRM, firewall lease, and\s+protected-interface checks/u.test(kubernetesReadme)),
  check('Kubernetes runbook requires protected app VIPs only behind gateway/firewall', /Protected application VIPs must be routed only behind the gateway\/firewall\s+path/u.test(kubernetesReadme)),
  check('End-to-end guide requires four independently addressed VPN endpoints', /four independently\s+addressed VPN endpoints \(not one arbitrarily balancing UDP VIP\)/u.test(endToEndGuide)),
  check('End-to-end guide retains direct VIP/backend denial acceptance item', /direct application VIP\/backend attempts from every non-tunnel network/u.test(endToEndGuide)),
  check(
    'product charter requires protected applications only through tunnel/firewall and forbids routed or firewall-allowed direct paths',
    /Protected applications are reachable only through the encrypted tunnel and\s+the project firewall/u.test(productCharter) &&
      /There is no routed or firewall-allowed direct path/u.test(productCharter),
  ),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.external-access-contract-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    api_control_plane_backends: controlPlaneBackends.length,
    gateway_endpoints: gatewayEndpoints.length,
    gateway_zones: new Set(gatewayEndpoints.map((endpoint) => endpoint.zone)).size,
    allowed_source_cidrs: Array.isArray(allowedSourceCidrs) ? allowedSourceCidrs.length : 0,
    site_values_admin_source_cidrs: siteValuesAdminPortalAllowedCidrs.length,
    denied_direct_network_classes: deniedNetworks.length,
    direct_denial_matrix_entries: directAccessTestMatrix.length,
    retained_no_bypass_artifacts: retainedNoBypassEvidenceArtifacts.length,
    unique_direct_denial_matrix_entries: new Set(directAccessMatrixKeys).size,
    unique_retained_no_bypass_artifacts: retainedNoBypassArtifactSet.size,
    forbidden_secret_material_evidence_artifacts: forbiddenSecretMaterialEvidenceArtifacts.length,
    portal_broker_mode: contract.portalBrokerLoadBalancer?.mode,
    gateway_advertisement_mode: contract.gatewayAdvertisement?.mode,
  },
  checks,
  result,
  proof_boundary:
    'Static local external-access commissioning evidence. It proves the shipped template, runbooks, and product charter retain the external API load-balancer, portal/broker TLS pass-through with canonical, non-all-sources completed-site source CIDRs bound to Kubernetes site values, per-gateway endpoint advertisement, local-health withdrawal, and protected-application no-bypass contract, including a source/destination direct-denial matrix, backend route/host-firewall controls, load-balancer source-IP preservation, packet/log correlation, exact retained signed no-bypass artifacts, and rejection of retained secret-material/client-bundle artifact names. It also locks the product outcome that protected applications are reachable only through the encrypted tunnel and project firewall with no routed or firewall-allowed direct path. It does not replace commissioned load-balancer, BGP, switch/router ACL, CNI, packet, failover, or physical no-bypass evidence.',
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
