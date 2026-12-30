#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    workbookPath: resolve(root, 'deploy', 'site-config.example.yaml'),
    outputPath: undefined,
    requireNoSentinels: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--workbook') {
      index += 1;
      if (!argv[index]) throw new Error('--workbook requires a path');
      options.workbookPath = resolve(argv[index]);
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
  workbook: options.workbookPath,
  preflight: resolve(root, 'scripts', 'operations', 'preflight.sh'),
  deployManual: resolve(root, 'deploy', 'FORWARD-DEPLOYMENT-MANUAL.md'),
  fdeManual: resolve(root, 'Docs', 'OPERATIONS.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'test-evidence',
    `onprem-site-workbook-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function hasSentinel(value) {
  return /CHANGE_ME|CHANGEME|REPLACE_ME|PENDING_ACCEPTANCE|TODO|TBD/u.test(String(value));
}

function usableString(value) {
  return typeof value === 'string' && value.length >= 3;
}

function completedString(value) {
  return usableString(value) && (!hasSentinel(value) || !options.requireNoSentinels) && !/^(none|not[_ -]?applicable|local)$/iu.test(value);
}

function exactTlsServerName(value) {
  if (!usableString(value)) return false;
  if (!options.requireNoSentinels && hasSentinel(value)) return true;
  if (value.trim() !== value || value.endsWith('.') || value.includes('*')) return false;
  if (/^(?:[0-9]+\.){3}[0-9]+$/u.test(value) && isIP(value) !== 4) return false;
  if (isIP(value) !== 0) return true;
  if (value.length > 253) return false;
  return value.split('.').every((label) =>
    /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/u.test(label));
}

function isPositiveIntegerLike(value) {
  return Number.isInteger(value) && value > 0;
}

function positiveIntegerOrSentinel(value) {
  return isPositiveIntegerLike(value) || (!options.requireNoSentinels && hasSentinel(value));
}

function unique(values) {
  return Array.isArray(values) && new Set(values).size === values.length;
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

function arrayOfUsableStrings(values, minimum = 1) {
  return Array.isArray(values) && values.length >= minimum && values.every(usableString) && unique(values);
}

function arrayOfCompletedStrings(values, minimum = 1) {
  return Array.isArray(values) && values.length >= minimum && values.every(completedString) && unique(values);
}

function parseJsonCompatibleWorkbook(source) {
  try {
    return JSON.parse(source.replace(/^\uFEFF/u, ''));
  } catch (error) {
    throw new Error(`site workbook must remain JSON-compatible YAML: ${error.message}`);
  }
}

function instanceIds(instances) {
  if (!Array.isArray(instances)) return [];
  return instances.map((entry) => entry?.id).filter((id) => typeof id === 'string');
}

function failureDomains(instances) {
  if (!Array.isArray(instances)) return [];
  return instances.map((entry) => entry?.failure_domain).filter((id) => typeof id === 'string');
}

function instanceTopology(instances, minimumInstances = 4, minimumFailureDomains = 3) {
  const ids = instanceIds(instances);
  const domains = failureDomains(instances);
  return (
    Array.isArray(instances) &&
    instances.length >= minimumInstances &&
    ids.length === instances.length &&
    unique(ids) &&
    domains.length === instances.length &&
    new Set(domains).size >= minimumFailureDomains &&
    instances.every((entry) => completedString(entry?.id) && completedString(entry?.endpoint) && completedString(entry?.failure_domain))
  );
}

function retainedForbiddenNames(workbook) {
  const names = JSON.stringify(workbook);
  return [...names.matchAll(/(?<!no[-_])(?<![a-z0-9])(?:pfx|pkcs12|private[-_]?key|client[-_]?bundle|bundle[-_]?password|raw[-_]?(?:seed|secret|key)|secret[-_]?dump)(?![a-z0-9])/giu)].map(
    (match) => match[0],
  );
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [workbookSource, preflight, deployManual, fdeManual, endToEndGuide, status] = await Promise.all([
  readFile(files.workbook, 'utf8'),
  readFile(files.preflight, 'utf8'),
  readFile(files.deployManual, 'utf8'),
  readFile(files.fdeManual, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.status, 'utf8'),
]);

const workbook = parseJsonCompatibleWorkbook(workbookSource);
const workbookKeys = ['_instructions', 'schema_version', 'site', 'network', 'availability', 'database', 'trust_services', 'integrations', 'recovery', 'approvals'];
const siteKeys = ['id', 'name', 'environment', 'timezone', 'maintenance_window', 'air_gap_import_process'];
const networkKeys = [
  'public_fqdn',
  'frontend_vip',
  'bind_addresses',
  'management_cidrs',
  'trusted_upstream_proxy_cidrs',
  'api_container_port',
  'https_port',
  'tls_protocols',
  'tls12_exception_id',
  'tls12_exception_expires_at',
  'client_vlans',
  'server_vlans',
  'direct_ip_deny_change_id',
];
const availabilityKeys = ['mode', 'production_exception_id', 'production_exception_expires_at', 'external_load_balancer', 'second_failure_domain', 'failure_domains'];
const databaseKeys = ['mode', 'endpoint', 'tls_mode', 'tls_server_name', 'external_ha_owner', 'replication_and_failover_runbook'];
const trustServicesKeys = [
  'dns_authoritative_servers',
  'dns_resolvers',
  'ntp_servers',
  'issuing_ca',
  'ca_bundle_fingerprint_sha256',
  'ocsp_url',
  'crl_url',
  'identity_provider',
  'vpn_gateway',
];
const identityProviderKeys = ['type', 'endpoints', 'group_mapping_owner'];
const vpnGatewayKeys = ['vendor_or_service', 'vip', 'policy_integration', 'sessions_per_instance', 'instances'];
const vpnGatewayInstanceKeys = ['id', 'endpoint', 'failure_domain'];
const integrationsKeys = ['firewall', 'load_balancer', 'siem'];
const firewallKeys = ['vendor', 'management_endpoint', 'change_owner', 'instances'];
const firewallInstanceKeys = ['id', 'paired_gateway_id', 'endpoint', 'failure_domain'];
const loadBalancerKeys = ['vendor', 'upstream_ha_vip'];
const siemKeys = ['endpoint', 'transport', 'retention_days'];
const recoveryKeys = ['rpo_minutes', 'rto_minutes', 'database_retention_days', 'audit_retention_days', 'backup_age_recipient_fingerprint', 'offline_backup_location', 'last_restore_test'];
const approvalsKeys = ['network_owner', 'security_owner', 'application_owner', 'operations_owner', 'change_id', 'approved_at'];
const vpnInstances = workbook.trust_services?.vpn_gateway?.instances;
const firewallInstances = workbook.integrations?.firewall?.instances;
const vpnIds = instanceIds(vpnInstances);
const firewallGatewayIds = Array.isArray(firewallInstances)
  ? firewallInstances.map((entry) => entry?.paired_gateway_id).filter((id) => typeof id === 'string')
  : [];
const forbiddenNames = retainedForbiddenNames(workbook);
const survivingVpnCapacity =
  ((workbook.trust_services?.vpn_gateway?.instances?.length ?? 0) - 1) *
  (workbook.trust_services?.vpn_gateway?.sessions_per_instance ?? 0);

const checks = [
  check('workbook has schema version 1', workbook.schema_version === 1),
  check('workbook top-level keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook, workbookKeys)),
  check('completed site workbook contains no sentinels when required', !options.requireNoSentinels || !hasSentinel(workbookSource)),
  check('site keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.site, siteKeys)),
  check('site is explicitly production and identifies maintenance/change process', workbook.site?.environment === 'production' && usableString(workbook.site?.id) && usableString(workbook.site?.maintenance_window) && usableString(workbook.site?.air_gap_import_process)),
  check('network keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.network, networkKeys)),
  check('network is TLS 1.3 only with no TLS 1.2 exception by default', workbook.network?.tls_protocols === 'TLSv1.3' && workbook.network?.tls12_exception_id === 'not_applicable' && workbook.network?.tls12_exception_expires_at === 'not_applicable'),
  check('network names public FQDN, frontend VIP, bind addresses, management CIDRs, client VLANs, server VLANs, and direct-deny change', usableString(workbook.network?.public_fqdn) && usableString(workbook.network?.frontend_vip) && arrayOfUsableStrings(workbook.network?.bind_addresses) && arrayOfUsableStrings(workbook.network?.management_cidrs) && arrayOfUsableStrings(workbook.network?.client_vlans) && arrayOfUsableStrings(workbook.network?.server_vlans) && usableString(workbook.network?.direct_ip_deny_change_id)),
  check('availability keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.availability, availabilityKeys)),
  check('availability forbids single-host production and requires external failure domains', workbook.availability?.mode === 'external_failure_domains' && workbook.availability?.production_exception_id === 'not_applicable' && workbook.availability?.production_exception_expires_at === 'not_applicable'),
  check('availability names at least three unique failure domains plus an external load balancer', arrayOfUsableStrings(workbook.availability?.failure_domains, 3) && usableString(workbook.availability?.external_load_balancer) && usableString(workbook.availability?.second_failure_domain)),
  check('database keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.database, databaseKeys)),
  check('database is external HA PostgreSQL with verify-full TLS, an exact certificate identity, and named owner/runbook', workbook.database?.mode === 'external_ha_postgresql' && workbook.database?.tls_mode === 'verify-full' && usableString(workbook.database?.endpoint) && exactTlsServerName(workbook.database?.tls_server_name) && usableString(workbook.database?.external_ha_owner) && usableString(workbook.database?.replication_and_failover_runbook)),
  check('trust service keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.trust_services, trustServicesKeys)),
  check('DNS and NTP services require at least two unique endpoints each', arrayOfUsableStrings(workbook.trust_services?.dns_authoritative_servers, 2) && arrayOfUsableStrings(workbook.trust_services?.dns_resolvers, 2) && arrayOfUsableStrings(workbook.trust_services?.ntp_servers, 2)),
  check('identity provider keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.trust_services?.identity_provider, identityProviderKeys)),
  check('identity provider is external AD/LDAP/OIDC, not local demo authentication', ((/^(ad|ldap|oidc|ad_ldap_oidc)$/iu.test(String(workbook.trust_services?.identity_provider?.type)) || (!options.requireNoSentinels && hasSentinel(workbook.trust_services?.identity_provider?.type))) && arrayOfUsableStrings(workbook.trust_services?.identity_provider?.endpoints, 1) && usableString(workbook.trust_services?.identity_provider?.group_mapping_owner))),
  check('VPN gateway keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.trust_services?.vpn_gateway, vpnGatewayKeys)),
  check('VPN gateway instance keys exactly match the on-prem site workbook contract', recordsKeysMatchExactly(vpnInstances, vpnGatewayInstanceKeys)),
  check('VPN gateway fleet has at least four instances across three failure domains', instanceTopology(vpnInstances)),
  check('VPN gateway N+1 capacity preserves at least 300 concurrent sessions after one instance loss', isPositiveIntegerLike(workbook.trust_services?.vpn_gateway?.sessions_per_instance) && workbook.trust_services.vpn_gateway.sessions_per_instance >= 100 && survivingVpnCapacity >= 300, { surviving_capacity: survivingVpnCapacity }),
  check('integration keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.integrations, integrationsKeys)),
  check('firewall keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.integrations?.firewall, firewallKeys)),
  check('firewall instance keys exactly match the on-prem site workbook contract', recordsKeysMatchExactly(firewallInstances, firewallInstanceKeys)),
  check('firewall fleet has at least four instances across three failure domains', instanceTopology(firewallInstances)),
  check('each firewall instance is paired one-to-one with a VPN gateway instance', firewallGatewayIds.length === vpnIds.length && unique(firewallGatewayIds) && vpnIds.every((id) => firewallGatewayIds.includes(id))),
  check('load balancer keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.integrations?.load_balancer, loadBalancerKeys)),
  check('SIEM keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.integrations?.siem, siemKeys)),
  check('load balancer and SIEM integrations are external and retention-backed', completedString(workbook.integrations?.load_balancer?.vendor) && completedString(workbook.integrations?.load_balancer?.upstream_ha_vip) && completedString(workbook.integrations?.siem?.endpoint) && completedString(workbook.integrations?.siem?.transport) && positiveIntegerOrSentinel(workbook.integrations?.siem?.retention_days)),
  check('recovery keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.recovery, recoveryKeys)),
  check('recovery workbook requires numeric RPO, RTO, retention, backup recipient, offline backup, and restore test', positiveIntegerOrSentinel(workbook.recovery?.rpo_minutes) && positiveIntegerOrSentinel(workbook.recovery?.rto_minutes) && positiveIntegerOrSentinel(workbook.recovery?.database_retention_days) && positiveIntegerOrSentinel(workbook.recovery?.audit_retention_days) && usableString(workbook.recovery?.backup_age_recipient_fingerprint) && usableString(workbook.recovery?.offline_backup_location) && usableString(workbook.recovery?.last_restore_test)),
  check('approval keys exactly match the on-prem site workbook contract', recordKeysMatchExactly(workbook.approvals, approvalsKeys)),
  check('approvals name network, security, application, and operations owners with change metadata', usableString(workbook.approvals?.network_owner) && usableString(workbook.approvals?.security_owner) && usableString(workbook.approvals?.application_owner) && usableString(workbook.approvals?.operations_owner) && usableString(workbook.approvals?.change_id) && usableString(workbook.approvals?.approved_at)),
  check('workbook does not retain secret-bundle, PFX, private-key, password-bundle, raw-seed, or raw-secret names', forbiddenNames.length === 0, { forbidden_names: forbiddenNames }),
  check('production preflight validates the site workbook and still rejects unresolved placeholders', /Site workbook contains unresolved placeholders/u.test(preflight) && /Site workbook is not valid JSON-compatible YAML/u.test(preflight)),
  check('forward deployment manual requires copying and completing deploy/site-config.example.yaml', /deploy\/site-config\.example\.yaml/u.test(deployManual) && /site workbook/u.test(deployManual)),
  check('FDE manual documents the commissioned JSON-compatible site workbook checks', /JSON-compatible YAML/u.test(fdeManual) && /site workbook/u.test(fdeManual)),
  check('end-to-end guide keeps on-prem HA and no-bypass production boundary explicit', /on-prem/u.test(endToEndGuide) && /HA database\/CA\/IdP\/DNS/u.test(endToEndGuide) && /physical no-bypass/u.test(endToEndGuide)),
  check('status doc does not claim production without commissioned on-prem target evidence', /(?:production still requires|does not replace)[\s\S]*(?:on-prem|commissioned target-host|live signed target-PC evidence)/iu.test(status)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.onprem-site-workbook-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    availability_mode: workbook.availability?.mode ?? null,
    failure_domains: Array.isArray(workbook.availability?.failure_domains) ? workbook.availability.failure_domains.length : 0,
    database_mode: workbook.database?.mode ?? null,
    database_tls_mode: workbook.database?.tls_mode ?? null,
    database_tls_server_name: workbook.database?.tls_server_name ?? null,
    dns_authoritative_servers: Array.isArray(workbook.trust_services?.dns_authoritative_servers) ? workbook.trust_services.dns_authoritative_servers.length : 0,
    dns_resolvers: Array.isArray(workbook.trust_services?.dns_resolvers) ? workbook.trust_services.dns_resolvers.length : 0,
    ntp_servers: Array.isArray(workbook.trust_services?.ntp_servers) ? workbook.trust_services.ntp_servers.length : 0,
    vpn_gateway_instances: Array.isArray(vpnInstances) ? vpnInstances.length : 0,
    firewall_instances: Array.isArray(firewallInstances) ? firewallInstances.length : 0,
    vpn_surviving_capacity_after_one_loss: survivingVpnCapacity,
    forbidden_secret_material_names: forbiddenNames.length,
  },
  checks,
  result,
  proof_boundary:
    'Static local on-prem site-workbook guard. It proves the shipped workbook shape and deployment runbooks require external failure domains, external HA PostgreSQL with verify-full certificate identity validation, at least four paired VPN gateway/firewall instances across at least three failure domains, N+1 300-session capacity, external IdP/DNS/NTP/SIEM, and no retained secret-bundle naming. It does not replace the commissioned site workbook, live Kubernetes cluster, target packet-path tests, IPsec/XFRM benchmarks, or signed owner acceptance.',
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
