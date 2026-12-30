#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

const files = {
  values: process.env.KUBERNETES_DATAPLANE_VALUES_FILE
    ?? resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.yaml'),
  schema: process.env.KUBERNETES_DATAPLANE_SCHEMA_FILE
    ?? resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.schema.json'),
  dataplaneDaemonsets: process.env.KUBERNETES_DATAPLANE_DAEMONSETS_FILE
    ?? resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'dataplane-daemonsets.yaml'),
  productionGuard: process.env.KUBERNETES_DATAPLANE_PRODUCTION_GUARD_FILE
    ?? resolve(root, 'deploy', 'kubernetes', 'validation', 'validate-production-guard.ps1'),
};

function check(name, text, pattern) {
  return {
    name,
    passed: pattern.test(text),
  };
}

function literalCheck(name, text, literal) {
  return {
    name,
    passed: text.includes(literal),
  };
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

function yamlSection(text, headerPattern, childIndent) {
  const header = text.match(headerPattern);
  if (!header?.index && header?.index !== 0) return '';
  const afterHeader = text.slice(header.index + header[0].length);
  const lines = [];
  for (const line of afterHeader.split(/\r?\n/u)) {
    if (line.trim() === '') {
      lines.push(line);
      continue;
    }
    const leadingSpaces = line.match(/^ */u)?.[0].length ?? 0;
    if (leadingSpaces < childIndent) break;
    lines.push(line);
  }
  return `${lines.join('\n')}\n`;
}

function yamlKeysAtIndent(text, indent) {
  const pattern = new RegExp(`^ {${indent}}([A-Za-z0-9_.-]+):`, 'gmu');
  return [...text.matchAll(pattern)].map((match) => match[1].replaceAll('"', ''));
}

async function loadFiles() {
  return Object.fromEntries(
    await Promise.all(
      Object.entries(files).map(async ([name, filename]) => [
        name,
        await readFile(filename, 'utf8'),
      ]),
    ),
  );
}

const outputPath =
  process.env.KUBERNETES_DATAPLANE_ACCEPTANCE_GUARD_EVIDENCE_FILE
  ?? resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `kubernetes-dataplane-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

try {
  const source = await loadFiles();
  const dataplane = source.dataplaneDaemonsets;
  const schema = JSON.parse(source.schema);
  const dataPlaneSchema = schema.$defs?.dataPlane;
  const firewallSchema = schema.$defs?.firewall;
  const gatewaySchema = schema.$defs?.gateway;
  const dataPlaneValues = yamlSection(source.values, /^dataPlane:\r?\n/mu, 2);
  const firewallValues = yamlSection(dataPlaneValues, /^  firewall:\r?\n/mu, 4);
  const gatewayValues = yamlSection(dataPlaneValues, /^  gateway:\r?\n/mu, 4);
  const tolerationValues = yamlSection(dataPlaneValues, /^  toleration:\r?\n/mu, 4);
  const fileKeys = ['values', 'schema', 'dataplaneDaemonsets', 'productionGuard'];
  const dataPlaneKeys = [
    'kubernetesManaged',
    'allowExperimentalKubernetesManagedDataPlane',
    'nodeResidentSystemdFirewallInstalled',
    'nodeSelector',
    'toleration',
    'runtimeHostPath',
    'stateHostPath',
    'firewall',
    'gateway',
  ];
  const tolerationKeys = ['key', 'value', 'effect'];
  const firewallKeys = ['enabled', 'existingNodeConfigSecret', 'nodeExecutable', 'maximumUnavailable', 'resources'];
  const gatewayKeys = [
    'enabled',
    'existingNodeConfigSecret',
    'executable',
    'listenPort',
    'natTraversalPort',
    'protocol',
    'nodePort',
    'natTraversalNodePort',
    'maximumUnavailable',
    'resources',
  ];
  const checks = [
    {
      name: 'checked file keys exactly match the Kubernetes data-plane source contract',
      passed: recordKeysMatchExactly(files, fileKeys),
    },
    {
      name: 'values dataPlane keys exactly match the Kubernetes data-plane contract',
      passed: sameSet(yamlKeysAtIndent(dataPlaneValues, 2), dataPlaneKeys),
    },
    {
      name: 'values dataPlane toleration keys exactly match the Kubernetes data-plane contract',
      passed: sameSet(yamlKeysAtIndent(tolerationValues, 4), tolerationKeys),
    },
    {
      name: 'values dataPlane firewall keys exactly match the Kubernetes data-plane contract',
      passed: sameSet(yamlKeysAtIndent(firewallValues, 4), firewallKeys),
    },
    {
      name: 'values dataPlane gateway keys exactly match the Kubernetes data-plane contract',
      passed: sameSet(yamlKeysAtIndent(gatewayValues, 4), gatewayKeys),
    },
    {
      name: 'schema dataPlane keys exactly match the Kubernetes data-plane contract',
      passed: recordKeysMatchExactly(dataPlaneSchema?.properties, dataPlaneKeys)
        && sameSet(dataPlaneSchema?.required, dataPlaneKeys)
        && dataPlaneSchema?.additionalProperties === false,
    },
    {
      name: 'schema dataPlane firewall keys exactly match the Kubernetes data-plane contract',
      passed: recordKeysMatchExactly(firewallSchema?.properties, firewallKeys)
        && sameSet(firewallSchema?.required, firewallKeys)
        && firewallSchema?.additionalProperties === false,
    },
    {
      name: 'schema dataPlane gateway keys exactly match the Kubernetes data-plane contract',
      passed: recordKeysMatchExactly(gatewaySchema?.properties, gatewayKeys)
        && sameSet(gatewaySchema?.required, gatewayKeys)
        && gatewaySchema?.additionalProperties === false,
    },
    check(
      'firewall DaemonSet is acceptance-gated behind kubernetesManaged and firewall.enabled',
      dataplane,
      /^\{\{- if and \.Values\.dataPlane\.kubernetesManaged \.Values\.dataPlane\.firewall\.enabled \}\}$/mu,
    ),
    check(
      'gateway DaemonSet is acceptance-gated behind kubernetesManaged and gateway.enabled',
      dataplane,
      /^\{\{- if and \.Values\.dataPlane\.kubernetesManaged \.Values\.dataPlane\.gateway\.enabled \}\}$/mu,
    ),
    check(
      'firewall and gateway DaemonSets are hostNetwork-only data-plane pods',
      dataplane,
      /kind:\s+DaemonSet[\s\S]*name:\s+secure-transmission-firewall[\s\S]*hostNetwork:\s+true[\s\S]*kind:\s+DaemonSet[\s\S]*name:\s+secure-transmission-gateway[\s\S]*hostNetwork:\s+true/u,
    ),
    check(
      'both data-plane pods refuse service-account token automount',
      dataplane,
      /name:\s+secure-transmission-firewall[\s\S]*automountServiceAccountToken:\s+false[\s\S]*name:\s+secure-transmission-gateway[\s\S]*automountServiceAccountToken:\s+false/u,
    ),
    check(
      'firewall writes a default-drop readiness marker only after enforce and watch are running',
      dataplane,
      /node "\$\{executable\}" enforce --config "\$\{config\}"[\s\S]*node "\$\{executable\}" watch --config "\$\{config\}" --snapshot "\$\{snapshot\}" &[\s\S]*date \+%s > "\$\{marker\}\.tmp"[\s\S]*mv -f "\$\{marker\}\.tmp" "\$\{marker\}"/u,
    ),
    check(
      'firewall cleanup removes default-drop marker on shutdown',
      dataplane,
      /cleanup\(\) \{[\s\S]*rm -f "\$\{marker\}" "\$\{marker\}\.tmp"[\s\S]*trap cleanup EXIT INT TERM/u,
    ),
    literalCheck(
      'gateway init container waits for the firewall default-drop marker',
      dataplane,
      'name: wait-for-default-drop',
    ),
    check(
      'gateway init container rejects stale firewall readiness markers',
      dataplane,
      /then="\$\(cat \/firewall-state\/default-drop\.ready\)"[\s\S]*now="\$\(date \+%s\)"[\s\S]*test "\$\(\(now-then\)\)" -le 15; then exit 0; fi/u,
    ),
    check(
      'gateway runtime command remains bound to firewall readiness file',
      dataplane,
      /--firewall-readiness-file \/firewall-state\/default-drop\.ready[\s\S]*--readiness-file "\$\{readiness\}"/u,
    ),
    check(
      'gateway readiness checks require both gateway-ready and fresh firewall readiness',
      dataplane,
      /readinessProbe:[\s\S]*test -s "\/run\/secure-transmission\/\$\{NODE_NAME\}\.gateway-ready"; then="\$\(cat \/firewall-state\/default-drop\.ready\)"; now="\$\(date \+%s\)"; test "\$\(\(now-then\)\)" -le 15/u,
    ),
    check(
      'gateway preStop withdraws readiness before termination',
      dataplane,
      /preStop:[\s\S]*rm -f \\"\/run\/secure-transmission\/\$\{NODE_NAME\}\.gateway-ready\\"; sleep 10/u,
    ),
    check(
      'firewall DaemonSet has bounded rolling update with zero surge',
      dataplane,
      /name:\s+secure-transmission-firewall[\s\S]*maxUnavailable:\s+\{\{ \.Values\.dataPlane\.firewall\.maximumUnavailable \}\}[\s\S]*maxSurge:\s+0/u,
    ),
    check(
      'gateway DaemonSet has bounded rolling update with zero surge',
      dataplane,
      /name:\s+secure-transmission-gateway[\s\S]*maxUnavailable:\s+\{\{ \.Values\.dataPlane\.gateway\.maximumUnavailable \}\}[\s\S]*maxSurge:\s+0/u,
    ),
    check(
      'firewall container drops all capabilities except NET_ADMIN',
      dataplane,
      /name:\s+firewall[\s\S]*capabilities:[\s\S]*drop:\s+\["ALL"\][\s\S]*add:\s+\["NET_ADMIN"\]/u,
    ),
    check(
      'gateway container drops all capabilities except NET_ADMIN and NET_RAW',
      dataplane,
      /name:\s+gateway[\s\S]*capabilities:[\s\S]*drop:\s+\["ALL"\][\s\S]*add:\s+\["NET_ADMIN", "NET_RAW"\]/u,
    ),
    check(
      'firewall receives runtime host path read-only and separate mutable state path',
      dataplane,
      /name:\s+runtime[\s\S]*mountPath:\s+\/run\/secure-transmission[\s\S]*readOnly:\s+true[\s\S]*name:\s+state[\s\S]*mountPath:\s+\/firewall-state/u,
    ),
    check(
      'gateway receives runtime host path writable and firewall state read-only',
      dataplane,
      /name:\s+runtime[\s\S]*mountPath:\s+\/run\/secure-transmission[\s\S]*name:\s+state[\s\S]*mountPath:\s+\/firewall-state[\s\S]*readOnly:\s+true/u,
    ),
    check(
      'gateway tunnel port is node-bound by hostPort and UDP protocol',
      dataplane,
      /containerPort:\s+\{\{ \.Values\.dataPlane\.gateway\.listenPort \}\}[\s\S]*hostPort:\s+\{\{ \.Values\.dataPlane\.gateway\.listenPort \}\}[\s\S]*protocol:\s+\{\{ \.Values\.dataPlane\.gateway\.protocol \}\}/u,
    ),
    check(
      'schema caps firewall and gateway maxUnavailable to exactly one',
      source.schema,
      /"maximumUnavailable":\s*\{"type":\s*"integer",\s*"minimum":\s*1,\s*"maximum":\s*1\}[\s\S]*"maximumUnavailable":\s*\{"type":\s*"integer",\s*"minimum":\s*1,\s*"maximum":\s*1\}/u,
    ),
    check(
      'values keep Kubernetes-managed data plane disabled until explicitly accepted',
      source.values,
      /^  kubernetesManaged: false$[\s\S]*^  allowExperimentalKubernetesManagedDataPlane: false$[\s\S]*^  nodeResidentSystemdFirewallInstalled: false$/mu,
    ),
    literalCheck(
      'production guard rejects Kubernetes-managed data plane in production',
      source.productionGuard,
      'production requires the node-resident systemd firewall ordering; the cross-DaemonSet ordering is acceptance-only',
    ),
  ];

  const result = {
    kind: 'secure-transmission.kubernetes-dataplane-acceptance-guard-result.v1',
    generated_at_utc: new Date().toISOString(),
    checked_files: files,
    contract_summary: {
      daemonsets: 2,
      host_network_pods: 2,
      service_account_automount_allowed: 0,
      values_data_plane_keys: dataPlaneKeys.length,
      values_firewall_keys: firewallKeys.length,
      values_gateway_keys: gatewayKeys.length,
      schema_data_plane_keys: Object.keys(dataPlaneSchema?.properties ?? {}).length,
      schema_firewall_keys: Object.keys(firewallSchema?.properties ?? {}).length,
      schema_gateway_keys: Object.keys(gatewaySchema?.properties ?? {}).length,
      maximum_unavailable_per_daemonset: 1,
      stale_firewall_readiness_limit_seconds: 15,
      production_kubernetes_managed_dataplane: 'rejected',
    },
    checks,
    result: checks.every((item) => item.passed) ? 'pass' : 'fail',
    proof_boundary:
      'Static acceptance-only Kubernetes data-plane packaging evidence. It proves the shipped DaemonSet templates retain firewall-before-gateway readiness coupling, host-network scope, bounded updates, exact capability intent, and production rejection of this experimental data-plane path. It does not replace live CNI, kernel nftables, strongSwan/IPsec XFRM, node failure, external load-balancer, or physical no-bypass evidence.',
  };

  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ ...result, evidence_file: outputPath }));
  if (result.result !== 'pass') process.exitCode = 1;
} catch (error) {
  console.error(`${error?.code ?? error?.name ?? 'ERROR'}: ${error?.message ?? error}`);
  process.exitCode = 1;
}
