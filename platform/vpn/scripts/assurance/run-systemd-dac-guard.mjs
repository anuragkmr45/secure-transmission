#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(process.env.SYSTEMD_DAC_GUARD_ROOT ?? resolve(dirname(fileURLToPath(import.meta.url)), '../..'));

const files = {
  gatewayAgent: resolve(root, 'gateway-agent', 'deploy', 'secure-transmission-gateway-agent.service'),
  strongSwanDropIn: resolve(root, 'gateway-agent', 'deploy', 'strongswan.service.d', '20-gateway-agent-coupling.conf'),
  firewallDropIn: resolve(root, 'gateway-agent', 'deploy', 'secure-transmission-firewall.service.d', '20-gateway-policy-inbox.conf'),
  firewallUnit: resolve(root, 'firewall-reconciler', 'examples', 'secure-transmission-firewall.service'),
};

const expectedSystemdKeys = {
  gatewayAgent: {
    Unit: ['After', 'BindsTo', 'Description', 'Documentation', 'Requires', 'Wants'],
    Service: [
      'AmbientCapabilities',
      'CapabilityBoundingSet',
      'ExecStart',
      'Group',
      'KillSignal',
      'LoadCredential',
      'LockPersonality',
      'NoNewPrivileges',
      'PrivateDevices',
      'PrivateTmp',
      'ProcSubset',
      'ProtectClock',
      'ProtectControlGroups',
      'ProtectHome',
      'ProtectHostname',
      'ProtectKernelLogs',
      'ProtectKernelModules',
      'ProtectKernelTunables',
      'ProtectProc',
      'ProtectSystem',
      'ReadWritePaths',
      'Restart',
      'RestartSec',
      'RestrictAddressFamilies',
      'RestrictNamespaces',
      'RestrictRealtime',
      'RestrictSUIDSGID',
      'StateDirectory',
      'StateDirectoryMode',
      'SupplementaryGroups',
      'SystemCallArchitectures',
      'SystemCallFilter',
      'TimeoutStartSec',
      'TimeoutStopSec',
      'Type',
      'UMask',
      'User',
      'RuntimeDirectory',
      'RuntimeDirectoryMode',
      'RuntimeDirectoryPreserve',
    ],
    Install: ['WantedBy'],
  },
  strongSwanDropIn: {
    Unit: ['After', 'Before', 'BindsTo', 'PartOf', 'Requires'],
    Service: ['RuntimeDirectory', 'RuntimeDirectoryMode'],
  },
  firewallDropIn: {
    Unit: [],
    Service: ['ExecStart', 'SupplementaryGroups'],
  },
  firewallUnit: {
    Unit: ['After', 'Before', 'Description', 'Documentation', 'Wants'],
    Service: [
      'AmbientCapabilities',
      'CapabilityBoundingSet',
      'ExecStart',
      'ExecStartPre',
      'Group',
      'LoadCredential',
      'LockPersonality',
      'NoNewPrivileges',
      'PrivateDevices',
      'PrivateTmp',
      'ProtectClock',
      'ProtectControlGroups',
      'ProtectHome',
      'ProtectKernelModules',
      'ProtectKernelTunables',
      'ProtectSystem',
      'ReadOnlyPaths',
      'ReadWritePaths',
      'Restart',
      'RestartSec',
      'RestrictAddressFamilies',
      'RestrictSUIDSGID',
      'RuntimeDirectory',
      'RuntimeDirectoryMode',
      'StateDirectory',
      'StateDirectoryMode',
      'Type',
      'UMask',
      'User',
    ],
    Install: ['WantedBy'],
  },
};

function check(name, text, pattern) {
  return {
    name,
    passed: pattern.test(text),
  };
}

function sameSet(actual, expected) {
  return actual.length === expected.length && expected.every((item) => actual.includes(item));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return sameSet(Object.keys(record).sort(), [...expectedKeys].sort());
}

function parseSystemdSectionKeys(text) {
  const sections = {};
  let currentSection = null;

  for (const rawLine of text.split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (line === '' || line.startsWith('#')) continue;

    const sectionMatch = /^\[([^\]]+)\]$/u.exec(line);
    if (sectionMatch) {
      currentSection = sectionMatch[1];
      sections[currentSection] ??= [];
      continue;
    }

    const keyMatch = /^([^=]+)=/u.exec(line);
    if (keyMatch && currentSection) {
      const key = keyMatch[1].trim();
      if (!sections[currentSection].includes(key)) sections[currentSection].push(key);
    }
  }

  return Object.fromEntries(
    Object.entries(sections).map(([section, keys]) => [section, keys.sort()]),
  );
}

function unitSectionKeysMatchExactly(text, expectedSections) {
  const actualSections = parseSystemdSectionKeys(text);
  return (
    recordKeysMatchExactly(actualSections, Object.keys(expectedSections))
    && Object.entries(expectedSections).every(([section, expectedKeys]) => sameSet(actualSections[section] ?? [], [...expectedKeys].sort()))
  );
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
  process.env.SYSTEMD_DAC_GUARD_EVIDENCE_FILE
  ?? resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `systemd-dac-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

try {
  const unit = await loadFiles();
  const checks = [
    {
      name: 'checked file keys exactly match the systemd DAC source contract',
      passed: recordKeysMatchExactly(files, ['gatewayAgent', 'strongSwanDropIn', 'firewallDropIn', 'firewallUnit']),
    },
    {
      name: 'gateway agent unit section keys exactly match the hardened DAC contract',
      passed: unitSectionKeysMatchExactly(unit.gatewayAgent, expectedSystemdKeys.gatewayAgent),
    },
    {
      name: 'strongSwan drop-in section keys exactly match the gateway coupling contract',
      passed: unitSectionKeysMatchExactly(unit.strongSwanDropIn, expectedSystemdKeys.strongSwanDropIn),
    },
    {
      name: 'firewall drop-in section keys exactly match the read-only inbox contract',
      passed: unitSectionKeysMatchExactly(unit.firewallDropIn, expectedSystemdKeys.firewallDropIn),
    },
    {
      name: 'firewall unit section keys exactly match the fail-closed DAC contract',
      passed: unitSectionKeysMatchExactly(unit.firewallUnit, expectedSystemdKeys.firewallUnit),
    },
    check('gateway agent requires firewall and strongSwan', unit.gatewayAgent, /^Requires=.*strongswan\.service.*secure-transmission-firewall\.service$/mu),
    check('gateway agent binds to firewall and strongSwan', unit.gatewayAgent, /^BindsTo=.*strongswan\.service.*secure-transmission-firewall\.service$/mu),
    check('gateway agent runs unprivileged', unit.gatewayAgent, /^User=st-gateway-agent$[\s\S]*^Group=st-gateway-agent$/mu),
    check('gateway agent receives only required groups', unit.gatewayAgent, /^SupplementaryGroups=strongswan st-firewall-ack$/mu),
    check('gateway agent has no Linux capabilities', unit.gatewayAgent, /^CapabilityBoundingSet=$[\s\S]*^AmbientCapabilities=$/mu),
    check('gateway agent uses protected runtime and state directories', unit.gatewayAgent, /^StateDirectory=secure-transmission-gateway-agent$[\s\S]*^StateDirectoryMode=0700$[\s\S]*^RuntimeDirectory=secure-transmission-gateway-agent$[\s\S]*^RuntimeDirectoryMode=0750$/mu),
    check('gateway agent loads ACK keyring through systemd credentials', unit.gatewayAgent, /^LoadCredential=firewall-ack-keyring\.json:\/etc\/secure-transmission\/firewall-ack-keyring\.json$/mu),
    check('strongSwan drop-in cannot outlive authorization agent or firewall', unit.strongSwanDropIn, /^BindsTo=secure-transmission-firewall\.service secure-transmission-gateway-agent\.service$/mu),
    check('strongSwan drop-in starts after firewall and before gateway agent', unit.strongSwanDropIn, /^After=secure-transmission-firewall\.service$[\s\S]*^Before=secure-transmission-gateway-agent\.service$/mu),
    check('strongSwan drop-in is PartOf gateway agent', unit.strongSwanDropIn, /^PartOf=secure-transmission-gateway-agent\.service$/mu),
    check('firewall unit starts before strongSwan and gateway agent', unit.firewallUnit, /^Before=network-pre\.target strongswan\.service secure-transmission-gateway-agent\.service$/mu),
    check('firewall unit enforces fail-closed baseline before watch', unit.firewallUnit, /^ExecStartPre=\/usr\/bin\/node .*firewall-reconciler\.mjs enforce --config \/etc\/secure-transmission\/firewall\.json$/mu),
    check('firewall unit has only CAP_NET_ADMIN', unit.firewallUnit, /^CapabilityBoundingSet=CAP_NET_ADMIN$[\s\S]*^AmbientCapabilities=CAP_NET_ADMIN$/mu),
    check('firewall unit writes only state and runtime paths', unit.firewallUnit, /^ReadWritePaths=\/var\/lib\/secure-transmission\/firewall \/run\/secure-transmission$/mu),
    check('firewall unit exposes ACK private key through systemd credentials', unit.firewallUnit, /^LoadCredential=firewall-ack-private-key\.pem:\/etc\/secure-transmission\/secrets\/firewall-ack-private-key\.pem$/mu),
    check('firewall drop-in watches the gateway-owned inbox', unit.firewallDropIn, /--snapshot \/run\/secure-transmission-gateway-agent\/gateway-policy\.json/u),
    check('firewall drop-in grants read-only inbox group', unit.firewallDropIn, /^SupplementaryGroups=st-gateway-agent$/mu),
  ];

  const result = {
    kind: 'secure-transmission.systemd-dac-guard-result.v1',
    generated_at_utc: new Date().toISOString(),
    checked_files: files,
    checks,
    result: checks.every((item) => item.passed) ? 'pass' : 'fail',
    proof_boundary:
      'Static local systemd/DAC packaging evidence. It proves the shipped unit files retain fail-closed ordering, unprivileged gateway-agent execution, least-capability firewall execution, protected runtime/state directories, and read-only policy inbox sharing. It does not replace target-host systemd-analyze, service execution, Linux ownership/mode, restart/failure, or kernel packet-path evidence.',
  };

  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ ...result, evidence_file: outputPath }));
  if (result.result !== 'pass') process.exitCode = 1;
} catch (error) {
  console.error(`${error?.code ?? error?.name ?? 'ERROR'}: ${error?.message ?? error}`);
  process.exitCode = 1;
}
