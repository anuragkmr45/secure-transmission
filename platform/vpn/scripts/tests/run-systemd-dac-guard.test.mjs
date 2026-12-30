import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-systemd-dac-guard.mjs', import.meta.url));
const kubernetesStrongSwanDropIn = fileURLToPath(new URL('../../deploy/kubernetes/systemd/strongswan.service.d/10-firewall-ordering.conf', import.meta.url));
const fixtureFiles = {
  gatewayAgent: {
    source: fileURLToPath(new URL('../../gateway-agent/deploy/secure-transmission-gateway-agent.service', import.meta.url)),
    target: join('gateway-agent', 'deploy', 'secure-transmission-gateway-agent.service'),
  },
  strongSwanDropIn: {
    source: fileURLToPath(new URL('../../gateway-agent/deploy/strongswan.service.d/20-gateway-agent-coupling.conf', import.meta.url)),
    target: join('gateway-agent', 'deploy', 'strongswan.service.d', '20-gateway-agent-coupling.conf'),
  },
  firewallDropIn: {
    source: fileURLToPath(new URL('../../gateway-agent/deploy/secure-transmission-firewall.service.d/20-gateway-policy-inbox.conf', import.meta.url)),
    target: join('gateway-agent', 'deploy', 'secure-transmission-firewall.service.d', '20-gateway-policy-inbox.conf'),
  },
  firewallUnit: {
    source: fileURLToPath(new URL('../../firewall-reconciler/examples/secure-transmission-firewall.service', import.meta.url)),
    target: join('firewall-reconciler', 'examples', 'secure-transmission-firewall.service'),
  },
};

async function writeFixtureRoot(root, transforms = {}) {
  for (const [name, file] of Object.entries(fixtureFiles)) {
    const target = join(root, file.target);
    await mkdir(join(target, '..'), { recursive: true });
    const original = await readFile(file.source, 'utf8');
    await writeFile(target, transforms[name]?.(original) ?? original, 'utf8');
  }
}

test('systemd/DAC guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-systemd-dac-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          SYSTEMD_DAC_GUARD_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.systemd-dac-guard-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.ok(evidence.checks.length >= 22);
    assert.ok(evidence.checks.every((item) => item.passed));
    assert.match(evidence.checked_files.gatewayAgent, /secure-transmission-gateway-agent\.service$/u);
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('systemd/DAC guard source locks fail-closed service invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.systemd-dac-guard-result\.v1/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /unitSectionKeysMatchExactly/u);
  assert.match(source, /checked file keys exactly match the systemd DAC source contract/u);
  assert.match(source, /gateway agent unit section keys exactly match the hardened DAC contract/u);
  assert.match(source, /gateway agent has no Linux capabilities/u);
  assert.match(source, /firewall unit has only CAP_NET_ADMIN/u);
  assert.match(source, /strongSwan drop-in cannot outlive authorization agent/u);
  assert.doesNotMatch(source, /openvpn-server@secure-transmission\.service/u);
  assert.match(source, /firewall unit enforces fail-closed baseline before watch/u);
});

test('Kubernetes installation copy retains acyclic firewall, strongSwan, agent order', async () => {
  const [dropIn, gatewayAgent] = await Promise.all([
    readFile(kubernetesStrongSwanDropIn, 'utf8'),
    readFile(fixtureFiles.gatewayAgent.source, 'utf8'),
  ]);
  assert.match(dropIn, /^After=secure-transmission-firewall\.service$/mu);
  assert.match(dropIn, /^Before=secure-transmission-gateway-agent\.service$/mu);
  assert.doesNotMatch(dropIn, /^After=.*secure-transmission-gateway-agent\.service$/mu);
  assert.match(gatewayAgent, /^After=.*strongswan\.service/mu);
});

test('systemd/DAC guard rejects shortcut service directives', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-systemd-dac-shortcut-'));
  const fixtureRoot = join(directory, 'repo');
  const evidenceFile = join(directory, 'evidence.json');
  try {
    await writeFixtureRoot(fixtureRoot, {
      gatewayAgent: (text) => text.replace(
        /^NoNewPrivileges=yes$/mu,
        'Environment=SECURE_TRANSMISSION_ALLOW_BYPASS=true\nNoNewPrivileges=yes',
      ),
    });

    const result = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          SYSTEMD_DAC_GUARD_ROOT: fixtureRoot,
          SYSTEMD_DAC_GUARD_EVIDENCE_FILE: evidenceFile,
        },
      },
    ).catch((error) => error);
    assert.equal(result.code, 1);
    const { stdout } = result;
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(printed.result, 'fail');
    assert.equal(evidence.result, 'fail');
    assert.equal(
      evidence.checks.find((item) => item.name === 'gateway agent unit section keys exactly match the hardened DAC contract')?.passed,
      false,
    );
    assert.equal(
      evidence.checks.find((item) => item.name === 'gateway agent has no Linux capabilities')?.passed,
      true,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});
