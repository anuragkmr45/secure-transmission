import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-kubeadm-ha-bootstrap-guard.mjs', import.meta.url));

test('kubeadm HA bootstrap guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-kubeadm-ha-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          KUBEADM_HA_BOOTSTRAP_GUARD_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.kubeadm-ha-bootstrap-guard-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.layout_counts.control_planes, 3);
    assert.equal(evidence.layout_counts.control_workers, 3);
    assert.equal(evidence.layout_counts.gateway_workers, 4);
    assert.equal(evidence.layout_counts.unique_role_label_nodes, 10);
    assert.equal(evidence.layout_counts.gateway_workers_after_largest_zone_loss, 2);
    assert.deepEqual(evidence.observed_zone_counts.gateway_workers, {
      'zone-a': 2,
      'zone-b': 1,
      'zone-c': 1,
    });
    assert.ok(evidence.checks.length >= 40);
    assert.ok(evidence.checks.every((item) => item.passed));
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('kubeadm HA bootstrap guard source locks cluster bootstrap invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.kubeadm-ha-bootstrap-guard-result\.v1/u);
  assert.match(source, /external API load-balancer endpoint/u);
  assert.match(source, /local stacked etcd/u);
  assert.match(source, /three control planes/u);
  assert.match(source, /four gateway\/firewall workers/u);
  assert.match(source, /unique role placeholders/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /checked file keys exactly match/u);
  assert.match(source, /control-plane label rows contain only/u);
  assert.match(source, /control-workload label rows contain only/u);
  assert.match(source, /gateway\/firewall label rows contain only/u);
  assert.match(source, /largest single-zone loss/u);
  assert.match(source, /worker join cannot create a control plane/u);
  assert.match(source, /default-deny namespaces/u);
});

test('kubeadm HA bootstrap guard rejects duplicate role placeholders', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-kubeadm-ha-duplicate-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    await cp(fileURLToPath(new URL('../../deploy', import.meta.url)), join(directory, 'deploy'), { recursive: true });
    const layoutPath = join(directory, 'deploy', 'kubernetes', 'bootstrap', 'node-layout.example.sh');
    const original = await readFile(layoutPath, 'utf8');
    await writeFile(
      layoutPath,
      original.replace(
        'kubectl label node CHANGE_ME_GATEWAY_4 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-a --overwrite',
        'kubectl label node CHANGE_ME_GATEWAY_3 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-a --overwrite',
      ),
      'utf8',
    );

    await assert.rejects(
      execFileAsync(
        process.execPath,
        [scriptPath],
        {
          env: {
            ...process.env,
            KUBEADM_HA_BOOTSTRAP_GUARD_EVIDENCE_FILE: evidenceFile,
            KUBEADM_HA_BOOTSTRAP_GUARD_ROOT: directory,
          },
        },
      ),
    );
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));
    assert.equal(evidence.result, 'fail');
    assert.equal(
      evidence.checks.find((item) => item.name.includes('exact and unique'))?.passed,
      false,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('kubeadm HA bootstrap guard rejects collapsed gateway/firewall failure domains', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-kubeadm-ha-zone-loss-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    await cp(fileURLToPath(new URL('../../deploy', import.meta.url)), join(directory, 'deploy'), { recursive: true });
    const layoutPath = join(directory, 'deploy', 'kubernetes', 'bootstrap', 'node-layout.example.sh');
    const original = await readFile(layoutPath, 'utf8');
    await writeFile(
      layoutPath,
      original.replace(
        'kubectl label node CHANGE_ME_GATEWAY_2 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-b --overwrite',
        'kubectl label node CHANGE_ME_GATEWAY_2 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-a --overwrite',
      ).replace(
        'kubectl label node CHANGE_ME_GATEWAY_3 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-c --overwrite',
        'kubectl label node CHANGE_ME_GATEWAY_3 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-a --overwrite',
      ),
      'utf8',
    );

    await assert.rejects(
      execFileAsync(
        process.execPath,
        [scriptPath],
        {
          env: {
            ...process.env,
            KUBEADM_HA_BOOTSTRAP_GUARD_EVIDENCE_FILE: evidenceFile,
            KUBEADM_HA_BOOTSTRAP_GUARD_ROOT: directory,
          },
        },
      ),
    );
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));
    assert.equal(evidence.result, 'fail');
    assert.equal(
      evidence.checks.find((item) => item.name.includes('largest single-zone loss'))?.passed,
      false,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('kubeadm HA bootstrap guard rejects role shortcut labels', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-kubeadm-ha-shortcut-label-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    await cp(fileURLToPath(new URL('../../deploy', import.meta.url)), join(directory, 'deploy'), { recursive: true });
    const layoutPath = join(directory, 'deploy', 'kubernetes', 'bootstrap', 'node-layout.example.sh');
    const original = await readFile(layoutPath, 'utf8');
    await writeFile(
      layoutPath,
      original
        .replace(
          'kubectl label node CHANGE_ME_CP_1 topology.kubernetes.io/zone=zone-a --overwrite',
          'kubectl label node CHANGE_ME_CP_1 topology.kubernetes.io/zone=zone-a secure-transmission.io/allow-control-workloads=true --overwrite',
        )
        .replace(
          'kubectl label node CHANGE_ME_CONTROL_WORKER_1 secure-transmission.io/node-role=control-workload topology.kubernetes.io/zone=zone-a --overwrite',
          'kubectl label node CHANGE_ME_CONTROL_WORKER_1 secure-transmission.io/node-role=control-workload topology.kubernetes.io/zone=zone-a secure-transmission.io/skip-network-policy=true --overwrite',
        )
        .replace(
          'kubectl label node CHANGE_ME_GATEWAY_1 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-a --overwrite',
          'kubectl label node CHANGE_ME_GATEWAY_1 secure-transmission.io/node-role=gateway-firewall topology.kubernetes.io/zone=zone-a secure-transmission.io/allow-bypass=true --overwrite',
        ),
      'utf8',
    );

    await assert.rejects(
      execFileAsync(
        process.execPath,
        [scriptPath],
        {
          env: {
            ...process.env,
            KUBEADM_HA_BOOTSTRAP_GUARD_EVIDENCE_FILE: evidenceFile,
            KUBEADM_HA_BOOTSTRAP_GUARD_ROOT: directory,
          },
        },
      ),
    );
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));
    assert.equal(evidence.result, 'fail');
    assert.equal(
      evidence.checks.find((item) => item.name.includes('control-plane label rows contain only'))?.passed,
      false,
    );
    assert.equal(
      evidence.checks.find((item) => item.name.includes('control-workload label rows contain only'))?.passed,
      false,
    );
    assert.equal(
      evidence.checks.find((item) => item.name.includes('gateway/firewall label rows contain only'))?.passed,
      false,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});
