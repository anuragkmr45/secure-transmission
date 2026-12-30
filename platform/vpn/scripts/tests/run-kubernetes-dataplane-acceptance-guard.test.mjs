import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-kubernetes-dataplane-acceptance-guard.mjs', import.meta.url));
const valuesPath = fileURLToPath(new URL('../../deploy/kubernetes/charts/secure-transmission/values.yaml', import.meta.url));
const schemaPath = fileURLToPath(new URL('../../deploy/kubernetes/charts/secure-transmission/values.schema.json', import.meta.url));

test('Kubernetes data-plane acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-k8s-dataplane-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          KUBERNETES_DATAPLANE_ACCEPTANCE_GUARD_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.kubernetes-dataplane-acceptance-guard-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.ok(evidence.checks.length >= 29);
    assert.ok(evidence.checks.every((item) => item.passed));
    assert.equal(evidence.contract_summary.daemonsets, 2);
    assert.equal(evidence.contract_summary.host_network_pods, 2);
    assert.equal(evidence.contract_summary.service_account_automount_allowed, 0);
    assert.equal(evidence.contract_summary.values_data_plane_keys, 9);
    assert.equal(evidence.contract_summary.values_firewall_keys, 5);
    assert.equal(evidence.contract_summary.values_gateway_keys, 10);
    assert.equal(evidence.contract_summary.schema_data_plane_keys, 9);
    assert.equal(evidence.contract_summary.schema_firewall_keys, 5);
    assert.equal(evidence.contract_summary.schema_gateway_keys, 10);
    assert.equal(evidence.contract_summary.production_kubernetes_managed_dataplane, 'rejected');
    assert.match(evidence.checked_files.dataplaneDaemonsets, /dataplane-daemonsets\.yaml$/u);
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('Kubernetes data-plane acceptance guard source locks firewall-before-gateway invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.kubernetes-dataplane-acceptance-guard-result\.v1/u);
  assert.match(source, /gateway init container waits for the firewall default-drop marker/u);
  assert.match(source, /gateway readiness checks require both gateway-ready and fresh firewall readiness/u);
  assert.match(source, /production guard rejects Kubernetes-managed data plane in production/u);
  assert.match(source, /firewall container drops all capabilities except NET_ADMIN/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /checked file keys exactly match the Kubernetes data-plane source contract/u);
  assert.match(source, /values dataPlane keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /values dataPlane firewall keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /values dataPlane gateway keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /schema dataPlane keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /schema dataPlane firewall keys exactly match the Kubernetes data-plane contract/u);
  assert.match(source, /schema dataPlane gateway keys exactly match the Kubernetes data-plane contract/u);
});

test('Kubernetes data-plane acceptance guard rejects shortcut values and schema keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-k8s-dataplane-shortcut-'));
  const evidenceFile = join(directory, 'evidence.json');
  const mutatedValuesPath = join(directory, 'values.yaml');
  const mutatedSchemaPath = join(directory, 'values.schema.json');
  try {
    const values = await readFile(valuesPath, 'utf8');
    await writeFile(
      mutatedValuesPath,
      values
        .replace(/  nodeResidentSystemdFirewallInstalled: false/u, '  nodeResidentSystemdFirewallInstalled: false\n  allowKubernetesManagedDataPlaneInProductionForDemo: true')
        .replace(/    maximumUnavailable: 1\r?\n    resources:/u, '    maximumUnavailable: 1\n    allowFirewallWithoutDefaultDropForDemo: true\n    resources:')
        .replace(/    natTraversalNodePort: 31450\r?\n    maximumUnavailable: 1/u, '    natTraversalNodePort: 31450\n    allowSharedUdpVipForDemo: true\n    maximumUnavailable: 1'),
      'utf8',
    );

    const schema = JSON.parse(await readFile(schemaPath, 'utf8'));
    schema.$defs.dataPlane.required.push('allowKubernetesManagedDataPlaneInProductionForDemo');
    schema.$defs.dataPlane.properties.allowKubernetesManagedDataPlaneInProductionForDemo = { type: 'boolean' };
    schema.$defs.firewall.required.push('allowFirewallWithoutDefaultDropForDemo');
    schema.$defs.firewall.properties.allowFirewallWithoutDefaultDropForDemo = { type: 'boolean' };
    schema.$defs.gateway.required.push('allowSharedUdpVipForDemo');
    schema.$defs.gateway.properties.allowSharedUdpVipForDemo = { type: 'boolean' };
    await writeFile(mutatedSchemaPath, `${JSON.stringify(schema, null, 2)}\n`, 'utf8');

    await assert.rejects(
      execFileAsync(
        process.execPath,
        [scriptPath],
        {
          env: {
            ...process.env,
            KUBERNETES_DATAPLANE_ACCEPTANCE_GUARD_EVIDENCE_FILE: evidenceFile,
            KUBERNETES_DATAPLANE_VALUES_FILE: mutatedValuesPath,
            KUBERNETES_DATAPLANE_SCHEMA_FILE: mutatedSchemaPath,
          },
        },
      ),
      (error) => {
        const printed = JSON.parse(error.stdout);
        assert.equal(printed.result, 'fail');
        for (const name of [
          'values dataPlane keys exactly match the Kubernetes data-plane contract',
          'values dataPlane firewall keys exactly match the Kubernetes data-plane contract',
          'values dataPlane gateway keys exactly match the Kubernetes data-plane contract',
          'schema dataPlane keys exactly match the Kubernetes data-plane contract',
          'schema dataPlane firewall keys exactly match the Kubernetes data-plane contract',
          'schema dataPlane gateway keys exactly match the Kubernetes data-plane contract',
        ]) {
          assert.equal(printed.checks.find((check) => check.name === name)?.passed, false);
        }
        assert.equal(
          printed.checks.find((check) => check.name === 'production guard rejects Kubernetes-managed data plane in production')?.passed,
          true,
        );
        return true;
      },
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});
