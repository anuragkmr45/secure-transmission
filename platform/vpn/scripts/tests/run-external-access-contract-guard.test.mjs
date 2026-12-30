import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtemp } from 'node:fs/promises';
import { test } from 'node:test';
import { spawn } from 'node:child_process';

const scriptPath = fileURLToPath(new URL('../assurance/run-external-access-contract-guard.mjs', import.meta.url));

async function writeSiteValues(directory, cidrs = ['192.0.2.0/24']) {
  const siteValuesPath = join(directory, 'site-values.yaml');
  await writeFile(
    siteValuesPath,
    [
      'public:',
      '  adminPortalAllowedCidrs:',
      ...cidrs.map((cidr) => `    - ${cidr}`),
      '',
    ].join('\n'),
    'utf8',
  );
  return siteValuesPath;
}

test('external access contract guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-external-access-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await new Promise((resolve) => {
    const child = spawn(process.execPath, [scriptPath, evidencePath], {
      cwd: fileURLToPath(new URL('../..', import.meta.url)),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.external-access-contract-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.api_control_plane_backends, 3);
  assert.equal(evidence.contract_summary.gateway_endpoints, 4);
  assert.equal(evidence.contract_summary.gateway_zones, 3);
  assert.ok(evidence.contract_summary.denied_direct_network_classes >= 7);
  assert.ok(evidence.contract_summary.direct_denial_matrix_entries >= 14);
  assert.equal(evidence.contract_summary.retained_no_bypass_artifacts, 10);
  assert.equal(evidence.contract_summary.unique_retained_no_bypass_artifacts, 10);
  assert.equal(evidence.contract_summary.forbidden_secret_material_evidence_artifacts, 0);
  assert.ok(evidence.checks.length >= 56);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('external access contract guard source locks no-bypass and per-gateway invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.external-access-contract-guard-result\.v1/u);
  assert.match(source, /--contract/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /--site-values/u);
  assert.match(source, /function exactStringSet/u);
  assert.match(source, /function recordKeysMatchExactly/u);
  assert.match(source, /function recordsKeysMatchExactly/u);
  assert.match(source, /contract top-level keys exactly match/u);
  assert.match(source, /API load balancer keys exactly match/u);
  assert.match(source, /API load balancer health-check keys exactly match/u);
  assert.match(source, /API load balancer backend keys exactly match/u);
  assert.match(source, /portal\/broker load balancer keys exactly match/u);
  assert.match(source, /portal\/broker web backend keys exactly match/u);
  assert.match(source, /portal and broker use distinct chart NodePort sources/u);
  assert.match(source, /tunnelBroker\.ingress\.nodePort/u);
  assert.match(source, /gateway advertisement keys exactly match/u);
  assert.match(source, /gateway endpoint keys exactly match/u);
  assert.match(source, /gateway health signal keys exactly match/u);
  assert.match(source, /natTraversalPort/u);
  assert.match(source, /ikev2ListenerHealthy/u);
  assert.match(source, /natTraversalListenerHealthy/u);
  assert.match(source, /xfrmHealthy/u);
  assert.match(source, /endpoint\.protocol === 'ikev2'/u);
  assert.match(source, /endpoint\.port === 500/u);
  assert.match(source, /endpoint\.natTraversalPort === 4500/u);
  assert.match(source, /protected application no-bypass keys exactly match/u);
  assert.match(source, /direct-denial test matrix row keys exactly match/u);
  assert.match(source, /production evidence keys exactly match/u);
  assert.match(source, /sharedUdpVipAllowed === false/u);
  assert.match(source, /requiresReadyLocalEndpoint === true/u);
  assert.match(source, /publishNotReadyAddresses === false/u);
  assert.match(source, /isCanonicalCidr/u);
  assert.match(source, /function isAllSourcesCidr/u);
  assert.match(source, /completed site contract requires canonical unique portal\/broker allowed source CIDRs/u);
  assert.match(source, /completed site contract forbids all-sources portal\/broker allowed source CIDRs/u);
  assert.match(source, /completed site contract binds portal\/broker source CIDRs to Kubernetes site values/u);
  assert.match(source, /allowed_source_cidrs/u);
  assert.match(source, /site_values_admin_source_cidrs/u);
  assert.match(source, /protectedVipDirectAccessDenied/u);
  assert.match(source, /backendDirectAccessDenied/u);
  assert.match(source, /directAccessTestMatrix/u);
  assert.match(source, /contradictory/u);
  assert.match(source, /unique_direct_denial_matrix_entries/u);
  assert.match(source, /unique_retained_no_bypass_artifacts/u);
  assert.match(source, /forbidden_secret_material_evidence_artifacts/u);
  assert.match(source, /client bundles/u);
  assert.match(source, /requiresLoadBalancerSourceIpPreservation/u);
  assert.match(source, /requiresBackendDefaultGatewayViaProtectedFirewall/u);
  assert.match(source, /retainedNoBypassEvidenceArtifacts/u);
  assert.match(source, /externalTrafficPolicy:\\s\+Local/u);
  assert.match(source, /productCharter/u);
  assert.match(source, /Protected applications are reachable only through the encrypted tunnel/u);
  assert.match(source, /no routed or firewall-allowed direct path/u);
});

test('external access contract guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-external-access-site-'));
  const contractPath = join(directory, 'external-access-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../deploy/kubernetes/external-access/external-access-commissioning.example.json', import.meta.url)),
    'utf8',
  );
  let sentinelIndex = 10;
  const siteContract = JSON.parse(example.replace(/"CHANGE_ME_[A-Z0-9_]+"/gu, () => {
    sentinelIndex += 1;
    return `"192.0.2.${sentinelIndex}"`;
  }));
  siteContract.portalBrokerLoadBalancer.allowedSourceCidrs = ['192.0.2.0/24'];
  const siteValuesPath = await writeSiteValues(directory);
  await writeFile(contractPath, `${JSON.stringify(siteContract, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', contractPath, '--site-values', siteValuesPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.checked_files.contract, contractPath);
  assert.equal(evidence.contract_summary.unique_direct_denial_matrix_entries, 14);
  assert.equal(evidence.contract_summary.unique_retained_no_bypass_artifacts, 10);
  assert.equal(evidence.contract_summary.allowed_source_cidrs, 1);
  assert.equal(evidence.contract_summary.site_values_admin_source_cidrs, 1);
});

test('external access contract guard rejects bare or host-bit source CIDRs in completed site contracts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-external-access-source-cidr-'));
  const contractPath = join(directory, 'external-access-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/external-access/external-access-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.site = 'site-prod-001';
  example.apiLoadBalancer.fqdn = 'api.site.example';
  example.apiLoadBalancer.controlPlaneBackends[0].address = '192.0.2.11';
  example.apiLoadBalancer.controlPlaneBackends[1].address = '192.0.2.12';
  example.apiLoadBalancer.controlPlaneBackends[2].address = '192.0.2.13';
  example.portalBrokerLoadBalancer.allowedSourceCidrs = ['192.0.2.17/24'];
  const siteValuesPath = await writeSiteValues(directory, ['192.0.2.17/24']);
  example.gatewayAdvertisement.endpoints[0].address = '198.51.100.21';
  example.gatewayAdvertisement.endpoints[1].address = '198.51.100.22';
  example.gatewayAdvertisement.endpoints[2].address = '198.51.100.23';
  example.gatewayAdvertisement.endpoints[3].address = '198.51.100.24';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', contractPath, '--site-values', siteValuesPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 1);
  assert.match(result.stderr, /canonical unique portal\/broker allowed source CIDRs/u);
});

test('external access contract guard rejects all-sources admin portal CIDRs in completed site contracts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-external-access-all-sources-cidr-'));
  const contractPath = join(directory, 'external-access-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/external-access/external-access-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.site = 'site-prod-001';
  example.apiLoadBalancer.fqdn = 'api.site.example';
  example.apiLoadBalancer.controlPlaneBackends[0].address = '192.0.2.11';
  example.apiLoadBalancer.controlPlaneBackends[1].address = '192.0.2.12';
  example.apiLoadBalancer.controlPlaneBackends[2].address = '192.0.2.13';
  example.portalBrokerLoadBalancer.allowedSourceCidrs = ['0.0.0.0/0'];
  const siteValuesPath = await writeSiteValues(directory, ['0.0.0.0/0']);
  example.gatewayAdvertisement.endpoints[0].address = '198.51.100.21';
  example.gatewayAdvertisement.endpoints[1].address = '198.51.100.22';
  example.gatewayAdvertisement.endpoints[2].address = '198.51.100.23';
  example.gatewayAdvertisement.endpoints[3].address = '198.51.100.24';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', contractPath, '--site-values', siteValuesPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 1);
  assert.match(result.stderr, /forbids all-sources portal\/broker allowed source CIDRs/u);
});

test('external access contract guard rejects admin source CIDR drift between contract and site values', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-external-access-source-drift-'));
  const contractPath = join(directory, 'external-access-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/external-access/external-access-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.site = 'site-prod-001';
  example.apiLoadBalancer.fqdn = 'api.site.example';
  example.apiLoadBalancer.controlPlaneBackends[0].address = '192.0.2.11';
  example.apiLoadBalancer.controlPlaneBackends[1].address = '192.0.2.12';
  example.apiLoadBalancer.controlPlaneBackends[2].address = '192.0.2.13';
  example.portalBrokerLoadBalancer.allowedSourceCidrs = ['192.0.2.0/24'];
  const siteValuesPath = await writeSiteValues(directory, ['198.51.100.0/24']);
  example.gatewayAdvertisement.endpoints[0].address = '198.51.100.21';
  example.gatewayAdvertisement.endpoints[1].address = '198.51.100.22';
  example.gatewayAdvertisement.endpoints[2].address = '198.51.100.23';
  example.gatewayAdvertisement.endpoints[3].address = '198.51.100.24';
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', contractPath, '--site-values', siteValuesPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 1);
  assert.match(result.stderr, /binds portal\/broker source CIDRs to Kubernetes site values/u);
});

test('external access contract guard rejects duplicate retained no-bypass evidence artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-external-access-duplicate-artifact-'));
  const contractPath = join(directory, 'external-access-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/external-access/external-access-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.site = 'site-prod-001';
  example.apiLoadBalancer.fqdn = 'api.site.example';
  example.apiLoadBalancer.controlPlaneBackends[0].address = '192.0.2.11';
  example.apiLoadBalancer.controlPlaneBackends[1].address = '192.0.2.12';
  example.apiLoadBalancer.controlPlaneBackends[2].address = '192.0.2.13';
  example.portalBrokerLoadBalancer.allowedSourceCidrs = ['192.0.2.0/24'];
  const siteValuesPath = await writeSiteValues(directory);
  example.gatewayAdvertisement.endpoints[0].address = '198.51.100.21';
  example.gatewayAdvertisement.endpoints[1].address = '198.51.100.22';
  example.gatewayAdvertisement.endpoints[2].address = '198.51.100.23';
  example.gatewayAdvertisement.endpoints[3].address = '198.51.100.24';
  example.retainedNoBypassEvidenceArtifacts[9] = example.retainedNoBypassEvidenceArtifacts[8];
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', contractPath, '--site-values', siteValuesPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 1);
  assert.match(result.stderr, /retained no-bypass artifacts exactly match/u);
});

test('external access contract guard rejects retained no-bypass secret-material artifact names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-external-access-secret-artifact-'));
  const contractPath = join(directory, 'external-access-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/external-access/external-access-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.site = 'site-prod-001';
  example.apiLoadBalancer.fqdn = 'api.site.example';
  example.apiLoadBalancer.controlPlaneBackends[0].address = '192.0.2.11';
  example.apiLoadBalancer.controlPlaneBackends[1].address = '192.0.2.12';
  example.apiLoadBalancer.controlPlaneBackends[2].address = '192.0.2.13';
  example.portalBrokerLoadBalancer.allowedSourceCidrs = ['192.0.2.0/24'];
  const siteValuesPath = await writeSiteValues(directory);
  example.gatewayAdvertisement.endpoints[0].address = '198.51.100.21';
  example.gatewayAdvertisement.endpoints[1].address = '198.51.100.22';
  example.gatewayAdvertisement.endpoints[2].address = '198.51.100.23';
  example.gatewayAdvertisement.endpoints[3].address = '198.51.100.24';
  example.retainedNoBypassEvidenceArtifacts.push('client-bundle-passwords.txt');
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', contractPath, '--site-values', siteValuesPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 1);
  assert.match(result.stderr, /secret material or client bundles/u);
});

test('external access contract guard rejects contradictory no-bypass matrix entries', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-external-access-contradiction-'));
  const contractPath = join(directory, 'external-access-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/external-access/external-access-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.site = 'site-prod-001';
  example.apiLoadBalancer.fqdn = 'api.site.example';
  example.apiLoadBalancer.controlPlaneBackends[0].address = '192.0.2.11';
  example.apiLoadBalancer.controlPlaneBackends[1].address = '192.0.2.12';
  example.apiLoadBalancer.controlPlaneBackends[2].address = '192.0.2.13';
  example.portalBrokerLoadBalancer.allowedSourceCidrs = ['192.0.2.0/24'];
  const siteValuesPath = await writeSiteValues(directory);
  example.gatewayAdvertisement.endpoints[0].address = '198.51.100.21';
  example.gatewayAdvertisement.endpoints[1].address = '198.51.100.22';
  example.gatewayAdvertisement.endpoints[2].address = '198.51.100.23';
  example.gatewayAdvertisement.endpoints[3].address = '198.51.100.24';
  example.protectedApplicationNoBypass.directAccessTestMatrix.push({
    sourceClass: 'lan-client-network',
    destination: 'protected-application-vip',
    expected: 'allow',
  });
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', contractPath, '--site-values', siteValuesPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 1);
  assert.match(result.stderr, /duplicate, contradictory, unknown, or non-deny rows/u);
});

test('external access contract guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-external-access-shortcut-'));
  const contractPath = join(directory, 'external-access-commissioning.shortcut.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = JSON.parse(
    await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/external-access/external-access-commissioning.example.json', import.meta.url)),
      'utf8',
    ),
  );
  example.site = 'site-prod-001';
  example.apiLoadBalancer.fqdn = 'api.site.example';
  example.apiLoadBalancer.controlPlaneBackends[0].address = '192.0.2.11';
  example.apiLoadBalancer.controlPlaneBackends[1].address = '192.0.2.12';
  example.apiLoadBalancer.controlPlaneBackends[2].address = '192.0.2.13';
  example.portalBrokerLoadBalancer.allowedSourceCidrs = ['192.0.2.0/24'];
  const siteValuesPath = await writeSiteValues(directory);
  example.gatewayAdvertisement.endpoints[0].address = '198.51.100.21';
  example.gatewayAdvertisement.endpoints[1].address = '198.51.100.22';
  example.gatewayAdvertisement.endpoints[2].address = '198.51.100.23';
  example.gatewayAdvertisement.endpoints[3].address = '198.51.100.24';
  example.demoShortcutAccepted = true;
  example.apiLoadBalancer.allowTwoControlPlanesOnly = true;
  example.apiLoadBalancer.healthCheck.ignoreFailedControlPlane = true;
  example.apiLoadBalancer.controlPlaneBackends[0].allowHostNetworkBypass = true;
  example.portalBrokerLoadBalancer.allowTlsTermination = true;
  example.portalBrokerLoadBalancer.webBackends[0].publishNotReady = true;
  example.gatewayAdvertisement.allowSharedUdpVipDuringMaintenance = true;
  example.gatewayAdvertisement.healthSignals.ignoreFirewallLease = true;
  example.gatewayAdvertisement.endpoints[0].allowArbitraryLoadBalance = true;
  example.protectedApplicationNoBypass.allowAdminNetworkDirectAccess = true;
  example.protectedApplicationNoBypass.directAccessTestMatrix[0].operatorWaiver = true;
  example.evidenceRequiredBeforeProduction.skipPhysicalNoBypassProof = true;
  await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

  const result = await new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [scriptPath, '--contract', contractPath, '--site-values', siteValuesPath, '--require-no-sentinels', '--output', evidencePath],
      {
        cwd: fileURLToPath(new URL('../..', import.meta.url)),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });

  assert.equal(result.code, 1);
  assert.match(result.stderr, /contract top-level keys exactly match/u);
  assert.match(result.stderr, /API load balancer keys exactly match/u);
  assert.match(result.stderr, /API load balancer health-check keys exactly match/u);
  assert.match(result.stderr, /API load balancer backend keys exactly match/u);
  assert.match(result.stderr, /portal\/broker load balancer keys exactly match/u);
  assert.match(result.stderr, /portal\/broker web backend keys exactly match/u);
  assert.match(result.stderr, /gateway advertisement keys exactly match/u);
  assert.match(result.stderr, /gateway endpoint keys exactly match/u);
  assert.match(result.stderr, /gateway health signal keys exactly match/u);
  assert.match(result.stderr, /protected application no-bypass keys exactly match/u);
  assert.match(result.stderr, /direct-denial test matrix row keys exactly match/u);
  assert.match(result.stderr, /production evidence keys exactly match/u);
});
