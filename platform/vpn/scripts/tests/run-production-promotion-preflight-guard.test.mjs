import assert from 'node:assert/strict';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import test from 'node:test';

const scriptPath = fileURLToPath(new URL('../assurance/run-production-promotion-preflight-guard.mjs', import.meta.url));
const root = fileURLToPath(new URL('../..', import.meta.url));

function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

async function runGuard(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd: root,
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
}

async function createSiteFixture(directory, overrides = {}) {
  const acceptanceEvidenceId = overrides.acceptanceEvidenceId ?? 'ACCEPTANCE-CHANGE-RECORD-2026-07-24';
  const manifestSource = `${JSON.stringify({
    kind: 'secure-transmission.demo-evidence-manifest.v1',
    generated_at_utc: '2026-07-24T00:00:00Z',
    artifact_count: overrides.artifactCount ?? 40,
    result: 'pass',
  }, null, 2)}\n`;
  const manifestSha256 = sha256(manifestSource);
  const siteManifestSha256 = overrides.siteManifestSha256 ?? manifestSha256;
  const dossierManifestSha256 = overrides.dossierManifestSha256 ?? manifestSha256;
  const imageDigests = {
    api: `sha256:${'1'.repeat(64)}`,
    web: `sha256:${'2'.repeat(64)}`,
    firewall: `sha256:${'3'.repeat(64)}`,
    gateway: `sha256:${'4'.repeat(64)}`,
  };
  const lockedImageDigests = {
    api: overrides.offlineApiDigest ?? imageDigests.api,
    web: imageDigests.web,
    firewall: imageDigests.firewall,
    gateway: imageDigests.gateway,
  };
  const imageReferences = {
    api: `registry.internal.example/secure-transmission/api@${imageDigests.api}`,
    web: `registry.internal.example/secure-transmission/web@${imageDigests.web}`,
    firewall: `registry.internal.example/secure-transmission/firewall@${imageDigests.firewall}`,
    gateway: `registry.internal.example/secure-transmission/gateway@${imageDigests.gateway}`,
  };
  const lockedImageReferences = {
    api: `registry.internal.example/secure-transmission/api@${lockedImageDigests.api}`,
    web: imageReferences.web,
    firewall: imageReferences.firewall,
    gateway: imageReferences.gateway,
  };
  const siteAdminPortalAllowedCidrs = overrides.siteAdminPortalAllowedCidrs ?? ['192.0.2.0/24'];
  const siteValues = `deploymentStage: production
acceptanceEvidenceId: ${acceptanceEvidenceId}
acceptanceEvidenceManifestSha256: ${siteManifestSha256}
images:
  api: ${imageReferences.api}
  web: ${imageReferences.web}
  firewall: ${imageReferences.firewall}
  gateway: ${imageReferences.gateway}
sitePrerequisites:
  externalApiLoadBalancerReady: ${overrides.externalApiLoadBalancerReady ?? true}
  cniNetworkPolicyEnforcementValidated: true
  postgresHAReady: true
  caHAReady: true
  idpMfaHAReady: true
  dnsNtpHAReady: true
  offlineRegistryReady: true
  noBypassRoutingValidated: true
public:
  adminPortalAllowedCidrs:
${siteAdminPortalAllowedCidrs.map((cidr) => `    - ${cidr}`).join('\n')}
database:
  host: postgres-ha.internal.example
  sslMode: ${overrides.siteDatabaseSslMode ?? 'verify-full'}
  sslServerName: ${overrides.siteDatabaseSslServerName ?? 'postgres-ha.internal.example'}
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
  acceptanceConcurrentSessions: ${overrides.acceptanceConcurrentSessions ?? 300}
  minimumGatewayNodes: ${overrides.minimumGatewayNodes ?? 4}
  sessionsPerGatewayNode: ${overrides.sessionsPerGatewayNode ?? 100}
  maxConcurrentAuthorizationsPerGateway: ${overrides.maxConcurrentAuthorizationsPerGateway ?? 100}
  requireNPlusOne: ${overrides.requireNPlusOne ?? true}
dataPlane:
  kubernetesManaged: false
  nodeResidentSystemdFirewallInstalled: true
`;
  const offlineLock = [
    ['image', 'secure-transmission-api', 'images/secure-transmission-api.oci.tar', 'a'.repeat(64), lockedImageReferences.api, lockedImageDigests.api],
    ['image', 'secure-transmission-web', 'images/secure-transmission-web.oci.tar', 'b'.repeat(64), lockedImageReferences.web, lockedImageDigests.web],
    ['image', 'secure-transmission-firewall', 'images/secure-transmission-firewall.oci.tar', 'c'.repeat(64), lockedImageReferences.firewall, lockedImageDigests.firewall],
    ['image', 'secure-transmission-gateway', 'images/secure-transmission-gateway.oci.tar', 'd'.repeat(64), lockedImageReferences.gateway, lockedImageDigests.gateway],
  ].map((row) => row.join('\t')).join('\n') + '\n';
  const externalAccessContract = {
    kind: 'secure-transmission.external-access-commissioning.v1',
    portalBrokerLoadBalancer: {
      mode: 'l4-tcp-tls-passthrough',
      preserveSni: true,
      tlsTermination: false,
      reencryptTls: false,
      rejectsUnapprovedSourceCidrs: true,
      allowedSourceCidrs: overrides.externalAllowedSourceCidrs ?? ['192.0.2.0/24'],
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
  const workbookGatewayD = overrides.workbookGatewayD ?? 'vpn-gw-d';
  const siteWorkbook = {
    schema_version: 1,
    site: {
      id: 'proof-pack-onprem-site',
      environment: 'production',
      maintenance_window: 'Sun 02:00-04:00Z',
      air_gap_import_process: 'offline-media-chain-proof',
    },
    network: {
      management_cidrs: overrides.workbookManagementCidrs ?? ['192.0.2.0/24'],
    },
    availability: {
      mode: overrides.workbookAvailabilityMode ?? 'external_failure_domains',
      failure_domains: ['zone-a', 'zone-b', 'zone-c'],
    },
    database: {
      mode: overrides.workbookDatabaseMode ?? 'external_ha_postgresql',
      tls_mode: overrides.workbookDatabaseTlsMode ?? 'verify-full',
      tls_server_name: overrides.workbookDatabaseTlsServerName ?? 'postgres-ha.internal.example',
    },
    trust_services: {
      vpn_gateway: {
        sessions_per_instance: overrides.workbookSessionsPerInstance ?? 100,
        instances: [
          { id: 'vpn-gw-a', endpoint: 'ikev2://10.10.10.11:500', failure_domain: 'zone-a' },
          { id: 'vpn-gw-b', endpoint: 'ikev2://10.10.10.12:500', failure_domain: 'zone-b' },
          { id: 'vpn-gw-c', endpoint: 'ikev2://10.10.10.13:500', failure_domain: 'zone-c' },
          { id: workbookGatewayD, endpoint: 'ikev2://10.10.10.14:500', failure_domain: 'zone-a' },
        ],
      },
    },
    integrations: {
      firewall: {
        instances: [
          { id: 'fw-a', paired_gateway_id: 'vpn-gw-a', endpoint: 'fw-a.example.test', failure_domain: 'zone-a' },
          { id: 'fw-b', paired_gateway_id: 'vpn-gw-b', endpoint: 'fw-b.example.test', failure_domain: 'zone-b' },
          { id: 'fw-c', paired_gateway_id: 'vpn-gw-c', endpoint: 'fw-c.example.test', failure_domain: 'zone-c' },
          { id: 'fw-d', paired_gateway_id: overrides.workbookFirewallDGateway ?? 'vpn-gw-d', endpoint: 'fw-d.example.test', failure_domain: 'zone-a' },
        ],
      },
    },
  };
  const dossier = {
    site: {
      deploymentStage: 'production',
      acceptanceEvidenceId,
      acceptanceEvidenceManifestSha256: dossierManifestSha256,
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
  const siteValuesPath = join(directory, 'site-values.yaml');
  const dossierPath = join(directory, 'production-acceptance-dossier.site.json');
  const externalAccessContractPath = join(directory, 'external-access-commissioning.site.json');
  const offlineLockPath = join(directory, 'artifacts.lock.tsv');
  const manifestPath = join(directory, 'manifest.json');
  const siteWorkbookPath = join(directory, 'site-config.yaml');
  await writeFile(siteValuesPath, siteValues);
  await writeFile(dossierPath, `${JSON.stringify(dossier, null, 2)}\n`);
  await writeFile(externalAccessContractPath, `${JSON.stringify(externalAccessContract, null, 2)}\n`);
  await writeFile(offlineLockPath, offlineLock);
  await writeFile(manifestPath, manifestSource);
  await writeFile(siteWorkbookPath, `${JSON.stringify(siteWorkbook, null, 2)}\n`);
  return { siteValuesPath, dossierPath, externalAccessContractPath, offlineLockPath, manifestPath, siteWorkbookPath, manifestSha256 };
}

test('production promotion preflight guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-'));
  const evidencePath = join(directory, 'evidence.json');
  const result = await runGuard(['--output', evidencePath]);

  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.production-promotion-preflight-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.ok(evidence.contract_summary.source_requirements >= 14);
  assert.ok(evidence.contract_summary.synthetic_negative_cases >= 4);
  assert.ok(evidence.checks.length >= 30);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('production promotion preflight guard validates matching site values, dossier, and manifest', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-site-'));
  const evidencePath = join(directory, 'evidence.json');
  const fixture = await createSiteFixture(directory);
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
    '--output',
    evidencePath,
  ]);

  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.site_mode.manifest_sha256, fixture.manifestSha256);
  assert.equal(evidence.site_mode.site_workbook, fixture.siteWorkbookPath);
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: site workbook VPN gateway fleet matches Helm gateway IDs and endpoints' && check.passed));
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: site workbook firewall fleet is paired one-to-one with Helm VPN gateways' && check.passed));
});

test('production promotion preflight guard accepts a proof-pack directory manifest input', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-proof-pack-dir-'));
  const fixture = await createSiteFixture(directory);
  const proofPackDirectory = join(directory, 'local-proof-pack-fixture');
  const embeddedManifestDirectory = join(proofPackDirectory, 'demo-evidence-manifest');
  await mkdir(embeddedManifestDirectory, { recursive: true });
  const embeddedManifestPath = join(embeddedManifestDirectory, 'manifest.json');
  await rename(fixture.manifestPath, embeddedManifestPath);
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    proofPackDirectory,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(result.stdout);
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.site_mode.manifest, embeddedManifestPath);
  assert.equal(evidence.site_mode.manifest_sha256, fixture.manifestSha256);
});

test('production promotion preflight guard rejects mismatched site-values manifest hash', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-bad-site-'));
  const fixture = await createSiteFixture(directory, { siteManifestSha256: 'b'.repeat(64) });
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(result.stderr);
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: site values manifest SHA matches the supplied manifest file' && !check.passed));
});

test('production promotion preflight guard rejects external-access admin CIDR drift', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-bad-external-access-'));
  const fixture = await createSiteFixture(directory, { externalAllowedSourceCidrs: ['198.51.100.0/24'] });
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(result.stderr);
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: completed external-access source CIDRs are canonical, unique, and match Helm site values' && !check.passed));
});

test('production promotion preflight guard rejects all-sources admin portal CIDRs', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-all-sources-cidr-'));
  const fixture = await createSiteFixture(directory, {
    externalAllowedSourceCidrs: ['0.0.0.0/0'],
    siteAdminPortalAllowedCidrs: ['0.0.0.0/0'],
    workbookManagementCidrs: ['0.0.0.0/0'],
  });
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(result.stderr);
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: completed external-access source CIDRs do not include all-sources wildcards' && !check.passed));
});

test('production promotion preflight guard rejects special-use admin portal CIDRs even when all files agree', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-special-use-cidr-'));
  const fixture = await createSiteFixture(directory, {
    externalAllowedSourceCidrs: ['127.0.0.0/24'],
    siteAdminPortalAllowedCidrs: ['127.0.0.0/24'],
    workbookManagementCidrs: ['127.0.0.0/24'],
  });
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(result.stderr);
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: completed external-access, Helm, and workbook admin CIDRs are narrow usable unicast ranges' && !check.passed));
});

test('production promotion preflight guard rejects site image drift from offline artifact lock', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-bad-image-lock-'));
  const fixture = await createSiteFixture(directory, { offlineApiDigest: `sha256:${'9'.repeat(64)}` });
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(result.stderr);
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: production site image references match offline lock runtime references and canonical digests' && !check.passed));
});

test('production promotion preflight guard rejects manifest artifact_count drift', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-bad-artifact-count-'));
  const fixture = await createSiteFixture(directory, { artifactCount: 1 });
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(result.stderr);
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: supplied manifest records at least forty retained artifact hashes' && !check.passed));
});

test('production promotion preflight guard rejects incomplete on-prem site readiness', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-bad-prereq-'));
  const fixture = await createSiteFixture(directory, { externalApiLoadBalancerReady: false });
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(result.stderr);
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: production site values acknowledge all on-prem prerequisite gates' && !check.passed));
});

test('production promotion preflight guard rejects PostgreSQL TLS mode or identity drift', async () => {
  for (const [suffix, overrides, expectedCheck] of [
    [
      'mode',
      { siteDatabaseSslMode: 'verify-ca' },
      'site mode: production site values pin verify-full PostgreSQL certificate identity validation',
    ],
    [
      'identity',
      { siteDatabaseSslServerName: 'different-postgres.internal.example' },
      'site mode: site workbook preserves external HA database, verify-full identity, failure-domain, and gateway-capacity invariants',
    ],
  ]) {
    const directory = await mkdtemp(join(tmpdir(), `st-production-preflight-bad-database-${suffix}-`));
    const fixture = await createSiteFixture(directory, overrides);
    const result = await runGuard([
      '--site-values', fixture.siteValuesPath,
      '--dossier', fixture.dossierPath,
      '--external-access-contract', fixture.externalAccessContractPath,
      '--offline-lock', fixture.offlineLockPath,
      '--manifest', fixture.manifestPath,
      '--site-workbook', fixture.siteWorkbookPath,
      '--require-no-sentinels',
    ]);

    assert.notEqual(result.code, 0);
    const evidence = JSON.parse(result.stderr);
    assert.equal(evidence.result, 'fail');
    assert.ok(evidence.checks.some((check) => check.name === expectedCheck && !check.passed));
    await rm(directory, { recursive: true, force: true });
  }
});

test('production promotion preflight guard rejects insufficient N+1 tunnel capacity', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-bad-capacity-'));
  const fixture = await createSiteFixture(directory, { minimumGatewayNodes: 3 });
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(result.stderr);
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: production site values preserve 300-session N+1 gateway capacity' && !check.passed));
});

test('production promotion preflight guard rejects gateway admission overcommit', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-gateway-admission-overcommit-'));
  const fixture = await createSiteFixture(directory, { maxConcurrentAuthorizationsPerGateway: 101 });
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(result.stderr);
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.checks.some((check) =>
    check.name === 'site mode: production site values preserve 300-session N+1 gateway capacity'
    && !check.passed
    && check.details.maxConcurrentAuthorizationsPerGateway === 101,
  ));
});

test('production promotion preflight guard rejects site-workbook gateway drift', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-production-preflight-bad-workbook-gateway-'));
  const fixture = await createSiteFixture(directory, { workbookGatewayD: 'vpn-gw-not-in-helm' });
  const result = await runGuard([
    '--site-values',
    fixture.siteValuesPath,
    '--dossier',
    fixture.dossierPath,
    '--external-access-contract',
    fixture.externalAccessContractPath,
    '--offline-lock',
    fixture.offlineLockPath,
    '--manifest',
    fixture.manifestPath,
    '--site-workbook',
    fixture.siteWorkbookPath,
    '--require-no-sentinels',
  ]);

  assert.notEqual(result.code, 0);
  const evidence = JSON.parse(result.stderr);
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.checks.some((check) => check.name === 'site mode: site workbook VPN gateway fleet matches Helm gateway IDs and endpoints' && !check.passed));
});

test('production promotion preflight guard source locks wiring points', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /acceptanceEvidenceManifestSha256/u);
  assert.match(source, /--external-access-contract/u);
  assert.match(source, /--site-workbook/u);
  assert.match(source, /--offline-lock/u);
  assert.match(source, /artifacts\.lock\.example\.tsv/u);
  assert.match(source, /offlineLockPath/u);
  assert.match(source, /external-access-commissioning\.site\.json/u);
  assert.match(source, /helmAcceptanceEvidenceManifestSha256MatchesDossier/u);
  assert.match(source, /resolveManifestPath/u);
  assert.match(source, /demo-evidence-manifest.*manifest\.json/u);
  assert.match(source, /require cross-platform full proof-pack summary verification for proof-pack directory inputs including hardened verifier custody/u);
  assert.match(source, /verify-local-proof-pack-summary\\\.mjs/u);
  assert.match(source, /--summary "\\\$\\\{candidate\\\}\\\/summary\\\.json"/u);
  assert.match(source, /proof-pack directory summary\\\.json must pass cross-platform proof-pack summary verification/u);
  assert.match(source, /acceptance_manifest=.*resolve_acceptance_manifest/u);
  assert.match(source, /production-promotion-preflight-guard\.json/u);
  assert.match(source, /run-local-proof-pack\.ps1/u);
  assert.match(source, /write-demo-evidence-manifest\.ps1/u);
  assert.match(source, /verify-demo-evidence-manifest\.ps1/u);
  assert.match(source, /localProofPackSummaryVerifier/u);
  assert.match(source, /requiredProductionDossierVerificationSuiteProofCheckedFiles/u);
  assert.match(source, /staticGuardEvidenceVerifier/u);
  assert.match(source, /did not retain the .* checked file/u);
  assert.match(source, /suite invokes hardened exact-contract dossier verifiers and retains their source locks/u);
  assert.match(source, /Hash-binding the embedded manifest/u);
  assert.match(source, /workstation-specific path/u);
  assert.match(source, /fileRecord\\\(expectedEmbeddedManifestPath, 'local proof-pack manifest', summary\\\.manifest\\\.sha256\\\)/u);
  assert.match(source, /Kubernetes HA render summary did not retain 300-session N\\\+1 surviving capacity/u);
  assert.match(source, /max_concurrent_authorizations_per_gateway/u);
  assert.match(source, /Kubernetes HA render summary allowed per-gateway CONNECT authorization overcommit/u);
  assert.match(source, /suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check/u);
  assert.match(source, /Kubernetes production guard summary retained production hostNetwork pods/u);
  assert.match(source, /service configuration rejects unsafe executable inventory paths before runtime digest or WFP application-ID use/u);
  assert.match(source, /tunnel and IPsec promotion requires approved IKEv2\\\/IPsec, negotiated IKE profile, target packet path, no non-IPsec fallback/u);
  assert.match(source, /firewall reserved state rejects unbound retained policy material before acknowledgement/u);
  assert.match(source, /artifact-count drift rejection/u);
  assert.match(source, /supplied manifest records at least forty retained artifact hashes/u);
  assert.match(source, /Get-ManifestArtifactRecordCount/u);
  assert.match(source, /Manifest artifact_count/u);
  assert.match(source, /independently verified artifact count/u);
  assert.match(source, /ACCEPTANCE_EVIDENCE_MANIFEST/u);
  assert.match(source, /validate_production_site_invariants/u);
  assert.match(source, /sitePrerequisites/u);
  assert.match(source, /externalApiLoadBalancerReady/u);
  assert.match(source, /completed external-access source CIDRs are canonical, unique, and match Helm site values/u);
  assert.match(source, /function isAllSourcesCidr/u);
  assert.match(source, /completed external-access source CIDRs do not include all-sources wildcards/u);
  assert.match(source, /function isUsableUnicastAdminSourceCidr/u);
  assert.match(source, /completed external-access, Helm, and workbook admin CIDRs are narrow usable unicast ranges/u);
  assert.match(source, /synthetic preflight rejects special-use admin CIDRs even when site values, workbook, and external-access agree/u);
  assert.match(source, /synthetic_negative_cases: 10/u);
  assert.match(source, /completed external-access contract retains protected-application no-bypass controls/u);
  assert.match(source, /production site image references match offline lock runtime references and canonical digests/u);
  assert.match(source, /synthetic preflight rejects site-values\/offline-lock image drift/u);
  assert.match(source, /synthetic preflight rejects site-workbook\/Helm gateway drift/u);
  assert.match(source, /site workbook VPN gateway fleet matches Helm gateway IDs and endpoints/u);
  assert.match(source, /site workbook firewall fleet is paired one-to-one with Helm VPN gateways/u);
  assert.match(source, /synthetic preflight rejects external-access\/site-values admin CIDR drift/u);
  assert.match(source, /production site values define at least four unique tunnel gateways/u);
  assert.match(source, /production site values preserve 300-session N\+1 gateway capacity/u);
  assert.match(source, /maxConcurrentAuthorizationsPerGateway/u);
  assert.match(source, /capacity\\\.maxConcurrentAuthorizationsPerGateway must not exceed capacity\\\.sessionsPerGatewayNode/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /sourceFileKeys/u);
  assert.match(source, /siteModeCheckedFileKeys/u);
  assert.match(source, /contractSummaryKeys/u);
  assert.match(source, /siteModeSummaryKeys/u);
  assert.match(source, /checked source-file keys exactly match the production-promotion preflight source contract/u);
  assert.match(source, /emitted checked_files keys exactly match the production-promotion preflight evidence contract/u);
  assert.match(source, /contract summary keys exactly match the production-promotion preflight evidence contract/u);
  assert.match(source, /site-mode summary keys exactly match the production-promotion preflight evidence contract/u);
});
