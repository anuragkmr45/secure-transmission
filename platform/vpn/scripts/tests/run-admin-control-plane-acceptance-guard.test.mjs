import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-admin-control-plane-acceptance-guard.mjs', import.meta.url));
const contractPath = fileURLToPath(new URL('../../deploy/kubernetes/commissioning/admin-control-plane-acceptance.example.json', import.meta.url));
const source = await readFile(scriptPath, 'utf8');

test('admin control-plane acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-admin-control-'));
  const outputPath = join(directory, 'evidence.json');
  const { stdout } = await execFileAsync('node', [scriptPath, '--output', outputPath], { maxBuffer: 1024 * 1024 });
  const result = JSON.parse(stdout);
  assert.equal(result.kind, 'secure-transmission.admin-control-plane-acceptance-guard-result.v1');
  assert.equal(result.result, 'pass');
  assert.ok(result.contract_summary.administrator_access_requirements >= 12);
  assert.ok(result.contract_summary.commissioned_admin_source_cidrs >= 1);
  assert.deepEqual(result.contract_summary.commissioned_admin_source_cidr_values, ['10.20.10.0/24']);
  assert.ok(result.contract_summary.commissioned_admin_jump_hosts >= 1);
  assert.deepEqual(result.contract_summary.commissioned_admin_jump_host_ids, ['admin-jump-01']);
  assert.ok(result.contract_summary.commissioned_administrator_devices >= 2);
  assert.deepEqual(result.contract_summary.commissioned_administrator_device_ids, [
    'admin-workstation-01',
    'break-glass-admin-01',
  ]);
  assert.ok(result.contract_summary.kubernetes_ingress_requirements >= 10);
  assert.ok(result.contract_summary.administrator_device_requirements >= 8);
  assert.ok(result.contract_summary.retained_evidence_artifacts >= 16);
  assert.equal(result.contract_summary.unique_retained_evidence_artifacts, 16);
  assert.equal(result.contract_summary.forbidden_secret_bundle_retained_artifacts, 0);
  assert.ok(result.checks.length >= 36);
  assert.match(result.evidence_file, /evidence\.json$/u);

  const retained = JSON.parse(await readFile(outputPath, 'utf8'));
  assert.equal(retained.result, 'pass');
});

test('admin control-plane acceptance guard source locks runtime and proof blockers', () => {
  assert.match(source, /exactStringSet/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /topLevelContractKeys/u);
  assert.match(source, /siteKeys/u);
  assert.match(source, /contract top-level keys exactly match the admin control-plane contract/u);
  assert.match(source, /site acceptance keys exactly match the admin control-plane contract/u);
  assert.match(source, /administrator access acceptance keys exactly match the admin control-plane contract/u);
  assert.match(source, /commissioned administrator source keys exactly match the admin control-plane contract/u);
  assert.match(source, /Kubernetes ingress acceptance keys exactly match the admin control-plane contract/u);
  assert.match(source, /administrator device acceptance keys exactly match the admin control-plane contract/u);
  assert.match(source, /retained evidence artifacts exactly match the admin control-plane contract/u);
  assert.match(source, /ADMIN_PORTAL_ALLOW_CIDRS/u);
  assert.match(source, /demoPortalCidrs/u);
  assert.match(source, /split access and management listeners and require one exact management device/u);
  assert.match(source, /admin-portal/u);
  assert.match(source, /must not allow all IPv4 sources/u);
  assert.match(source, /administrator_access_requirements/u);
  assert.match(source, /commissioned_admin_source_cidrs/u);
  assert.match(source, /commissioned_admin_source_cidr_values/u);
  assert.match(source, /commissioned_admin_jump_host_ids/u);
  assert.match(source, /commissioned_administrator_device_ids/u);
  assert.match(source, /isNarrowAdminCidr/u);
  assert.match(source, /function isUsableUnicastAdminSourceCidr/u);
  assert.match(source, /contract forbids loopback, link-local, multicast, reserved, or unspecified admin source CIDRs/u);
  assert.match(source, /sourceCidrsMatchKubernetesSiteValues/u);
  assert.match(source, /sourceCidrsMatchExternalAccessContract/u);
  assert.match(source, /allSourcesHaveRetainedPositiveAndNegativeTests/u);
  assert.match(source, /kubernetes_ingress_requirements/u);
  assert.match(source, /administrator_device_requirements/u);
  assert.match(source, /OIDC_SESSION_REQUIRE_ADMIN_DEVICE/u);
  assert.match(source, /OIDC_SESSION_ADMIN_DEVICE_IDS/u);
  assert.match(source, /admin_device_id text/u);
  assert.match(source, /OIDC_ADMIN_DEVICE_REQUIRED/u);
  assert.match(source, /ADMIN_DEVICE_SESSION_REQUIRED/u);
  assert.match(source, /ADMIN_DEVICE_SESSION_NOT_COMMISSIONED/u);
  assert.match(source, /requiresAdminDeviceBoundSession/u);
  assert.match(source, /service-token records/u);
  assert.match(source, /registry rejects malformed device certificate validity timestamps before device writes/u);
  assert.match(source, /registry-validation\.test\.ts/u);
  assert.match(source, /Certificate validity timestamps must be well-formed finite instants/u);
  assert.match(source, /serviceTokenExpiresAtMs/u);
  assert.match(source, /touching usage/u);
  assert.match(source, /authGuardTests/u);
  assert.match(source, /bound admin device is no longer commissioned/u);
  assert.match(source, /stale session records/u);
  assert.match(source, /malformed-expiry/u);
  assert.match(source, /not-a-timestamp/u);
  assert.match(source, /identity binding does not match/u);
  assert.match(source, /delegated policy administrator/u);
  assert.match(source, /password-admin bypass/u);
  assert.match(source, /function requireFreshAdminSession/u);
  assert.match(source, /function requireFreshPrivilegedSession/u);
  assert.match(source, /MAX_PRIVILEGED_MFA_AGE_MS/u);
  assert.match(source, /MFA_FRESHNESS_REQUIRED/u);
  assert.match(source, /productCharter/u);
  assert.match(source, /product charter requires approved admin devices, named MFA administrators/u);
  assert.match(source, /not make one physical PC a new single point of failure/u);
  assert.match(source, /hasUniqueValues/u);
  assert.match(source, /forbiddenSecretArtifactPattern/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
  assert.match(source, /normal-client-to-admin-portal-denied\.pcap/u);
  assert.match(source, /admin-jump-host-to-admin-portal-allowed\.pcap/u);
  assert.match(source, /unique_retained_evidence_artifacts/u);
});

test('admin control-plane acceptance guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-admin-control-site-'));
  const siteContractPath = join(directory, 'admin-control-plane-acceptance.site.json');
  const outputPath = join(directory, 'evidence.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.site.name = 'accepted-campus-site';
  contract.site.acceptanceEvidenceId = 'ADMIN-CONTROL-ACCEPTED-2026-07';
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`);

  const { stdout } = await execFileAsync('node', [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', outputPath], {
    maxBuffer: 1024 * 1024,
  });
  const result = JSON.parse(stdout);
  assert.equal(result.result, 'pass');
  assert.equal(result.checked_files.contract, siteContractPath);
});

test('admin control-plane acceptance guard rejects internet-wide or broad admin source CIDRs', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-admin-control-broad-cidr-'));
  const siteContractPath = join(directory, 'admin-control-plane-acceptance.site.json');
  const outputPath = join(directory, 'evidence.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.commissionedAdministratorSources.adminPortalAllowedCidrs = ['0.0.0.0/0'];
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`);

  await assert.rejects(
    execFileAsync('node', [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', outputPath], {
      maxBuffer: 1024 * 1024,
    }),
    /exact commissioned admin portal source CIDRs/u,
  );
});

test('admin control-plane acceptance guard rejects special-use admin source CIDRs', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-admin-control-special-cidr-'));
  const siteContractPath = join(directory, 'admin-control-plane-acceptance.site.json');
  const outputPath = join(directory, 'evidence.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.commissionedAdministratorSources.adminPortalAllowedCidrs = ['127.0.0.0/24'];
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`);

  await assert.rejects(
    execFileAsync('node', [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', outputPath], {
      maxBuffer: 1024 * 1024,
    }),
    /forbids loopback, link-local, multicast, reserved, or unspecified admin source CIDRs/u,
  );
});

test('admin control-plane acceptance guard rejects duplicate admin source or device identities', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-admin-control-duplicate-source-'));
  const siteContractPath = join(directory, 'admin-control-plane-acceptance.site.json');
  const outputPath = join(directory, 'evidence.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.commissionedAdministratorSources.administratorDeviceIds = ['admin-workstation-01', 'admin-workstation-01'];
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`);

  await assert.rejects(
    execFileAsync('node', [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', outputPath], {
      maxBuffer: 1024 * 1024,
    }),
    /exact commissioned admin jump hosts and administrator devices/u,
  );
});

test('admin control-plane acceptance guard rejects duplicate retained evidence artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-admin-control-duplicate-'));
  const siteContractPath = join(directory, 'admin-control-plane-acceptance.site.json');
  const outputPath = join(directory, 'evidence.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.retainedEvidenceArtifacts[contract.retainedEvidenceArtifacts.length - 1] = contract.retainedEvidenceArtifacts[0];
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`);

  await assert.rejects(
    execFileAsync('node', [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', outputPath], {
      maxBuffer: 1024 * 1024,
    }),
    /retained evidence names every admin source/u,
  );
});

test('admin control-plane acceptance guard rejects retained secret or client-bundle artifact names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-admin-control-secret-artifact-'));
  const siteContractPath = join(directory, 'admin-control-plane-acceptance.site.json');
  const outputPath = join(directory, 'evidence.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.retainedEvidenceArtifacts[contract.retainedEvidenceArtifacts.length - 1] = 'admin-client-bundle.zip';
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`);

  await assert.rejects(
    execFileAsync('node', [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', outputPath], {
      maxBuffer: 1024 * 1024,
    }),
    /do not imply secret material or client bundles/u,
  );
});

test('admin control-plane acceptance guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-admin-control-unknown-keys-'));
  const siteContractPath = join(directory, 'admin-control-plane-acceptance.site.json');
  const outputPath = join(directory, 'evidence.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  contract.unexpectedTopLevelShortcut = true;
  contract.site.unexpectedSiteShortcut = true;
  contract.administratorAccessAcceptanceRequired.unexpectedAdminAccessShortcut = true;
  contract.commissionedAdministratorSources.unexpectedCommissionedSourceShortcut = true;
  contract.kubernetesIngressAcceptanceRequired.unexpectedIngressShortcut = true;
  contract.administratorDeviceAcceptanceRequired.unexpectedDeviceShortcut = true;
  contract.retainedEvidenceArtifacts.push('unexpected-admin-control-plane-shortcut.txt');
  await writeFile(siteContractPath, `${JSON.stringify(contract, null, 2)}\n`);

  await assert.rejects(
    execFileAsync('node', [scriptPath, '--contract', siteContractPath, '--require-no-sentinels', '--output', outputPath], {
      maxBuffer: 1024 * 1024,
    }),
    /contract top-level keys exactly match the admin control-plane contract[\s\S]*site acceptance keys exactly match the admin control-plane contract[\s\S]*administrator access acceptance keys exactly match the admin control-plane contract[\s\S]*commissioned administrator source keys exactly match the admin control-plane contract[\s\S]*Kubernetes ingress acceptance keys exactly match the admin control-plane contract[\s\S]*administrator device acceptance keys exactly match the admin control-plane contract[\s\S]*retained evidence artifacts exactly match the admin control-plane contract/u,
  );
});
