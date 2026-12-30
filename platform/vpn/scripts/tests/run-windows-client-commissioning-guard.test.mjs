import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../windows/run-windows-client-commissioning-guard.mjs', import.meta.url));
const root = fileURLToPath(new URL('../..', import.meta.url));

async function runGuard(args) {
  return await new Promise((resolve) => {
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

test('Windows client commissioning guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-win-client-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.windows-client-commissioning-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.self_checks, 7);
  assert.equal(evidence.contract_summary.required_self_checks, 7);
  assert.ok(evidence.contract_summary.wfp_evidence_requirements >= 9);
  assert.ok(evidence.contract_summary.certificate_identity_requirements >= 7);
  assert.ok(evidence.contract_summary.tunnel_evidence_requirements >= 6);
  assert.ok(evidence.contract_summary.installer_evidence_requirements >= 7);
  assert.ok(evidence.checks.length >= 50);
  assert.ok(evidence.checks.every((check) => check.passed));
});

test('Windows client commissioning guard source locks client target-host invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.windows-client-commissioning-guard-result\.v1/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /checked file keys exactly match the Windows client commissioning source contract/u);
  assert.match(source, /contract top-level keys exactly match the Windows client commissioning contract/u);
  assert.match(source, /self-check names exactly match the required Windows client self-check set/u);
  assert.match(source, /WFP evidence keys exactly match the Windows no-bypass evidence contract/u);
  assert.match(source, /collect-windows-client-target-evidence\.mjs/u);
  assert.ok(source.includes('secure-transmission\\.windows-client-target-evidence-collection\\.v1'));
  assert.ok(source.includes('windows-target-host-inventory\\.json'));
  assert.ok(source.includes('windows-client-self-check-report\\.json'));
  assert.ok(source.includes('windows-network-wfp-dns-report\\.json'));
  assert.ok(source.includes('windows-certificate-executable-report\\.json'));
  assert.match(source, /Get-Tpm/u);
  assert.match(source, /Confirm-SecureBootUEFI/u);
  assert.match(source, /Get-DnsClientServerAddress/u);
  assert.match(source, /Get-AuthenticodeSignature/u);
  assert.match(source, /--require-self-checks/u);
  assert.match(source, /--contract/u);
  assert.match(source, /--require-no-sentinels/u);
  assert.match(source, /--wfp-self-check/u);
  assert.match(source, /--service-context-self-check/u);
  assert.match(source, /--tpm-key-self-check/u);
  assert.match(source, /--wts-session-self-check/u);
  assert.match(source, /--validate-installer-manifest/u);
  assert.match(source, /new WindowsIkev2IpsecTunnelDriver/u);
  assert.match(source, /DeviceIkeIdentity\\\.IsCanonicalForDevice/u);
  assert.match(source, /new WindowsProtectedDnsController/u);
  assert.match(source, /assertion\\\.ProtectedDnsServers\\\.SequenceEqual/u);
  assert.match(source, /There is no PFX importer/u);
  assert.match(source, /IsUnsafeInteractiveUserSid/u);
  assert.match(source, /Parse_RejectsBroadOrServiceInteractiveSessionSid/u);
  assert.match(source, /BuiltinUsersSid/u);
  assert.match(source, /ValidateLocalExecutableInventoryPath/u);
  assert.match(source, /Parse_RejectsUnsafeExecutableInventoryPaths/u);
  assert.ok(source.includes('fully qualified local-drive \\.exe paths'));
  assert.ok(source.includes('Executable inventory paths must already be canonical'));
  assert.match(source, /ValidateCommissionedTunnelTransportExecutable/u);
  assert.match(source, /Ikev2IpsecServiceConfiguration/u);
  assert.match(source, /ikev2_ipsec_driver_invalid/u);
  assert.match(source, /Ikev2IpsecProcessRunner/u);
  assert.match(source, /SecureTransmission\\.IpsecClient\\.exe/u);
  assert.match(source, /--assertion-stdin/u);
  assert.match(source, /--evidence-json-stdout/u);
  assert.match(source, /--ike-port/u);
  assert.match(source, /--nat-t-port/u);
  assert.match(source, /RemoveForbiddenLaunchEnvironment/u);
  assert.match(source, /--tunnel-transport-executable/u);
  assert.match(source, /tunnelTransportExecutable/u);
});

test('Windows client commissioning guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-win-client-site-'));
  const contractPath = join(directory, 'windows-client-target-commissioning.site.json');
  const evidencePath = join(directory, 'evidence.json');
  const example = await readFile(
    fileURLToPath(new URL('../../client/windows/commissioning/windows-client-target-commissioning.example.json', import.meta.url)),
    'utf8',
  );
  let sentinelIndex = 10;
  const siteContract = example.replace(/"CHANGE_ME_[A-Z0-9_]+"/gu, () => {
    sentinelIndex += 1;
    return `"site-value-${sentinelIndex}"`;
  });
  await writeFile(contractPath, siteContract, 'utf8');

  const result = await runGuard(['--contract', contractPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 0, result.stderr);
  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.checked_files.contract, contractPath);
});

test('Windows client commissioning guard rejects shortcut contract keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-win-client-shortcut-'));
  const contractPath = join(directory, 'windows-client-target-commissioning.shortcut.json');
  const evidencePath = join(directory, 'evidence.json');
  try {
    const example = JSON.parse(await readFile(
      fileURLToPath(new URL('../../client/windows/commissioning/windows-client-target-commissioning.example.json', import.meta.url)),
      'utf8',
    ));
    example.wfpEvidenceRequired.allowLocalAdminBypassDuringDemo = true;
    example.selfChecksRequired[0].allowMutationDuringDemo = true;
    await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`, 'utf8');

    const result = await runGuard(['--contract', contractPath, '--output', evidencePath]);
    assert.equal(result.code, 1);

    const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
    assert.equal(evidence.result, 'fail');
    assert.equal(
      evidence.checks.find((check) => check.name === 'WFP evidence keys exactly match the Windows no-bypass evidence contract')?.passed,
      false,
    );
    assert.equal(
      evidence.checks.find((check) => check.name === 'self-check rows contain only name, command, expectedExitCode, and mutatesHostState')?.passed,
      false,
    );
    assert.equal(
      evidence.checks.find((check) => check.name === 'contract requires WFP persistence, pre-IPC readiness, ACL readback, early boot, DNS transition, encrypted DNS/QUIC leak, app-ID, local-admin, and adapter churn evidence')?.passed,
      true,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});
