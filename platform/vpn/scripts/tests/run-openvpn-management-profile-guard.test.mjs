import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-openvpn-management-profile-guard.mjs', import.meta.url));

test('OpenVPN management profile guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-openvpn-profile-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          OPENVPN_MANAGEMENT_PROFILE_GUARD_EVIDENCE_FILE: evidenceFile,
        },
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.openvpn-management-profile-guard-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.ok(evidence.checks.length >= 22);
    assert.ok(evidence.checks.every((item) => item.passed));
    assert.match(evidence.profile, /secure-transmission-management\.conf$/u);
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('OpenVPN management profile guard source locks no-bypass profile invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.openvpn-management-profile-guard-result\.v1/u);
  assert.match(source, /management is Unix-socket only/u);
  assert.match(source, /management hold blocks clients/u);
  assert.match(source, /reauth uses gateway-local auth-token/u);
  assert.match(source, /auth-user-pass-optional is absent/u);
  assert.match(source, /forbiddenProfileDirectives/u);
  assert.match(source, /forbiddenPushedDirectives/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /directiveCountsMatchExactly/u);
  assert.match(source, /profile directive keys exactly match the approved management-only contract/u);
  assert.match(source, /pushed directives exactly match the approved IPv6-block-only contract/u);
  assert.match(source, /profile contains no route, DNS, script, plugin, client-bypass, or pushed bypass directives/u);
  assert.match(source, /firstDirectiveToken/u);
  assert.match(source, /pushedDirectiveToken/u);
  assert.match(source, /redirect-gateway/u);
  assert.match(source, /script-security/u);
  assert.match(source, /pushedDirective/u);
  assert.match(source, /duplicate-cn is absent/u);
  assert.match(source, /client-to-client is absent/u);
});

test('OpenVPN management profile guard rejects unexpected non-forbidden shortcut directives', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-openvpn-profile-shortcut-'));
  const profileFile = join(directory, 'shortcut.conf');
  const evidenceFile = join(directory, 'evidence.json');
  const safeProfile = await readFile(
    fileURLToPath(new URL('../../gateway-agent/openvpn/secure-transmission-management.conf', import.meta.url)),
    'utf8',
  );

  await writeFile(
    profileFile,
    safeProfile.replace(/^reneg-sec 300$/mu, 'reneg-sec 300\nstatus /tmp/openvpn-status.log'),
    'utf8',
  );

  try {
    let error;
    try {
      await execFileAsync(
        process.execPath,
        [scriptPath],
        {
          env: {
            ...process.env,
            OPENVPN_MANAGEMENT_PROFILE_PATH: profileFile,
            OPENVPN_MANAGEMENT_PROFILE_GUARD_EVIDENCE_FILE: evidenceFile,
          },
        },
      );
    } catch (caught) {
      error = caught;
    }

    assert.equal(error?.code, 1);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));
    assert.equal(evidence.result, 'fail');
    assert.equal(
      evidence.checks.find((item) => item.name === 'profile directive keys exactly match the approved management-only contract')?.passed,
      false,
    );
    assert.equal(
      evidence.checks.find((item) => item.name === 'profile contains no route, DNS, script, plugin, client-bypass, or pushed bypass directives')?.passed,
      true,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('OpenVPN management profile guard rejects route DNS script and pushed bypass directives', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-openvpn-profile-negative-'));
  const profileFile = join(directory, 'unsafe.conf');
  const evidenceFile = join(directory, 'evidence.json');
  await writeFile(
    profileFile,
    `
topology subnet
server 10.64.1.0 255.255.255.0 nopool
management /run/openvpn/secure-transmission.management.sock unix /run/credentials/openvpn-server@secure-transmission.service/management-password
management-client-user st-gateway-agent
management-client-group openvpn-management
management-client-auth
management-hold
management-forget-disconnect
management-log-cache 0
auth-gen-token 28800 300 external-auth
auth-gen-token-secret /run/credentials/openvpn-server@secure-transmission.service/auth-token-key
reneg-sec 300
verify-client-cert require
block-ipv6
push "block-ipv6"
--route 10.0.0.0 255.0.0.0
script-security 2
push "redirect-gateway def1"
push "dhcp-option DNS 10.0.0.10"
`,
    'utf8',
  );

  try {
    let error;
    try {
      await execFileAsync(
        process.execPath,
        [scriptPath],
        {
          env: {
            ...process.env,
            OPENVPN_MANAGEMENT_PROFILE_PATH: profileFile,
            OPENVPN_MANAGEMENT_PROFILE_GUARD_EVIDENCE_FILE: evidenceFile,
          },
        },
      );
    } catch (caught) {
      error = caught;
    }

    assert.equal(error?.code, 1);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));
    assert.equal(evidence.result, 'fail');
    const policyCheck = evidence.checks.find(
      (item) => item.name === 'profile contains no route, DNS, script, plugin, client-bypass, or pushed bypass directives',
    );
    assert.ok(policyCheck);
    assert.equal(policyCheck.passed, false);
    assert.deepEqual(
      policyCheck.details.forbidden.map((item) => item.directive),
      ['route', 'script-security', 'push redirect-gateway', 'push dhcp-option'],
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});
