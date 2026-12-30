import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-production-identity-pki-acceptance-guard.mjs', import.meta.url));

test('production identity/PKI acceptance guard emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-identity-pki-'));
  const outputPath = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync('node', [scriptPath, '--output', outputPath], { maxBuffer: 1024 * 1024 });
    const evidence = JSON.parse(stdout);
    assert.equal(evidence.kind, 'secure-transmission.production-identity-pki-acceptance-guard-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.ok(evidence.contract_summary.identity_mfa_requirements >= 12);
    assert.ok(evidence.contract_summary.device_certificate_requirements >= 14);
    assert.ok(evidence.contract_summary.admin_user_access_requirements >= 10);
    assert.ok(evidence.contract_summary.pki_revocation_monitoring_requirements >= 8);
    assert.equal(evidence.contract_summary.retained_evidence_artifacts, 18);
    assert.equal(evidence.contract_summary.unique_retained_evidence_artifacts, 18);
    assert.equal(evidence.contract_summary.forbidden_secret_bundle_retained_artifacts, 0);
    assert.ok(evidence.checks.length >= 45);

    const retained = JSON.parse(await readFile(outputPath, 'utf8'));
    assert.equal(retained.evidence_file, outputPath);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('production identity/PKI acceptance guard source locks identity and certificate blockers', async () => {
  const source = await readFile(scriptPath, 'utf8');
  const identityTestSource = await readFile(
    fileURLToPath(new URL('../../server/test/identity-provisioning.test.ts', import.meta.url)),
    'utf8',
  );
  const deviceRegistryTestSource = await readFile(
    fileURLToPath(new URL('../../server/test/device-registry-routes.test.ts', import.meta.url)),
    'utf8',
  );
  const authMfaResetTestSource = await readFile(
    fileURLToPath(new URL('../../server/test/auth-mfa-reset.test.ts', import.meta.url)),
    'utf8',
  );
  const authMfaSetupTestSource = await readFile(
    fileURLToPath(new URL('../../server/test/auth-mfa-setup.test.ts', import.meta.url)),
    'utf8',
  );
  assert.match(source, /secure-transmission\.production-identity-pki-acceptance-guard-result\.v1/u);
  assert.match(source, /exactStringSet/u);
  assert.match(source, /recordKeysMatchExactly/u);
  assert.match(source, /identity\/MFA acceptance keys exactly match the production identity\/PKI contract/u);
  assert.match(source, /device certificate acceptance keys exactly match the production identity\/PKI contract/u);
  assert.match(source, /admin\/user access acceptance keys exactly match the production identity\/PKI contract/u);
  assert.match(source, /PKI monitoring acceptance keys exactly match the production identity\/PKI contract/u);
  assert.match(source, /productionIdpIsAuthoritative/u);
  assert.match(source, /oidcIssuerIsHttpsAndPinned/u);
  assert.match(source, /adminPrivilegedActionsRequireMfaOrReauthentication/u);
  assert.match(source, /OIDC_SESSION_REQUIRE_ADMIN_DEVICE/u);
  assert.match(source, /OIDC_ADMIN_DEVICE_REQUIRED/u);
  assert.match(source, /password-admin bypass rejection/u);
  assert.match(source, /auth MFA setup returns one-time QR enrollment data without a standalone raw secret/u);
  assert.match(source, /authMfaSetupTests/u);
  assert.match(authMfaSetupTestSource, /body\.secret\)\.toBeUndefined/u);
  assert.match(source, /auth MFA reset returns one-time QR enrollment data without a standalone raw secret and revokes target sessions/u);
  assert.match(source, /authMfaResetTests/u);
  assert.match(authMfaResetTestSource, /body\.secret\)\.toBeUndefined/u);
  assert.match(source, /bootstrap admin emits a one-time MFA QR enrollment payload and keeps production enrollment material out of stdout/u);
  assert.match(source, /bootstrapCli/u);
  assert.match(source, /totpEnrollment/u);
  assert.match(source, /demoWindows/u);
  assert.match(source, /bootstrapAdminScript/u);
  assert.match(source, /noPfxOrPrivateKeyAcceptedByLifecycleApi/u);
  assert.match(source, /raSignedTpmAttestationVerifierCommissioned/u);
  assert.match(source, /certificate renewal requires RA-attested rotated CSR keys before CA issuance/u);
  assert.match(source, /currentPublicKeySpkiSha256/u);
  assert.match(source, /DEVICE_CERTIFICATE_KEY_REUSE_REJECTED/u);
  assert.match(source, /malformed stored device and credential validity windows/u);
  assert.match(source, /parseFiniteTimestampMs/u);
  assert.ok(source.includes('/Number\\.isFinite\\(timestamp\\)/u.test'));
  assert.match(source, /initial device credential commissioning requires current MFA and cannot overwrite lifecycle history/u);
  assert.match(source, /rejects device tunnel credential mutation without current administrator MFA evidence/u);
  assert.match(source, /requires the certificate lifecycle API instead of overwriting an enrolled credential/u);
  assert.match(source, /records immutable generation history during initial credential commissioning/u);
  assert.match(source, /CRL publication is CA-signed DER and retains immutable revoked and replaced generations/u);
  assert.match(source, /030_device_certificate_generation_history\.sql/u);
  assert.match(source, /admin tunnel session termination requires current MFA administrator evidence before audited revocation/u);
  assert.match(source, /rejects admin tunnel session termination without current administrator MFA evidence/u);
  assert.match(source, /audits admin tunnel session termination after current administrator MFA evidence/u);
  assert.match(source, /revokedCertificateStopsNewAndExistingTunnelSessions/u);
  assert.match(source, /brokerNginxReloadsCrlWithMaxUnavailableZero/u);
  assert.match(source, /device-csr-public-material-only-report\.json/u);
  assert.match(source, /unique_retained_evidence_artifacts/u);
  assert.match(source, /forbidden_secret_bundle_retained_artifacts/u);
  assert.match(source, /identity password, status, and role changes invalidating sessions/u);
  assert.match(source, /registry route strips password, auth-epoch, and MFA internals from identity responses/u);
  assert.match(source, /function requireFreshAdminSession/u);
  assert.match(source, /function requireFreshPrivilegedSession/u);
  assert.match(source, /MAX_PRIVILEGED_MFA_AGE_MS/u);
  assert.match(source, /MFA_FRESHNESS_REQUIRED/u);
  assert.match(identityTestSource, /rejects identity creation before mutation with \$name/u);
  assert.match(identityTestSource, /rejects identity security updates before mutation with \$name/u);
  assert.match(deviceRegistryTestSource, /rejects device trust-state updates before mutation with \$name/u);
  assert.match(source, /tests cover identity response hygiene against leaky store adapters/u);
  assert.match(source, /function publicIdentity/u);
  assert.match(identityTestSource, /scrypt\$would-not-be-safe-to-return/u);
  assert.match(source, /hashes password resets, requests auth-epoch advancement/u);
  assert.match(source, /harmless profile edits do not/u);
  assert.match(source, /deviceRegistryTests/u);
  assert.match(source, /device quarantine, posture, and immutable certificate lifecycle routing/u);
  assert.match(source, /database revocation triggers terminate tunnels/u);
});

test('production identity/PKI acceptance guard can validate completed site contract with sentinels forbidden', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-identity-pki-site-'));
  const contractPath = join(directory, 'production-identity-pki-acceptance.site.json');
  const outputPath = join(directory, 'evidence.json');
  try {
    const example = await readFile(
      fileURLToPath(new URL('../../deploy/kubernetes/commissioning/production-identity-pki-acceptance.example.json', import.meta.url)),
      'utf8',
    );
    await writeFile(contractPath, example);

    const { stdout } = await execFileAsync('node', [scriptPath, '--contract', contractPath, '--require-no-sentinels', '--output', outputPath], {
      maxBuffer: 1024 * 1024,
    });
    const evidence = JSON.parse(stdout);
    assert.equal(evidence.result, 'pass');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('production identity/PKI acceptance guard rejects duplicate retained evidence artifacts', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-identity-pki-duplicate-'));
  const contractPath = join(directory, 'production-identity-pki-acceptance.duplicate.json');
  const outputPath = join(directory, 'evidence.json');
  try {
    const example = JSON.parse(
      await readFile(
        fileURLToPath(new URL('../../deploy/kubernetes/commissioning/production-identity-pki-acceptance.example.json', import.meta.url)),
        'utf8',
      ),
    );
    example.retainedEvidenceArtifacts = [
      ...example.retainedEvidenceArtifacts,
      example.retainedEvidenceArtifacts[0],
    ];
    await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`);

    await assert.rejects(
      execFileAsync('node', [scriptPath, '--contract', contractPath, '--require-no-sentinels', '--output', outputPath], {
        maxBuffer: 1024 * 1024,
      }),
      /retained evidence names every identity/u,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('production identity/PKI acceptance guard rejects PFX or password retained evidence names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-identity-pki-pfx-'));
  const contractPath = join(directory, 'production-identity-pki-acceptance.pfx.json');
  const outputPath = join(directory, 'evidence.json');
  try {
    const example = JSON.parse(
      await readFile(
        fileURLToPath(new URL('../../deploy/kubernetes/commissioning/production-identity-pki-acceptance.example.json', import.meta.url)),
        'utf8',
      ),
    );
    example.retainedEvidenceArtifacts = example.retainedEvidenceArtifacts.map((artifact) => (
      artifact === 'device-csr-public-material-only-report.json'
        ? 'device-pfx-password-bundle-report.json'
        : artifact
    ));
    await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`);

    await assert.rejects(
      execFileAsync('node', [scriptPath, '--contract', contractPath, '--require-no-sentinels', '--output', outputPath], {
        maxBuffer: 1024 * 1024,
      }),
      /retained production identity\/PKI evidence does not name PFX/u,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('production identity/PKI acceptance guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-identity-pki-unknown-keys-'));
  const contractPath = join(directory, 'production-identity-pki-acceptance.unknown-keys.json');
  const outputPath = join(directory, 'evidence.json');
  try {
    const example = JSON.parse(
      await readFile(
        fileURLToPath(new URL('../../deploy/kubernetes/commissioning/production-identity-pki-acceptance.example.json', import.meta.url)),
        'utf8',
      ),
    );
    example.identityMfaAcceptanceRequired.unexpectedIdentityShortcut = true;
    example.deviceCertificateAcceptanceRequired.unexpectedDeviceCertificateShortcut = true;
    example.adminUserAccessAcceptanceRequired.unexpectedAdminAccessShortcut = true;
    example.pkiRevocationMonitoringAcceptanceRequired.unexpectedPkiMonitoringShortcut = true;
    await writeFile(contractPath, `${JSON.stringify(example, null, 2)}\n`);

    await assert.rejects(
      execFileAsync('node', [scriptPath, '--contract', contractPath, '--require-no-sentinels', '--output', outputPath], {
        maxBuffer: 1024 * 1024,
      }),
      /identity\/MFA acceptance keys exactly match the production identity\/PKI contract[\s\S]*device certificate acceptance keys exactly match the production identity\/PKI contract[\s\S]*admin\/user access acceptance keys exactly match the production identity\/PKI contract[\s\S]*PKI monitoring acceptance keys exactly match the production identity\/PKI contract/u,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
