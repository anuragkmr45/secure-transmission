#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-identity-pki-acceptance.example.json'),
    outputPath: undefined,
    requireNoSentinels: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--contract') {
      index += 1;
      if (!argv[index]) throw new Error('--contract requires a path');
      options.contractPath = resolve(argv[index]);
    } else if (arg === '--output') {
      index += 1;
      if (!argv[index]) throw new Error('--output requires a path');
      options.outputPath = resolve(argv[index]);
    } else if (arg === '--require-no-sentinels') {
      options.requireNoSentinels = true;
    } else if (!arg.startsWith('--') && options.outputPath === undefined) {
      options.outputPath = resolve(arg);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  return options;
}

const options = parseArgs(process.argv.slice(2));

const files = {
  contract: options.contractPath,
  config: resolve(root, 'server', 'src', 'config.ts'),
  bootstrapCli: resolve(root, 'server', 'src', 'cli', 'bootstrap.ts'),
  totpEnrollment: resolve(root, 'server', 'src', 'auth', 'totp-enrollment.ts'),
  authRoutes: resolve(root, 'server', 'src', 'routes', 'auth.ts'),
  registryRoutes: resolve(root, 'server', 'src', 'routes', 'registry.ts'),
  certificateRoutes: resolve(root, 'server', 'src', 'routes', 'device-certificates.ts'),
  deviceBootstrapAuthorization: resolve(root, 'server', 'src', 'domain', 'device-bootstrap-authorization.ts'),
  certificateHistoryMigration: resolve(root, 'server', 'migrations', '030_device_certificate_generation_history.sql'),
  certificateAuthority: resolve(root, 'server', 'src', 'domain', 'device-certificate-authority.ts'),
  deviceAttestation: resolve(root, 'server', 'src', 'domain', 'device-attestation.ts'),
  tunnelRoutes: resolve(root, 'server', 'src', 'routes', 'tunnel.ts'),
  mtlsPeer: resolve(root, 'server', 'src', 'http', 'mtls-peer.ts'),
  openapi: resolve(root, 'server', 'openapi.yaml'),
  identityTests: resolve(root, 'server', 'test', 'identity-provisioning.test.ts'),
  authMfaSetupTests: resolve(root, 'server', 'test', 'auth-mfa-setup.test.ts'),
  authMfaResetTests: resolve(root, 'server', 'test', 'auth-mfa-reset.test.ts'),
  deviceRegistryTests: resolve(root, 'server', 'test', 'device-registry-routes.test.ts'),
  oidcTests: resolve(root, 'server', 'test', 'oidc-session-bridge.test.ts'),
  certificateTests: resolve(root, 'server', 'test', 'device-certificate-lifecycle.test.ts'),
  tunnelTests: resolve(root, 'server', 'test', 'tunnel-routes.test.ts'),
  tunnelAssertionTests: resolve(root, 'server', 'test', 'tunnel-assertion.test.ts'),
  rootReadme: resolve(root, 'README.md'),
  demoWindows: resolve(root, 'scripts', 'demo', 'demo-windows.ps1'),
  bootstrapAdminScript: resolve(root, 'scripts', 'operations', 'bootstrap-admin.sh'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  identityDoc: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  pkiDoc: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `production-identity-pki-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function allTrue(object, keys) {
  return keys.every((key) => object?.[key] === true);
}

function exactStringSet(values, expected) {
  return (
    Array.isArray(values) &&
    values.length === expected.length &&
    expected.every((value) => values.includes(value)) &&
    values.every((value) => expected.includes(value))
  );
}

function recordKeysMatchExactly(record, names) {
  return (
    record !== null &&
    typeof record === 'object' &&
    !Array.isArray(record) &&
    exactStringSet(Object.keys(record), names)
  );
}

function countTrue(object) {
  return Object.values(object ?? {}).filter(Boolean).length;
}

function hasUniqueValues(values) {
  return Array.isArray(values) && new Set(values).size === values.length;
}

function hasExactlyValues(values, expected) {
  return Array.isArray(values)
    && values.length === expected.length
    && hasUniqueValues(values)
    && expected.every((value) => values.includes(value));
}

function retainedArtifactLooksLikeForbiddenSecretBundle(name) {
  return /(?:^|[-_.])(pfx|privatekey|private-key|password|bundle-password)(?:[-_.]|$)/iu.test(String(name));
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  config,
  bootstrapCli,
  totpEnrollment,
  authRoutes,
  registryRoutes,
  certificateRoutes,
  deviceBootstrapAuthorization,
  certificateHistoryMigration,
  certificateAuthority,
  deviceAttestation,
  tunnelRoutes,
  mtlsPeer,
  openapi,
  identityTests,
  authMfaSetupTests,
  authMfaResetTests,
  deviceRegistryTests,
  oidcTests,
  certificateTests,
  tunnelTests,
  tunnelAssertionTests,
  rootReadme,
  demoWindows,
  bootstrapAdminScript,
  kubernetesReadme,
  endToEndGuide,
  identityDoc,
  pkiDoc,
  status,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.config, 'utf8'),
  readFile(files.bootstrapCli, 'utf8'),
  readFile(files.totpEnrollment, 'utf8'),
  readFile(files.authRoutes, 'utf8'),
  readFile(files.registryRoutes, 'utf8'),
  readFile(files.certificateRoutes, 'utf8'),
  readFile(files.deviceBootstrapAuthorization, 'utf8'),
  readFile(files.certificateHistoryMigration, 'utf8'),
  readFile(files.certificateAuthority, 'utf8'),
  readFile(files.deviceAttestation, 'utf8'),
  readFile(files.tunnelRoutes, 'utf8'),
  readFile(files.mtlsPeer, 'utf8'),
  readFile(files.openapi, 'utf8'),
  readFile(files.identityTests, 'utf8'),
  readFile(files.authMfaSetupTests, 'utf8'),
  readFile(files.authMfaResetTests, 'utf8'),
  readFile(files.deviceRegistryTests, 'utf8'),
  readFile(files.oidcTests, 'utf8'),
  readFile(files.certificateTests, 'utf8'),
  readFile(files.tunnelTests, 'utf8'),
  readFile(files.tunnelAssertionTests, 'utf8'),
  readFile(files.rootReadme, 'utf8'),
  readFile(files.demoWindows, 'utf8'),
  readFile(files.bootstrapAdminScript, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.identityDoc, 'utf8'),
  readFile(files.pkiDoc, 'utf8'),
  readFile(files.status, 'utf8'),
]);

let contract;
try {
  contract = JSON.parse(contractSource);
} catch (error) {
  throw new Error(`production identity/PKI acceptance contract is not valid JSON: ${error.message}`);
}

const identityMfaKeys = [
  'productionIdpIsAuthoritative',
  'demoPasswordTotpStoreDisabledOrFormallyExcepted',
  'oidcIssuerIsHttpsAndPinned',
  'jwksSourcePinnedAndRotationTested',
  'idAndAccessTokenAudiencesAreSeparate',
  'oidcSubjectMapsToRegisteredActiveUser',
  'approvedMfaMethodsConfigured',
  'mfaFreshnessWindowBounded',
  'tokenExpiryCapsSessionTtl',
  'adminRoutesRequireNamedAdminSession',
  'adminPrivilegedActionsRequireMfaOrReauthentication',
  'identityDisablePasswordRoleChangeRevokesSessions',
];
const deviceCertificateKeys = [
  'noPfxOrPrivateKeyAcceptedByLifecycleApi',
  'enrollmentAcceptsOnlyPublicCsrAndAttestation',
  'bootstrapBearerAllowedOnlyForFirstEnrollment',
  'caMaterialCommissionedFromFiles',
  'caSignerFailsClosedWhenMissing',
  'unattestedDemoIssuanceForbiddenInProduction',
  'raSignedTpmAttestationVerifierCommissioned',
  'attestationBindsDeviceIdCsrAndPublicKey',
  'issuedLeafHasClientAuthDigitalSignatureCaFalse',
  'issuedLeafHasExactDeviceDnsAndUriSan',
  'renewalRequiresMatchingMtlsDeviceCertificate',
  'revocationRequiresMatchingMtlsDeviceCertificate',
  'crlIsCaSignedDerWithBoundedNextUpdate',
  'revokedCertificateStopsNewAndExistingTunnelSessions',
];
const adminAccessKeys = [
  'adminCanCreateUserWithOneTimeMfaQr',
  'adminCanChangePasswordAndInvalidateSessions',
  'adminCanDisableUserAndInvalidateSessions',
  'adminCannotRemoveLastActiveAdmin',
  'adminCanGrantDeviceApplicationAccess',
  'adminCanRemoveDeviceApplicationAccess',
  'selectedUserScopeOnDeviceIsEnforced',
  'policyEpochAdvancesAfterGrantRevokeOrUserScopeChange',
  'allAdminChangesAreAudited',
  'breakGlassProcedureApprovedAndAudited',
];
const pkiMonitoringKeys = [
  'offlineRootCeremonyRecordRetained',
  'issuingCaHsmOrApprovedKeyProtection',
  'crlPublicationAndRolloverTested',
  'ocspOrCrlFreshnessMonitoringConfigured',
  'brokerNginxReloadsCrlWithMaxUnavailableZero',
  'revokedSerialRejectedAtBrokerEdge',
  'expiredCertificateRejectedAtBrokerEdge',
  'caCompromiseRunbookAndDrillRetained',
];
const retainedEvidenceArtifacts = [
  'production-idp-claim-contract.md',
  'oidc-jwks-rotation-test.json',
  'mfa-freshness-negative-tests.json',
  'admin-reauthentication-test.json',
  'identity-disable-session-revocation-test.json',
  'device-enrollment-ra-attestation-report.json',
  'device-csr-public-material-only-report.json',
  'issued-device-certificate-profile-report.json',
  'device-renewal-mtls-proof-report.json',
  'device-revocation-mtls-proof-report.json',
  'crl-publication-rollover-report.json',
  'broker-revoked-serial-rejection-report.json',
  'ocsp-or-crl-monitoring-export.json',
  'root-ca-ceremony-record.pdf',
  'issuing-ca-key-protection-record.pdf',
  'ca-compromise-drill-report.pdf',
  'admin-user-device-application-grant-revoke-report.json',
  'break-glass-approval-and-audit-record.pdf',
];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.production-identity-pki-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('identity/MFA acceptance requires production IdP, OIDC claims, MFA freshness, admin session, and session invalidation evidence', allTrue(contract.identityMfaAcceptanceRequired, identityMfaKeys)),
  check('identity/MFA acceptance keys exactly match the production identity/PKI contract', recordKeysMatchExactly(contract.identityMfaAcceptanceRequired, identityMfaKeys)),
  check('device certificate acceptance requires no-PFX CSR lifecycle, RA attestation, mTLS renewal/revocation, CRL, and revocation evidence', allTrue(contract.deviceCertificateAcceptanceRequired, deviceCertificateKeys)),
  check('device certificate acceptance keys exactly match the production identity/PKI contract', recordKeysMatchExactly(contract.deviceCertificateAcceptanceRequired, deviceCertificateKeys)),
  check('admin/user access acceptance requires create/change/disable, grant/revoke, selected-user scope, policy epoch, audit, and break-glass evidence', allTrue(contract.adminUserAccessAcceptanceRequired, adminAccessKeys)),
  check('admin/user access acceptance keys exactly match the production identity/PKI contract', recordKeysMatchExactly(contract.adminUserAccessAcceptanceRequired, adminAccessKeys)),
  check('PKI monitoring acceptance requires root/issuing CA, CRL/OCSP, broker rejection, and compromise drill evidence', allTrue(contract.pkiRevocationMonitoringAcceptanceRequired, pkiMonitoringKeys)),
  check('PKI monitoring acceptance keys exactly match the production identity/PKI contract', recordKeysMatchExactly(contract.pkiRevocationMonitoringAcceptanceRequired, pkiMonitoringKeys)),
  check('retained evidence names every identity, MFA, admin, RA, CSR-only certificate, CRL, broker, CA, and break-glass artifact exactly once', hasExactlyValues(contract.retainedEvidenceArtifacts, retainedEvidenceArtifacts)),
  check('retained production identity/PKI evidence does not name PFX, password, or private-key bundle artifacts', !contract.retainedEvidenceArtifacts?.some(retainedArtifactLooksLikeForbiddenSecretBundle)),
  check('config forbids demo bootstrap in production and requires production secrets from files', /DEMO_BOOTSTRAP_ENABLED is forbidden in production/u.test(config) && /must be provided through \$\{name\}_FILE in production/u.test(config)),
  check('config keeps OIDC issuer HTTPS-only with JWKS file, separate audiences, MFA methods, bounded freshness, and optional admin-device binding', /OIDC_SESSION_JWKS_FILE is required/u.test(config) && /OIDC_SESSION_ID_TOKEN_AUDIENCE/u.test(config) && /OIDC_SESSION_ACCESS_TOKEN_AUDIENCE/u.test(config) && /OIDC_SESSION_MFA_METHODS/u.test(config) && /OIDC_SESSION_MAX_MFA_AGE_SECONDS/u.test(config) && /OIDC_SESSION_REQUIRE_ADMIN_DEVICE/u.test(config) && /OIDC_SESSION_ADMIN_DEVICE_IDS/u.test(config) && /parseOidcIssuer/u.test(config) && /issuer.protocol !== 'https:'/u.test(config)),
  check('auth route verifies OIDC issuer/audiences, subject consistency, approved MFA evidence, admin-device binding, password-admin bypass rejection, and token-expiry session ceiling', /jwtVerify\(request\.body\.id_token/u.test(authRoutes) && /audience: bridge\.idTokenAudience/u.test(authRoutes) && /audience: bridge\.accessTokenAudience/u.test(authRoutes) && /OIDC_SUBJECT_MISMATCH/u.test(authRoutes) && /OIDC_MFA_REQUIRED/u.test(authRoutes) && /OIDC_MFA_FRESHNESS_REQUIRED/u.test(authRoutes) && /OIDC_ADMIN_DEVICE_REQUIRED/u.test(authRoutes) && /OIDC_ADMIN_DEVICE_NOT_COMMISSIONED/u.test(authRoutes) && /admin_device_binding_required/u.test(authRoutes) && /tokenExpiryCeiling/u.test(authRoutes)),
  check('auth route requires admin sessions for privileged token and MFA reset actions', /function requireAdminSession/u.test(authRoutes) && /ADMIN_SESSION_REQUIRED/u.test(authRoutes) && /REAUTHENTICATION_REQUIRED/u.test(authRoutes) && /identity\.mfa\.reset/u.test(authRoutes)),
  check('auth MFA setup returns one-time QR enrollment data without a standalone raw secret', /app\.post\('\/auth\/mfa\/setup'/u.test(authRoutes) && /return oneTimeTotpEnrollment\(secret, identity\.username\)/u.test(authRoutes) && /qr_code_data_uri/u.test(openapi) && !/MfaSetup: \{ type: object, required: \[secret,/u.test(openapi) && /returns one-time QR enrollment data without a raw top-level TOTP secret/u.test(authMfaSetupTests) && /body\.secret\)\.toBeUndefined/u.test(authMfaSetupTests)),
  check('auth MFA reset returns one-time QR enrollment data without a standalone raw secret and revokes target sessions', /oneTimeTotpEnrollment/u.test(authRoutes) && /mfa_enrollment/u.test(authRoutes) && /qr_code_data_uri/u.test(totpEnrollment) && !/identity_id: target\.id, secret:/u.test(authRoutes) && /revokeAllIdentitySessions\(target\.id\)/u.test(authRoutes) && /returns one-time QR enrollment data without a raw top-level TOTP secret/u.test(authMfaResetTests) && /body\.secret\)\.toBeUndefined/u.test(authMfaResetTests)),
  check('bootstrap admin emits a one-time MFA QR enrollment payload and keeps production enrollment material out of stdout', /oneTimeTotpEnrollment/u.test(bootstrapCli) && /mfa_enrollment: await oneTimeTotpEnrollment\(secret, username\)/u.test(bootstrapCli) && /mfa_enrollment_written: true/u.test(bootstrapCli) && /--mfa-enrollment-output-file is required/u.test(bootstrapCli) && /--allow-stdout-mfa-enrollment true/u.test(bootstrapCli) && !/otpauth_uri: totpUri\(secret, username\)/u.test(bootstrapCli) && /--mfa-enrollment-output-file is required/u.test(bootstrapAdminScript) && /MFA enrollment output directory must have mode 0700 or stricter/u.test(bootstrapAdminScript) && /--mfa-enrollment-output-file "\/run\/bootstrap-output\/\$\{mfa_enrollment_output_name\}"/u.test(bootstrapAdminScript) && /--allow-stdout-mfa-enrollment', 'true'/u.test(demoWindows) && /demo-admin-mfa-qr\.svg/u.test(demoWindows) && /qr_code_data_uri/u.test(demoWindows) && /MFA enrollment QR saved to/u.test(demoWindows) && !/MFA manual secret/u.test(demoWindows) && !/MFA setup URI/u.test(demoWindows)),
  check('registry route creates one-time TOTP QR and revokes sessions on password, role, or status changes', /MAX_PRIVILEGED_MFA_AGE_MS/u.test(registryRoutes) && /function requireFreshAdminSession/u.test(registryRoutes) && /function requireFreshPrivilegedSession/u.test(registryRoutes) && /MFA_SESSION_REQUIRED/u.test(registryRoutes) && /MFA_FRESHNESS_REQUIRED/u.test(registryRoutes) && /provision_totp/u.test(registryRoutes) && /qr_code_data_uri/u.test(registryRoutes) && /LAST_ADMIN_REQUIRED/u.test(registryRoutes) && /revokeAllIdentitySessions\(updated\.id\)/u.test(registryRoutes) && /rejects identity creation before mutation with \$name/u.test(identityTests) && /rejects identity security updates before mutation with \$name/u.test(identityTests) && /rejects device trust-state updates before mutation with \$name/u.test(deviceRegistryTests)),
  check('registry route strips password, auth-epoch, and MFA internals from identity responses', /function publicIdentity/u.test(registryRoutes) && /items: page\.items\.map\(publicIdentity\)/u.test(registryRoutes) && /\.\.\.publicIdentity\(created\)/u.test(registryRoutes) && /return publicIdentity\(result\)/u.test(registryRoutes)),
  check('certificate schemas/source reject lifecycle PFX/private-key material and accept CSR/attestation only', /pfx_password/u.test(certificateTests) && /VALIDATION_ERROR/u.test(certificateTests) && /csr_der/u.test(certificateRoutes) && /attestation/u.test(certificateRoutes) && !/pfx_password/u.test(certificateRoutes)),
  check('certificate lifecycle requires bootstrap bearer only for enrollment and mTLS proof for renewal/revocation', /BOOTSTRAP_AUTHORIZATION_REQUIRED/u.test(deviceBootstrapAuthorization) && /verifyDeviceBootstrapAuthorization/u.test(deviceBootstrapAuthorization) && /requireBootstrapAuthorization\(\s*request,\s*deps\.bootstrapAuthorization,\s*request\.body\.device_id,?\s*\)/u.test(certificateRoutes) && /requirePresentedDeviceCertificate/u.test(certificateRoutes) && /DEVICE_CERTIFICATE_PROOF_MISMATCH/u.test(certificateRoutes)),
  check('certificate lifecycle fails closed on malformed stored device and credential validity windows', /function parseFiniteTimestampMs/u.test(certificateRoutes) && /Number\.isFinite\(timestamp\)/u.test(certificateRoutes) && /function hasActiveTimeWindow/u.test(certificateRoutes) && /DEVICE_CERTIFICATE_NOT_ACTIVE/u.test(certificateRoutes) && /DEVICE_CERTIFICATE_CREDENTIAL_NOT_ACTIVE/u.test(certificateRoutes) && /malformed stored credential validity windows/u.test(certificateTests) && /malformed stored device certificate validity windows/u.test(certificateTests) && /not-a-timestamp/u.test(certificateTests)),
  check('certificate authority fails closed without CA or RA attestation and supports RA-signed verdict verification', /CERTIFICATE_AUTHORITY_NOT_COMMISSIONED/u.test(certificateRoutes) && /TPM_ATTESTATION_VERIFIER_NOT_COMMISSIONED/u.test(certificateAuthority) && /verifyDeviceEnrollmentAttestation/u.test(certificateAuthority) && /RaSignedDeviceAttestationFormat/u.test(deviceAttestation)),
  check('certificate renewal requires RA-attested rotated CSR keys before CA issuance', /currentPublicKeySpkiSha256/u.test(certificateRoutes) && /DEVICE_CERTIFICATE_KEY_REUSE_REJECTED/u.test(certificateAuthority) && /input\.operation === 'renewal'/u.test(certificateAuthority) && /verifyDeviceEnrollmentAttestation/u.test(certificateAuthority) && /rejects production renewal when the RA attestation verdict is missing/u.test(certificateTests) && /renews an active credential only with mTLS proof, RA attestation, and a rotated CSR key/u.test(certificateTests) && /rejects renewal when the CSR reuses the active credential public key/u.test(certificateTests)),
  check('RA attestation binds device id, CSR SHA-256, and public-key SPKI SHA-256', /device_id/u.test(deviceAttestation) && /csr_sha256/u.test(deviceAttestation) && /public_key_spki_sha256/u.test(deviceAttestation) && /DEVICE_ATTESTATION_REJECTED/u.test(deviceAttestation)),
  check('issued device certificates carry client-auth EKU, digital signature usage, CA=false, DNS SAN, and device URI SAN', /BasicConstraintsExtension\(false/u.test(certificateAuthority) && /KeyUsageFlags\.digitalSignature/u.test(certificateAuthority) && /ExtendedKeyUsage\.clientAuth/u.test(certificateAuthority) && /type: DNS, value: ike\.ikeIdentity/u.test(certificateAuthority) && /type: X509URL, value: ike\.deviceUri/u.test(certificateAuthority)),
  check('CRL publication is CA-signed DER and retains immutable revoked and replaced generations', /application\/pkix-crl/u.test(certificateRoutes) && /x-st-crl-next-update/u.test(certificateRoutes) && /listRevokedDeviceCertificateGenerations/u.test(certificateRoutes) && /status IN \('revoked',\s*'replaced'\)/u.test(certificateHistoryMigration) && /device certificate generation history is immutable/u.test(certificateHistoryMigration) && /issueRevocationList/u.test(certificateAuthority) && /X509CrlGenerator/u.test(certificateAuthority) && /DEVICE_CERTIFICATE_CRL_TOO_LARGE/u.test(certificateRoutes)),
  check('mTLS peer handling requires verified device certificate and rejects ambiguous identities', /DEVICE_CERTIFICATE_REQUIRED/u.test(mtlsPeer) && /AMBIGUOUS_DEVICE_CERTIFICATE/u.test(mtlsPeer) && /x-st-client-cert-verified/u.test(mtlsPeer)),
  check('tunnel route requires current MFA and verified device certificate for tunnel assertions', /MAX_MFA_AGE_MS/u.test(tunnelRoutes) && /MFA_SESSION_REQUIRED/u.test(tunnelRoutes) && /MFA_FRESHNESS_REQUIRED/u.test(tunnelRoutes) && /peerThumbprint\(request, broker\)/u.test(tunnelRoutes)),
  check('initial device credential commissioning requires current MFA and cannot overwrite lifecycle history', /\/devices\/:id\/tunnel-credential'[\s\S]{0,260}const principal = requireSessionPrincipal\(request\.principal\)/u.test(tunnelRoutes) && /DEVICE_CERTIFICATE_LIFECYCLE_REQUIRED/u.test(tunnelRoutes) && /recordDeviceCertificateGeneration/u.test(tunnelRoutes) && /rejects device tunnel credential mutation without current administrator MFA evidence/u.test(tunnelTests) && /requires the certificate lifecycle API instead of overwriting an enrolled credential/u.test(tunnelTests) && /records immutable generation history during initial credential commissioning/u.test(tunnelTests) && /MFA_FRESHNESS_REQUIRED/u.test(tunnelTests)),
  check('admin tunnel session termination requires current MFA administrator evidence before audited revocation', /\/tunnel\/sessions\/:id\/terminate'[\s\S]{0,260}const principal = requireSessionPrincipal\(request\.principal\)/u.test(tunnelRoutes) && /tunnel\.session\.terminate_by_admin/u.test(tunnelRoutes) && /rejects admin tunnel session termination without current administrator MFA evidence/u.test(tunnelTests) && /audits admin tunnel session termination after current administrator MFA evidence/u.test(tunnelTests) && /tunnelSessionTerminationAttempts\(\), item\.name\)\.toBe\(0\)/u.test(tunnelTests) && /MFA_FRESHNESS_REQUIRED/u.test(tunnelTests)),
  check('tests cover OIDC MFA success, missing MFA rejection, subject mismatch, RA-attested issuance, PFX rejection, generation-aware CRL, and mTLS proof', /exchanges verified OIDC MFA evidence/u.test(oidcTests) && /rejects OIDC tokens without approved MFA evidence/u.test(oidcTests) && /rejects inconsistent OIDC token subjects/u.test(oidcTests) && /issues a production-style certificate when a commissioned RA attestation verdict matches/u.test(certificateTests) && /pfx_password/u.test(certificateTests) && /publishes a CA-signed DER CRL containing revoked and replaced certificate generations/u.test(certificateTests) && /rejects renewal when the presented mTLS certificate does not match/u.test(certificateTests)),
  check('tests cover one-time MFA QR provisioning and service-identity rejection', /returns a one-time QR image/u.test(identityTests) && /rejects TOTP provisioning for a service identity/u.test(identityTests)),
  check('tests cover identity response hygiene against leaky store adapters', /strips password, auth-epoch, and MFA enrollment internals from identity reads/u.test(identityTests) && /scrypt\$would-not-be-safe-to-return/u.test(identityTests) && /encrypted_secret/u.test(identityTests) && /mfa_enrollment/u.test(identityTests)),
  check('tests cover identity password, status, and role changes invalidating sessions while harmless profile edits do not', /hashes password resets, requests auth-epoch advancement, and revokes active sessions/u.test(identityTests) && /requests session invalidation and revocation on \$label/u.test(identityTests) && /does not revoke sessions or advance the auth epoch for harmless profile edits/u.test(identityTests)),
  check('tests cover device quarantine, posture, and immutable certificate lifecycle routing', /device registry security-state route updates/u.test(deviceRegistryTests) && /database revocation triggers terminate tunnels/u.test(deviceRegistryTests) && /requires the atomic certificate lifecycle endpoint for enrolled certificate revocation/u.test(deviceRegistryTests) && /does not let an ordinary device edit overwrite an enrolled certificate generation/u.test(deviceRegistryTests) && /rejects malformed revoked certificate state before mutating device records/u.test(deviceRegistryTests) && /preserves device security state on harmless inventory edits/u.test(deviceRegistryTests)),
  check('tunnel tests cover device certificate and MFA requirements for broker assertions', /DEVICE_CERTIFICATE_REQUIRED/u.test(tunnelTests) && /MFA_REQUIRED/u.test(tunnelAssertionTests)),
  check('OpenAPI documents one-time MFA enrollment, admin-device OIDC binding, and production password lifecycle boundary', /one-time MFA enrollment/u.test(openapi) && /administrator-device claim/u.test(openapi) && /production password lifecycle/u.test(openapi)),
  check('docs state access requires both user and device identity plus MFA/posture policy', /Access must depend on both user identity and device identity/u.test(identityDoc) && /MFA or smart card/u.test(identityDoc) && /valid_user[\s\S]*AND valid_device/u.test(identityDoc)),
  check('PKI docs require offline root, issuing CA MFA, CRL/OCSP, revocation, HSM/key ceremonies, and no device private-key backup', /Offline Root CA/u.test(pkiDoc) && /Admin MFA/u.test(pkiDoc) && /OCSP responder/u.test(pkiDoc) && /Access policy should deny revoked entities immediately/u.test(pkiDoc) && /Key Ceremonies/u.test(pkiDoc) && /Device private key \| No/u.test(pkiDoc)),
  check('runbooks keep production IdP/CA/CRL/OCSP/HSM and no-PFX boundaries explicit', /HA IdP\/MFA services/u.test(kubernetesReadme) && /CA\/CRL\/OCSP/u.test(kubernetesReadme) && /production identity\/PKI acceptance/i.test(kubernetesReadme) && /production distributes no PFX/u.test(status) && /no[- ]PFX|No PFX files/u.test(endToEndGuide)),
  check('status page keeps production IdP, raw TPM/RA verifier, OCSP/CRL, lifecycle mTLS, and help-desk/SIEM boundaries explicit', /authoritative on-prem IdP/u.test(status) && /raw TPM AIK\/claim verifier/u.test(status) && /OCSP or site CRL/u.test(status) && /lifecycle mTLS boundary/u.test(status) && /help-desk workflows/u.test(status)),
  check('root README says production distributes no PFX and uses TPM-generated non-exportable keys plus OIDC MFA', /TPM-generated, non-exportable device keys/u.test(rootReadme) && /no client PFX bundle/u.test(rootReadme) && /OIDC password\/TOTP login/u.test(rootReadme)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.production-identity-pki-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    identity_mfa_requirements: countTrue(contract.identityMfaAcceptanceRequired),
    device_certificate_requirements: countTrue(contract.deviceCertificateAcceptanceRequired),
    admin_user_access_requirements: countTrue(contract.adminUserAccessAcceptanceRequired),
    pki_revocation_monitoring_requirements: countTrue(contract.pkiRevocationMonitoringAcceptanceRequired),
    retained_evidence_artifacts: contract.retainedEvidenceArtifacts?.length ?? 0,
    unique_retained_evidence_artifacts: new Set(contract.retainedEvidenceArtifacts ?? []).size,
    forbidden_secret_bundle_retained_artifacts: contract.retainedEvidenceArtifacts?.filter(retainedArtifactLooksLikeForbiddenSecretBundle).length ?? 0,
  },
  checks,
  result,
  proof_boundary:
    'Static local production identity/PKI acceptance evidence. It proves the shipped contract, server source, tests, OpenAPI, and runbooks retain production requirements for authoritative IdP/MFA, OIDC claim validation, optional commissioned admin-device binding for admin sessions, password-admin bypass rejection when that binding is required, admin reauthentication, no-PFX device certificate lifecycle, TPM/RA attestation, client-auth certificate profile, mTLS renewal/revocation, CRL publication, broker revocation monitoring, and user/device/application access control. It does not replace a commissioned HA IdP, HSM-backed CA, OCSP/CRL infrastructure, real TPM AIK evidence, help-desk processes, SIEM/WORM export, or signed site acceptance reports.',
  evidence_file: outputPath,
};

await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(evidence, null, 2)}\n`);

if (result !== 'pass') {
  console.error(JSON.stringify(evidence, null, 2));
  process.exitCode = 1;
} else {
  console.log(JSON.stringify(evidence));
}
