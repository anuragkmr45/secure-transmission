import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const source = await readFile(new URL('../../demo/pki/install-secure-app-client.ps1', import.meta.url), 'utf8');

test('demo client installer reads the bundled password by default', () => {
  assert.match(source, /\$embeddedPasswordPath = Join-Path \$bundle 'demo-bundle-password\.txt'/);
  assert.match(source, /Get-Content -LiteralPath \$embeddedPasswordPath -Raw/);
  assert.match(source, /client-bundle-manifest\.sha256/);
  assert.match(source, /function Assert-DemoBundleManifest/);
  assert.match(source, /Get-FileHash -LiteralPath \$path -Algorithm SHA256/);
  assert.match(source, /integrity_manifest_verified = \$true/);
  assert.match(source, /never prompts\s+the client user for a PFX password/u);
  assert.doesNotMatch(source, /Read-Host/u);
  assert.doesNotMatch(source, /PromptForPassword/u);
  assert.doesNotMatch(source, /\[string\]\$PasswordFile/u);
});

test('demo client installer explains stale or incomplete PFX bundles', () => {
  assert.match(source, /function Import-DemoClientPfx/);
  assert.match(source, /function Assert-DemoBundleComplete/);
  assert.match(source, /device-client\.pfx/);
  assert.match(source, /device-client-compatible\.pfx/);
  assert.match(source, /install-secure-app-client\.ps1/);
  assert.match(source, /Copy the complete per-device client directory again/);
  assert.match(source, /failed bundle integrity verification/);
  assert.match(source, /Do not\s+mix a PFX, compatibility PFX, password file, CA file, installer, or manifest/u);
  assert.match(source, /Do not type a new password/);
  assert.match(source, /Do not mix a PFX from one setup run with a password file from another setup\s+run/u);
  assert.match(source, /password or Active Directory Principal membership/);
  assert.match(source, /incomplete, stale, or mismatched client directory\/password file/);
});

test('demo client installer has a no-import diagnosis mode for other PCs', () => {
  assert.match(source, /\[switch\]\$DiagnoseOnly/);
  assert.match(source, /\[switch\]\$RequirePromptFreeDemoRoot/);
  assert.match(source, /function Test-DemoTcpPort/);
  assert.match(source, /function Test-DemoPfxPassword/);
  assert.match(source, /X509KeyStorageFlags\]::EphemeralKeySet/);
  assert.match(source, /pfx_password_matches_any_bundle/);
  assert.match(source, /prompt_free_demo_root_ready/);
  assert.match(source, /require_prompt_free_demo_root/);
  assert.match(source, /demo_root_installation_mode/);
  assert.match(source, /administrator_can_install_local_machine_root/);
  assert.match(source, /predeploy_root_required/);
  assert.match(source, /required_demo_tcp_reachability_present/);
  assert.match(source, /ready_for_browser_demo/);
  assert.match(source, /partial_network_reachability/);
  assert.match(source, /prompt_free_demo_root_required/);
  assert.match(source, /both TCP 8443 and TCP 9443 must be reachable/u);
  assert.match(source, /The bundled password does not open either PFX with a private key/);
  assert.match(source, /certificate_import_attempted = \$false/);
  assert.match(source, /protected_application_url = "https:\/\/\$\{ServerAddress\}:\$\{Port\}\/"/);
  assert.match(source, /admin_portal_url = "https:\/\/\$\{ServerAddress\}:\$\{adminPortalPort\}\/"/);
  assert.match(source, /Do not use http:\/\/ or port 3000/);
  assert.match(source, /browser_400_guidance/);
  assert.match(source, /A browser 400 usually means the wrong scheme, host, or port was opened/);
  assert.match(source, /root_trust_guidance/);
  assert.match(source, /Do not ask an ordinary user to approve an unknown root-certificate dialog/);
  assert.match(source, /Prompt-free demo root readiness was required/u);
  assert.match(source, /Predeploy tunnel-ca\.cer through GPO\/MDM/u);
  assert.match(source, /Neither demo TCP port is reachable from this PC/);
});

test('demo client installer refuses demo PFX bundles when production enrollment is required', () => {
  assert.match(source, /\[switch\]\$RequireProductionEnrollment/);
  assert.match(source, /function Assert-ProductionEnrollmentNotDemoBundle/);
  assert.match(source, /disposable LAN-demo PFX client bundle/);
  assert.match(source, /Production enrollment must be prompt-free/);
  assert.match(source, /must not distribute, import, or\s+repair PFX\/PKCS#12 files or client-bundle passwords/u);
  assert.match(source, /non-exportable LocalMachine key/);
  assert.match(source, /CSR\/TPM attestation/u);
  assert.match(source, /Refusing to run this demo installer because -RequireProductionEnrollment was\s+supplied/u);
  assert.match(source, /Assert-ProductionEnrollmentNotDemoBundle\s+Assert-DemoBundleComplete/u);
});
