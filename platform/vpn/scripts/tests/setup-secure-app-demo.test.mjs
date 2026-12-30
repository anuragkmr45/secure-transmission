import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const source = await readFile(new URL('../demo/setup-secure-app-demo.ps1', import.meta.url), 'utf8');
const acceptanceRunner = await readFile(new URL('../demo/run-secure-app-demo-acceptance.ps1', import.meta.url), 'utf8');
const demoCompose = await readFile(new URL('../../compose.demo-access.yaml', import.meta.url), 'utf8');
const demoAccessCli = await readFile(new URL('../../server/src/cli/demo-access.ts', import.meta.url), 'utf8');
const demoGateway = await readFile(new URL('../../demo/gateway/server.mjs', import.meta.url), 'utf8');
const demoPki = await readFile(new URL('../../demo/pki/generate-certificates.sh', import.meta.url), 'utf8');
const localStrongSwan = await readFile(new URL('../../deploy/local-strongswan/entrypoint.sh', import.meta.url), 'utf8');
const localStrongSwanIntegration = await readFile(new URL('../../deploy/local-strongswan/integration-client.sh', import.meta.url), 'utf8');
const nginxSite = await readFile(new URL('../../deploy/nginx/site.conf.template', import.meta.url), 'utf8');
const rootDockerfile = await readFile(new URL('../../Dockerfile', import.meta.url), 'utf8');

test('setup helper exposes a one-command exact access toggle proof', () => {
  assert.match(source, /prove-access-toggle/);
  assert.match(source, /function Resolve-DemoDeviceId/);
  assert.match(source, /external id \$SelectedDeviceExternalId/);
  assert.match(source, /Resolve-DemoDeviceId -SelectedDeviceId \$DeviceId -SelectedDeviceExternalId \$DeviceExternalId -Operation 'grant-device'/);
  assert.match(source, /Resolve-DemoDeviceId -SelectedDeviceId \$DeviceId -SelectedDeviceExternalId \$DeviceExternalId -Operation 'revoke-device'/);
  assert.match(source, /Resolve-DemoDeviceId -SelectedDeviceId \$DeviceId -SelectedDeviceExternalId \$DeviceExternalId -Operation 'check-access'/);
  assert.match(source, /\[string\]\$IdentityUsername/);
  assert.match(source, /--identity-username/);
  assert.match(source, /-SelectedIdentityUsername \$IdentityUsername/);
  assert.match(source, /Resolve-DemoDeviceId -SelectedDeviceId \$DeviceId -SelectedDeviceExternalId \$DeviceExternalId -Operation 'prove-access-toggle'/);
  assert.match(source, /Verifying direct no-certificate access fails closed/);
  assert.match(source, /Invoke-DemoDeviceAccess -AccessAction 'grant'/);
  assert.match(source, /Invoke-DemoDeviceAccess -AccessAction 'revoke'/);
  assert.match(source, /SelectedExpectedDecision 'allow'/);
  assert.match(source, /SelectedExpectedDecision 'deny'/);
  assert.match(source, /SelectedExpectedGatewayPolicyEpoch \$grantEpoch/);
  assert.match(source, /SelectedExpectedGatewayPolicyEpoch \$revokeEpoch/);
  assert.match(source, /direct_denial = 'verified'/);
  assert.match(source, /final_state = 'revoked'/);
});

test('setup helper exposes a no-certificate direct-denial proof', () => {
  assert.match(source, /verify-direct-denied/);
  assert.match(source, /function Invoke-DirectNoCertificateDenial/);
  assert.match(source, /test-secure-app-direct-deny\.mjs/);
  assert.match(source, /Direct no-certificate denial verification failed/);
});

test('setup helper verifies every generated client bundle against policy', () => {
  assert.match(source, /verify-all-bundles/);
  assert.match(source, /function Get-DemoDeviceInventory/);
  assert.match(source, /Verifying direct no-certificate access fails closed before testing client bundles/);
  assert.match(source, /Invoke-DemoDeviceAccess -AccessAction 'check' -SelectedDeviceId \$record\.id/);
  assert.match(source, /-SelectedDeviceExternalId \$record\.external_id/);
  assert.match(source, /-SelectedExpectedDecision \$expected/);
  assert.match(source, /checked_bundles = \$results\.Count/);
  assert.match(demoPki, /write_bundle_manifest/u);
  assert.match(demoPki, /client-bundle-manifest\.sha256/u);
  assert.match(demoPki, /sha256sum[\s\S]*tunnel-ca\.cer[\s\S]*device-client\.pfx[\s\S]*device-client-compatible\.pfx[\s\S]*demo-bundle-password\.txt[\s\S]*install-secure-app-client\.ps1/u);
});

test('setup helper exposes no-import client bundle diagnosis', () => {
  assert.match(source, /diagnose-client-bundle/u);
  assert.match(source, /\[string\]\$ClientBundlePath/u);
  assert.match(source, /\[switch\]\$RequirePromptFreeDemoRoot/u);
  assert.match(source, /function Resolve-DemoClientBundleInstaller/u);
  assert.match(source, /-ClientBundlePath cannot be combined with -DeviceId or -DeviceExternalId/u);
  assert.match(source, /install-secure-app-client\.ps1/u);
  assert.match(source, /Client bundle path must not be a symlink or reparse point/u);
  assert.match(source, /function Invoke-DemoClientBundleDiagnosis/u);
  assert.match(source, /\[switch\]\$RequirePromptFreeRoot/u);
  assert.match(source, /\$installerArguments = @\(/u);
  assert.match(source, /-DiagnoseOnly/u);
  assert.match(source, /-RequirePromptFreeDemoRoot/u);
  assert.match(source, /required_evidence_present/u);
  assert.match(source, /required_demo_tcp_reachability_present/u);
  assert.match(source, /require_prompt_free_demo_root/u);
  assert.match(source, /prompt_free_demo_root_ready/u);
  assert.match(source, /demo_root_installation_mode/u);
  assert.match(source, /ready_for_browser_demo/u);
  assert.match(source, /partial_network_reachability/u);
  assert.match(source, /prompt_free_demo_root_required/u);
  assert.match(source, /both TCP 8443 and TCP 9443 must be reachable/u);
  assert.match(source, /prompt-free browser demo/u);
  assert.match(source, /predeploy the demo root through GPO\/MDM or rerun the installer from an elevated PowerShell/u);
  assert.match(source, /integrity_manifest_verified/u);
  assert.match(source, /pfx_password_matches_any_bundle/u);
  assert.match(source, /certificate_import_attempted/u);
  assert.match(source, /browser_url_guidance/u);
  assert.match(source, /browser_400_guidance/u);
  assert.match(source, /Client bundle diagnosis did not prove prompt-free demo root readiness/u);
  assert.match(source, /do not type a new PFX password/u);
});

test('setup helper exposes a one-command user-scope proof', () => {
  assert.match(source, /prove-user-scope-toggle/);
  assert.match(source, /\[string\]\$OtherIdentityUsername/);
  assert.match(source, /function Assert-DemoAccessDecision/);
  assert.match(source, /-IdentityUsername and -OtherIdentityUsername must be different users/);
  assert.match(source, /allow-any-user-on-device/);
  assert.match(source, /restrict-to-identity/);
  assert.match(source, /other-user-allowed-check/);
  assert.match(source, /selected-user-allowed-check/);
  assert.match(source, /other-user-denied-check/);
  assert.match(source, /final_user_scope = 'selected_identity'/);
  assert.match(demoGateway, /st_demo_tunnel_session/u);
  assert.match(demoGateway, /identity_id: identity\.id/u);
});

test('setup helper exposes an mTLS tunnel login proof for selected-user browser behavior', () => {
  assert.match(source, /verify-tunnel-login/);
  assert.match(source, /\[string\]\$LoginUsername/);
  assert.match(source, /\[string\]\$LoginPasswordFile/);
  assert.match(source, /\[string\]\$LoginMfaCode/);
  assert.match(source, /\[string\]\$LoginTotpSecretFile/);
  assert.match(source, /DEMO_TUNNEL_LOGIN_USERNAME/);
  assert.match(source, /DEMO_TUNNEL_LOGIN_PASSWORD_FILE/);
  assert.match(source, /DEMO_TUNNEL_LOGIN_MFA_CODE/);
  assert.match(source, /DEMO_TUNNEL_LOGIN_TOTP_SECRET_FILE/);
  assert.match(source, /function Resolve-RegularNonSymlinkFile/u);
  assert.match(source, /FileAttributes\]::ReparsePoint/u);
  assert.match(source, /must identify a regular, non-symlink file/u);
  assert.match(source, /exactly one of -LoginMfaCode or -LoginTotpSecretFile/u);
  assert.match(source, /Resolve-RegularNonSymlinkFile -Path \$SelectedLoginPasswordFile -Description 'Login password file'/u);
  assert.match(source, /Resolve-RegularNonSymlinkFile -Path \$SelectedLoginTotpSecretFile -Description 'Login TOTP secret file'/u);
  assert.match(source, /DEMO_EXPECTED_IDENTITY_ID/);
  assert.match(source, /DEMO_EXPECTED_IDENTITY_SOURCE/);
  assert.match(source, /SelectedExpectedIdentitySource 'demo-login'/);
  assert.match(source, /-IdentityId is required for verify-tunnel-login/u);
});

test('setup helper repairs Docker empty-directory gateway credential placeholders and validates before start', () => {
  assert.match(source, /function Assert-DemoGatewayTokenFile/u);
  assert.match(source, /-Action prepare-gateway first/u);
  assert.match(source, /if \(\$Action -eq 'start'\) \{[\s\S]*Assert-DemoGatewayTokenFile -Path \$gatewayTokenPath[\s\S]*demo-gateway/u);
  assert.match(source, /Test-Path -LiteralPath \$gatewayTokenPath -PathType Container/u);
  assert.match(source, /\$unexpectedEntries\.Count -ne 0/u);
  assert.match(source, /Docker creates an empty directory when a missing file-backed secret is/u);
  assert.match(source, /Remove-Item -LiteralPath \$gatewayTokenPath -Force -ErrorAction Stop/u);
  assert.match(source, /Test-Path -LiteralPath \$gatewayTokenPath -PathType Leaf/u);
  assert.match(source, /Assert-DemoGatewayTokenFile -Path \$gatewayTokenPath/u);
});

test('demo topology has no configured user identity fallback and mounts client releases read-only', () => {
  assert.doesNotMatch(demoCompose, /TUNNEL_IDENTITY_ID/u);
  assert.match(source, /RemoveAt\(\$index\)/u);
  assert.doesNotMatch(source, /\.Add\("DEMO_TUNNEL_IDENTITY_ID=/u);
  assert.match(demoCompose, /DEMO_CLIENT_DOWNLOAD_ROOT:\s+\/client-releases/u);
  assert.match(demoCompose, /target:\s+\/client-releases[\s\S]*read_only:\s+true/u);
  assert.match(rootDockerfile, /web\/access\/ \/usr\/share\/nginx\/html\/access\//u);
});

test('client-certificate routes are isolated to the dedicated mTLS broker listener', () => {
  assert.match(
    nginxSite,
    /listen \$\{TUNNEL_BROKER_LISTEN_PORT\} ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\};/u,
  );
  assert.match(nginxSite, /include \/tmp\/nginx\/edge-real-ip\.conf;/u);
  assert.match(demoCompose, /TUNNEL_MTLS_PROXY_ENABLED:\s+"true"/u);
  assert.match(demoCompose, /TUNNEL_MTLS_PROXY_CIDRS:\s+10\.83\.0\.10\/32/u);
  assert.match(demoCompose, /ipv4_address:\s+10\.83\.0\.10/u);
  assert.match(demoCompose, /tunnel_client_crl/u);
  for (const route of [
    '/api/v1/client/applications',
    '/api/v1/client/portal-launch',
    '/api/v1/client/session/signout',
    '/api/v1/device-certificates/renew',
    '/api/v1/device-certificates/revoke',
  ]) {
    assert.equal(nginxSite.split(`location = ${route} {`).length - 1, 2);
  }
  assert.match(nginxSite, /application-access-bindings/u);
});

test('local strongSwan starts fail closed without a static application-wide subnet grant', () => {
  assert.match(localStrongSwan, /table inet st_demo_gateway[\s\S]*policy drop/u);
  assert.match(localStrongSwan, /exact user\/device[\s\S]*application tuples/u);
  assert.doesNotMatch(localStrongSwan, /ip saddr 10\.82\.0\.0\/24 ip daddr 10\.80\.0\.10 tcp dport 9443 counter accept/u);
  assert.match(localStrongSwanIntegration, /application forwarding remains closed without an exact authenticated policy tuple/u);
  assert.doesNotMatch(localStrongSwanIntegration, /protected DNS and HTTPS app are reachable only through IPsec/u);
});

test('demo acceptance runner collects read-only evidence by default and gates mutating proofs', () => {
  assert.match(acceptanceRunner, /secure-transmission\.demo-acceptance-evidence\.v1/);
  assert.match(acceptanceRunner, /refresh-demo-images/);
  assert.match(acceptanceRunner, /migrate-demo-database/);
  assert.match(acceptanceRunner, /refresh-demo-containers/);
  assert.match(acceptanceRunner, /--wait-timeout', '90'/);
  assert.match(acceptanceRunner, /SkipApiImageRefresh/);
  assert.match(acceptanceRunner, /\[switch\]\$RequirePromptFreeDemoRoot/u);
  assert.match(source, /\$arguments = \$demoArgs \+ @\(/);
  assert.match(source, /NODE_ENV=development/);
  assert.match(acceptanceRunner, /verify-direct-denied/);
  assert.match(acceptanceRunner, /diagnose-client-bundles/);
  assert.match(acceptanceRunner, /Invoke-ClientBundleDiagnosisEvidence/);
  assert.match(acceptanceRunner, /'diagnose-client-bundle'/);
  assert.match(acceptanceRunner, /\$diagnosisArguments = @\(/u);
  assert.match(acceptanceRunner, /function Copy-ClientBundleForDiagnosis/u);
  assert.match(acceptanceRunner, /diagnosis_staged_bundle_directory/u);
  assert.match(acceptanceRunner, /'-ClientBundlePath', \$stagedBundle\.Installer/u);
  assert.match(acceptanceRunner, /'-RequirePromptFreeDemoRoot'/u);
  assert.match(acceptanceRunner, /required_evidence_present/);
  assert.match(acceptanceRunner, /required_demo_tcp_reachability_present/);
  assert.match(acceptanceRunner, /require_prompt_free_demo_root/);
  assert.match(acceptanceRunner, /prompt_free_demo_root_ready/);
  assert.match(acceptanceRunner, /prompt_free_demo_root_ready_all_bundles/);
  assert.match(acceptanceRunner, /ready_for_browser_demo/);
  assert.match(acceptanceRunner, /integrity_manifest_verified/);
  assert.match(acceptanceRunner, /integrity_manifest_verified_all_bundles/);
  assert.match(acceptanceRunner, /prompt-free demo root readiness status retention, and TCP 8443\/9443 browser-demo reachability/);
  assert.match(acceptanceRunner, /Prompt-free demo root readiness was required/);
  assert.match(acceptanceRunner, /ready_for_browser_demo_all_bundles/);
  assert.match(acceptanceRunner, /pfx_password_matches_any_bundle/);
  assert.match(acceptanceRunner, /certificate_import_attempted/);
  assert.match(acceptanceRunner, /RequireProductionEnrollment/);
  assert.match(acceptanceRunner, /production_enrollment_guard_rejected_all_bundles/);
  assert.match(acceptanceRunner, /production_enrollment_guard_certificate_import_attempted/);
  assert.match(acceptanceRunner, /production_enrollment_guard_exit_code/);
  assert.match(acceptanceRunner, /production_enrollment_guard_rejected_demo_bundle/);
  assert.match(acceptanceRunner, /verify-all-bundles/);
  assert.match(acceptanceRunner, /access-list/);
  assert.match(acceptanceRunner, /IncludeAccessToggle requires -DeviceId or -DeviceExternalId/);
  assert.match(acceptanceRunner, /IncludeUserScopeToggle requires -IdentityId/);
  assert.match(acceptanceRunner, /IncludeTunnelLoginProof requires -IdentityId/);
  assert.match(acceptanceRunner, /IncludeTunnelLoginProof requires -LoginPasswordFile/);
  assert.match(acceptanceRunner, /IncludeTunnelLoginProof requires exactly one of -LoginMfaCode or -LoginTotpSecretFile/u);
  assert.match(acceptanceRunner, /function Resolve-RegularNonSymlinkFile/u);
  assert.match(acceptanceRunner, /FileAttributes\]::ReparsePoint/u);
  assert.match(acceptanceRunner, /Resolve-RegularNonSymlinkFile -Path \$LoginPasswordFile -Description 'Login password file'/u);
  assert.match(acceptanceRunner, /Resolve-RegularNonSymlinkFile -Path \$LoginTotpSecretFile -Description 'Login TOTP secret file'/u);
  assert.match(acceptanceRunner, /'-LoginTotpSecretFile', \$LoginTotpSecretFile/u);
  assert.match(acceptanceRunner, /verify-tunnel-login/);
  assert.match(acceptanceRunner, /tunnel_login_proof_requested/);
  assert.match(acceptanceRunner, /MutatesAccessState \$true/);
  assert.match(acceptanceRunner, /summary\.json/);
});

test('demo bootstrap registers a publishable literal-IP protected application manifest', () => {
  assert.match(source, /'build', 'api-a', 'api-b'[\s\S]*'--profile', 'operations', 'run', '--rm', 'migrate'[\s\S]*'up', '-d', '--no-deps', 'api-a', 'api-b'/);
  assert.match(source, /\$bootstrapCommand = if \(\$Action -eq 'prepare-gateway'\)[\s\S]*'dist\/cli\/demo-device-inventory\.js'[\s\S]*'dist\/cli\/demo-access\.js'/u);
  assert.match(source, /'DEMO_BOOTSTRAP_ENABLED=true', '-e', 'NODE_ENV=development'[\s\S]*\$bootstrapCommand/u);
  assert.match(demoAccessCli, /const vipAddress = option\('vip-address', '10\.80\.0\.10'\)/);
  assert.match(demoAccessCli, /const backendHost = option\('backend-host', '10\.81\.0\.10'\)/);
  assert.match(demoAccessCli, /vip_address: vipAddress/);
  assert.match(demoAccessCli, /validatePublishedApplicationManifest\(applicationInput\)/);
  assert.match(demoAccessCli, /validatePolicyForWrite\(policyInput\)/);
  assert.match(demoCompose, /ipv4_address:\s+10\.81\.0\.10/u);
  assert.match(demoCompose, /subnet:\s+10\.81\.0\.0\/24/u);
  assert.match(demoPki, /issue_server app restricted-app\.campus\.internal[\s\\]*"DNS:restricted-app\.campus\.internal,DNS:demo-app,IP:10\.81\.0\.10"/u);
});
