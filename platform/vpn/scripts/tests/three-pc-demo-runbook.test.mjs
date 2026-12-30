import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { readDocumentationChapter } from '../lib/documentation.mjs';
import test from 'node:test';

const read = (path) => readFile(new URL(`../../${path}`, import.meta.url), 'utf8');

test('scalable multi-PC guide covers recovery, per-device onboarding, policy control, rehearsal, and teardown', async () => {
  const guide = await readDocumentationChapter('DEMO', 'ref-demo-45-demo-setup-guide');

  for (const required of [
    'Demo Setup Guide',
    'three is not a limit',
    'VPN/control-plane PC',
    'Application PC',
    'Every Client PC',
    'Choose exactly one **management device**',
    'Administrator (only 192.168.50.40): https://secure-transmission.local:8446/',
    'Immediate action: restore internet access and remove the VPN client',
    'Recover internet access without bypassing the uninstall key',
    'Authorized uninstall with the administrator\'s six-digit key',
    'Uninstall-SecureTransmissionVpnClient.ps1',
    '--wfp-break-glass-cleanup',
    '--wfp-uninstall-cleanup',
    'compose.demo-split-app.yaml',
    'Approve and create setup code',
    'Prepare replacement installer',
    'build-windows-client-release-batch.ps1',
    'Install-LocalWindowsClient.cmd',
    'prepare-gateway',
    'normal administrator pages',
    'Add or fully edit firewall-backed access policies',
    'Firewall policies',
    'Edit firewall policy',
    'Approved change request ID',
    'local-dev-code-signing.cer',
    'PQC-grade architecture',
    'Thirty-minute demo-day checklist',
    'Suggested ten-minute presentation',
    'Shutdown and cleanup',
  ]) assert.match(guide, new RegExp(required.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&'), 'u'));

  assert.doesNotMatch(guide, /\bgeneric\b|\bfallback\b/iu);
  assert.match(guide, /accepts 1[^\n]*100 commissioning records/u);
  assert.match(guide, /secure-transmission\.local-windows-device-bootstrap\.v2/u);
  assert.match(guide, /uninstall_key_verifier[\s\S]*pbkdf2-sha256\.v1[\s\S]*310000/u);
  assert.match(guide, /no plaintext `uninstall_key` member/u);
  assert.match(guide, /package scope exactly `device`/u);
  assert.match(guide, /Copying Device A's archive to Device B[\s\S]*must be rejected/u);
  assert.match(guide, /request `relative_path` from `devices\[\]\.relative_path`/u);
  assert.match(guide, /request `release_id` from `devices\[\]\.release_id`/u);
  assert.match(guide, /request `binding_sha256` from[\s\S]*`devices\[\]\.device_binding_digest_sha256`/u);
  assert.match(guide, /request `uninstall_key_version` from[\s\S]*`devices\[\]\.uninstall_verifier_version`/u);
  assert.match(guide, /same\s+numeric version may legitimately appear for several devices/u);
  assert.match(guide, /sets Windows Installer `UpgradeCode`[\s\S]*uppercase canonical device UUID/u);
  assert.match(guide, /not physical-hardware identity, TPM evidence, or an authorization boundary/u);
  assert.match(guide, /commissioning RA[\s\S]*non-exportable TPM key and attestation identity/u);

  assert.match(guide, /OIDC_SESSION_REQUIRE_ADMIN_DEVICE=true/u);
  assert.match(guide, /-ManagementDeviceIp 192\.168\.50\.40/u);
  assert.match(guide, /TCP `8446` from exact source `192\.168\.50\.40`/u);
  assert.match(guide, /Credentials and MFA do not override/u);
  assert.match(guide, /Invoke-WebRequest[\s\S]*secure-transmission\.local:8443\/access\/[\s\S]*Invoke-WebRequest[\s\S]*secure-transmission\.local:8446\//u);
  assert.match(guide, /Do not use a browser's warning bypass, `curl -k`, or[\s\S]*`-SkipCertificateCheck`/u);
  assert.match(guide, /Create a second named administrator securely/u);
  assert.match(guide, /random password of at least 16 characters/u);
  assert.match(guide, /Verify integrity[\s\S]*Audit chain\s+verified/u);
  assert.match(guide, /two-person activation workflow/u);

  assert.match(guide, /8f1a09d4-2306-4658-824b-4479d76d0e6e/u);
  assert.match(guide, /178565a7-118f-4927-82ea-e3487b2782ca/u);
  assert.match(guide, /ManagedFilterCount: 0/u);
  assert.match(guide, /Get-Service[\s\S]*-ErrorAction SilentlyContinue[\s\S]*if \(\$installedService\)/u);
  assert.match(guide, /LastRunTime -gt \$initialLastRunTime[\s\S]*Running[\s\S]*Queued/u);
  assert.match(guide, /Do not append the key to this command/u);
  assert.match(guide, /do not call `msiexec \/x` directly/u);
  assert.match(guide, /netsh advfirewall reset[\s\S]*netsh int ip reset[\s\S]*netsh winsock reset/u);
  assert.match(guide, /do not replace it with a blanket firewall or Winsock reset/u);
  assert.match(guide, /legacyCompatibility[\s\S]*Secure Transmission Classical IKEv2/u);
  assert.match(guide, /defaultRouteInterfaces[\s\S]*ResetServerAddresses[\s\S]*Clear-DnsClientCache/u);
  assert.match(guide, /SecureTransmission-legacy-uninstall-[\s\S]*Return value 3/u);
  assert.match(guide, /DisplayVersion -ceq '0\.1\.42'[\s\S]*UPGRADINGPRODUCTCODE=\$legacyProductCode/u);
  assert.match(guide, /\$auditExists[\s\S]*-not \$auditExists/u);
  assert.match(guide, /Direct removal is forbidden for this installation/u);

  assert.match(guide, /published or suspended application[\s\S]*create\/edit controls/u);
  assert.match(guide, /expected_version[\s\S]*current application version[\s\S]*create_policy/u);
  assert.match(guide, /change_request_id/u);
  assert.match(guide, /higher signed policy[\s\S]*firewall/u);

  assert.match(guide, /RemoteAddress \$vpnServerIp/u);
  assert.match(guide, /icacls\.exe \$applicationFolder/u);
  assert.match(guide, /AreAccessRulesProtected : True/u);
  assert.match(guide, /Get-FileHash[\s\S]*app-key\.pem/u);
  assert.match(guide, /Client PC -> Application PC TCP 8444 \| refused\/timed out/u);
  assert.match(guide, /Do not forward or publish TCP `3000`, TCP `5432`/u);
  assert.match(guide, /npm\.cmd run acceptance:lan-mvp/u);
  assert.match(guide, /npm\.cmd --prefix server ci/u);
  assert.match(guide, /Node `24\.18\.0`/u);
  assert.match(guide, /Docker Compose `5\.3\.1`/u);
  assert.match(guide, /another\s+private \*\*\/24\*\*/u);
  assert.match(guide, /config --quiet/u);
  assert.match(guide, /Cert:\\LocalMachine\\TrustedPublisher/u);
  assert.match(guide, /Do not manually weaken Smart App Control/u);
  assert.match(guide, /\$signature\.Status -ne 'Valid'/u);
  assert.match(guide, /install-secure-app-client\.ps1[\s\S]*-DiagnoseOnly[\s\S]*-RequirePromptFreeDemoRoot/u);
  assert.match(guide, /https:\/\/192\.168\.50\.10:9443\/login/u);
  assert.match(guide, /catalog card's \*\*Open\*\* action is exercised only in the integrated IKE profile/u);
  assert.match(guide, /Sign out from protected application/u);
  assert.match(guide, /system browser only to the exact/u);
  assert.match(guide, /User B on Device A/u);
  assert.match(guide, /a live physical[\s\S]*Device B proof requires one additional Windows endpoint/u);
  assert.match(guide, /run-target-packet-path-acceptance-guard\.mjs/u);
  assert.match(guide, /verify-target-packet-path-evidence-bundle\.mjs/u);
  assert.match(guide, /create-demo-pqc-evidence-verifier-keypair\.mjs/u);
  assert.match(guide, /sign-verified-pqc-capability-evidence\.mjs/u);
  assert.match(guide, /import-pqc-evidence\.js/u);
  assert.match(guide, /test-integrated-ike-host\.ps1/u);
  assert.match(guide, /XFRM interface preflight passed/u);
});

test('second-router DNS appliance guidance preserves the no-bypass boundary', async () => {
  const guide = await readDocumentationChapter('DEMO', 'ref-demo-45-demo-setup-guide');

  assert.match(guide, /cannot dynamically deploy an arbitrary application[\s\S]*catalog and review state only/u);
  assert.match(guide, /DNS resolver[\s\S]*UDP and TCP port `53`/u);
  assert.match(guide, /web administration UI[\s\S]*TCP `80` or `443`/u);
  assert.match(guide, /192\.168\.0\.9[\s\S]*192\.168\.1\.121[\s\S]*192\.168\.1\.101/u);
  assert.match(guide, /protected-side Ethernet[\s\S]*192\.168\.1\.121/u);
  assert.match(guide, /separate protected VIP[\s\S]*never directly to example backend/u);
  assert.match(guide, /client has a `192\.168\.1\.x` address[\s\S]*Layer 2[\s\S]*router ACL cannot see it/u);
  assert.match(guide, /backend host firewall must permit that admin port only from the commissioned[\s\S]*gateway\/proxy source/u);
  assert.match(guide, /Do \*\*not\*\* enable Windows IP forwarding or Internet Connection Sharing \(ICS\)/u);
  assert.match(guide, /Get-NetIPInterface[\s\S]*SharedAccess[\s\S]*Get-NetNat/u);
  assert.match(guide, /Resolve-DnsName[\s\S]*Test-NetConnection[\s\S]*tracert\.exe/u);
  assert.match(guide, /-TcpOnly/u);
  assert.match(guide, /Do not apply a copied firewall command blindly/u);
  assert.match(guide, /Readiness checklist:[\s\S]*direct-backend deny/u);
});

test('demo PQC evidence key helper creates a new Ed25519 pair without overwrite', async () => {
  const helper = await read('scripts/demo/create-demo-pqc-evidence-verifier-keypair.mjs');

  assert.match(helper, /generateKeyPairSync\('ed25519'\)/u);
  assert.match(helper, /flag: 'wx'/u);
  assert.match(helper, /private_key_exported_to_stdout: false/u);
  assert.match(helper, /public_key_sha256/u);
});

test('Stage 1 application exposes an explicit gateway-session logout control', async () => {
  const application = await read('demo/application/server.mjs');
  const browserInstaller = await read('demo/pki/install-secure-app-client.ps1');

  assert.match(application, /form method="post" action="\/logout"/u);
  assert.match(application, /Sign out from protected application/u);
  assert.match(application, /form-action 'self'/u);
  assert.match(browserInstaller, /Client certificate thumbprint:/u);
  assert.match(browserInstaller, /Demo tunnel root thumbprint:/u);
});

test('split-app overlay is a non-published raw relay without application private keys', async () => {
  const overlay = await read('compose.demo-split-app.yaml');

  assert.match(overlay, /demo-app:[\s\S]*target: demo-tunnel-proxy/u);
  assert.match(overlay, /LISTEN_PORT: "8444"/u);
  assert.match(overlay, /BACKEND_HOST: \$\{DEMO_EXTERNAL_APP_ADDRESS:\?DEMO_EXTERNAL_APP_ADDRESS is required for split-app mode\}/u);
  assert.match(overlay, /BACKEND_PORT: \$\{DEMO_EXTERNAL_APP_PORT:-8444\}/u);
  assert.match(overlay, /secrets: !reset \[\]/u);
  assert.match(overlay, /networks:[\s\S]*demo-tunnel:[\s\S]*ipv4_address: 10\.81\.0\.10[\s\S]*edge: \{\}/u);
  assert.match(overlay, /net\.connect\(\{host:process\.env\.BACKEND_HOST,port:Number\(process\.env\.BACKEND_PORT\),timeout:2000\}/u);
  assert.doesNotMatch(overlay, /^\s+ports:/mu);
});

test('fresh setup creates one complete tunnel CA and exports the builder trust anchor', async () => {
  const preparation = await read('scripts/demo/prepare-local-strongswan-demo.ps1');
  const launcher = await read('scripts/demo/demo-windows.ps1');

  assert.match(preparation, /if \(\$tunnelCaCertificateExists -ne \$tunnelCaPrivateKeyExists\)/u);
  assert.match(preparation, /Generating the fresh-install demo tunnel CA/u);
  assert.match(preparation, /tunnel-ca\.cer/u);
  assert.match(preparation, /never generate a replacement beside retained/u);

  const defaultServices = launcher.match(/\$services = @\(([\s\S]*?)\)\s*if \(\$IntegratedIke\)/u)?.[1] ?? '';
  assert.match(defaultServices, /'database'/u);
  assert.match(defaultServices, /'web'/u);
  assert.doesNotMatch(defaultServices, /'demo-app'|'demo-gateway'/u);
});

test('gateway material preparation does not invoke the legacy application bootstrap', async () => {
  const helper = await read('scripts/demo/setup-secure-app-demo.ps1');
  const inventory = await read('server/src/cli/demo-device-inventory.ts');
  const releaseBuilder = await read('scripts/windows/build-windows-client-release.ps1');

  assert.match(helper, /'prepare-gateway'/u);
  assert.match(helper, /dist\/cli\/demo-device-inventory\.js/u);
  assert.match(helper, /No application or legacy allow policy was created/u);
  assert.match(helper, /\$LanAddress = \$httpsBindAddress/u);
  assert.match(helper, /https:\/\/\$\{publicFqdn\}:8443/u);
  assert.doesNotMatch(helper, /\$LanAddress -ne \$publicAddress/u);
  assert.match(inventory, /listDevices\(\{ page: 1, page_size: 500 \}\)/u);
  assert.match(releaseBuilder, /\[switch\]\$DemoStage1BrowserGateway/u);
  assert.match(releaseBuilder, /role = 'oidcInteractiveBrowser'[\s\S]*port = \$ApplicationPort/u);
});
