import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { readDocumentationChapter } from '../lib/documentation.mjs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const [launcher, wrapper, registrationHelper, demoCompose, demoReadme, runbook] = await Promise.all([
  readFile(new URL('../demo/demo-windows.ps1', import.meta.url), 'utf8'),
  readFile(new URL('../demo-windows.ps1', import.meta.url), 'utf8'),
  readFile(new URL('../demo/register-generic-client-package.mjs', import.meta.url), 'utf8'),
  readFile(new URL('../../compose.demo-access.yaml', import.meta.url), 'utf8'),
  readFile(new URL('../demo/README.md', import.meta.url), 'utf8'),
  readDocumentationChapter('DEMO', 'ref-demo-runbook'),
]);

test('refresh rebuilds, migrates, recreates, and verifies in that order', () => {
  assert.match(launcher, /'setup',\s*'refresh',\s*'start'/u);
  const refreshBranch = launcher.indexOf("if ($Action -in @('setup', 'refresh')) {");
  const build = launcher.indexOf("@('build', '--pull')", refreshBranch);
  const migrate = launcher.indexOf("'run', '--rm', 'migrate'", build);
  const recreate = launcher.indexOf("$Action -eq 'refresh'", migrate);
  const verify = launcher.indexOf('Assert-DemoCurrentDeployment `', recreate);
  assert.ok(refreshBranch >= 0 && build > refreshBranch && migrate > build);
  assert.ok(recreate > migrate && verify > recreate);
  assert.match(launcher, /up', '-d', '--force-recreate/u);
  assert.match(launcher, /Demo stopped\. PostgreSQL data is preserved/u);
  assert.doesNotMatch(launcher, /down[^\r\n]*-v/u);
});

test('refresh is isolated from host-network and trust-material commissioning', () => {
  assert.match(
    launcher,
    /if \(\$Action -in @\('setup', 'start', 'register-device'\)\) \{[\s\S]*?Invoke-LocalDemoHostPreparation/u,
  );
  assert.doesNotMatch(
    launcher,
    /if \(\$Action -in @\([^\r\n]*'refresh'[^\r\n]*\)\) \{[\s\S]{0,1800}?Invoke-LocalDemoHostPreparation/u,
  );
  assert.match(launcher, /\$preserveOnlyActions = @\('refresh', 'build-client'\)/u);
  assert.match(launcher, /refuses to generate or rotate runtime trust\/secret material/u);
  assert.match(launcher, /-ReleaseWindowsIkePorts is not allowed for refresh or client build actions/u);
  assert.match(launcher, /Host firewall, adapters, routes, and DNS are not changed/u);
});

test('freshness verification binds migrations, images, UI hashes, and endpoints', () => {
  assert.match(launcher, /function Assert-DemoAppliedMigrationsCurrent/u);
  assert.match(launcher, /@\('028_', '029_', '030_', '031_', '032_'\)/u);
  assert.match(launcher, /schema_migrations ORDER BY version/u);
  assert.match(launcher, /Get-FileHash -LiteralPath \$migration\.FullName -Algorithm SHA256/u);
  assert.match(launcher, /function Assert-DemoRunningImagesCurrent/u);
  assert.match(launcher, /'api-a', 'api-b', 'web'/u);
  assert.match(
    launcher,
    /if \(\$IntegratedIke\) \{\s*\$integratedImages = \[ordered\]@\{[\s\S]*'demo-app' = 'secure-transmission-demo-app:demo'[\s\S]*'demo-tunnel-proxy' = 'secure-transmission-demo-tunnel-proxy:demo'[\s\S]*'strongswan-gateway' = 'secure-transmission-strongswan:local'[\s\S]*'firewall-reconciler' = 'secure-transmission-firewall-reconciler:demo'[\s\S]*'gateway-agent' = 'secure-transmission-gateway-agent:demo'/u,
  );
  assert.match(
    launcher,
    /foreach \(\$service in @\('demo-app', 'demo-gateway'\)\)[\s\S]*\$services \+= \$service[\s\S]*\$refreshAdditionalSourceServices \+= \$service/u,
  );
  assert.match(
    launcher,
    /-AdditionalSourceServices \$refreshAdditionalSourceServices/u,
  );
  assert.match(
    launcher,
    /'demo-gateway' = 'secure-transmission-demo-gateway:demo'/u,
  );
  assert.match(launcher, /'inspect', '--format', '\{\{\.Image\}\}'/u);
  assert.match(launcher, /function Assert-DemoWebSourceCurrent/u);
  assert.match(launcher, /'exec', '-T', 'web', 'sha256sum'/u);
  assert.match(launcher, /Invoke-DemoHttpsRequest -Uri \$adminUrl/u);
  assert.match(launcher, /Invoke-DemoHttpsRequest -Uri "\$\{url\}access\/"/u);
});

test('explicit Windows client action builds the current generic release and can register it', () => {
  assert.match(launcher, /'build-client'/u);
  assert.match(launcher, /ClientProductVersion/u);
  assert.match(launcher, /GenericPreEnrollment = \$true/u);
  assert.match(launcher, /DemoLocalCaHardwareKeyAssurance = \$true/u);
  assert.match(launcher, /LocalDevTrustedSigning = \$true/u);
  assert.match(launcher, /Invoke-DemoGenericClientPackageRegistration/u);
  assert.match(launcher, /-Register:\$RegisterBuiltClient/u);
  assert.match(registrationHelper, /\/api\/v1\/auth\/login/u);
  assert.match(registrationHelper, /\/api\/v1\/demo-onboarding\/generic-package/u);
  assert.match(registrationHelper, /\/api\/v1\/auth\/logout/u);
  assert.match(registrationHelper, /SECURE_TRANSMISSION_ADMIN_PASSWORD_FILE/u);
  assert.match(registrationHelper, /SECURE_TRANSMISSION_MFA_CODE_FILE/u);
  assert.doesNotMatch(registrationHelper, /console\.log\([^)]*(?:password|mfaCode)/u);
  const service = /demo-client-package-register:(?<body>[\s\S]*?)\n  api-a:/u.exec(demoCompose)?.groups?.body ?? '';
  assert.match(service, /profiles: \[operations\]/u);
  assert.match(service, /read_only: true/u);
  assert.match(service, /cap_drop: \[ALL\]/u);
  assert.doesNotMatch(service, /secrets:|DATABASE_|SIGNING_|PRIVATE_KEY/u);
  assert.match(launcher, /'demo-client-package-register'/u);
});

test('registration helper rejects execution without mounted inputs before networking', () => {
  const helperPath = new URL('../demo/register-generic-client-package.mjs', import.meta.url);
  const result = spawnSync(process.execPath, [fileURLToPath(helperPath)], {
    encoding: 'utf8',
    env: {},
    windowsHide: true,
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /SECURE_TRANSMISSION_BASE_URL is required/u);
});

test('HexDNS verification is read-only, canonical, and rejects hosts overrides', () => {
  assert.match(launcher, /'verify-hexdns'/u);
  assert.match(launcher, /\$canonicalName = 'securetransmission\.local'/u);
  assert.match(launcher, /Secure Transmission local validation/u);
  assert.match(launcher, /rejected a hosts-file answer/u);
  assert.match(launcher, /Resolve-DnsName @parameters/u);
  assert.match(launcher, /NoHostsFile = \$true/u);
  assert.match(launcher, /TcpOnly = \$true/u);
  assert.match(launcher, /the current Windows DNS resolver path/u);
  assert.ok(
    launcher.indexOf("if ($Action -eq 'verify-hexdns')")
      < launcher.indexOf('if (-not (Get-Command docker'),
    'HexDNS preflight must run without requiring Docker or an existing demo environment',
  );
  const dnsFunction = /function Assert-DemoHexDnsResolution \{(?<body>[\s\S]*?)\n\}/u.exec(launcher)?.groups?.body ?? '';
  assert.doesNotMatch(dnsFunction, /Set-DnsClientServerAddress|Add-Content|Set-Content|WriteAllLines|New-NetFirewallRule|New-NetRoute/u);
});

test('setup and start expose a fail-closed HexDNS mode without hosts mutation', () => {
  assert.match(launcher, /\[ValidateSet\('local-hosts', 'hexdns'\)\]/u);
  assert.match(launcher, /-NameResolutionMode hexdns requires -HexDnsResolver/u);
  assert.match(
    launcher,
    /\$requiredName = if \(\$NameResolutionMode -eq 'hexdns'\) \{\s*'securetransmission\.local'/u,
  );
  assert.match(
    launcher,
    /\$hostPreparationArguments\.SkipHostsFilePin = \$true/u,
  );
  assert.match(launcher, /PortalDnsName = \$PublicFqdn/u);
  for (const documentation of [demoReadme, runbook]) {
    assert.match(documentation, /demo-windows\.ps1 setup[\s\S]*-NameResolutionMode hexdns/u);
    assert.match(documentation, /demo-windows\.ps1 start[\s\S]*-NameResolutionMode hexdns/u);
    assert.match(
      documentation,
      /does not\s+remove|never\s+removes|neither\s+process\s+removes/iu,
    );
    assert.match(documentation, /firewall[\s\S]*TLS|TLS[\s\S]*firewall/iu);
  }
});

test('operator entry point and docs expose the safe workflows', () => {
  assert.match(wrapper, /& \$implementation @args/u);
  for (const documentation of [demoReadme, runbook]) {
    assert.match(documentation, /demo-windows\.ps1 refresh/u);
    assert.match(documentation, /demo-windows\.ps1 build-client/u);
    assert.match(documentation, /RegisterBuiltClient/u);
    assert.match(documentation, /demo-windows\.ps1 verify-hexdns/u);
    assert.match(documentation, /NameResolutionMode hexdns/u);
    assert.match(documentation, /securetransmission\.local/u);
    assert.match(documentation, /does not (?:edit|alter|invoke|change)|not changed/iu);
  }
});
