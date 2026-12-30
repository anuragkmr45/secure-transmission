import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { existsSync, readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import test from 'node:test';

const root = process.cwd();
const hostHelper = join(root, 'scripts', 'demo', 'configure-local-demo-host.ps1');
const demoLauncher = join(root, 'scripts', 'demo', 'demo-windows.ps1');

function powershellProbe(sourcePath, functionName, body) {
  const escapedPath = sourcePath.replaceAll("'", "''");
  const escapedName = functionName.replaceAll("'", "''");
  return `
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
  '${escapedPath}', [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'PowerShell source did not parse.' }
$functionAst = $ast.Find({
  param($node)
  $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq '${escapedName}'
}, $true)
if ($null -eq $functionAst) { throw 'Expected function was not found.' }
Invoke-Expression $functionAst.Extent.Text
${body}
`;
}

function powershellFunctionsProbe(sourcePath, functionNames, body) {
  const escapedPath = sourcePath.replaceAll("'", "''");
  const definitions = functionNames.map((functionName) => {
    const escapedName = functionName.replaceAll("'", "''");
    return `
$functionAst = $ast.Find({
  param($node)
  $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq '${escapedName}'
}, $true)
if ($null -eq $functionAst) { throw 'Expected function was not found.' }
Invoke-Expression $functionAst.Extent.Text
`;
  }).join('\n');
  return `
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
  '${escapedPath}', [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'PowerShell source did not parse.' }
${definitions}
${body}
`;
}

test('IKEEXT release requires the explicit switch and preserves startup type', () => {
  const probe = powershellProbe(hostHelper, 'Release-WindowsIkev2Ports', `
$ReleaseWindowsIkePorts = $false
$notRequested = Release-WindowsIkev2Ports
if ($notRequested.status -ne 'not_changed') {
  throw 'Default path changed IKEEXT.'
}

$ReleaseWindowsIkePorts = $true
$script:serviceState = 'Running'
$script:servicePid = 42
$script:stopCalls = 0
function Get-Service {
  [pscustomobject]@{ Status = $script:serviceState; StartType = 'Automatic' }
}
function Get-CimInstance {
  [pscustomobject]@{ State = $script:serviceState; ProcessId = $script:servicePid }
}
function Stop-Service {
  $script:stopCalls++
  $script:serviceState = 'Stopped'
}
function Get-NetUDPEndpoint { @() }
$released = Release-WindowsIkev2Ports
if ($script:stopCalls -ne 1 -or
    $released.status -ne 'stopped_for_current_boot' -or
    $released.start_type -ne 'Automatic' -or
    -not $released.udp_500_and_4500_released) {
  throw 'Explicit IKEEXT release evidence is invalid.'
}
`);
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test('host helper rejects IKEEXT restart after firewall setup', () => {
  const probe = powershellProbe(hostHelper, 'Assert-WindowsIkev2PortsStillReleased', `
$ReleaseWindowsIkePorts = $false
Assert-WindowsIkev2PortsStillReleased

$ReleaseWindowsIkePorts = $true
function Get-CimInstance {
  [pscustomobject]@{ State = 'Running'; ProcessId = 42 }
}
function Get-NetUDPEndpoint {
  @([pscustomobject]@{ LocalPort = 500; OwningProcess = 42 })
}
$blocked = $false
try {
  Assert-WindowsIkev2PortsStillReleased
}
catch {
  $blocked = $true
  if ($_.Exception.Message -notmatch 'still owns UDP 500/4500') {
    throw 'IKEEXT restart diagnosis was not specific.'
  }
}
if (-not $blocked) { throw 'IKEEXT restart was not rejected.' }
`);
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test('host helper stops IKEEXT after opening the UDP firewall rules', () => {
  const source = readFileSync(hostHelper, 'utf8');
  const firewallIndex = source.indexOf(
    "Join-Path $PSScriptRoot 'configure-local-strongswan-firewall.ps1'",
  );
  const hostsIndex = source.indexOf('$hostsEntry = Set-LocalHostsPin');
  const trustIndex = source.indexOf('$portalTlsTrust = Install-DemoPortalRootTrust');
  const releaseIndex = source.indexOf('$ikeExtEvidence = Release-WindowsIkev2Ports');
  assert.notEqual(firewallIndex, -1, 'strongSwan firewall call was not found');
  assert.notEqual(hostsIndex, -1, 'hosts-file pin call was not found');
  assert.notEqual(trustIndex, -1, 'portal TLS trust call was not found');
  assert.notEqual(releaseIndex, -1, 'IKEEXT release call was not found');
  assert.ok(
    firewallIndex < releaseIndex,
    'IKEEXT must be stopped after UDP 500 firewall rules are opened because the service has a firewall-port trigger.',
  );
  assert.ok(
    hostsIndex < releaseIndex,
    'IKEEXT release must stay last in the elevated host-preparation flow.',
  );
  assert.ok(
    trustIndex < releaseIndex,
    'portal TLS trust must be verified before the optional IKEEXT release.',
  );
});

test('host helper keeps integrated-IKE rules behind an explicit mode switch', () => {
  const source = readFileSync(hostHelper, 'utf8');
  const launcher = readFileSync(demoLauncher, 'utf8');
  const integratedGuardIndex = source.indexOf('if ($ConfigureIntegratedIke) {');
  const baseManagementRuleIndex = source.indexOf(
    "Name = 'SecureTransmission.Demo.Admin.8446'",
  );

  assert.match(source, /\[switch\]\$ConfigureIntegratedIke/u);
  assert.ok(integratedGuardIndex > baseManagementRuleIndex);
  for (const ruleName of [
    'SecureTransmission.Local.IKE.500',
    'SecureTransmission.Local.NATT.4500',
    'SecureTransmission.Local.Admission.9445',
  ]) {
    assert.ok(
      source.indexOf(`Name = '${ruleName}'`) > integratedGuardIndex,
      `${ruleName} escaped the integrated-IKE guard`,
    );
  }
  assert.match(
    source,
    /\$integratedFirewallAction = if \(\$ConfigureIntegratedIke\) \{\s*'Apply'\s*\}\s*else \{\s*'Remove'/u,
  );
  assert.match(
    source,
    /configure-local-strongswan-firewall\.ps1'[\s\S]*-Action \$integratedFirewallAction/u,
  );
  assert.match(
    source,
    /\$ReleaseWindowsIkePorts -and -not \$ConfigureIntegratedIke/u,
  );
  assert.match(source, /\$arguments \+= '-ConfigureIntegratedIke'/u);
  assert.match(source, /integrated_ike_configured = \[bool\]\$ConfigureIntegratedIke/u);
  assert.match(
    launcher,
    /if \(\$IntegratedIke\) \{\s*\$hostPreparationArguments\.ConfigureIntegratedIke = \$true\s*\}/u,
  );
  assert.match(
    launcher,
    /& \$ConfigureLocalDemoHostScript @hostPreparationArguments/u,
  );
});

test('host helper rejects an IKEEXT release outside integrated-IKE mode', () => {
  const result = spawnSync(
    'powershell.exe',
    [
      '-NoProfile',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      hostHelper,
      '-ReleaseWindowsIkePorts',
    ],
    { cwd: root, encoding: 'utf8' },
  );

  assert.notEqual(result.status, 0, 'unsafe switch combination was accepted');
  assert.match(
    `${result.stderr}\n${result.stdout}`,
    /-ReleaseWindowsIkePorts requires -ConfigureIntegratedIke/u,
  );
});

test('portal trust remains opt-in and rejects a caller-selected CA path', () => {
  const probe = powershellProbe(hostHelper, 'Install-DemoPortalRootTrust', `
$script:DemoHostRepositoryRoot = '${root.replaceAll("'", "''")}'
$notRequested = Install-DemoPortalRootTrust -CertificatePath ''
if ($notRequested.requested -or $notRequested.status -ne 'not_configured') {
  throw 'Empty demo CA input unexpectedly changed machine trust.'
}

$blocked = $false
try {
  Install-DemoPortalRootTrust -CertificatePath 'C:\\Temp\\attacker.pem'
}
catch {
  $blocked = $true
  if ($_.Exception.Message -notmatch 'generated repository demo CA') {
    throw "Wrong-path rejection did not identify the fixed trust source: $($_.Exception.Message)"
  }
}
if (-not $blocked) { throw 'A caller-selected CA path was accepted.' }
`);
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test('portal trust validates the generated CA and current TLS leaf before exact root import', () => {
  const source = readFileSync(hostHelper, 'utf8');

  assert.match(source, /\[string\]\$DemoCaCertificatePath = ''/u);
  assert.match(source, /deploy\\runtime\\tls\\demo-ca\.pem/u);
  assert.match(source, /deploy\\runtime\\tls\\fullchain\.pem/u);
  assert.match(source, /DemoCaCertificatePath must be the generated repository demo CA/u);
  assert.match(source, /BEGIN \(\?:ENCRYPTED \|RSA \|EC \)\?PRIVATE KEY/u);
  assert.match(source, /CN=Secure Transmission Demo CA/u);
  assert.match(source, /PublicKey\.Key\.KeySize -ne 3072/u);
  assert.match(source, /CertificateAuthority/u);
  assert.match(source, /KeyCertSign/u);
  assert.match(source, /CrlSign/u);
  assert.match(source, /\[string\]\$PortalDnsName = 'secure-transmission\.local'/u);
  assert.match(source, /\$portalLeaf\.Subject -cne "CN=\$ExpectedDnsName"/u);
  assert.match(source, /X509NameType\]::DnsName/u);
  assert.match(source, /Read-DemoPortalSubjectAlternativeNames/u);
  assert.match(source, /sanProfile\.dns_names\[0\] -cne \$ExpectedDnsName/u);
  assert.match(source, /sanProfile\.ip_addresses\[0\] -cne \$LanAddress/u);
  assert.match(source, /Assert-DemoCertificateChain -Leaf \$portalLeaf -Root \$ca/u);
  assert.match(source, /StoreName\]::Root/u);
  assert.match(source, /StoreLocation\]::LocalMachine/u);
  assert.match(source, /\$store\.Add\(\$ca\)/u);
  assert.match(source, /portal_tls_trust = \$PortalTlsTrust/u);
  assert.match(source, /'-DemoCaCertificatePath'/u);
});

test('HexDNS mode skips only the hosts-file pin and survives UAC elevation', () => {
  const source = readFileSync(hostHelper, 'utf8');
  const launcher = readFileSync(demoLauncher, 'utf8');

  assert.match(source, /\[switch\]\$SkipHostsFilePin/u);
  assert.match(
    source,
    /\$SkipHostsFilePin -and \$PortalDnsName -cne 'securetransmission\.local'/u,
  );
  assert.match(source, /\$serverName = \$PortalDnsName/u);
  assert.match(
    source,
    /if \(\$SkipHostsFilePin\) \{\s*\$hostsEntry = \$null\s*\}\s*else \{\s*\$hostsEntry = Set-LocalHostsPin/u,
  );
  assert.match(source, /\$arguments \+= '-SkipHostsFilePin'/u);
  assert.match(source, /'-PortalDnsName', \$PortalDnsName/u);
  assert.match(source, /hosts_file_pin_skipped = \[bool\]\$SkipHostsFilePin/u);
  assert.match(source, /hosts_override_check = \$HostsOverrideCheck/u);
  assert.match(source, /name_resolution_mode = \$HostNameResolutionMode/u);
  assert.match(
    source,
    /\[bool\]\$childReport\.hosts_file_pin_skipped -ne\s*\[bool\]\$SkipHostsFilePin/u,
  );
  assert.match(
    source,
    /-CertificatePath \$DemoCaCertificatePath `\s*-ExpectedDnsName \$PortalDnsName/u,
  );

  const elevatedBranch = source.indexOf('else {\n    try {', source.indexOf('if (-not (Test-IsAdministrator))'));
  const elevatedHostsCheck = source.indexOf(
    '$HostsOverrideCheck = Assert-DemoNoHostsOverride',
    elevatedBranch,
  );
  const firstFirewallWrite = source.indexOf(
    "& (Join-Path $PSScriptRoot 'configure-demo-firewall.ps1')",
    elevatedBranch,
  );
  assert.ok(elevatedHostsCheck > elevatedBranch);
  assert.ok(
    firstFirewallWrite > elevatedHostsCheck,
    'the elevated child must reject hosts overrides before its first firewall write',
  );

  assert.match(launcher, /\[ValidateSet\('local-hosts', 'hexdns'\)\]/u);
  assert.match(
    launcher,
    /if \(\$NameResolutionMode -eq 'hexdns'\) \{\s*\$hostPreparationArguments\.SkipHostsFilePin = \$true/u,
  );
  assert.match(launcher, /PortalDnsName = \$PublicFqdn/u);
  assert.match(launcher, /-NameResolutionMode hexdns requires -HexDnsResolver/u);
  assert.match(launcher, /'securetransmission\.local'/u);

  const preflight = launcher.indexOf(
    'Running the fail-closed HexDNS preflight before any demo material',
  );
  const firstMaterialRepair = launcher.indexOf('Repair-DemoRequiredFilePath -Path', preflight);
  const hostPreparation = launcher.indexOf('\n    Invoke-LocalDemoHostPreparation', preflight);
  assert.ok(preflight >= 0, 'runtime HexDNS preflight was not found');
  assert.ok(
    firstMaterialRepair > preflight,
    'HexDNS must fail before runtime material repair or generation',
  );
  assert.ok(
    hostPreparation > preflight,
    'HexDNS must fail before elevated firewall/TLS host preparation',
  );
});

test('elevated hosts assertion rejects tagged and active overrides without editing', () => {
  const probe = powershellProbe(hostHelper, 'Assert-DemoNoHostsOverride', `
$PortalDnsName = 'securetransmission.local'
$testRoot = [IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($testRoot)
$script:fakeHostsPath = [IO.Path]::Combine($testRoot, 'hosts')
function Join-Path { return $script:fakeHostsPath }
function Assert-RejectedWithoutEdit([string]$Content, [string]$ExpectedMessage) {
  [IO.File]::WriteAllText($script:fakeHostsPath, $Content, [Text.UTF8Encoding]::new($false))
  $before = [IO.File]::ReadAllBytes($script:fakeHostsPath)
  $blocked = $false
  try { Assert-DemoNoHostsOverride | Out-Null }
  catch {
    $blocked = $true
    if ($_.Exception.Message -notmatch $ExpectedMessage) { throw }
  }
  if (-not $blocked) { throw 'Unsafe hosts content was accepted.' }
  $after = [IO.File]::ReadAllBytes($script:fakeHostsPath)
  if ([Convert]::ToBase64String($before) -cne [Convert]::ToBase64String($after)) {
    throw 'The read-only hosts assertion edited its input.'
  }
}
try {
  Assert-RejectedWithoutEdit -Content "192.0.2.8 secure-transmission.local # Secure Transmission local validation" -ExpectedMessage 'tagged Secure Transmission'
  Assert-RejectedWithoutEdit -Content "192.0.2.9 securetransmission.local" -ExpectedMessage 'hosts-file answer'
  [IO.File]::WriteAllText(
    $script:fakeHostsPath,
    "127.0.0.1 localhost",
    [Text.UTF8Encoding]::new($false))
  $evidence = Assert-DemoNoHostsOverride
  if ($evidence.status -cne 'clear' -or
      $evidence.dns_name -cne 'securetransmission.local' -or
      $evidence.tagged_override_count -ne 0 -or
      $evidence.active_override_count -ne 0) {
    throw 'Clear hosts evidence was incomplete.'
  }
}
finally {
  [IO.Directory]::Delete($testRoot, $true)
}
`);
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr || result.stdout);

  const source = readFileSync(hostHelper, 'utf8');
  const assertionBody = /function Assert-DemoNoHostsOverride \{(?<body>[\s\S]*?)\n\}/u
    .exec(source)?.groups?.body ?? '';
  assert.doesNotMatch(
    assertionBody,
    /WriteAllLines|WriteAllText|Set-Content|Add-Content|Remove-Item/u,
  );
});

test('TLS reader permits only ordinary or fully local Cloud Files', () => {
  const source = readFileSync(hostHelper, 'utf8');
  const probe = powershellProbe(hostHelper, 'Initialize-DemoTlsFileReader', `
Initialize-DemoTlsFileReader
function Convert-HexUInt32([string]$Value) {
  return [uint32]::Parse($Value, [Globalization.NumberStyles]::HexNumber)
}
function Assert-MetadataResult(
  [string]$Name,
  [string]$Attributes,
  [string]$Tag,
  [string]$State,
  [bool]$Expected) {
  $actual =
    [SecureTransmission.DemoHostPreparation.BoundedLocalFileReader]::IsAcceptableMetadata(
      (Convert-HexUInt32 $Attributes),
      (Convert-HexUInt32 $Tag),
      (Convert-HexUInt32 $State))
  if ($actual -ne $Expected) {
    throw "$Name returned $actual instead of $Expected."
  }
}

Assert-MetadataResult regular 00000020 00000000 00000000 $true
Assert-MetadataResult cloud_base 00000420 9000001A 00000001 $true
Assert-MetadataResult cloud_6 00000420 9000601A 00000009 $true
Assert-MetadataResult cloud_f 00000420 9000F01A 00000005 $true
Assert-MetadataResult sync_without_placeholder 00000420 9000601A 00000008 $false
Assert-MetadataResult offline 00001420 9000601A 00000009 $false
Assert-MetadataResult recall_on_open 00040420 9000601A 00000009 $false
Assert-MetadataResult recall_on_data 00400420 9000601A 00000009 $false
Assert-MetadataResult partial 00000420 9000601A 00000011 $false
Assert-MetadataResult partially_on_disk 00000420 9000601A 00000021 $false
Assert-MetadataResult symlink 00000420 A000000C 00000000 $false
Assert-MetadataResult junction 00000420 A0000003 00000000 $false
Assert-MetadataResult unknown 00000420 8000001B 00000000 $false
Assert-MetadataResult directory 00000010 00000000 00000000 $false
`);
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { cwd: root, encoding: 'utf8' },
  );

  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(source, /CfGetPlaceholderStateFromAttributeTag/u);
  assert.match(source, /FileFlagOpenReparsePoint/u);
  assert.match(source, /GetFileInformationByHandleEx/u);
  assert.match(source, /GetFinalPathNameByHandleW/u);
  assert.match(source, /new FileStream\(\s*handle/u);
  assert.match(source, /FileUnavailableAttributes = 0x00441000u/u);
});

const generatedCa = join(root, 'deploy', 'runtime', 'tls', 'demo-ca.pem');
const generatedChain = join(root, 'deploy', 'runtime', 'tls', 'fullchain.pem');
test('TLS reader accepts the current generated files in a hydrated OneDrive checkout', {
  skip: !existsSync(generatedCa) || !existsSync(generatedChain),
}, () => {
  const probe = powershellFunctionsProbe(
    hostHelper,
    ['Initialize-DemoTlsFileReader', 'Read-StrictDemoPemCertificates'],
    `
$ca = @(Read-StrictDemoPemCertificates -Path '${generatedCa.replaceAll("'", "''")}' -ExpectedCount 1)
$chain = @(Read-StrictDemoPemCertificates -Path '${generatedChain.replaceAll("'", "''")}' -ExpectedCount 2)
try {
  if ($ca.Count -ne 1 -or $chain.Count -ne 2) {
    throw 'The generated OneDrive-backed certificate counts are invalid.'
  }
}
finally {
  @($ca + $chain) | ForEach-Object { $_.Dispose() }
}
`,
  );
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { cwd: root, encoding: 'utf8' },
  );

  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test('host preparation preserves the exact management-device firewall boundary', () => {
  const source = readFileSync(hostHelper, 'utf8');

  assert.match(source, /\[string\]\$ManagementDeviceIp = ''/u);
  assert.match(source, /Resolve-DemoManagementDeviceIp/u);
  assert.match(source, /-Name 'ManagementDeviceIp'/u);
  assert.match(source, /must be a canonical dotted-decimal IPv4 address/u);
  assert.match(source, /host address strictly inside LanCidr/u);
  assert.match(source, /SecureTransmission\.Demo\.Admin\.8446/u);
  assert.match(source, /Port = 8446[\s\S]*RemoteScope = 'management'/u);
  assert.match(source, /Test-RemoteAddressMatchesExpectedScope/u);
  assert.match(source, /\$Value -eq \$ManagementDeviceIp/u);
  assert.match(source, /'-ManagementDeviceIp', \$ManagementDeviceIp/u);
  assert.match(
    source,
    /configure-demo-firewall\.ps1'[\s\S]*-ManagementDeviceIp \$ManagementDeviceIp/u,
  );
  assert.match(source, /management_device_ip = \$ManagementIp/u);
  assert.match(source, /management_device_ip = \$ManagementDeviceIp/u);
});

test('demo launcher diagnoses the Windows IKEEXT port owner', () => {
  const probe = powershellProbe(demoLauncher, 'Assert-Ikev2HostPortsAvailable', `
function Get-CimInstance {
  [pscustomobject]@{ State = 'Running'; ProcessId = 42 }
}
function Get-NetUDPEndpoint {
  @(
    [pscustomobject]@{ LocalPort = 500; OwningProcess = 42 },
    [pscustomobject]@{ LocalPort = 4500; OwningProcess = 42 }
  )
}
$blocked = $false
try {
  Assert-Ikev2HostPortsAvailable
}
catch {
  $blocked = $true
  if ($_.Exception.Message -notmatch '-ReleaseWindowsIkePorts' -or
      $_.Exception.Message -notmatch 'dedicated Linux host or VM') {
    throw 'IKEEXT diagnosis omitted the release switch or production boundary.'
  }
}
if (-not $blocked) { throw 'IKEEXT-owned ports were not rejected.' }
`);
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr || result.stdout);
});
