import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import test from 'node:test';

const root = process.cwd();
const firewallHelper = join(root, 'scripts', 'demo', 'configure-demo-firewall.ps1');

function powershellFunctionsProbe(functionNames, body) {
  const escapedPath = firewallHelper.replaceAll("'", "''");
  const namesLiteral = functionNames
    .map((name) => `'${name.replaceAll("'", "''")}'`)
    .join(',');
  return `
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
  '${escapedPath}', [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'PowerShell source did not parse.' }
foreach ($name in @(${namesLiteral})) {
  $functionAst = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
      $node.Name -eq $name
  }, $true)
  if ($null -eq $functionAst) { throw "Expected function was not found: $name" }
  Invoke-Expression $functionAst.Extent.Text
}
${body}
`;
}

function runProbe(probe) {
  return spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { cwd: root, encoding: 'utf8' },
  );
}

test('management device address defaults locally and rejects non-host or outside addresses', () => {
  const probe = powershellFunctionsProbe(
    ['Convert-IPv4ToNumber', 'Resolve-ManagementDeviceIp'],
    `
$range = [pscustomobject]@{
  Start = Convert-IPv4ToNumber -Value '192.168.50.0' -Name 'start'
  End = Convert-IPv4ToNumber -Value '192.168.50.255' -Name 'end'
}
$defaulted = Resolve-ManagementDeviceIp -Value '' -DefaultAddress '192.168.50.10' -AllowedLanRange $range
if ($defaulted.Address -cne '192.168.50.10') {
  throw 'Empty management input did not default to the main host.'
}
$explicit = Resolve-ManagementDeviceIp -Value '192.168.50.20' -DefaultAddress '192.168.50.10' -AllowedLanRange $range
if ($explicit.Address -cne '192.168.50.20') {
  throw 'Valid explicit management host was changed.'
}
foreach ($invalid in @(
  '192.168.50.0',
  '192.168.50.255',
  '192.168.51.20',
  '192.168.050.20',
  '224.0.0.1'
)) {
  $blocked = $false
  try {
    Resolve-ManagementDeviceIp -Value $invalid -DefaultAddress '192.168.50.10' -AllowedLanRange $range | Out-Null
  }
  catch { $blocked = $true }
  if (-not $blocked) { throw "Invalid management device address was accepted: $invalid" }
}
`,
  );
  const result = runProbe(probe);
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test('8446 conflict detection rejects a Docker-applicable LAN-wide allow rule', () => {
  const probe = powershellFunctionsProbe(
    [
      'Convert-IPv4ToNumber',
      'Get-IPv4Mask',
      'Convert-FirewallAddressToRange',
      'Test-PortFilterIncludes',
      'Get-OptionalRuleProperty',
      'Get-ConflictingRules',
    ],
    `
$activeStore = 'ActiveStore'
$managementIp = '192.168.50.10'
$managementNumber = Convert-IPv4ToNumber -Value $managementIp -Name 'management'
$managementRange = [pscustomobject]@{ Start = $managementNumber; End = $managementNumber }
$lanAddressNumber = Convert-IPv4ToNumber -Value '192.168.50.5' -Name 'local'
$script:rule = [pscustomobject]@{
  Name = 'Unsafe.Wide.8446'
  DisplayName = 'Unsafe wide administrator rule'
  Enabled = 'True'
  Direction = 'Inbound'
  Action = 'Allow'
  Profile = 'Private'
}
$script:portFilter = [pscustomobject]@{ Protocol = 'TCP'; LocalPort = '8446' }
$script:applicationFilter = [pscustomobject]@{ Program = 'Any' }
$script:serviceFilter = [pscustomobject]@{ Service = 'Any' }
$script:addressFilter = [pscustomobject]@{
  LocalAddress = '192.168.50.5'
  RemoteAddress = '192.168.50.0/24'
}
function Get-NetFirewallRule { param($PolicyStore) $script:rule }
function Get-NetFirewallPortFilter {
  process { $script:portFilter }
}
function Get-NetFirewallApplicationFilter {
  process { $script:applicationFilter }
}
function Get-NetFirewallServiceFilter {
  process { $script:serviceFilter }
}
function Get-NetFirewallAddressFilter {
  process { $script:addressFilter }
}
$wide = @(Get-ConflictingRules -ExcludedNames @('SecureTransmission.Demo.Admin.8446') -LocalAddressNumber $lanAddressNumber -AllowedRemoteRange $managementRange -TargetPorts @(8446))
if ($wide.Count -ne 1 -or $wide[0].Name -cne 'Unsafe.Wide.8446') {
  throw 'LAN-wide administrator allow rule was not rejected.'
}
$script:addressFilter.RemoteAddress = $managementIp
$exact = @(Get-ConflictingRules -ExcludedNames @('SecureTransmission.Demo.Admin.8446') -LocalAddressNumber $lanAddressNumber -AllowedRemoteRange $managementRange -TargetPorts @(8446))
if ($exact.Count -ne 0) {
  throw 'An exact same-source administrator rule was incorrectly classified as widening.'
}
$script:addressFilter.RemoteAddress = @()
$ambiguous = @(Get-ConflictingRules -ExcludedNames @('SecureTransmission.Demo.Admin.8446') -LocalAddressNumber $lanAddressNumber -AllowedRemoteRange $managementRange -TargetPorts @(8446))
if ($ambiguous.Count -ne 1) {
  throw 'An ambiguous empty remote-address filter did not fail closed.'
}
`,
  );
  const result = runProbe(probe);
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test('firewall application keeps LAN listeners separate from exact management listener', () => {
  const source = readFileSync(firewallHelper, 'utf8');

  assert.match(source, /\[string\]\$ManagementDeviceIp = ''/u);
  assert.match(source, /SecureTransmission\.Demo\.Admin\.8446/u);
  assert.match(source, /LocalPort = 8446[\s\S]*RemoteAddress = \$ManagementDeviceIp/u);
  assert.match(source, /ListenerClass = 'management-only'/u);
  assert.match(source, /\$lanTargetPorts = @\([\s\S]*ListenerClass -eq 'lan-access'/u);
  assert.match(source, /\$managementTargetPorts = @\(8446\)/u);
  assert.match(
    source,
    /\$preflightManagementConflicts = @\(Get-ConflictingRules[\s\S]*-AllowedRemoteRange \$managementDeviceRange[\s\S]*-TargetPorts \$managementTargetPorts/u,
  );
  assert.match(
    source,
    /\$postApplyManagementConflicts = @\(Get-ConflictingRules[\s\S]*-AllowedRemoteRange \$managementDeviceRange[\s\S]*-TargetPorts \$managementTargetPorts/u,
  );
  assert.match(source, /widen administrator[\s\S]*listener TCP 8446 beyond ManagementDeviceIp/u);
  assert.match(source, /-RemoteAddress \$definition\.RemoteAddress/u);
  assert.match(source, /management_device_ip = \$ManagementDeviceIp/u);
  assert.match(source, /'-ManagementDeviceIp', \$ManagementDeviceIp/u);
});
