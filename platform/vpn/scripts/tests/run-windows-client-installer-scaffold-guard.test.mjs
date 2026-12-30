import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import test from 'node:test';

const script = join(process.cwd(), 'scripts', 'windows', 'run-windows-client-installer-scaffold-guard.mjs');
const installHelper = join(
  process.cwd(),
  'scripts',
  'windows',
  'release',
  'Install-LocalWindowsClient.ps1',
);

test('Windows installer scaffold guard passes and records packaging boundaries', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'st-installer-guard-'));
  try {
    const output = join(temp, 'guard.json');
    const result = spawnSync(process.execPath, [script, '--output', output], {
      cwd: process.cwd(),
      encoding: 'utf8',
    });
    assert.equal(result.status, 0, result.stderr);
    const evidence = JSON.parse(await readFile(output, 'utf8'));
    assert.equal(evidence.kind, 'secure-transmission.windows-client-installer-scaffold-guard-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.contract_summary.has_msi_project, true);
    assert.equal(evidence.contract_summary.has_burn_project, true);
    assert.equal(evidence.contract_summary.unsigned_build_requires_explicit_opt_in, true);
    assert.equal(evidence.contract_summary.forbidden_private_key_or_pfx_input_paths, 0);
    assert.match(evidence.proof_boundary, /does not build, sign, install/u);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

test('Windows installer scaffold guard source-locks required MSI/Burn terms', async () => {
  const source = await readFile(script, 'utf8');
  assert.match(source, /ServiceInstall/u);
  assert.match(source, /LocalSystem/u);
  assert.match(source, /MajorUpgrade/u);
  assert.match(source, /MsiPackage/u);
  assert.match(source, /AuthenticodeCertificateThumbprint/u);
  assert.match(source, /pinned Java project with strict dependency verification/u);
  assert.match(source, /clears read-only jpackage output/u);
  assert.match(source, /captures IPC probe stderr without terminating/u);
  assert.match(source, /process token instead of an effective thread identity/u);
  assert.match(source, /enumeration explicitly accepts every filter action type/u);
  assert.match(source, /signed read-only WFP enumeration preflight/u);
  assert.match(source, /versioned provider data/u);
  assert.match(source, /aborted transaction before service start/u);
  assert.match(source, /rejects its self-signed package before elevation/u);
  assert.match(source, /only stops a transcript that started/u);
  assert.match(source, /capture Smart App Control policy/u);
  assert.match(source, /Microsoft-trusted RSA signing/u);
  assert.match(source, /forbids PFX\/password\/seed material/u);
  assert.match(source, /authorizes removal before stopping the service/u);
  assert.match(source, /directs removal through the signed key-prompt helper/u);
  assert.match(source, /embedded device identity and installed binding after files stage/u);
  assert.match(source, /upgrade families are device-specific/u);
  assert.match(source, /rate-limited and consumes key input/u);
  assert.match(source, /zero residual filters/u);
  assert.match(source, /both DNS families/u);
});

test('Windows installer IPC probe captures native stderr under stop-on-error', () => {
  const helperPath = installHelper.replaceAll("'", "''");
  const probe = `
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
  '${helperPath}', [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'Installer helper did not parse.' }
foreach ($name in @('ConvertTo-ProcessArgument', 'Test-ServiceIpcReadiness')) {
  $functionAst = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
      $node.Name -eq $name
  }, $true)
  if ($null -eq $functionAst) { throw "Missing function $name." }
  Invoke-Expression $functionAst.Extent.Text
}
$serviceExe = Join-Path $env:SystemRoot 'System32\\where.exe'
$InteractiveSessionId = 1
$script:lastIpcReadinessProbeOutput = @()
$ready = Test-ServiceIpcReadiness
if ($ready) { throw 'A nonzero native probe was reported ready.' }
if (($script:lastIpcReadinessProbeOutput -join ' ') -notmatch 'Could not find') {
  throw 'Native stderr was not retained.'
}
`;
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { cwd: process.cwd(), encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test('Local installer fails closed for Smart App Control enforcement', () => {
  const helperPath = installHelper.replaceAll("'", "''");
  const probe = `
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
  '${helperPath}', [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'Installer helper did not parse.' }
$functionAst = $ast.Find({
  param($node)
  $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Assert-ApplicationControlCompatibility'
}, $true)
if ($null -eq $functionAst) { throw 'Missing compatibility preflight.' }
Invoke-Expression $functionAst.Extent.Text
function Get-SmartAppControlState {
  [pscustomobject]@{ State = 1; Mode = 'enforce' }
}
$blocked = $false
try {
  Assert-ApplicationControlCompatibility
}
catch {
  $blocked = $true
  if ($_.Exception.Message -notmatch 'Do not disable Smart App Control') {
    throw 'Enforcement failure omitted the safe remediation.'
  }
}
if (-not $blocked) { throw 'Enforcement mode was not rejected.' }
function Get-SmartAppControlState {
  [pscustomobject]@{ State = 0; Mode = 'off' }
}
Assert-ApplicationControlCompatibility
`;
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { cwd: process.cwd(), encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr || result.stdout);
});
