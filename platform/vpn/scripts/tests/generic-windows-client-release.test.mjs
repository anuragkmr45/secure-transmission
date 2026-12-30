import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const builderUrl = new URL('../windows/build-windows-client-release.ps1', import.meta.url);
const builderPath = fileURLToPath(builderUrl);

const [
  builder,
  wix,
  wixProject,
  activation,
  program,
  enrollment,
  generic,
  commissioning,
  trust,
] =
  await Promise.all([
    readFile(builderUrl, 'utf8'),
    readFile(new URL('../../client/windows/installer/Package.wxs', import.meta.url), 'utf8'),
    readFile(new URL('../../client/windows/installer/SecureTransmission.Client.Installer.wixproj', import.meta.url), 'utf8'),
    readFile(new URL('../windows/release/Activate-GenericWindowsClient.ps1', import.meta.url), 'utf8'),
    readFile(new URL('../../client/windows/src/SecureTransmission.Client.Service/Program.cs', import.meta.url), 'utf8'),
    readFile(new URL('../../client/windows/src/SecureTransmission.Client.Core/Enrollment/DeviceEnrollment.cs', import.meta.url), 'utf8'),
    readFile(new URL('../../client/windows/src/SecureTransmission.Client.Service/GenericPreEnrollment.cs', import.meta.url), 'utf8'),
    readFile(new URL('../../client/windows/src/SecureTransmission.Client.Service/GenericClientCommissioning.cs', import.meta.url), 'utf8'),
    readFile(new URL('../../client/windows/src/SecureTransmission.Client.Service/GenericPinnedTrustAnchorManager.cs', import.meta.url), 'utf8'),
  ]);

test('gateway endpoint fallback remains an array in Windows PowerShell 5.1', () => {
  const escapedPath = builderPath.replaceAll("'", "''");
  const probe = `
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
  '${escapedPath}', [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'PowerShell source did not parse.' }
foreach ($name in @('Test-PrivateIpv4Address', 'Resolve-TunnelGatewayEndpoints')) {
  $functionAst = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
      $node.Name -eq $name
  }, $true)
  if ($null -eq $functionAst) { throw "Missing function: $name" }
  Invoke-Expression $functionAst.Extent.Text
}
Set-StrictMode -Version 2.0
$empty = [string[]]@()
$fallback = @(Resolve-TunnelGatewayEndpoints -Values $empty -FallbackGatewayId 'demo-gateway-1' -FallbackAddress '192.168.0.13')
if ($fallback.Count -ne 1 -or
    $fallback[0].gatewayId -cne 'demo-gateway-1' -or
    $fallback[0].address -cne '192.168.0.13') {
  throw 'The one-item fallback was not preserved as an endpoint array.'
}
$explicit = @(Resolve-TunnelGatewayEndpoints -Values @('gateway-a=10.60.60.20', 'gateway-b=10.60.60.21') -FallbackGatewayId 'unused-gateway' -FallbackAddress '192.168.0.13')
if ($explicit.Count -ne 2) { throw 'Explicit endpoints were not preserved.' }
`;
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', probe],
    { encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test('generic build has no commissioning input or embedded activation material', () => {
  assert.match(builder, /\[switch\]\$GenericPreEnrollment/u);
  assert.match(builder, /\[switch\]\$DemoLocalCaHardwareKeyAssurance/u);
  assert.match(builder, /\[string\]\$ExpectedRaVerifierKeyId/u);
  assert.match(builder, /GenericPreEnrollment must not receive a device commissioning record/u);
  assert.match(builder, /DemoLocalCaHardwareKeyAssurance requires explicit/u);
  assert.match(builder, /generic-pre-enrollment\.v1/u);
  assert.match(builder, /\$clientConfig\.Remove\('deviceId'\)/u);
  assert.match(builder, /\$clientConfig\.Remove\('machineCertificate'\)/u);
  assert.match(builder, /The generic MSI contains device-bound activation or identity material/u);
  const genericBranch = builder.slice(
    builder.indexOf('if ($GenericPreEnrollment) {', builder.indexOf('$enrollmentMetadata')),
    builder.indexOf('$releaseHelperNames'),
  );
  assert.doesNotMatch(genericBranch, /local-bootstrap-authorization\.txt/u);
});

test('MSI alone installs signed first-run activation and pre-enrollment service state', () => {
  assert.match(wixProject, /GenericPreEnrollment/u);
  assert.match(wixProject, /GenericActivationScript/u);
  assert.match(wix, /Name="pre-enrollment\.json"/u);
  assert.match(wix, /Name="Activate-GenericWindowsClient\.ps1"/u);
  assert.match(wix, /Activate Secure Transmission VPN Client/u);
  assert.match(wix, /ExecutionPolicy AllSigned/u);
  assert.match(builder, /Set-LocalDevAuthenticodeSignature[\s\S]*\$genericActivationScriptPath/u);
  assert.doesNotMatch(activation, /Import-Certificate|TrustedPublisher|LocalMachine\\Root/u);
});

test('MSI repairs the shared ProgramData directory to one exact protected ACL', () => {
  const componentStart = wix.indexOf('<Component Id="ProgramDataAclV2"');
  const componentEnd = wix.indexOf('</Component>', componentStart);
  assert.notEqual(componentStart, -1);
  assert.notEqual(componentEnd, -1);
  const component = wix.slice(componentStart, componentEnd);

  assert.match(
    component,
    /Guid="\{0A412A71-5370-4655-BA51-AE6D0DDDE247\}"/u,
  );
  assert.match(
    component,
    /<PermissionEx Sddl="O:SYG:SYD:P\(A;OICI;FA;;;SY\)\(A;OICI;FA;;;BA\)" \/>/u,
  );
  assert.match(
    component,
    /Name="ProgramDataAclVersion2"[^>]*Value="2"[^>]*KeyPath="yes"/u,
  );
  assert.doesNotMatch(component, /util:PermissionEx/u);
  assert.doesNotMatch(wix, /<Component Id="ProgramDataAcl"(?:\s|>)/u);
  assert.doesNotMatch(wix, /<ComponentRef Id="ProgramDataAcl"(?:\s|\/|>)/u);
  assert.match(wix, /<ComponentRef Id="ProgramDataAclV2" \/>/u);
});

test('first run exchanges only a user-facing activation code and uses an explicit assurance profile', () => {
  assert.match(activation, /Read-Host[\s\S]*-AsSecureString/u);
  assert.match(activation, /\^st_activate_\[A-Za-z0-9_-\]\{43\}\$/u);
  assert.doesNotMatch(activation, /stb1/u);
  assert.match(activation, /RedirectStandardInput = \$true/u);
  assert.match(activation, /StandardInput\.Write\(\$activationCode\)/u);
  assert.doesNotMatch(activation, /Arguments[^\n]*\$activationCode/u);
  assert.match(activation, /-ElevatedChild[\s\S]*Start-Process -FilePath \$uiExe/u);
  assert.match(program, /GenericClientCommissioningExchangeClient/u);
  assert.match(program, /commissioning\.CommissioningAuthorization/u);
  assert.match(generic, /GenericBootstrapAuthorizationParser/u);
  assert.match(commissioning, /access\/client-commissioning/u);
  assert.match(commissioning, /commissioning_authorization/u);
  assert.match(commissioning, /MaximumResponseBytes = 4 \* 1024/u);
  assert.match(commissioning, /PinnedHttpClientFactory\.RequireExactHttp2/u);
  assert.match(commissioning, /GenericDeviceActivationCodeParser/u);
  assert.match(program, /RequireTpmAttestation:[\s\S]*CommissioningAssuranceMode[\s\S]*RaVerified/u);
  assert.match(enrollment, /device\/CSR\/key-bound verification receipt/u);
  assert.match(enrollment, /expected RA verifier key ID is not pinned/u);
  assert.match(enrollment, /verification\.KeyId,[\s\S]*expectedAttestationKeyId/u);
  assert.match(generic, /MachineCertificateAssurance\.IsValid/u);
  assert.match(generic, /File\.Move\(temporaryPath, fullPath, overwrite: true\)/u);
  assert.match(generic, /enrollmentAttestationVerified"\][\s\S]*enrollment\.EnrollmentAttestationVerified/u);
  assert.match(activation, /issuing_trust_anchor_commissioned/u);
  assert.match(builder, /\$commissioningAssuranceMode = if \([\s\S]*\$DemoLocalCaHardwareKeyAssurance[\s\S]*'demoLocalCaHardwareKey'[\s\S]*'raVerified'/u);
  assert.match(builder, /commissioningAssuranceMode = \$commissioningAssuranceMode/u);
  assert.match(builder, /expectedRaVerifierKeyId[\s\S]*\$ExpectedRaVerifierKeyId/u);
  assert.match(builder, /ExpectedRaVerifierKeyId must be omitted[\s\S]*demo-local-CA hardware-key assurance profile/u);
  assert.match(builder, /Resolve-BootstrapDnsAddresses[\s\S]*AuthoritativeDns requires at least one BootstrapDnsAddress/u);
  assert.match(builder, /\$commissionedBootstrapDnsEndpoints = @\([\s\S]*\$resolvedBootstrapDnsAddresses/u);
  assert.match(builder, /bootstrapDnsEndpoints = @\(\$commissionedBootstrapDnsEndpoints\)/u);
  assert.match(
    builder,
    /Invoke-ServiceConfigContentValidation[\s\S]*-ValidationCommand '--validate-pre-enrollment-config'/u,
  );
  assert.match(builder, /AllowHostPolicyBlockedBuildSelfChecks/u);
  assert.match(builder, /Invoke-IpsecAdapterSelfCheck/u);
  assert.match(builder, /status = 'host_policy_blocked'/u);
  assert.match(builder, /without claiming a successful runtime self-check/u);
  assert.match(builder, /LinkType[\s\S]*Target[\s\S]*cannot redirect traversal/u);
  assert.match(builder, /\[int\]\$AdmissionPort = 9445/u);
  assert.match(builder, /\[string\]\$DemoGatewayId = 'demo-gateway-1'/u);
  assert.match(builder, /\[string\]\$ApplicationVip = '10\.80\.0\.10'/u);
  assert.match(builder, /role = 'tunnelAdmission'[\s\S]*port = \$AdmissionPort/u);
  assert.match(builder, /tunnelGatewayEndpoints = @\(\$resolvedGatewayEndpoints\)/u);
  assert.match(activation, /demoLocalCaHardwareKey/u);
  assert.match(program, /issuing_trust_anchor_commissioned = true/u);
  assert.match(trust, /StoreName\.Root, StoreLocation\.LocalMachine/u);
  assert.match(trust, /OwnedAnchorSha256/u);
  assert.match(trust, /RemoveOwned\(\)/u);
});

test('pre-enrollment WFP has no tunnel gateway permit path', () => {
  assert.match(generic, /CreatePolicy\(\)/u);
  assert.match(program, /RunPreEnrollmentServiceAsync/u);
  assert.match(program, /PreEnrollmentClientHostedService/u);
  assert.match(activation, /--pre-enrollment-wfp-self-check/u);
  assert.doesNotMatch(
    generic,
    /GenericPreEnrollmentNetworkPolicyConfiguration[\s\S]*TunnelGatewayEndpoint/u,
  );
});
