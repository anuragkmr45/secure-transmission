import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const [builder, batch, installer, uninstaller] = await Promise.all([
  readFile(new URL('../windows/build-windows-client-release.ps1', import.meta.url), 'utf8'),
  readFile(new URL('../windows/build-windows-client-release-batch.ps1', import.meta.url), 'utf8'),
  readFile(new URL('../windows/release/Install-LocalWindowsClient.ps1', import.meta.url), 'utf8'),
  readFile(new URL('../windows/release/Uninstall-SecureTransmissionVpnClient.ps1', import.meta.url), 'utf8'),
]);

test('single-device builder preserves its default path and exposes a hash-bound reusable payload seam', () => {
  assert.match(builder, /\[string\]\$PreparedPayloadPath = ''/u);
  assert.match(builder, /\[string\]\$CompiledPayloadOutputPath = ''/u);
  assert.match(builder, /\[switch\]\$PreserveExistingReleaseArtifacts/u);
  assert.match(builder, /if \(\[string\]::IsNullOrWhiteSpace\(\$PreparedPayloadPath\)\) \{[\s\S]*Publish-SingleFileProject[\s\S]*Publish-JavaClientUi[\s\S]*\}\s*else \{[\s\S]*Import-CompiledPayloadBundle/u);
  assert.match(builder, /secure-transmission\.windows-client\.compiled-payload\.v1/u);
  assert.match(builder, /Get-CompiledPayloadSetSha256/u);
  assert.match(builder, /Prepared compiled payload artifact verification failed/u);
  assert.match(builder, /Assert-AuthenticodeSigner[\s\S]*prepared compiled payload publisher does not match/iu);
  assert.match(builder, /if \(-not \$PreserveExistingReleaseArtifacts\) \{\s*Remove-PreviousLocalReleaseArtifacts/u);
  assert.match(builder, /\[int\]\$BrokerPort = 9444/u);
  assert.match(builder, /\[int\]\$ControlPlanePort = 8443/u);
  assert.match(builder, /\$publicApiBaseUri = "https:\/\/\$\{PinnedServerName\}:\$\{ControlPlanePort\}\/api\/v1\/"/u);
  assert.match(builder, /\$brokerApiBaseUri = "https:\/\/\$\{BrokerServerName\}:\$\{BrokerPort\}\/api\/v1\/"/u);
  assert.match(builder, /broker\s*=\s*\[ordered\]@\{\s*apiBaseUri = \$brokerApiBaseUri/u);
  assert.match(builder, /role = 'deviceEnrollment'[\s\S]*?port = \$ControlPlanePort/u);
  assert.match(builder, /role = 'certificateRenewal'[\s\S]*?port = \$BrokerPort/u);
  assert.match(builder, /certificateLifecycle\s*=\s*\[ordered\]@\{\s*apiBaseUri = \$publicApiBaseUri/u);
  assert.match(builder, /\[string\[\]\]\$GatewayEndpoint = @\(\)/u);
  assert.match(builder, /tunnelGatewayEndpoints = @\(\$resolvedGatewayEndpoints\)/u);
  assert.match(builder, /\[switch\]\$AuthoritativeDns/u);
  assert.match(installer, /Authoritative DNS is required; the installer will not add or change/u);
  assert.match(builder, /\[string\]\$DeviceIssuingTrustAnchorPath = ''/u);
  assert.match(builder, /device-issuing-ca\.cer/u);
  assert.match(builder, /admissionServerTrustAnchorSha256 = \$tunnelCaSha256/u);
  assert.match(builder, /maximumClientPackageBytes = 256MB/u);
  assert.match(builder, /registration limit of 1\.\.4096/u);
  assert.match(builder, /requiredDotnetSdkVersion = '10\.0\.302'/u);
  assert.match(builder, /less than ten minutes[\s\S]*reuse the already verified compiled payload/u);
  assert.match(installer, /Assert-AuthoritativeDnsResolution/u);
  assert.match(installer, /NoHostsFile = \$true/u);
  assert.match(installer, /trust-anchor-ownership\.v1/u);
  assert.match(installer, /Rollback-CommissioningTrustAnchors/u);
  assert.match(uninstaller, /Read-TrustAnchorOwnership/u);
  assert.match(uninstaller, /Remove-OwnedTrustAnchors/u);
  assert.match(uninstaller, /refusing ambiguous[\s\S]*removal/u);
  assert.match(installer, /Assert-ControlPlaneReachable -Broker/u);
});

test('batch compiles once, creates collision-safe per-device releases, and never deletes prior output', () => {
  assert.match(batch, /\[ValidateCount\(1, 100\)\]/u);
  assert.match(batch, /BatchOutputRoot must be a new directory[\s\S]*existing outputs are never overwritten or deleted/u);
  assert.match(batch, /if \(\$index -eq 0\) \{\s*\$builderArguments\.CompiledPayloadOutputPath/u);
  assert.match(batch, /else \{\s*\$builderArguments\.PreparedPayloadPath/u);
  assert.match(batch, /PreserveExistingReleaseArtifacts = \$true/u);
  assert.match(batch, /ReleaseDiscriminator = \$discriminator/u);
  assert.match(batch, /\[int\]\$ControlPlanePort = 8443/u);
  assert.match(batch, /\[string\[\]\]\$GatewayEndpoint = @\(\)/u);
  assert.match(batch, /\[string\[\]\]\$BootstrapDnsAddress = @\(\)/u);
  assert.match(batch, /\[switch\]\$AuthoritativeDns/u);
  assert.match(batch, /\[string\]\$DeviceIssuingTrustAnchorPath = ''/u);
  assert.match(batch, /ControlPlanePort = \$ControlPlanePort/u);
  assert.match(batch, /GatewayEndpoint = \$GatewayEndpoint/u);
  assert.match(batch, /BootstrapDnsAddress = \$BootstrapDnsAddress/u);
  assert.match(batch, /\$builderArguments\.AuthoritativeDns = \$true/u);
  assert.match(batch, /\$builderArguments\.DeviceIssuingTrustAnchorPath/u);
  assert.match(batch, /payload_compile_count = 1/u);
  assert.match(builder, /compiled_payload_set_sha256 = \$compiledPayloadSetSha256/u);
  assert.match(batch, /The shared compiled payload changed during batch assembly/u);
  assert.match(batch, /releaseManifest\.compiled_payload_set_sha256 -cne/u);
  assert.match(batch, /package-registration-manifest\.json/u);
  assert.match(batch, /\.sha256\.txt/u);
  assert.doesNotMatch(batch, /\bRemove-Item\b/u);
  assert.doesNotMatch(batch, /\bPublish-SingleFileProject\b|\bPublish-JavaClientUi\b/u);
});

test('batch validates inventory and registers with file-sourced cookie and CSRF without retaining secrets', () => {
  assert.match(batch, /Batch commissioning records contain duplicate device identities/u);
  assert.match(batch, /secure-transmission\.local-windows-device-bootstrap\.v2/u);
  assert.match(batch, /'release_id'/u);
  assert.match(batch, /device_binding/u);
  assert.match(batch, /uninstall_key_verifier/u);
  assert.match(batch, /\[int\]\$AdmissionPort = 9445/u);
  assert.match(batch, /\[string\]\$ApplicationVip = '10\.80\.0\.10'/u);
  assert.match(batch, /ApplicationVip = \$ApplicationVip/u);
  assert.match(batch, /AdmissionPort = \$AdmissionPort/u);
  assert.match(batch, /demo-onboarding\/devices\/\$DeviceId\/package/u);
  assert.match(batch, /\[Net\.Cookie\]::new\('st_session', \$sessionToken/u);
  assert.match(batch, /'X-CSRF-Token' = \$Context\.CsrfToken/u);
  assert.match(batch, /Origin = \$Context\.Origin/u);
  assert.match(batch, /\$baseUri\.Scheme -cne 'https'/u);
  assert.match(batch, /\$baseUri\.GetLeftPart\(\[UriPartial\]::Authority\) \+ '\/api\/v1\/'/u);
  assert.match(batch, /BaseUri = \$normalizedBaseUri/u);
  assert.match(batch, /relative_path = \$RelativePath/u);
  assert.match(batch, /release_id = \$ReleaseId/u);
  assert.match(batch, /binding_sha256 = \$BindingSha256/u);
  assert.match(batch, /uninstall_key_version = \$UninstallKeyVersion/u);
  assert.match(batch, /sha256 = \$ExpectedSha256/u);
  assert.match(batch, /size_bytes = \$ExpectedBytes/u);
  assert.match(batch, /releaseManifest\.release_id -cne \$record\.ReleaseId/u);
  assert.match(batch, /releaseManifest\.uninstall_key_version/u);
  assert.match(batch, /verificationManifest\.package_upgrade_code/u);
  assert.doesNotMatch(batch, /Write-(?:Host|Output|Verbose|Information)[^\n]*(?:sessionToken|csrfToken|CsrfToken)/u);
  assert.doesNotMatch(batch, /devices\s*=\s*\$records/u);
  assert.doesNotMatch(batch, /bootstrap_authorization\s*=\s*\$authorization/u);
});

test('newly generated package copy uses PQC-grade architecture with evidence-gated hybrid status', () => {
  const packagingSource = `${builder}\n${batch}\n${installer}`;
  assert.match(builder, /PQC-GRADE ARCHITECTURE/u);
  assert.match(builder, /Hybrid-PQC capability status is evidence-gated/u);
  assert.match(installer, /Security profile: PQC-grade architecture/u);
  assert.match(installer, /Hybrid connection status requires fresh verified ML-KEM-768/u);
  assert.match(builder, /pqc_capability_evidence -ne\s*'fresh-independent-proof-required'/u);
  assert.doesNotMatch(packagingSource, /(?:NOT PQC|not PQC|LOCAL CLASSICAL|local classical|pqc=false)/u);
});

test('local commissioning preserves MSI SYSTEM ownership on the shared protected directory', () => {
  const functionStart = installer.indexOf('function Set-ProtectedDirectoryAcl');
  const functionEnd = installer.indexOf('function Remove-ExactTrustAnchor', functionStart);
  assert.notEqual(functionStart, -1);
  assert.notEqual(functionEnd, -1);
  const protectedDirectoryAcl = installer.slice(functionStart, functionEnd);

  assert.match(
    protectedDirectoryAcl,
    /\$security = Get-Acl -LiteralPath \$directory\.FullName[\s\S]*\$currentOwner = \$security\.GetOwner\(/u,
  );
  assert.match(
    protectedDirectoryAcl,
    /\$security\.SetAccessRuleProtection\(\$true, \$false\)[\s\S]*\$security\.RemoveAccessRuleSpecific\(\$existingRule\)/u,
  );
  assert.match(
    protectedDirectoryAcl,
    /if \(\$currentOwner -ne \$system\) \{\s*\$security\.SetOwner\(\$administrators\)\s*\}/u,
  );
  assert.doesNotMatch(protectedDirectoryAcl, /\.SetOwner\(\$system\)/u);
});
