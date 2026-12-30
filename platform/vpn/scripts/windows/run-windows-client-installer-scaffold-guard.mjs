#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    outputPath: undefined,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--output') {
      index += 1;
      if (!argv[index]) throw new Error('--output requires a path');
      options.outputPath = resolve(argv[index]);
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
  installerProject: resolve(root, 'client', 'windows', 'installer', 'SecureTransmission.Client.Installer.wixproj'),
  bootstrapperProject: resolve(root, 'client', 'windows', 'installer', 'SecureTransmission.Client.Bootstrapper.wixproj'),
  packageWxs: resolve(root, 'client', 'windows', 'installer', 'Package.wxs'),
  bundleWxs: resolve(root, 'client', 'windows', 'installer', 'Bundle.wxs'),
  signingTargets: resolve(root, 'client', 'windows', 'installer', 'Signing.targets'),
  evidenceTemplate: resolve(root, 'client', 'windows', 'installer', 'installer-evidence.template.json'),
  installerReadme: resolve(root, 'client', 'windows', 'installer', 'README.md'),
  serviceManifestVerifier: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'WindowsInstallerEvidenceManifest.cs'),
  serviceProgram: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'Program.cs'),
  serviceRuntime: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'ClientServiceRuntime.cs'),
  deviceBindingVerifier: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'DeviceInstallationBinding.cs'),
  uninstallAuthorization: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'UninstallAuthorization.cs'),
  uninstallNetworkCleanup: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Service', 'UninstallNetworkStateCleanup.cs'),
  ipsecProgram: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.IpsecClient', 'Program.cs'),
  tunnelCoordinator: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Core', 'Tunnel', 'TunnelCoordinator.cs'),
  wfpCompiler: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Core', 'Tunnel', 'WfpKillSwitchRuleCompiler.cs'),
  wfpRuntime: resolve(root, 'client', 'windows', 'src', 'SecureTransmission.Client.Platform.Windows', 'Firewall', 'WindowsFilteringPlatformKillSwitch.cs'),
  releaseBuilder: resolve(root, 'scripts', 'windows', 'build-windows-client-release.ps1'),
  installHelper: resolve(root, 'scripts', 'windows', 'release', 'Install-LocalWindowsClient.ps1'),
  uninstallHelper: resolve(root, 'scripts', 'windows', 'release', 'Uninstall-SecureTransmissionVpnClient.ps1'),
  diagnosticHelper: resolve(root, 'scripts', 'windows', 'release', 'Diagnose-LocalWindowsClient.ps1'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'client',
    'windows',
    'test-evidence',
    `windows-client-installer-scaffold-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

const [
  installerProject,
  bootstrapperProject,
  packageWxs,
  bundleWxs,
  signingTargets,
  evidenceTemplateSource,
  installerReadme,
  serviceManifestVerifier,
  serviceProgram,
  serviceRuntime,
  deviceBindingVerifier,
  uninstallAuthorization,
  uninstallNetworkCleanup,
  ipsecProgram,
  tunnelCoordinator,
  wfpCompiler,
  wfpRuntime,
  releaseBuilder,
  installHelper,
  uninstallHelper,
  diagnosticHelper,
] = await Promise.all(Object.values(files).map((path) => readFile(path, 'utf8')));

const evidenceTemplate = JSON.parse(evidenceTemplateSource);

const allInstallerSource = [
  installerProject,
  bootstrapperProject,
  packageWxs,
  bundleWxs,
  signingTargets,
  evidenceTemplateSource,
  releaseBuilder,
  installHelper,
  uninstallHelper,
  diagnosticHelper,
].join('\n');

const processArgumentEscaperUses = [
  ...installHelper.matchAll(/ConvertTo-ProcessArgument -Value \(\[string\]\$_\)/gu),
].length;

const checks = [
  check('WiX package project is pinned and builds an MSI package', /Sdk="WixToolset\.Sdk\/6\.0\.0"/u.test(installerProject) && /<OutputType>Package<\/OutputType>/u.test(installerProject) && /<Platform>x64<\/Platform>/u.test(installerProject)),
  check('WiX bootstrapper project is pinned and builds a Burn bundle', /Sdk="WixToolset\.Sdk\/6\.0\.0"/u.test(bootstrapperProject) && /<OutputType>Bundle<\/OutputType>/u.test(bootstrapperProject) && /WixToolset\.BootstrapperApplications\.wixext/u.test(bootstrapperProject)),
  check('MSI is per-machine x64, blocks downgrades, and validates the replacement before removing the prior version', /Scope="perMachine"/u.test(packageWxs) && /<Platform>x64<\/Platform>/u.test(installerProject) && /Bitness="always64"/u.test(packageWxs) && /UpgradeCode="\$\(var\.PackageUpgradeCode\)"/u.test(packageWxs) && /<MajorUpgrade[\s\S]*DowngradeErrorMessage=[\s\S]*Schedule="afterInstallExecute"/u.test(packageWxs)),
  check('Personalized MSI upgrade families are device-specific and isolated from generic releases', /-p:PackageUpgradeCode=\$packageUpgradeCode/u.test(releaseBuilder) && /\$deviceId\.ToString\('D'\)\.ToUpperInvariant\(\)/u.test(releaseBuilder) && /Get-MsiProperty[\s\S]*'UpgradeCode'/u.test(releaseBuilder) && /PackageUpgradeCode=\$\(PackageUpgradeCode\)/u.test(installerProject)),
  check('MSI installs service as LocalSystem automatic with bounded recovery actions', /<ServiceInstall[\s\S]*Name="Secure Transmission VPN Client"[\s\S]*Start="auto"[\s\S]*Account="LocalSystem"/u.test(packageWxs) && /<util:ServiceConfig[\s\S]*FirstFailureActionType="restart"[\s\S]*SecondFailureActionType="restart"[\s\S]*ThirdFailureActionType="none"/u.test(packageWxs)),
  check('MSI controls service lifecycle on install, repair and uninstall', /<ServiceControl[\s\S]*Start="install"[\s\S]*Stop="both"[\s\S]*Remove="uninstall"[\s\S]*Wait="yes"/u.test(packageWxs)),
  check('MSI runs elevated WFP cleanup before uninstall removes binaries', /Id="SecureTransmissionWfpUninstallCleanup"[\s\S]*FileRef="SecureTransmissionClientServiceExe"[\s\S]*ExeCommand="--wfp-uninstall-cleanup"[\s\S]*Execute="deferred"[\s\S]*Impersonate="no"[\s\S]*Return="check"/u.test(packageWxs) && /Action="SecureTransmissionWfpUninstallCleanup"[\s\S]*Before="RemoveFiles"[\s\S]*REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE/u.test(packageWxs)),
  check('MSI hides the key-file property and authorizes removal before stopping the service', /Id="SECURETRANSMISSIONUNINSTALLKEYFILE"[^>]*Hidden="yes"[^>]*Secure="yes"/u.test(packageWxs) && /SetSecureTransmissionUninstallAuthorizationData[\s\S]*--authorize-uninstall/gu.test(packageWxs) && /Action="SecureTransmissionVerifyUninstallAuthorization"[\s\S]*Before="StopServices"[\s\S]*REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE/u.test(packageWxs)),
  check('Device-bound MSI directs removal through the signed key-prompt helper', /GenericPreEnrollment\) = false[\s\S]*<Property Id="ARPNOREMOVE" Value="1"/u.test(packageWxs) && /Id="UninstallHelper"[\s\S]*Uninstall-SecureTransmissionVpnClient\.ps1/u.test(packageWxs) && /Name="Uninstall Secure Transmission VPN Client"/u.test(packageWxs)),
  check('MSI verifies its embedded device identity and installed binding after files stage and before service installation', /SetSecureTransmissionVerifyInstallDeviceBindingData[\s\S]*--verify-install-device-binding[\s\S]*\$\(var\.PackageUpgradeCode\)/u.test(packageWxs) && /Id="SecureTransmissionVerifyInstallDeviceBinding"[\s\S]*ExeCommand="\[CustomActionData\]"[\s\S]*Execute="deferred"/u.test(packageWxs) && /Action="SetSecureTransmissionVerifyInstallDeviceBindingData"[\s\S]*After="InstallFiles"[\s\S]*Action="SecureTransmissionVerifyInstallDeviceBinding"[\s\S]*After="SetSecureTransmissionVerifyInstallDeviceBindingData"[\s\S]*Condition="NOT Installed"/u.test(packageWxs) && /device-install-binding\.json/u.test(packageWxs) && /device_install_package_identity_mismatch/u.test(deviceBindingVerifier)),
  check('MSI separates Program Files binaries from protected ProgramData state', /ProgramFiles64Folder/u.test(packageWxs) && /CommonAppDataFolder/u.test(packageWxs) && /SecureTransmission\.VpnClient\.Service\.exe/u.test(packageWxs) && /SecureTransmission\.VpnClient\.Ui\.exe/u.test(packageWxs) && /installer-evidence\.json/u.test(packageWxs)),
  check('MSI creates a Start Menu shortcut for the user-facing Windows client UI', /ProgramMenuFolder/u.test(packageWxs) && /ClientUiStartMenuShortcut/u.test(packageWxs) && /Secure Transmission VPN Client/u.test(packageWxs) && /SecureTransmission\.VpnClient\.Ui\.exe/u.test(packageWxs)),
  check('ProgramData ACL authoring restricts mutation to SYSTEM and Administrators', /<util:PermissionEx User="SYSTEM" GenericAll="yes"/u.test(packageWxs) && /<util:PermissionEx User="Administrators" GenericAll="yes"/u.test(packageWxs)),
  check('IKEv2/IPsec transport executable is an explicit installer input', /Ikev2IpsecClientExecutable/u.test(packageWxs) && /SecureTransmission\.IpsecClient\.exe/u.test(packageWxs)),
  check('Burn bundle chains the MSI as a vital per-machine package', /<MsiPackage[\s\S]*SourceFile="\$\(var\.MsiPackagePath\)"[\s\S]*ForcePerMachine="yes"[\s\S]*Vital="yes"/u.test(bundleWxs)),
  check('Signing target requires certificate-store thumbprint and SHA-256 timestamped Authenticode signing', /AuthenticodeCertificateThumbprint/u.test(signingTargets) && /signtool\.exe/u.test(signingTargets) && /\/fd SHA256/u.test(signingTargets) && /\/td SHA256/u.test(signingTargets) && /\/tr/u.test(signingTargets) && /\/sha1/u.test(signingTargets)),
  check('Unsigned installer builds are explicitly opt-in and unsuitable for production', /EnableUnsignedInstallerBuild/u.test(installerProject) && /EnableUnsignedInstallerBuild/u.test(bootstrapperProject) && /EnableUnsignedInstallerBuild/u.test(signingTargets)),
  check('Release builder forces fresh WiX rebuild and asserts MSI ProductVersion', /--no-incremental/u.test(releaseBuilder) && /-t:Rebuild/u.test(releaseBuilder) && /function Get-MsiProperty/u.test(releaseBuilder) && /MSI ProductVersion does not match/u.test(releaseBuilder)),
  check('Release builder runs the pinned Java project with strict dependency verification outside OneDrive caches', /& \$gradleWrapper[\s\S]*--project-dir \$javaClientRoot[\s\S]*--project-cache-dir \$projectCache[\s\S]*--dependency-verification strict/u.test(releaseBuilder) && /\.gradle-project-cache/u.test(releaseBuilder)),
  check('Release builder rejects invalid adapters and validates generated config with the shipping service parser', /\$adapterStatusAccepted/u.test(releaseBuilder) && /adapterEvidence\.transport -ne 'ikev2-ipsec'/u.test(releaseBuilder) && /function Invoke-ServiceConfigContentValidation/u.test(releaseBuilder) && /--validate-config-content/u.test(releaseBuilder) && /configuration failed semantic/u.test(releaseBuilder)),
  check('Release builder binds protected application FQDN, VIP and port', /application_vip = \$ApplicationVip/u.test(releaseBuilder) && /fqdn = \$ApplicationFqdn/u.test(releaseBuilder) && /port = \$ApplicationPort/u.test(releaseBuilder)),
  check('Local install helper quotes paths for UAC relaunch and msiexec', /function ConvertTo-ProcessArgument/u.test(installHelper) && processArgumentEscaperUses >= 2 && /Start-Process[\s\S]*-FilePath \$powerShell[\s\S]*-ArgumentList \$argumentLine[\s\S]*-Verb RunAs/u.test(installHelper) && /Start-Process[\s\S]*System32\\msiexec\.exe[\s\S]*-ArgumentList \$argumentLine[\s\S]*-Wait[\s\S]*-PassThru/u.test(installHelper)),
  check('Local install helper uses the MSI major-upgrade transaction for installed versions', /function Write-InstalledClientUpgradePlan/u.test(installHelper) && /function Get-InstalledProducts/u.test(installHelper) && /MSI major-upgrade transaction/u.test(installHelper) && !/function Remove-StaleInstalledClient/u.test(installHelper) && !/uninstall-stale-/u.test(installHelper)),
  check('Local install helper repairs stale Secure Transmission hosts pins', /function Set-ControlPlaneHostsEntry/u.test(installHelper) && /removedStaleMappings/u.test(installHelper) && /remainingNames/u.test(installHelper) && /Updated stale \$ServerName hosts mapping/u.test(installHelper) && /Clear-DnsClientCache/u.test(installHelper) && !/The hosts file maps \{0\} to \{1\}; expected \{2\}/u.test(installHelper)),
  check('Uninstall helper accepts the six-digit key only through a protected transient file', /Read-Host 'Uninstall key' -AsSecureString/u.test(uninstallHelper) && /\$secureKey\.Length -ne 6/u.test(uninstallHelper) && /SECURETRANSMISSIONUNINSTALLKEYFILE/u.test(uninstallHelper) && /Uninstall Input/u.test(uninstallHelper) && /Remove-Item -LiteralPath \$keyInputPath -Force -ErrorAction Stop/u.test(uninstallHelper) && !/PtrToStringBSTR|Remove-Item[^\n]*ErrorAction SilentlyContinue|\[(?:string|SecureString)\]\$UninstallKey/u.test(uninstallHelper)),
  check('Uninstall authorization is device-bound, rate-limited and consumes key input', /secure-transmission\.device-uninstall\.v1\\0/u.test(uninstallAuthorization) && /RequiredIterations = 310_000/u.test(uninstallAuthorization) && /MaximumFailures = 5/u.test(uninstallAuthorization) && /FileOptions\.DeleteOnClose/u.test(uninstallAuthorization) && /EnsureKeyInputDeleted/u.test(uninstallAuthorization)),
  check('Uninstall restores both DNS families and removes the IKE profile and process even after command failure', /foreach \(var family in new\[\] \{ "ipv4", "ipv6" \}\)[\s\S]*firstFailure/u.test(serviceRuntime) && /var profileRemoved = await TryRemoveProfileAsync[\s\S]*var terminated = await TerminateManagedProcessesAsync[\s\S]*return \(profileRemoved, terminated\)/u.test(uninstallNetworkCleanup) && /DnsResetToDhcp/u.test(uninstallNetworkCleanup) && /TunnelProfileRemoved/u.test(uninstallNetworkCleanup) && /Remove-VpnConnection/u.test(ipsecProgram)),
  check('Break-glass cleanup is LocalSystem-only and audited', /--wfp-break-glass-cleanup/u.test(serviceProgram) && /EnsureLocalSystemUninstallContext/u.test(serviceProgram) && /AppendBreakGlassAudit/u.test(serviceProgram)),
  check('Local install helper commissions package config and restores protected ACL', /function Update-ClientConfiguration/u.test(installHelper) && /certificateThumbprintSha256/u.test(installHelper) && /cngKeyName/u.test(installHelper) && /function Set-ProtectedFileAcl/u.test(installHelper) && /SetAccessRuleProtection\(\$true, \$false\)/u.test(installHelper) && /LocalSystemSid/u.test(installHelper) && /BuiltinAdministratorsSid/u.test(installHelper) && evidenceTemplate.configurationFile?.mutatingAccessRestrictedToSystemAndAdministrators === true),
  check('Local install helper reuses existing device certificates with shape-tolerant EKU OID parsing', /function Get-CertificateEnhancedKeyUsageOidValues/u.test(installHelper) && /EnhancedKeyUsageList/u.test(installHelper) && /1\.3\.6\.1\.5\.5\.7\.3\.2/u.test(installHelper) && /ContainsKey\(\$candidateText\)/u.test(installHelper) && !/ObjectId\.Value/u.test(installHelper)),
  check('Local install helper validates service configuration before service start', /pre-enrollment configuration semantic and ACL validation/u.test(installHelper) && /configuration semantic and ACL validation/u.test(installHelper) && /'--validate-config', \$configPath/u.test(installHelper) && /installer evidence manifest validation/u.test(installHelper) && /'--validate-installer-manifest'/u.test(installHelper) && /signed executable inventory validation/u.test(installHelper) && /Invoke-ServiceCheck[\s\S]*Start-AndVerifyService/u.test(installHelper)),
  check('Local install helper captures diagnostics when Start-Service throws', /try\s*\{\s*Restart-CommissionedService\s*\}\s*catch\s*\{\s*Write-ServiceStartupDiagnostics -Phase 'service start failure'\s*throw/u.test(installHelper)),
  check('Local install helper captures IPC probe stderr without terminating the secure-startup retry loop', /function Test-ServiceIpcReadiness[\s\S]*ProcessStartInfo[\s\S]*RedirectStandardOutput = \$true[\s\S]*RedirectStandardError = \$true[\s\S]*WaitForExit\(5000\)[\s\S]*return \$completed -and \$process\.ExitCode -eq 0/u.test(installHelper) && !/& \$serviceExe\s*`\s*'--ipc-readiness-self-check'/u.test(installHelper)),
  check('Local install helper captures diagnostics when the IPC readiness probe itself throws', /try\s*\{\s*\$ipcReady = Wait-ServiceIpcReadiness[\s\S]*\}\s*catch\s*\{\s*Write-ServiceStartupDiagnostics -Phase 'IPC readiness probe failure'\s*throw/u.test(installHelper)),
  check('Service authority is derived from the process token instead of an effective thread identity', /OpenProcessToken/u.test(wfpRuntime) && /GetTokenInformation/u.test(wfpRuntime) && /processUser\.Equals\(localSystem\)/u.test(wfpRuntime) && /HasEnabledTokenGroup\(processToken, administrators\)/u.test(wfpRuntime) && !/WindowsIdentity\.GetCurrent/u.test(wfpRuntime)),
  check('WFP managed-filter enumeration explicitly accepts every filter action type', /FWPM_FILTER_ENUM_TEMPLATE0[\s\S]*actionMask\s*=\s*uint\.MaxValue[\s\S]*FwpmFilterCreateEnumHandle0/u.test(wfpRuntime)),
  check('Installer and diagnostics run the signed read-only WFP enumeration preflight', /WFP managed-filter enumeration preflight[\s\S]*--wfp-enumeration-self-check[\s\S]*Start-AndVerifyService/u.test(installHelper) && /wfpEnumeration[\s\S]*--wfp-enumeration-self-check/u.test(diagnosticHelper) && /ProbeManagedFilterEnumeration/u.test(serviceProgram)),
  check('Service executable exposes signed WFP uninstall cleanup command', /--wfp-uninstall-cleanup/u.test(serviceProgram) && /RemoveManagedObjectsForUninstallAsync/u.test(wfpRuntime) && /RemoveManagedProviderObjects/u.test(wfpRuntime) && /FwpmProviderDeleteByKey0/u.test(wfpRuntime) && /FwpmSubLayerDeleteByKey0/u.test(wfpRuntime)),
  check('WFP uninstall verifies zero residual filters, sublayer and provider before commit', /ResidualFilterCount/u.test(wfpRuntime) && /ProviderStillInstalled/u.test(wfpRuntime) && /SubLayerStillInstalled/u.test(wfpRuntime) && /Managed WFP objects remain after uninstall cleanup/u.test(wfpRuntime)),
  check('Managed filter generation uses versioned provider data and leaves classification context empty', /class WfpFilterProviderData[\s\S]*STWFPGEN[\s\S]*providerData\s*=\s*new FWP_BYTE_BLOB/u.test(wfpRuntime) && /filter->rawContext\s*!=\s*0/u.test(wfpRuntime) && !/filter\.rawContext\s*=/u.test(wfpRuntime)),
  check('Installer and diagnostics validate every WFP filter in an aborted transaction before service start', /WFP complete policy transaction\/rollback preflight[\s\S]*--wfp-policy-transaction-self-check[\s\S]*Start-AndVerifyService/u.test(installHelper) && /wfpPolicyTransaction[\s\S]*--wfp-policy-transaction-self-check/u.test(diagnosticHelper) && /ProbePolicyTransaction/u.test(serviceProgram) && /AddValidationFilter/u.test(wfpRuntime) && /AbortTransactionChecked/u.test(wfpRuntime)),
  check('WFP policy uses an exact tunnel interface instead of an unsupported outbound IPsec flag', /permit-tunnel-interface-/u.test(wfpCompiler) && /WfpConditionKind\.InterfaceIndex/u.test(wfpCompiler) && !/IpsecSecured|IS_IPSEC_SECURED|permit-ipsec-secured/u.test(wfpCompiler + wfpRuntime)),
  check('WFP rollback preflight validates disconnected and connected policy shapes', /disconnectedPolicy\s*=\s*policy with \{ TunnelInterfaceIndex = 0 \}[\s\S]*connectedPolicy\s*=\s*policy with \{ TunnelInterfaceIndex = 1 \}[\s\S]*WfpKillSwitchRuleCompiler\.Compile\(disconnectedPolicy\)[\s\S]*WfpKillSwitchRuleCompiler\.Compile\(connectedPolicy\)/u.test(wfpRuntime)),
  check('Tunnel lifecycle applies evidence-bound WFP before DNS and restores base WFP before teardown', /TunnelInterfaceIndex\s*=\s*evidence\.InterfaceIndex[\s\S]*ApplyFailClosedAsync\(connectedPolicy[\s\S]*InspectFailClosedAsync\([\s\S]*connectedPolicy[\s\S]*_dns\.EnableAsync/u.test(tunnelCoordinator) && /_dns\.DisableAsync[\s\S]*RestoreDisconnectedProtectionAsync[\s\S]*_tunnel\.DisconnectAsync/u.test(tunnelCoordinator)),
  check('WFP health reconciliation tracks the active runtime policy', /class WfpProtectionReconciler\s*:\s*IWfpController[\s\S]*_activePolicy\s*=\s*policy[\s\S]*var activePolicy\s*=\s*_activePolicy/u.test(serviceRuntime)),
  check('WTS session authorization reads the token user SID without managed token reconstruction', /ReadTokenUserSidForTest\(token\)/u.test(serviceRuntime) && /GetTokenInformation/u.test(serviceRuntime) && !/new WindowsIdentity\(token\.DangerousGetHandle\(\)\)/u.test(serviceRuntime)),
  check('Permanent service startup failures record evidence and stop the SCM lifetime cleanly', /catch \(ServiceConfigurationException exception\)[\s\S]*TryWriteFatalStartupEvent\(exception\.SafeCode\)[\s\S]*TryStopAfterPermanentStartupFailureAsync\(host\)/u.test(serviceProgram) && /host\.StopAsync\(deadline\.Token\)/u.test(serviceProgram)),
  check('Local install helper leaves WTS probing to the LocalSystem service context', !/--wts-session-self-check/u.test(installHelper) && /active session discovery will be verified from the LocalSystem/u.test(installHelper) && /Start-AndVerifyService/u.test(installHelper)),
  check('Local install helper requires dynamic WTS IPC and proves readiness with an authenticated protocol transaction', /windowsWtsActiveSessions/u.test(installHelper) && /--ipc-readiness-self-check/u.test(installHelper) && /authenticated/u.test(installHelper) && /GetStatus readiness transaction/u.test(installHelper) && !/function Set-ClientSessionDiscoveryMode/u.test(installHelper) && !/falling back to the captured static Windows session/u.test(installHelper) && !/Test-Path -LiteralPath \$pipePath/u.test(installHelper) && /sessionDiscoveryMode = 'windowsWtsActiveSessions'/u.test(releaseBuilder)),
  check('Local install helper captures SID and session when already elevated', /'-File', \$PSCommandPath/u.test(installHelper) && /function Assert-InteractiveIdentity/u.test(installHelper) && /InteractiveUserSid -notmatch/u.test(installHelper) && /InteractiveSessionId -lt 1/u.test(installHelper)),
  check('Diagnostic helper avoids PowerShell 5.1 ArgumentList.Add and reports missing service', /\$startInfo\.Arguments\s*=/u.test(diagnosticHelper) && /ConvertTo-ProcessArgument -Value/u.test(diagnosticHelper) && !/\.ArgumentList\.Add/u.test(diagnosticHelper) && /exists = \$false/u.test(diagnosticHelper)),
  check('Diagnostic helper reports configured LAN TCP reachability separately from native IKEv2 state', /function Get-NetworkSnapshot/u.test(diagnosticHelper) && /controlTcp8443Reachable/u.test(diagnosticHelper) && /expectedControlAddress/u.test(diagnosticHelper) && /function Get-VpnSnapshot/u.test(diagnosticHelper) && /nativeIkev2 =/u.test(diagnosticHelper)),
  check('Diagnostic helper enumerates pipe names passively and performs a protocol-level IPC self-check', /function Test-NamedPipeEnumerated/u.test(diagnosticHelper) && /Get-ChildItem -LiteralPath/u.test(diagnosticHelper) && /--ipc-readiness-self-check/u.test(diagnosticHelper) && !/function Test-NamedPipeVisible/u.test(diagnosticHelper)),
  check('Diagnostic helper records service-specific exit and fatal runtime evidence', /serviceSpecificExitCode/u.test(diagnosticHelper) && /Secure Transmission service failure/u.test(diagnosticHelper) && /Secure Transmission fatal startup/u.test(diagnosticHelper) && /local-diagnostic\.v6/u.test(diagnosticHelper)),
  check('Local helper rejects its self-signed package before elevation under Smart App Control enforcement', /function Assert-ApplicationControlCompatibility/u.test(installHelper) && /VerifiedAndReputablePolicyState/u.test(installHelper) && /State -eq 1/u.test(installHelper) && /Do not disable Smart App Control/u.test(installHelper) && /Assert-PackageIntegrity\s+Assert-ApplicationControlCompatibility\s+if/u.test(installHelper)),
  check('Local helper only stops a transcript that started and only reports logs that exist', /commissioningTranscriptStarted = \$false/u.test(installHelper) && /function Stop-CommissioningTranscript/u.test(installHelper) && /Start-Transcript[\s\S]*commissioningTranscriptStarted = \$true/u.test(installHelper) && /Test-Path -LiteralPath \$commissioningLogPath -PathType Leaf/u.test(installHelper) && /Test-Path -LiteralPath \$logPath -PathType Leaf/u.test(installHelper) && !/Stop-Transcript -ErrorAction SilentlyContinue/u.test(installHelper)),
  check('Diagnostics capture Smart App Control policy and classify Code Integrity enforcement evidence', /function Get-ApplicationControlSnapshot/u.test(diagnosticHelper) && /verifiedAndReputablePolicyState/u.test(diagnosticHelper) && /smartAppControlMode/u.test(diagnosticHelper) && /3077 \{ 'application_control_enforcement_block' \}/u.test(diagnosticHelper) && /local-diagnostic\.v6/u.test(diagnosticHelper)),
  check('Release and installer documentation require Microsoft-trusted RSA signing without disabling Smart App Control', /Microsoft Trusted Root Program/u.test(releaseBuilder) && /Do not disable Smart App Control/u.test(releaseBuilder) && /Microsoft Trusted\s+Root Program/u.test(installerReadme) && /Never disable Smart App Control/u.test(installerReadme)),
  check('Local development signing retries transient file locks', /for \(\$attempt = 1; \$attempt -le 8; \$attempt\+\+\)/u.test(releaseBuilder) && /\$isFileLock/u.test(releaseBuilder) && /InnerException -is \[IO\.IOException\]/u.test(releaseBuilder) && /Start-Sleep -Seconds 2/u.test(releaseBuilder)),
  check('Local development signing clears read-only jpackage output before modifying Authenticode data', /function Set-LocalDevAuthenticodeSignature[\s\S]*Get-Item -LiteralPath \$Path -Force[\s\S]*\$file\.IsReadOnly = \$false[\s\S]*Could not clear the read-only attribute before signing/u.test(releaseBuilder)),
  check('Installer scaffold contains no private-key/PFX/password input parameter', !/(?:PfxPath|Pkcs12Path|PfxPassword|CertificatePassword|PrivateKeyPath|PrivateKeyFile|BEGIN [A-Z ]*PRIVATE KEY)/iu.test(allInstallerSource)),
  check('Installer evidence template has the service, config, WFP, update and uninstall sections', hasExactKeys(evidenceTemplate, ['schemaVersion', 'productName', 'productVersion', 'packageSha256', 'packagePublisherSha256Thumbprint', 'executableInventory', 'service', 'configurationFile', 'wfp', 'update', 'uninstall'])),
  check('Installer evidence template requires LocalSystem automatic service and protected configuration ACL', evidenceTemplate.service?.account === 'LocalSystem' && evidenceTemplate.service?.startType === 'Automatic' && evidenceTemplate.configurationFile?.ownerRestrictedToSystemOrAdministrators === true && evidenceTemplate.configurationFile?.mutatingAccessRestrictedToSystemAndAdministrators === true),
  check('Installer evidence states the implemented WFP pre-IPC readiness boundary', evidenceTemplate.wfp?.persistentProviderAndSublayerCreatedBeforeIpcReadiness === true && !Object.hasOwn(evidenceTemplate.wfp ?? {}, 'persistentProviderAndSublayerCreatedBeforeServiceStart')),
  check('Installer evidence template requires signed update and authorized complete network cleanup', evidenceTemplate.update?.packageSignatureRequired === true && evidenceTemplate.update?.manifestSignatureRequired === true && evidenceTemplate.update?.rollbackKeepsFailClosedUntilPreviousPolicyVerified === true && evidenceTemplate.uninstall?.requiresElevatedSignedUninstaller === true && evidenceTemplate.uninstall?.requiresPerDeviceSixDigitAdministratorKey === true && evidenceTemplate.uninstall?.storesOnlySaltedUninstallKeyVerifier === true && evidenceTemplate.uninstall?.validatesKeyBeforeStoppingService === true && evidenceTemplate.uninstall?.rateLimitsFailedKeyAttempts === true && evidenceTemplate.uninstall?.resetsIpv4AndIpv6DnsToDhcp === true && evidenceTemplate.uninstall?.removesManagedIkev2ProfileAndProcesses === true && evidenceTemplate.uninstall?.verifiesNoManagedWfpObjectsRemain === true && evidenceTemplate.uninstall?.failsClosedOnPartialFailure === true),
  check('Installer README states certificate-store/HSM signing and forbids PFX/password/seed material', /certificate-store thumbprint or HSM-backed provider/u.test(installerReadme) && /Do not use PFX,\s+PKCS#12,\s+private-key files,\s+certificate passwords,\s+OTPs,\s+tokens,\s+seeds/u.test(installerReadme)),
  check('Runtime service manifest verifier validates installer evidence against commissioned client config', /ValidateFile/u.test(serviceManifestVerifier) && /EnsureNoForbiddenSecretMaterial/u.test(serviceManifestVerifier) && /PackageSignatureRequired/u.test(serviceManifestVerifier) && /RequiresElevatedSignedUninstaller/u.test(serviceManifestVerifier)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const outputPath = options.outputPath ?? defaultOutputPath();
const evidence = {
  kind: 'secure-transmission.windows-client-installer-scaffold-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    check_count: checks.length,
    failed_checks: checks.filter((item) => !item.passed).length,
    has_msi_project: true,
    has_burn_project: true,
    unsigned_build_requires_explicit_opt_in: /EnableUnsignedInstallerBuild/u.test(signingTargets),
    forbidden_private_key_or_pfx_input_paths: 0,
  },
  checks,
  result,
  proof_boundary:
    'Static Windows installer scaffold guard. It proves the repository contains WiX MSI/Burn authoring and fail-closed signing hooks for the Windows client. It does not build, sign, install, repair, roll back, uninstall, verify Authenticode, validate WFP/IKEv2/IPsec on target hardware, or replace commissioned acceptance evidence.',
  evidence_file: outputPath,
};

await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');

if (result !== 'pass') {
  console.error(JSON.stringify(evidence, null, 2));
  process.exitCode = 1;
} else {
  console.log(JSON.stringify(evidence));
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function hasExactKeys(value, expectedKeys) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const actual = Object.keys(value).sort();
  const expected = [...expectedKeys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}
