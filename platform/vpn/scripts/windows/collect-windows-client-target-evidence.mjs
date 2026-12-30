#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const selfCheckDefinitions = [
  { name: 'configuration', args: (options) => ['--validate-config', options.configurationFile] },
  { name: 'wfp', args: (options) => ['--wfp-self-check', options.configurationFile] },
  { name: 'executable-inventory', args: (options) => ['--executable-inventory-self-check', options.configurationFile] },
  { name: 'service-context', args: (options) => ['--service-context-self-check', options.configurationFile] },
  { name: 'wts-session', args: (options) => ['--wts-session-self-check', options.configurationFile] },
  { name: 'tpm-key-lifecycle', args: (options) => ['--tpm-key-self-check', options.configurationFile] },
  {
    name: 'installer-manifest',
    args: (options) => ['--validate-installer-manifest', options.installerManifest, options.configurationFile],
  },
];

const clientAuthenticationEkuOid = '1.3.6.1.5.5.7.3.2';
const requiredExecutableEvidenceKeys = ['dnsResolverExecutable', 'serviceExecutable', 'tunnelTransportExecutable', 'uiExecutable'];

function sha256Hex(text) {
  return createHash('sha256').update(text ?? '', 'utf8').digest('hex');
}

function firstLine(text) {
  return (text ?? '').split(/\r?\n/u).find((line) => line.trim().length > 0)?.trim() ?? '';
}

function parseJsonOutput(result) {
  if (!commandSucceeded(result)) return undefined;
  try {
    return JSON.parse(result.stdout);
  } catch {
    return undefined;
  }
}

function arrayFromJson(value) {
  if (Array.isArray(value)) return value;
  if (value && typeof value === 'object') return [value];
  return [];
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function booleanOrUndefined(value) {
  return typeof value === 'boolean' ? value : undefined;
}

function parseDateTime(value) {
  if (!nonEmptyString(value)) return undefined;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed;
}

function stringArray(value) {
  if (Array.isArray(value)) return value.filter(nonEmptyString).map((item) => item.trim());
  if (nonEmptyString(value)) return [value.trim()];
  return [];
}

function subjectCommonNames(subject) {
  if (!nonEmptyString(subject)) return [];
  return [...subject.matchAll(/(?:^|,\s*)CN\s*=\s*([^,]+)/giu)].map((match) => match[1]?.trim()).filter(nonEmptyString);
}

function subjectAlternativeNameEntries(value) {
  if (!nonEmptyString(value)) return [];
  return value
    .split(/[\r\n,;]+/u)
    .map((item) => item.replace(/^(DNS Name|DNS|URI|URL|Uniform Resource Identifier)\s*=\s*/iu, '').trim())
    .filter(nonEmptyString);
}

function certificateHasClientAuthenticationEku(certificate) {
  const ekuOids = stringArray(certificate?.EnhancedKeyUsageOids);
  const ekuNames = stringArray(certificate?.EnhancedKeyUsageNames).map((item) => item.toLowerCase());
  return ekuOids.includes(clientAuthenticationEkuOid) || ekuNames.includes('client authentication');
}

function certificateHasDigitalSignatureKeyUsage(certificate) {
  const keyUsages = stringArray(certificate?.KeyUsages)
    .flatMap((item) => item.split(/[,;]+/u))
    .map((item) => item.replace(/[\s_-]+/gu, '').toLowerCase())
    .filter(nonEmptyString);
  return keyUsages.includes('digitalsignature');
}

function certificateIsEndEntity(certificate) {
  return booleanOrUndefined(certificate?.BasicConstraintsCertificateAuthority) === false;
}

function certificateChainIsTrusted(certificate) {
  return certificate?.ChainBuildSucceeded === true && stringArray(certificate?.ChainStatus).length === 0;
}

function certificateMatchesDeviceId(certificate, deviceId) {
  if (!nonEmptyString(deviceId)) return false;
  const normalizedDeviceId = deviceId.trim().toLowerCase();
  const deviceUris = new Set([
    `urn:secure-transmission:device:${normalizedDeviceId}`,
    `spiffe://secure-transmission/device/${normalizedDeviceId}`,
  ]);
  const candidates = [
    ...stringArray(certificate?.DnsNames),
    ...stringArray(certificate?.UriNames),
    ...stringArray(certificate?.UniformResourceIdentifiers),
    ...subjectAlternativeNameEntries(certificate?.SubjectAlternativeName),
    ...subjectCommonNames(certificate?.Subject),
  ].map((item) => item.toLowerCase());

  return candidates.some((candidate) => candidate === normalizedDeviceId || deviceUris.has(candidate));
}

function commandSucceeded(result) {
  return result?.exitCode === 0 && result?.timedOut !== true;
}

function redactCommandResult(result) {
  return {
    command: result.command,
    args: result.args,
    exitCode: result.exitCode,
    timedOut: result.timedOut,
    stdoutSha256: sha256Hex(result.stdout ?? ''),
    stderrSha256: sha256Hex(result.stderr ?? ''),
    stdoutBytes: Buffer.byteLength(result.stdout ?? '', 'utf8'),
    stderrBytes: Buffer.byteLength(result.stderr ?? '', 'utf8'),
  };
}

function parseArgs(argv) {
  const options = {
    outputDirectory: undefined,
    siteId: undefined,
    deviceId: undefined,
    timeoutMs: 10000,
    requireSelfChecks: false,
    serviceExecutable: undefined,
    uiExecutable: undefined,
    tunnelTransportExecutable: undefined,
    dnsResolverExecutable: undefined,
    configurationFile: undefined,
    installerManifest: undefined,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--output-directory') {
      index += 1;
      if (!argv[index]) throw new Error('--output-directory requires a path');
      options.outputDirectory = resolve(argv[index]);
    } else if (arg === '--site-id') {
      index += 1;
      if (!argv[index]) throw new Error('--site-id requires a value');
      options.siteId = argv[index];
    } else if (arg === '--device-id') {
      index += 1;
      if (!argv[index]) throw new Error('--device-id requires a value');
      options.deviceId = argv[index];
    } else if (arg === '--timeout-ms') {
      index += 1;
      const timeoutMs = Number(argv[index]);
      if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 120000) {
        throw new Error('--timeout-ms must be an integer from 1000 to 120000');
      }
      options.timeoutMs = timeoutMs;
    } else if (arg === '--require-self-checks') {
      options.requireSelfChecks = true;
    } else if (arg === '--service-executable') {
      index += 1;
      if (!argv[index]) throw new Error('--service-executable requires a path');
      options.serviceExecutable = argv[index];
    } else if (arg === '--ui-executable') {
      index += 1;
      if (!argv[index]) throw new Error('--ui-executable requires a path');
      options.uiExecutable = argv[index];
    } else if (arg === '--tunnel-transport-executable') {
      index += 1;
      if (!argv[index]) throw new Error('--tunnel-transport-executable requires a path');
      options.tunnelTransportExecutable = argv[index];
    } else if (arg === '--openvpn-executable') {
      throw new Error('--openvpn-executable is retired from production evidence; use --tunnel-transport-executable for the IKEv2/IPsec transport');
    } else if (arg === '--dns-resolver-executable') {
      index += 1;
      if (!argv[index]) throw new Error('--dns-resolver-executable requires a path');
      options.dnsResolverExecutable = argv[index];
    } else if (arg === '--configuration-file') {
      index += 1;
      if (!argv[index]) throw new Error('--configuration-file requires a path');
      options.configurationFile = argv[index];
    } else if (arg === '--installer-manifest') {
      index += 1;
      if (!argv[index]) throw new Error('--installer-manifest requires a path');
      options.installerManifest = argv[index];
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  if (!options.outputDirectory) throw new Error('--output-directory is required');
  if (!options.siteId) throw new Error('--site-id is required');
  if (!options.deviceId) throw new Error('--device-id is required');
  if (options.requireSelfChecks && (!options.serviceExecutable || !options.configurationFile || !options.installerManifest)) {
    throw new Error('--require-self-checks requires --service-executable, --configuration-file, and --installer-manifest');
  }

  return options;
}

async function execCommand(command, args, { timeoutMs }) {
  return await new Promise((resolveResult) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolveResult(result);
    };

    const child = execFile(command, args, { timeout: timeoutMs, windowsHide: true }, (error, stdout, stderr) => {
      finish({
        command,
        args,
        exitCode: typeof error?.code === 'number' ? error.code : 0,
        timedOut: error?.killed === true && error?.signal === 'SIGTERM',
        stdout,
        stderr,
      });
    });
    child.on('error', (error) => {
      finish({
        command,
        args,
        exitCode: -1,
        timedOut: false,
        stdout: '',
        stderr: error.message,
      });
    });
  });
}

function powershellJsonCommand(script) {
  return [
    'powershell.exe',
    [
      '-NoProfile',
      '-NonInteractive',
      '-ExecutionPolicy',
      'Bypass',
      '-Command',
      `$ErrorActionPreference = 'Stop'; & { ${script} } | ConvertTo-Json -Compress -Depth 6`,
    ],
  ];
}

async function runPowerShellJson(adapters, options, key, script) {
  const [command, args] = powershellJsonCommand(script);
  return [key, await adapters.runCommand(command, args, { timeoutMs: options.timeoutMs })];
}

async function collectInventoryCommands(options, adapters) {
  const entries = await Promise.all([
    runPowerShellJson(
      adapters,
      options,
      'computerInfo',
      "Get-ComputerInfo | Select-Object CsName,WindowsProductName,WindowsVersion,OsHardwareAbstractionLayer,OsArchitecture,CsManufacturer,CsModel,CsDomain,OsBuildNumber",
    ),
    runPowerShellJson(
      adapters,
      options,
      'tpm',
      "if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) { Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated,ManufacturerId,ManufacturerVersion,ManagedAuthLevel } else { [pscustomobject]@{ GetTpmAvailable = $false } }",
    ),
    runPowerShellJson(
      adapters,
      options,
      'secureBoot',
      "if (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) { [pscustomobject]@{ SecureBootEnabled = (Confirm-SecureBootUEFI) } } else { [pscustomobject]@{ ConfirmSecureBootUefiAvailable = $false } }",
    ),
    runPowerShellJson(
      adapters,
      options,
      'services',
      "Get-Service -Name BFE,IKEEXT,PolicyAgent,SecureTransmission* -ErrorAction SilentlyContinue | Select-Object Name,Status,StartType,ServiceType,CanStop",
    ),
    runPowerShellJson(
      adapters,
      options,
      'networkAdapters',
      "Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name,InterfaceDescription,Status,MacAddress,LinkSpeed,InterfaceGuid",
    ),
    runPowerShellJson(
      adapters,
      options,
      'routes',
      "Get-NetRoute -ErrorAction SilentlyContinue | Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric,Protocol,AddressFamily",
    ),
    runPowerShellJson(
      adapters,
      options,
      'dnsServers',
      "Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Select-Object InterfaceAlias,AddressFamily,ServerAddresses",
    ),
    runPowerShellJson(
      adapters,
      options,
      'wfpPolicy',
      "if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) { Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*Secure Transmission*' -or $_.Group -like '*Secure Transmission*' } | Select-Object DisplayName,Enabled,Direction,Action,Profile,PolicyStoreSourceType } else { [pscustomobject]@{ GetNetFirewallRuleAvailable = $false } }",
    ),
    runPowerShellJson(
      adapters,
      options,
      'localMachineCertificates',
      "Get-ChildItem Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue | ForEach-Object { $cert = $_; $san = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1; $keyUsage = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.15' } | Select-Object -First 1; $basicConstraints = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' } | Select-Object -First 1; $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new(); $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online; $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot; $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag; $chainBuildSucceeded = $chain.Build($cert); [pscustomobject]@{ Thumbprint = $cert.Thumbprint; Subject = $cert.Subject; Issuer = $cert.Issuer; NotBefore = $cert.NotBefore; NotAfter = $cert.NotAfter; HasPrivateKey = $cert.HasPrivateKey; EnhancedKeyUsageOids = @($cert.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId.Value }); EnhancedKeyUsageNames = @($cert.EnhancedKeyUsageList | ForEach-Object { $_.FriendlyName }); DnsNames = @($cert.DnsNameList | ForEach-Object { $_.Unicode }); SubjectAlternativeName = if ($san) { $san.Format($false) } else { $null }; KeyUsages = if ($keyUsage -and $keyUsage.PSObject.Properties['KeyUsages']) { @($keyUsage.KeyUsages.ToString() -split ',\\s*') } else { @() }; BasicConstraintsCertificateAuthority = if ($basicConstraints -and $basicConstraints.PSObject.Properties['CertificateAuthority']) { $basicConstraints.CertificateAuthority } else { $null }; ChainBuildSucceeded = $chainBuildSucceeded; ChainStatus = @($chain.ChainStatus | ForEach-Object { $_.Status.ToString() }) } }",
    ),
  ]);

  return Object.fromEntries(entries);
}

async function collectExecutableEvidence(options, adapters) {
  const executablePaths = [
    ['serviceExecutable', options.serviceExecutable],
    ['uiExecutable', options.uiExecutable],
    ['tunnelTransportExecutable', options.tunnelTransportExecutable],
    ['dnsResolverExecutable', options.dnsResolverExecutable],
  ].filter(([, path]) => Boolean(path));

  const results = {};
  for (const [key, path] of executablePaths) {
    const script =
      "param([string]$Path) " +
      "$hash = Get-FileHash -Algorithm SHA256 -LiteralPath $Path; " +
      "$sig = Get-AuthenticodeSignature -LiteralPath $Path; " +
      "[pscustomobject]@{ Path = $Path; Sha256 = $hash.Hash; SignatureStatus = [string]$sig.Status; SignerCertificateThumbprint = $sig.SignerCertificate.Thumbprint; SignerCertificateSubject = $sig.SignerCertificate.Subject }";
    results[key] = await adapters.runCommand(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script, path],
      { timeoutMs: options.timeoutMs },
    );
  }
  return results;
}

function deriveTargetHostFacts(commandMap) {
  const tpm = parseJsonOutput(commandMap.tpm);
  const secureBoot = parseJsonOutput(commandMap.secureBoot);
  const services = arrayFromJson(parseJsonOutput(commandMap.services));
  const computerInfo = parseJsonOutput(commandMap.computerInfo);
  const secureTransmissionServices = services
    .filter((item) => nonEmptyString(item?.Name) && /^SecureTransmission/iu.test(item.Name))
    .map((item) => ({
      name: item.Name,
      status: item.Status,
      startType: item.StartType,
      running: item.Status === 'Running',
      automatic: item.StartType === 'Automatic',
    }));
  const secureTransmissionClientServiceReady = secureTransmissionServices.some((item) =>
    /^SecureTransmission\.VpnClient$/iu.test(item.name) && item.running === true && item.automatic === true,
  );
  const bfeService = services.find((item) => item?.Name === 'BFE');
  const bfeServiceReady = bfeService?.Status === 'Running' && bfeService?.StartType === 'Automatic';

  return {
    computerInfoRecorded: Boolean(computerInfo),
    tpm: {
      present: booleanOrUndefined(tpm?.TpmPresent),
      ready: booleanOrUndefined(tpm?.TpmReady),
      enabled: booleanOrUndefined(tpm?.TpmEnabled),
      activated: booleanOrUndefined(tpm?.TpmActivated),
      getTpmAvailable: tpm?.GetTpmAvailable === false ? false : undefined,
    },
    secureBoot: {
      enabled: booleanOrUndefined(secureBoot?.SecureBootEnabled),
      confirmSecureBootUefiAvailable:
        secureBoot?.ConfirmSecureBootUefiAvailable === false ? false : undefined,
    },
    servicesRecorded: services.length > 0,
    bfeServiceReady,
    bfeService: bfeService
      ? {
          name: bfeService.Name,
          status: bfeService.Status,
          startType: bfeService.StartType,
          running: bfeService.Status === 'Running',
          automatic: bfeService.StartType === 'Automatic',
        }
      : undefined,
    secureTransmissionClientServiceReady,
    secureTransmissionServices,
  };
}

function targetHostPosturePasses(targetHostFacts) {
  return (
    targetHostFacts.computerInfoRecorded === true &&
    targetHostFacts.tpm.present === true &&
    targetHostFacts.tpm.ready === true &&
    targetHostFacts.secureBoot.enabled === true &&
    targetHostFacts.servicesRecorded === true &&
    targetHostFacts.bfeServiceReady === true &&
    targetHostFacts.secureTransmissionClientServiceReady === true
  );
}

function deriveNetworkWfpDnsFacts(commandMap) {
  const adapters = arrayFromJson(parseJsonOutput(commandMap.networkAdapters));
  const routes = arrayFromJson(parseJsonOutput(commandMap.routes));
  const dnsServers = arrayFromJson(parseJsonOutput(commandMap.dnsServers));
  const wfpPolicy = arrayFromJson(parseJsonOutput(commandMap.wfpPolicy));
  const secureTransmissionFirewallRules = wfpPolicy.filter(
    (item) => nonEmptyString(item?.DisplayName) || nonEmptyString(item?.Group),
  );

  return {
    networkAdaptersRecorded: adapters.length > 0,
    routesRecorded: routes.length > 0,
    dnsServersRecorded: dnsServers.length > 0,
    wfpPolicyRecorded: commandSucceeded(commandMap.wfpPolicy),
    secureTransmissionWfpRuleCount: secureTransmissionFirewallRules.length,
    protectedDnsInterfacesRecorded: dnsServers.some((item) =>
      Array.isArray(item?.ServerAddresses) ? item.ServerAddresses.length > 0 : nonEmptyString(item?.ServerAddresses),
    ),
  };
}

function deriveCertificateExecutableFacts(commandMap, executableCommandMap, now, deviceId) {
  const certificates = arrayFromJson(parseJsonOutput(commandMap.localMachineCertificates));
  const executableEvidence = summarizeCommandMap(executableCommandMap);
  const executableKeys = Object.keys(executableCommandMap).sort();
  const missingExecutableEvidence = requiredExecutableEvidenceKeys.filter((key) => !executableKeys.includes(key));
  const failedExecutables = Object.entries(executableEvidence)
    .filter(([, result]) => !result.passed)
    .map(([key]) => key);
  const signedExecutables = Object.entries(executableCommandMap).filter(([, result]) => {
    const parsed = parseJsonOutput(result);
    return parsed?.SignatureStatus === 'Valid' && nonEmptyString(parsed?.Sha256);
  });
  const unsignedExecutableEvidence = Object.entries(executableCommandMap)
    .filter(([, result]) => {
      const parsed = parseJsonOutput(result);
      return !(parsed?.SignatureStatus === 'Valid' && nonEmptyString(parsed?.Sha256));
    })
    .map(([key]) => key)
    .sort();
  const validPrivateKeyCertificates = certificates.filter((item) => {
    const notBefore = parseDateTime(item?.NotBefore);
    const notAfter = parseDateTime(item?.NotAfter);
    return item?.HasPrivateKey === true && notBefore instanceof Date && notAfter instanceof Date && notBefore <= now && now <= notAfter;
  });
  const clientAuthenticationCertificates = certificates.filter(certificateHasClientAuthenticationEku);
  const deviceBoundCertificates = certificates.filter((item) => certificateMatchesDeviceId(item, deviceId));
  const digitalSignatureCertificates = certificates.filter(certificateHasDigitalSignatureKeyUsage);
  const endEntityCertificates = certificates.filter(certificateIsEndEntity);
  const validClientAuthenticationDeviceCertificates = validPrivateKeyCertificates.filter(
    (item) => certificateHasClientAuthenticationEku(item) && certificateMatchesDeviceId(item, deviceId),
  );
  const validDeviceCertificateProfileCertificates = validClientAuthenticationDeviceCertificates.filter(
    (item) => certificateHasDigitalSignatureKeyUsage(item) && certificateIsEndEntity(item),
  );
  const trustedDeviceCertificateProfileCertificates = validDeviceCertificateProfileCertificates.filter(certificateChainIsTrusted);

  return {
    localMachineCertificateInventoryRecorded: commandSucceeded(commandMap.localMachineCertificates),
    localMachineCertificatesWithPrivateKeyCount: certificates.filter((item) => item?.HasPrivateKey === true).length,
    localMachineValidPrivateKeyCertificateCount: validPrivateKeyCertificates.length,
    localMachineClientAuthenticationCertificateCount: clientAuthenticationCertificates.length,
    localMachineDeviceBoundCertificateCount: deviceBoundCertificates.length,
    localMachineValidClientAuthenticationDeviceCertificateCount: validClientAuthenticationDeviceCertificates.length,
    localMachineDigitalSignatureCertificateCount: digitalSignatureCertificates.length,
    localMachineEndEntityCertificateCount: endEntityCertificates.length,
    localMachineValidDeviceCertificateProfileCount: validDeviceCertificateProfileCertificates.length,
    localMachineTrustedDeviceCertificateProfileCount: trustedDeviceCertificateProfileCertificates.length,
    requiredExecutableEvidence: requiredExecutableEvidenceKeys,
    executableEvidenceProvided: executableKeys,
    executableEvidenceComplete: executableKeys.length > 0 && failedExecutables.length === 0,
    allRequiredExecutableEvidenceProvided: missingExecutableEvidence.length === 0,
    missingExecutableEvidence,
    signedExecutableEvidenceCount: signedExecutables.length,
    signedExecutableEvidenceComplete: executableKeys.length > 0 && unsignedExecutableEvidence.length === 0,
    unsignedExecutableEvidence,
    failedExecutableEvidence: failedExecutables,
  };
}

function certificateExecutableFactsPass(facts) {
  return (
    facts.localMachineTrustedDeviceCertificateProfileCount > 0 &&
    facts.failedExecutableEvidence.length === 0 &&
    facts.allRequiredExecutableEvidenceProvided === true &&
    facts.signedExecutableEvidenceComplete === true
  );
}

async function collectSelfChecks(options, adapters) {
  if (!options.requireSelfChecks) return [];

  const checks = [];
  for (const definition of selfCheckDefinitions) {
    const result = await adapters.runCommand(options.serviceExecutable, definition.args(options), { timeoutMs: options.timeoutMs });
    checks.push({
      name: definition.name,
      ...redactCommandResult(result),
      passed: commandSucceeded(result),
    });
  }
  return checks;
}

function summarizeCommandMap(commandMap) {
  return Object.fromEntries(
    Object.entries(commandMap).map(([key, result]) => [
      key,
      {
        ...redactCommandResult(result),
        firstLine: firstLine(result.stdout),
        passed: commandSucceeded(result),
      },
    ]),
  );
}

export async function collectWindowsClientTargetEvidence(options, adapters = {}) {
  const effectiveAdapters = {
    runCommand: adapters.runCommand ?? execCommand,
    now: adapters.now ?? (() => new Date()),
  };

  const generatedAtUtc = effectiveAdapters.now().toISOString();
  const commandMap = await collectInventoryCommands(options, effectiveAdapters);
  const executableCommandMap = await collectExecutableEvidence(options, effectiveAdapters);
  const selfChecks = await collectSelfChecks(options, effectiveAdapters);
  const failedRequiredCommands = Object.entries(commandMap)
    .filter(([key, result]) =>
      ['computerInfo', 'tpm', 'secureBoot', 'services', 'networkAdapters', 'routes', 'dnsServers', 'wfpPolicy', 'localMachineCertificates'].includes(key) &&
      !commandSucceeded(result))
    .map(([, result]) => redactCommandResult(result));
  const failedSelfChecks = selfChecks.filter((item) => !item.passed);
  const targetHostFacts = deriveTargetHostFacts(commandMap);
  const certificateExecutableFacts = deriveCertificateExecutableFacts(commandMap, executableCommandMap, new Date(generatedAtUtc), options.deviceId);
  const result =
    failedRequiredCommands.length === 0 &&
    targetHostPosturePasses(targetHostFacts) &&
    failedSelfChecks.length === 0 &&
    certificateExecutableFactsPass(certificateExecutableFacts)
      ? 'pass'
      : 'fail';
  const context = {
    siteId: options.siteId,
    deviceId: options.deviceId,
    generated_at_utc: generatedAtUtc,
  };

  return {
    result,
    reports: {
      targetHostInventory: {
        kind: 'secure-transmission.windows-target-host-inventory.v1',
        ...context,
        computerInfoSha256: sha256Hex(commandMap.computerInfo.stdout),
        tpmSha256: sha256Hex(commandMap.tpm.stdout),
        secureBootSha256: sha256Hex(commandMap.secureBoot.stdout),
        servicesSha256: sha256Hex(commandMap.services.stdout),
        targetHostFacts,
        result: targetHostPosturePasses(targetHostFacts) ? 'pass' : 'fail',
        inventoryCommands: summarizeCommandMap({
          computerInfo: commandMap.computerInfo,
          tpm: commandMap.tpm,
          secureBoot: commandMap.secureBoot,
          services: commandMap.services,
        }),
        failed_required_commands: failedRequiredCommands,
        proof_boundary:
          'Read-only Windows target-host inventory. It hash-binds OS, TPM, Secure Boot, IKE/IPsec service posture, and Secure Transmission service posture without exporting private keys, PFX/PKCS#12 files, passwords, client bundles, tunnel profiles, or packet payloads.',
      },
      clientSelfCheckReport: {
        kind: 'secure-transmission.windows-client-self-check-report.v1',
        ...context,
        required: options.requireSelfChecks,
        expectedSelfChecks: selfCheckDefinitions.map((item) => item.name),
        selfChecks,
        failedSelfChecks: failedSelfChecks.map((item) => item.name),
        result: failedSelfChecks.length === 0 ? 'pass' : 'fail',
        proof_boundary:
          'Non-mutating Windows client self-check execution evidence. It stores exit codes, output hashes, and byte counts only; commissioned packet/leak tests, installer execution, and owner signatures remain separate live evidence.',
      },
      networkWfpDnsReport: {
        kind: 'secure-transmission.windows-network-wfp-dns-report.v1',
        ...context,
        networkAdaptersSha256: sha256Hex(commandMap.networkAdapters.stdout),
        routesSha256: sha256Hex(commandMap.routes.stdout),
        dnsServersSha256: sha256Hex(commandMap.dnsServers.stdout),
        wfpPolicySha256: sha256Hex(commandMap.wfpPolicy.stdout),
        networkWfpDnsFacts: deriveNetworkWfpDnsFacts(commandMap),
        networkCommands: summarizeCommandMap({
          networkAdapters: commandMap.networkAdapters,
          routes: commandMap.routes,
          dnsServers: commandMap.dnsServers,
          wfpPolicy: commandMap.wfpPolicy,
        }),
        proof_boundary:
          'Read-only Windows network/DNS posture evidence. It supports WFP/protected-DNS review by hash-binding adapter, route, and DNS server inventory; it does not prove traffic no-bypass without live packet/leak tests.',
      },
      certificateExecutableReport: {
        kind: 'secure-transmission.windows-certificate-executable-report.v1',
        ...context,
        localMachineCertificatesSha256: sha256Hex(commandMap.localMachineCertificates.stdout),
        executableEvidence: summarizeCommandMap(executableCommandMap),
        certificateExecutableFacts,
        executableEvidenceProvided: certificateExecutableFacts.executableEvidenceProvided,
        requiredExecutableEvidence: certificateExecutableFacts.requiredExecutableEvidence,
        missingExecutableEvidence: certificateExecutableFacts.missingExecutableEvidence,
        unsignedExecutableEvidence: certificateExecutableFacts.unsignedExecutableEvidence,
        failedExecutableEvidence: certificateExecutableFacts.failedExecutableEvidence,
        result: certificateExecutableFactsPass(certificateExecutableFacts) ? 'pass' : 'fail',
        proof_boundary:
          'Read-only certificate and executable evidence. It records LocalMachine certificate inventory hashes and executable hash/signature command hashes only; it never exports private keys, certificate bundles, PFX/PKCS#12 files, passwords, or installer secrets.',
      },
    },
  };
}

export async function writeWindowsClientTargetEvidence(options, collection, adapters = {}) {
  const effectiveAdapters = {
    mkdir: adapters.mkdir ?? mkdir,
    writeFile: adapters.writeFile ?? writeFile,
  };
  await effectiveAdapters.mkdir(options.outputDirectory, { recursive: true });

  const files = {
    targetHostInventory: 'windows-target-host-inventory.json',
    clientSelfCheckReport: 'windows-client-self-check-report.json',
    networkWfpDnsReport: 'windows-network-wfp-dns-report.json',
    certificateExecutableReport: 'windows-certificate-executable-report.json',
    summary: 'windows-client-target-evidence-summary.json',
  };

  await Promise.all([
    effectiveAdapters.writeFile(
      resolve(options.outputDirectory, files.targetHostInventory),
      `${JSON.stringify(collection.reports.targetHostInventory, null, 2)}\n`,
      'utf8',
    ),
    effectiveAdapters.writeFile(
      resolve(options.outputDirectory, files.clientSelfCheckReport),
      `${JSON.stringify(collection.reports.clientSelfCheckReport, null, 2)}\n`,
      'utf8',
    ),
    effectiveAdapters.writeFile(
      resolve(options.outputDirectory, files.networkWfpDnsReport),
      `${JSON.stringify(collection.reports.networkWfpDnsReport, null, 2)}\n`,
      'utf8',
    ),
    effectiveAdapters.writeFile(
      resolve(options.outputDirectory, files.certificateExecutableReport),
      `${JSON.stringify(collection.reports.certificateExecutableReport, null, 2)}\n`,
      'utf8',
    ),
  ]);

  const summary = {
    kind: 'secure-transmission.windows-client-target-evidence-collection.v1',
    generated_at_utc: collection.reports.targetHostInventory.generated_at_utc,
    siteId: options.siteId,
    deviceId: options.deviceId,
    result: collection.result,
    retainedEvidence: {
      targetHostInventory: files.targetHostInventory,
      clientSelfCheckReport: files.clientSelfCheckReport,
      networkWfpDnsReport: files.networkWfpDnsReport,
      certificateExecutableReport: files.certificateExecutableReport,
    },
    reportResults: {
      clientSelfCheckReport: collection.reports.clientSelfCheckReport.result,
      certificateExecutableReport: collection.reports.certificateExecutableReport.result,
    },
    proof_boundary:
      'Target Windows client evidence collection only. It provides retained read-only host, TPM/Secure Boot, service, self-check, network/DNS, certificate, and executable hash/signature evidence for production review; it does not replace signed MSI execution, packet/leak no-bypass testing, hostile-driver testing, production IdP/PKI execution, or owner signatures.',
  };

  await effectiveAdapters.writeFile(resolve(options.outputDirectory, files.summary), `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
  return {
    summary,
    files,
  };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const collection = await collectWindowsClientTargetEvidence(options);
  const written = await writeWindowsClientTargetEvidence(options, collection);
  console.log(JSON.stringify({ ...written.summary, output_directory: options.outputDirectory, files: written.files }));
  if (collection.result !== 'pass') process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(`${error?.code ?? error?.name ?? 'ERROR'}: ${error?.message ?? error}`);
    process.exitCode = 1;
  });
}
