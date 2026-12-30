import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import {
  collectWindowsClientTargetEvidence,
  writeWindowsClientTargetEvidence,
} from '../windows/collect-windows-client-target-evidence.mjs';

const fixedNow = new Date('2026-07-24T12:00:00.000Z');

function successfulCommand(command, args, stdout = '{"ok":true}') {
  return {
    command,
    args,
    exitCode: 0,
    timedOut: false,
    stdout,
    stderr: '',
  };
}

function createFakeRunner({
  failingSelfCheck,
  bfeServiceStatus = 'Running',
  bfeServiceStartType = 'Automatic',
  secureTransmissionServiceStatus = 'Running',
  secureTransmissionServiceStartType = 'Automatic',
  certificateNotBefore = '2026-07-01T00:00:00.000Z',
  certificateNotAfter = '2027-07-01T00:00:00.000Z',
  certificateSubject = 'CN=client-pc-01',
  certificateEnhancedKeyUsageOids = ['1.3.6.1.5.5.7.3.2'],
  certificateEnhancedKeyUsageNames = ['Client Authentication'],
  certificateDnsNames = ['client-pc-01'],
  certificateSubjectAlternativeName = 'DNS Name=client-pc-01',
  certificateKeyUsages = ['DigitalSignature'],
  certificateBasicConstraintsCertificateAuthority = false,
  certificateChainBuildSucceeded = true,
  certificateChainStatus = [],
  invalidExecutableRoles = [],
} = {}) {
  return async (command, args) => {
    if (command.endsWith('SecureTransmission.VpnClient.Service.exe')) {
      const checkName =
        args[0] === '--validate-config'
          ? 'configuration'
          : args[0] === '--wfp-self-check'
            ? 'wfp'
            : args[0] === '--executable-inventory-self-check'
              ? 'executable-inventory'
              : args[0] === '--service-context-self-check'
                ? 'service-context'
                : args[0] === '--wts-session-self-check'
                  ? 'wts-session'
                  : args[0] === '--tpm-key-self-check'
                    ? 'tpm-key-lifecycle'
                    : 'installer-manifest';
      if (checkName === failingSelfCheck) {
        return {
          command,
          args,
          exitCode: 17,
          timedOut: false,
          stdout: 'this output is hash-bound only',
          stderr: 'self-check failed',
        };
      }
      return successfulCommand(command, args, `{"check":"${checkName}","status":"pass"}`);
    }

    if (command === 'powershell.exe') {
      const script = args.join(' ');
      if (script.includes('Get-FileHash')) {
        const executablePath = args.at(-1);
        const executableRole =
          executablePath?.includes('SecureTransmission.VpnClient.Service.exe')
            ? 'serviceExecutable'
            : executablePath?.includes('SecureTransmission.VpnClient.Ui.exe')
              ? 'uiExecutable'
              : executablePath?.includes('SecureTransmission.IpsecClient.exe')
                ? 'tunnelTransportExecutable'
                : executablePath?.includes('SecureTransmission.ProtectedDns.exe')
                  ? 'dnsResolverExecutable'
                  : undefined;
        if (invalidExecutableRoles.includes(executableRole)) {
          return successfulCommand(
            command,
            args,
            `{"Sha256":"ABCDEF","SignatureStatus":"NotSigned","SignerCertificateThumbprint":null}`,
          );
        }
        return successfulCommand(command, args, '{"Sha256":"ABCDEF","SignatureStatus":"Valid","SignerCertificateThumbprint":"SIGNER"}');
      }
      if (script.includes('Get-ComputerInfo')) {
        return successfulCommand(command, args, '{"CsName":"CLIENT-PC-01","WindowsProductName":"Windows 11 Enterprise"}');
      }
      if (script.includes('Get-Tpm')) {
        return successfulCommand(
          command,
          args,
          '{"TpmPresent":true,"TpmReady":true,"TpmEnabled":true,"TpmActivated":true,"ManufacturerId":1229346816}',
        );
      }
      if (script.includes('Confirm-SecureBootUEFI')) {
        return successfulCommand(command, args, '{"SecureBootEnabled":true}');
      }
      if (script.includes('Get-Service')) {
        return successfulCommand(
          command,
          args,
          `[{"Name":"BFE","Status":"${bfeServiceStatus}","StartType":"${bfeServiceStartType}"},{"Name":"SecureTransmission.VpnClient","Status":"${secureTransmissionServiceStatus}","StartType":"${secureTransmissionServiceStartType}"}]`,
        );
      }
      if (script.includes('Get-NetAdapter')) {
        return successfulCommand(command, args, '[{"Name":"Ethernet","Status":"Up","InterfaceGuid":"{abc}"}]');
      }
      if (script.includes('Get-NetRoute')) {
        return successfulCommand(command, args, '[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet"}]');
      }
      if (script.includes('Get-DnsClientServerAddress')) {
        return successfulCommand(command, args, '[{"InterfaceAlias":"Ethernet","AddressFamily":2,"ServerAddresses":["10.60.0.53"]}]');
      }
      if (script.includes('Get-NetFirewallRule')) {
        return successfulCommand(
          command,
          args,
          '[{"DisplayName":"Secure Transmission tunnel permit","Enabled":true,"Direction":"Outbound","Action":"Allow"}]',
        );
      }
      if (script.includes('Cert:\\LocalMachine\\My')) {
        return successfulCommand(
          command,
          args,
          JSON.stringify([
            {
              Thumbprint: 'ABC123',
              Subject: certificateSubject,
              HasPrivateKey: true,
              NotBefore: certificateNotBefore,
              NotAfter: certificateNotAfter,
              EnhancedKeyUsageOids: certificateEnhancedKeyUsageOids,
              EnhancedKeyUsageNames: certificateEnhancedKeyUsageNames,
              DnsNames: certificateDnsNames,
              SubjectAlternativeName: certificateSubjectAlternativeName,
              KeyUsages: certificateKeyUsages,
              BasicConstraintsCertificateAuthority: certificateBasicConstraintsCertificateAuthority,
              ChainBuildSucceeded: certificateChainBuildSucceeded,
              ChainStatus: certificateChainStatus,
            },
          ]),
        );
      }
    }

    return successfulCommand(command, args);
  };
}

function options(outputDirectory) {
  return {
    outputDirectory,
    siteId: 'site-a',
    deviceId: 'client-pc-01',
    timeoutMs: 10000,
    requireSelfChecks: true,
    serviceExecutable: 'C:\\Program Files\\Secure Transmission\\SecureTransmission.VpnClient.Service.exe',
    uiExecutable: 'C:\\Program Files\\Secure Transmission\\SecureTransmission.VpnClient.Ui.exe',
    tunnelTransportExecutable: 'C:\\Program Files\\Secure Transmission\\SecureTransmission.IpsecClient.exe',
    dnsResolverExecutable: 'C:\\Program Files\\Secure Transmission\\SecureTransmission.ProtectedDns.exe',
    configurationFile: 'C:\\ProgramData\\Secure Transmission\\client-service.json',
    installerManifest: 'C:\\ProgramData\\Secure Transmission\\installer-evidence.json',
  };
}

test('Windows target evidence collector produces retained reports without secret bundles or raw command payloads', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner(),
    now: () => fixedNow,
  });
  assert.equal(collection.result, 'pass');
  assert.equal(collection.reports.targetHostInventory.kind, 'secure-transmission.windows-target-host-inventory.v1');
  assert.equal(collection.reports.clientSelfCheckReport.selfChecks.length, 7);
  assert.equal(collection.reports.clientSelfCheckReport.selfChecks.every((item) => item.stdoutSha256 && !('stdout' in item)), true);
  assert.equal(collection.reports.certificateExecutableReport.executableEvidenceProvided.length, 4);
  assert.equal(collection.reports.targetHostInventory.targetHostFacts.tpm.ready, true);
  assert.equal(collection.reports.targetHostInventory.targetHostFacts.bfeServiceReady, true);
  assert.equal(collection.reports.targetHostInventory.targetHostFacts.secureTransmissionClientServiceReady, true);
  assert.equal(collection.reports.targetHostInventory.result, 'pass');
  assert.equal(collection.reports.networkWfpDnsReport.networkWfpDnsFacts.secureTransmissionWfpRuleCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.allRequiredExecutableEvidenceProvided, true);
  assert.deepEqual(collection.reports.certificateExecutableReport.certificateExecutableFacts.missingExecutableEvidence, []);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.signedExecutableEvidenceCount, 4);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.signedExecutableEvidenceComplete, true);
  assert.deepEqual(collection.reports.certificateExecutableReport.certificateExecutableFacts.unsignedExecutableEvidence, []);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidPrivateKeyCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineClientAuthenticationCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineDeviceBoundCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidClientAuthenticationDeviceCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineDigitalSignatureCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineEndEntityCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidDeviceCertificateProfileCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineTrustedDeviceCertificateProfileCount, 1);

  const written = await writeWindowsClientTargetEvidence(options(outputDirectory), collection);
  assert.equal(written.summary.kind, 'secure-transmission.windows-client-target-evidence-collection.v1');
  assert.equal(written.summary.retainedEvidence.targetHostInventory, 'windows-target-host-inventory.json');
  assert.equal(written.summary.retainedEvidence.clientSelfCheckReport, 'windows-client-self-check-report.json');
  assert.equal(written.summary.retainedEvidence.networkWfpDnsReport, 'windows-network-wfp-dns-report.json');
  assert.equal(written.summary.retainedEvidence.certificateExecutableReport, 'windows-certificate-executable-report.json');

  const summaryText = await readFile(join(outputDirectory, 'windows-client-target-evidence-summary.json'), 'utf8');
  assert.doesNotMatch(summaryText, /pfx|pkcs#12|private-key|client-bundle|password-bundle|secret-bundle|raw-key|seed|exported-key/iu);
  const selfCheckText = await readFile(join(outputDirectory, 'windows-client-self-check-report.json'), 'utf8');
  assert.doesNotMatch(selfCheckText, /"stdout"\s*:/u);
  assert.doesNotMatch(selfCheckText, /"stderr"\s*:/u);
});

test('Windows target evidence collector fails closed when a required executable role is missing', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-exe-missing-'));
  const collectionOptions = options(outputDirectory);
  collectionOptions.dnsResolverExecutable = undefined;
  const collection = await collectWindowsClientTargetEvidence(collectionOptions, {
    runCommand: createFakeRunner(),
    now: () => fixedNow,
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.allRequiredExecutableEvidenceProvided, false);
  assert.deepEqual(collection.reports.certificateExecutableReport.certificateExecutableFacts.missingExecutableEvidence, [
    'dnsResolverExecutable',
  ]);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.signedExecutableEvidenceCount, 3);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.signedExecutableEvidenceComplete, true);
  assert.deepEqual(collection.reports.certificateExecutableReport.certificateExecutableFacts.unsignedExecutableEvidence, []);
});

test('Windows target evidence collector fails closed when a required executable signature is invalid', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-exe-unsigned-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner({ invalidExecutableRoles: ['dnsResolverExecutable'] }),
    now: () => fixedNow,
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.allRequiredExecutableEvidenceProvided, true);
  assert.deepEqual(collection.reports.certificateExecutableReport.certificateExecutableFacts.missingExecutableEvidence, []);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.signedExecutableEvidenceCount, 3);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.signedExecutableEvidenceComplete, false);
  assert.deepEqual(collection.reports.certificateExecutableReport.certificateExecutableFacts.unsignedExecutableEvidence, [
    'dnsResolverExecutable',
  ]);
});

test('Windows target evidence collector fails closed when the machine certificate is not currently valid', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-cert-expired-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner({ certificateNotAfter: '2026-01-01T00:00:00.000Z' }),
    now: () => fixedNow,
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineCertificatesWithPrivateKeyCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidPrivateKeyCertificateCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidClientAuthenticationDeviceCertificateCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidDeviceCertificateProfileCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineTrustedDeviceCertificateProfileCount, 0);
});

test('Windows target evidence collector fails closed when the machine certificate lacks client authentication EKU', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-cert-eku-fail-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner({
      certificateEnhancedKeyUsageOids: ['1.3.6.1.5.5.7.3.1'],
      certificateEnhancedKeyUsageNames: ['Server Authentication'],
    }),
    now: () => fixedNow,
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidPrivateKeyCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineClientAuthenticationCertificateCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidClientAuthenticationDeviceCertificateCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidDeviceCertificateProfileCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineTrustedDeviceCertificateProfileCount, 0);
});

test('Windows target evidence collector fails closed when the machine certificate is not bound to the commissioned device ID', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-cert-device-fail-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner({
      certificateSubject: 'CN=other-client',
      certificateDnsNames: ['other-client'],
      certificateSubjectAlternativeName: 'DNS Name=other-client',
    }),
    now: () => fixedNow,
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidPrivateKeyCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineClientAuthenticationCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineDeviceBoundCertificateCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidClientAuthenticationDeviceCertificateCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidDeviceCertificateProfileCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineTrustedDeviceCertificateProfileCount, 0);
});

test('Windows target evidence collector fails closed when the machine certificate lacks digital signature key usage', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-cert-key-usage-fail-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner({ certificateKeyUsages: ['KeyEncipherment'] }),
    now: () => fixedNow,
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidClientAuthenticationDeviceCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineDigitalSignatureCertificateCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidDeviceCertificateProfileCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineTrustedDeviceCertificateProfileCount, 0);
});

test('Windows target evidence collector fails closed when the machine certificate is a CA certificate', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-cert-ca-fail-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner({ certificateBasicConstraintsCertificateAuthority: true }),
    now: () => fixedNow,
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidClientAuthenticationDeviceCertificateCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineEndEntityCertificateCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidDeviceCertificateProfileCount, 0);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineTrustedDeviceCertificateProfileCount, 0);
});

test('Windows target evidence collector fails closed when the machine certificate chain is untrusted', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-cert-chain-fail-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner({
      certificateChainBuildSucceeded: false,
      certificateChainStatus: ['RevocationStatusUnknown'],
    }),
    now: () => fixedNow,
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.result, 'fail');
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineValidDeviceCertificateProfileCount, 1);
  assert.equal(collection.reports.certificateExecutableReport.certificateExecutableFacts.localMachineTrustedDeviceCertificateProfileCount, 0);
});

test('Windows target evidence collector fails closed when BFE is not automatic and running', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-bfe-fail-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner({ bfeServiceStartType: 'Manual' }),
    now: () => fixedNow,
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.targetHostInventory.result, 'fail');
  assert.equal(collection.reports.targetHostInventory.targetHostFacts.bfeServiceReady, false);
  assert.deepEqual(collection.reports.targetHostInventory.targetHostFacts.bfeService, {
    name: 'BFE',
    status: 'Running',
    startType: 'Manual',
    running: true,
    automatic: false,
  });
});

test('Windows target evidence collector fails closed when the VPN client service is not automatic and running', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-service-fail-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner({ secureTransmissionServiceStartType: 'Manual' }),
    now: () => fixedNow,
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.targetHostInventory.result, 'fail');
  assert.equal(collection.reports.targetHostInventory.targetHostFacts.secureTransmissionClientServiceReady, false);
  assert.deepEqual(collection.reports.targetHostInventory.targetHostFacts.secureTransmissionServices, [
    {
      name: 'SecureTransmission.VpnClient',
      status: 'Running',
      startType: 'Manual',
      running: true,
      automatic: false,
    },
  ]);
});

test('Windows target evidence collector fails closed when a required self-check fails', async () => {
  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-win-target-fail-'));
  const collection = await collectWindowsClientTargetEvidence(options(outputDirectory), {
    runCommand: createFakeRunner({ failingSelfCheck: 'wfp' }),
    now: () => fixedNow,
  });
  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.clientSelfCheckReport.result, 'fail');
  assert.deepEqual(collection.reports.clientSelfCheckReport.failedSelfChecks, ['wfp']);
});
