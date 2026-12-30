import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'entropy-key-rotation-acceptance.example.json'),
    outputPath: undefined,
    requireNoSentinels: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--contract') {
      index += 1;
      if (!argv[index]) throw new Error('--contract requires a path');
      options.contractPath = resolve(argv[index]);
    } else if (arg === '--output') {
      index += 1;
      if (!argv[index]) throw new Error('--output requires a path');
      options.outputPath = resolve(argv[index]);
    } else if (arg === '--require-no-sentinels') {
      options.requireNoSentinels = true;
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
  contract: options.contractPath,
  productCharter: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  pqProfile: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  pkiQrng: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  strongSwanArchitecture: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  pqcArchitecture: resolve(root, 'Docs', 'ARCHITECTURE.md'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
  manifestWriter: resolve(root, 'scripts', 'assurance', 'write-demo-evidence-manifest.ps1'),
  manifestVerifier: resolve(root, 'scripts', 'assurance', 'verify-demo-evidence-manifest.ps1'),
  localProofPack: resolve(root, 'scripts', 'assurance', 'run-local-proof-pack.ps1'),
  gatewayAckRotationGate: resolve(root, 'scripts', 'assurance', 'run-gateway-ack-rotation-gate.mjs'),
  firewallGatewayAckRotationGate: resolve(root, 'scripts', 'assurance', 'run-firewall-gateway-ack-rotation-gate.mjs'),
  vpnHaTrafficGuard: resolve(root, 'scripts', 'assurance', 'run-vpn-ha-traffic-acceptance-guard.mjs'),
  windowsReleaseGuard: resolve(root, 'scripts', 'windows', 'run-windows-client-release-acceptance-guard.mjs'),
  productionDossier: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `entropy-key-rotation-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function countTrue(record) {
  return Object.values(record ?? {}).filter(Boolean).length;
}

function requireTrue(record, names) {
  return names.every((name) => record?.[name] === true);
}

function sameSet(actual, expected) {
  return Array.isArray(actual)
    && actual.length === expected.length
    && expected.every((value) => actual.includes(value));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return record !== null
    && typeof record === 'object'
    && !Array.isArray(record)
    && sameSet(Object.keys(record), expectedKeys);
}

function hasUniqueValues(values) {
  return Array.isArray(values) && new Set(values).size === values.length;
}

function hasExactlyValues(values, expected) {
  return Array.isArray(values)
    && values.length === expected.length
    && hasUniqueValues(values)
    && expected.every((value) => values.includes(value));
}

function retainedArtifactLooksLikeForbiddenKeyMaterial(name) {
  return /(?:^|[-_.])(pfx|privatekey|private-key|password|bundle-password|raw-qrng-(?:key|seed)|direct-qrng-(?:key|seed)|dummy-seed-(?:material|used|use))(?:[-_.]|$)/iu.test(String(name));
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  productCharter,
  pqProfile,
  pkiQrng,
  endToEndGuide,
  strongSwanArchitecture,
  pqcArchitecture,
  kubernetesReadme,
  status,
  manifestWriter,
  manifestVerifier,
  localProofPack,
  gatewayAckRotationGate,
  firewallGatewayAckRotationGate,
  vpnHaTrafficGuard,
  windowsReleaseGuard,
  productionDossier,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.productCharter, 'utf8'),
  readFile(files.pqProfile, 'utf8'),
  readFile(files.pkiQrng, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.strongSwanArchitecture, 'utf8'),
  readFile(files.pqcArchitecture, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.manifestWriter, 'utf8'),
  readFile(files.manifestVerifier, 'utf8'),
  readFile(files.localProofPack, 'utf8'),
  readFile(files.gatewayAckRotationGate, 'utf8'),
  readFile(files.firewallGatewayAckRotationGate, 'utf8'),
  readFile(files.vpnHaTrafficGuard, 'utf8'),
  readFile(files.windowsReleaseGuard, 'utf8'),
  readFile(files.productionDossier, 'utf8'),
]);

let contract;
try {
  contract = JSON.parse(contractSource);
} catch (error) {
  throw new Error(`entropy/key-rotation acceptance contract is not valid JSON: ${error.message}`);
}

const cryptoClaims = [
  'productNotMarketedAsQuantumEncrypted',
  'externalClaimSaysHybridPostQuantumResistantKeyEstablishment',
  'tls13Required',
  'x25519MlKem768RequiredForHybridProfile',
  'aes256GcmRequired',
  'classicalOnlyDowngradeRejected',
  'targetStrongSwanIkev2BuildReviewed',
  'targetIpsecXfrmPacketPathRecorded',
];
const fileKeys = [
  'contract',
  'productCharter',
  'pqProfile',
  'pkiQrng',
  'endToEndGuide',
  'kubernetesReadme',
  'status',
  'manifestWriter',
  'manifestVerifier',
  'localProofPack',
  'gatewayAckRotationGate',
  'firewallGatewayAckRotationGate',
  'vpnHaTrafficGuard',
  'windowsReleaseGuard',
  'strongSwanArchitecture',
  'pqcArchitecture',
  'productionDossier',
];
const topLevelKeys = [
  'kind',
  'site',
  'cryptoClaimAcceptanceRequired',
  'entropySourceAcceptanceRequired',
  'rotationAndRekeyAcceptanceRequired',
  'retainedEvidenceArtifacts',
];
const entropyRequirements = [
  'productionUsesApprovedOsOrOpenSslDrbg',
  'qrngIsOptionalAdditionalEntropySourceOnly',
  'qrngOutputHealthTestedAndConditioned',
  'qrngMixedWithPlatformEntropyBeforeDrbg',
  'rawQrngOutputNeverUsedDirectlyAsKeysOrSeeds',
  'dummySeedNeverAllowedInProduction',
  'qrngFailureAlarmsAndFallsBackWithoutRepeatingKeys',
  'caKeyGenerationBlockedDuringUnresolvedEntropyIncident',
  'entropyValidationReferencesNistSp80090bOrSiteEquivalent',
];
const rotationRequirements = [
  'tunnelTimerRekeyEvidenceRetained',
  'tunnelVolumeRekeyPolicyDefinedForProduction',
  'simultaneousRekeyLoadTestRequired',
  'gatewayAckKeyRotationOverlapAndRetiredKeyRejectionRequired',
  'firewallGatewayAckKeyRotationOverlapAndRetiredKeyRejectionRequired',
  'applicationTunnelAndFirewallSigningKeysDistinct',
  'deviceGatewayCertificatesRenewedBeforeTwoThirdsLifetime',
  'brokerCrlRotationAcrossTwoReadyReplicasRequired',
  'gatewayTokenRotationAndEmergencyRevocationRequired',
  'rollbackPreservesHighWaterAndPreventsKeyReuse',
];
const retainedEvidenceArtifacts = [
  'hybrid-pq-packet-path-result.json',
  'hybrid-pq-packet-path-verifier.log',
  'target-strongswan-ipsec-xfrm-packet-path-report.json',
  'classical-only-downgrade-rejection-report.json',
  'timer-rekey-and-volume-policy-under-load-report.json',
  'simultaneous-rekey-load-report.json',
  'gateway-ack-key-rotation-report.json',
  'firewall-gateway-ack-key-rotation-report.json',
  'broker-crl-two-replica-rotation-report.json',
  'certificate-renewal-before-two-thirds-lifetime-report.json',
  'gateway-token-rotation-revocation-report.json',
  'entropy-source-validation-report.json',
  'qrng-health-test-and-fallback-report.json',
  'dummy-seed-absence-review.json',
  'ca-key-generation-entropy-incident-policy.pdf',
  'production-crypto-claims-approval.pdf',
  'rollback-high-water-key-reuse-report.json',
  'signed-entropy-key-rotation-acceptance-report.pdf',
];
const retainedArtifacts = contract.retainedEvidenceArtifacts ?? [];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.entropy-key-rotation-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('checked file keys exactly match the entropy/key-rotation source contract', recordKeysMatchExactly(files, fileKeys)),
  check('contract top-level keys exactly match the entropy/key-rotation contract', recordKeysMatchExactly(contract, topLevelKeys)),
  check('crypto claim keys exactly match the entropy/key-rotation contract', recordKeysMatchExactly(contract.cryptoClaimAcceptanceRequired, cryptoClaims)),
  check('entropy source keys exactly match the entropy/key-rotation contract', recordKeysMatchExactly(contract.entropySourceAcceptanceRequired, entropyRequirements)),
  check('rotation and rekey keys exactly match the entropy/key-rotation contract', recordKeysMatchExactly(contract.rotationAndRekeyAcceptanceRequired, rotationRequirements)),
  check('all crypto claim requirements are retained', requireTrue(contract.cryptoClaimAcceptanceRequired, cryptoClaims)),
  check('all entropy source requirements are retained', requireTrue(contract.entropySourceAcceptanceRequired, entropyRequirements)),
  check('all rotation and rekey requirements are retained', requireTrue(contract.rotationAndRekeyAcceptanceRequired, rotationRequirements)),
  check('retained artifacts name every hybrid PQ, target IPsec/XFRM, downgrade, rekey, ACK rotation, CRL, certificate, entropy, QRNG, dummy-seed absence, CA entropy-incident, claims, rollback, and signed acceptance artifact exactly once', hasExactlyValues(retainedArtifacts, retainedEvidenceArtifacts)),
  check('retained entropy/key-rotation evidence does not name raw QRNG key/seed, dummy-seed use, PFX, password, or private-key bundle artifacts', !retainedArtifacts.some(retainedArtifactLooksLikeForbiddenKeyMaterial)),
  check('product charter forbids quantum-encrypted marketing and defines the approved claim', /must not be marketed as "quantum encrypted\.?"/u.test(productCharter) && /hybrid post-quantum-resistant key establishment/iu.test(productCharter)),
  check('product charter requires strict RFC 9370 ML-KEM-768 hybrid exchange and QRNG-as-entropy-source rules', /Strict hybrid classical plus ML-KEM-768 additional key exchange through\s+RFC 9370/u.test(productCharter) && /hard-coded, reused, or remotely shared "dummy seed" is prohibited/u.test(productCharter) && /conditioned, and mixed into the DRBG/u.test(productCharter)),
  check('strongSwan architecture retains IKEv2, ML-KEM/RFC 9370, AES-256-GCM, bounded rekey, and no silent PQ fallback', /IKEv2 only/u.test(strongSwanArchitecture) && /ML-KEM/u.test(strongSwanArchitecture) && /RFC 9370/u.test(strongSwanArchitecture) && /AES-256-GCM/u.test(strongSwanArchitecture) && /bounded IKE and Child SA lifetimes/u.test(strongSwanArchitecture) && /classical fallback must never be silently labelled PQ/u.test(strongSwanArchitecture)),
  check('PKI/QRNG guide keeps QRNG health policy, platform entropy mixing, and unresolved entropy incident restrictions', /Health tests and min-entropy monitoring/u.test(pkiQrng) && /Mix with platform entropy/u.test(pkiQrng) && /Do not generate CA keys during unresolved entropy incidents/u.test(pkiQrng)),
  check('end-to-end guide requires timer and simultaneous-load rekey evidence and forbids dummy or directly reused QRNG seed', /timer rekey evidence/u.test(endToEndGuide) && /dummy or directly\s+reused QRNG seed in production/u.test(endToEndGuide) && /simultaneous\s+rekey load/u.test(endToEndGuide)),
  check('Kubernetes operator README preserves the approved crypto claim boundary and QRNG/dummy-seed production restrictions', /hybrid post-quantum-resistant key\s+establishment, not production quantum-encrypted marketing/iu.test(kubernetesReadme) && /health-tested optional entropy source mixed into an approved DRBG/iu.test(kubernetesReadme) && /no dummy or\s+directly reused QRNG seed in production/iu.test(kubernetesReadme)),
  check('manifest writer verifies strongSwan/IPsec packet path, rekey-under-load, ACK rotations, and entropy/key-rotation acceptance', /packet_path_ipsec/u.test(manifestWriter) && /linux-xfrm-ipsec-stxfrm0/u.test(manifestWriter) && /rekey_under_load_required/u.test(manifestWriter) && /gatewayAckRotationResult/u.test(manifestWriter) && /firewallGatewayAckRotationResult/u.test(manifestWriter) && /entropyKeyRotationAcceptanceGuardResult/u.test(manifestWriter)),
  check('manifest verifier retains IPsec packet-path, rotation, and entropy/key-rotation artifact verification', /packet_path_ipsec/u.test(manifestVerifier) && /strongSwan XFRM target path/u.test(manifestVerifier) && /gateway_ack_rotation/u.test(manifestVerifier) && /firewall_gateway_ack_rotation/u.test(manifestVerifier) && /entropy_key_rotation_acceptance_guard/u.test(manifestVerifier)),
  check('local proof pack runs gateway/firewall acknowledgement-key rotation and entropy/key-rotation acceptance gates', /run-gateway-ack-rotation-gate\.mjs/u.test(localProofPack) && /run-firewall-gateway-ack-rotation-gate\.mjs/u.test(localProofPack) && /run-entropy-key-rotation-acceptance-guard\.mjs/u.test(localProofPack)),
  check('ACK rotation gates prove overlap and retired-key rejection', /retired_key_status/u.test(gatewayAckRotationGate) && /not currently trusted/u.test(gatewayAckRotationGate) && /old_key_overlap_status/u.test(firewallGatewayAckRotationGate) && /retired_old_key_status/u.test(firewallGatewayAckRotationGate)),
  check('VPN HA and Windows release guards retain rekey, reconnect, revocation, IPsec, and failover requirements', /timerRekeyUnderLoadReport/u.test(vpnHaTrafficGuard) && /reconnectStormReport/u.test(vpnHaTrafficGuard) && /IKEv2\/IPsec/u.test(windowsReleaseGuard) && /rekey/u.test(windowsReleaseGuard)),
  check('production dossier includes signed strongSwan/IPsec packet path and offline supply-chain evidence records', /strongSwanIpsecTargetPacketPathReport/u.test(productionDossier) && /offlineSupplyChainSignatureSbomReport/u.test(productionDossier)),
  check('PQC architecture keeps quantum-safe boundary, QRNG outage behavior, and no silent fallback explicit', /not a completed\s+all-communications PQC/u.test(pqcArchitecture) && /QRNG or the Trust Platform Is Unavailable/u.test(pqcArchitecture) && /never silently switch to a weaker profile/u.test(pqcArchitecture)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.entropy-key-rotation-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    crypto_claim_requirements: countTrue(contract.cryptoClaimAcceptanceRequired),
    entropy_source_requirements: countTrue(contract.entropySourceAcceptanceRequired),
    rotation_rekey_requirements: countTrue(contract.rotationAndRekeyAcceptanceRequired),
    retained_evidence_artifacts: retainedArtifacts.length,
    unique_retained_evidence_artifacts: new Set(retainedArtifacts).size,
    forbidden_key_material_retained_artifacts: retainedArtifacts.filter(retainedArtifactLooksLikeForbiddenKeyMaterial).length,
  },
  checks,
  result,
  proof_boundary:
    'Static local entropy/key-rotation acceptance evidence. It proves the shipped contracts, docs, proof pack, and manifest retain the hybrid-PQ claim boundary, QRNG-as-health-tested-entropy-source policy, production dummy-seed prohibition, tunnel rekey, signing/ACK/certificate/CRL/gateway-token rotation, and retained evidence requirements. It does not replace target strongSwan/IPsec/XFRM, QRNG validation, HSM/key ceremony, or live simultaneous-rekey load evidence.',
  evidence_file: outputPath,
};

await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(evidence, null, 2)}\n`);

if (result !== 'pass') {
  console.error(JSON.stringify(evidence, null, 2));
  process.exitCode = 1;
} else {
  console.log(JSON.stringify(evidence));
}
