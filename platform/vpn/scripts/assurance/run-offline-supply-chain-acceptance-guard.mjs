#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'offline-supply-chain-acceptance.example.json'),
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
  lockExample: resolve(root, 'deploy', 'kubernetes', 'offline', 'artifacts.lock.example.tsv'),
  verifyBundle: resolve(root, 'deploy', 'kubernetes', 'offline', 'verify-bundle.sh'),
  importImages: resolve(root, 'deploy', 'kubernetes', 'offline', 'import-images.sh'),
  installChart: resolve(root, 'deploy', 'kubernetes', 'offline', 'install-chart.sh'),
  chartValues: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.yaml'),
  chartSchema: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.schema.json'),
  chartHelpers: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', '_helpers.tpl'),
  dockerfile: resolve(root, 'Dockerfile'),
  serverPackage: resolve(root, 'server', 'package.json'),
  gatewayPackage: resolve(root, 'gateway-agent', 'package.json'),
  firewallPackage: resolve(root, 'firewall-reconciler', 'package.json'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
  versionPins: resolve(root, 'deploy', 'kubernetes', 'VERSION-PINS.md'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `offline-supply-chain-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function allTrue(object, keys) {
  return keys.every((key) => object?.[key] === true);
}

function countTrue(object) {
  return Object.values(object ?? {}).filter(Boolean).length;
}

function packageDeclaresNode22(source) {
  return /"engines"\s*:\s*\{[\s\S]*"node"\s*:\s*">=22\.0\.0"/u.test(source);
}

function hasUniqueValues(values) {
  return Array.isArray(values) && new Set(values).size === values.length;
}

function sameSet(actual, expected) {
  return actual.length === expected.length && expected.every((item) => actual.includes(item));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return record && sameSet(Object.keys(record).sort(), [...expectedKeys].sort());
}

function rowsHaveExactKeys(rows, expectedKeys) {
  return Array.isArray(rows) && rows.every((row) => recordKeysMatchExactly(row, expectedKeys));
}

function hasExactlyValues(values, expected) {
  return Array.isArray(values)
    && values.length === expected.length
    && hasUniqueValues(values)
    && expected.every((value) => values.includes(value));
}

function retainedArtifactLooksLikeForbiddenSecretMaterial(name) {
  return /(?:^|[-_.])(pfx|privatekey|private-key|password|bundle-password|raw-secret|secret-dump|signing-key|cosign-key|registry-credential|docker-password|npm-token)(?:[-_.]|$)/iu.test(String(name));
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  lockExample,
  verifyBundle,
  importImages,
  installChart,
  chartValues,
  chartSchema,
  chartHelpers,
  dockerfile,
  serverPackage,
  gatewayPackage,
  firewallPackage,
  kubernetesReadme,
  endToEndGuide,
  status,
  versionPins,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.lockExample, 'utf8'),
  readFile(files.verifyBundle, 'utf8'),
  readFile(files.importImages, 'utf8'),
  readFile(files.installChart, 'utf8'),
  readFile(files.chartValues, 'utf8'),
  readFile(files.chartSchema, 'utf8'),
  readFile(files.chartHelpers, 'utf8'),
  readFile(files.dockerfile, 'utf8'),
  readFile(files.serverPackage, 'utf8'),
  readFile(files.gatewayPackage, 'utf8'),
  readFile(files.firewallPackage, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.versionPins, 'utf8'),
]);

let contract;
try {
  contract = JSON.parse(contractSource);
} catch (error) {
  throw new Error(`offline supply-chain acceptance contract is not valid JSON: ${error.message}`);
}

const workloadNames = ['secure-transmission-api', 'secure-transmission-web', 'secure-transmission-firewall', 'secure-transmission-gateway'];
const topLevelKeys = [
  'kind',
  'releaseCandidate',
  'workloadImagesRequired',
  'offlineBundleEvidenceRequired',
  'signatureSbomProvenanceEvidenceRequired',
  'nodeRuntimeBaselineEvidenceRequired',
  'installRuntimeEvidenceRequired',
  'retainedEvidenceArtifacts',
];
const releaseCandidateKeys = [
  'releaseVersion',
  'sourceRevision',
  'acceptanceEvidenceId',
  'offlineBundleId',
  'approvedImageRegistry',
  'approvedNodeRuntimeVersion',
  'approvedNodeRuntimePackageDigest',
];
const workloadImageKeys = [
  'name',
  'lockName',
  'siteValuesKey',
  'requiresRuntimeDigestReference',
  'requiresCanonicalDigest',
  'requiresSignature',
  'requiresSbom',
  'requiresProvenance',
  'requiresVulnerabilityDecision',
];
const offlineBundleKeys = [
  'lockManifestCopiedFromReviewedTemplate',
  'noUnresolvedSentinelsInSiteLock',
  'allArtifactPayloadsSha256Verified',
  'allImagesHaveRuntimeReferenceAndCanonicalDigest',
  'projectImagesMatchSiteValuesDigestReferences',
  'kubeadmControlPlaneImagesResolvedAndLocked',
  'approvedCniBundleLocked',
  'chartArchiveLockedAndVerified',
  'offlineVerifierStoredInBundle',
  'importPerformedOnEveryNodeWithoutInternetPulls',
  'installUsesOnlyVerifiedLocalHelmAndChart',
  'bundleMediaChainOfCustodyRetained',
];
const signatureKeys = [
  'checksumManifestSignedByReleaseKey',
  'imageSignaturesVerifiedAgainstApprovedKey',
  'chartSignatureVerifiedAgainstApprovedKey',
  'sbomGeneratedForEveryProjectImage',
  'sbomGeneratedForNodeRuntimeAndOsPackages',
  'provenanceAttestationRetainedForEveryProjectImage',
  'vulnerabilityScanRetainedForEveryArtifact',
  'criticalAndHighFindingsResolvedOrExceptionApproved',
  'releaseApprovalBindsSourceRevisionToBundleId',
  'rebuildRecreatesSameDigestOrExplainsDifference',
];
const nodeRuntimeKeys = [
  'serverGatewayAndFirewallDeclareNode22OrNewer',
  'containerBaseNodeImagePinnedByDigest',
  'hostNodeRuntimePackagePinnedByDigest',
  'gatewayHostRuntimeMatchesApprovedBaseline',
  'firewallHostRuntimeMatchesApprovedBaseline',
  'nodeRuntimeVulnerabilityScanRetained',
  'npmCiUsesLockfilesInBuildPipeline',
  'productionNodesUseApprovedMirrorOrOfflinePackagesOnly',
];
const installRuntimeKeys = [
  'helmVersionPinned',
  'kubernetesVersionPinned',
  'containerdPackagePinned',
  'imagePullPolicyNever',
  'chartSchemaRejectsMutableWorkloadImageReferences',
  'productionValuesUseAcceptanceEvidenceId',
  'productionRenderRejectsPendingEvidence',
  'offlineInstallScriptVerifiesBundleBeforeUpgrade',
];
const retainedEvidenceArtifacts = [
  'artifacts.lock.tsv',
  'artifacts.lock.tsv.sig',
  'release-approval.json',
  'source-revision.txt',
  'bundle-chain-of-custody.pdf',
  'project-image-signature-verification.txt',
  'chart-signature-verification.txt',
  'sbom-index.spdx.json',
  'provenance-attestations.jsonl',
  'vulnerability-policy-report.json',
  'node-runtime-package-verification.txt',
  'node-runtime-vulnerability-report.json',
  'per-node-image-import-logs.tar.zst',
  'offline-install-chart.log',
  'production-render-validation.json',
  'supporting-version-pins.md',
];
const retainedArtifacts = contract.retainedEvidenceArtifacts ?? [];

const projectImageRows = workloadNames.every(
  (name) => new RegExp(`^image\\t${name}\\timages/${name.replace('secure-transmission-', 'secure-transmission-')}(?:-[a-z]+)?`, 'mu').test(lockExample)
    || new RegExp(`^image\\t${name}\\timages/${name.split('secure-transmission-')[1] === 'api' ? 'secure-transmission-api' : name}.oci.tar\\t`, 'mu').test(lockExample),
);

const checks = [
  check('checked file keys exactly match the offline supply-chain source contract', recordKeysMatchExactly(files, ['contract', 'lockExample', 'verifyBundle', 'importImages', 'installChart', 'chartValues', 'chartSchema', 'chartHelpers', 'dockerfile', 'serverPackage', 'gatewayPackage', 'firewallPackage', 'kubernetesReadme', 'endToEndGuide', 'status', 'versionPins'])),
  check('contract top-level keys exactly match the offline supply-chain contract', recordKeysMatchExactly(contract, topLevelKeys)),
  check('release candidate keys exactly match the offline supply-chain contract', recordKeysMatchExactly(contract.releaseCandidate, releaseCandidateKeys)),
  check('workload image rows contain only the exact offline supply-chain image contract keys', rowsHaveExactKeys(contract.workloadImagesRequired, workloadImageKeys)),
  check('workload image names exactly match the four project workloads', hasExactlyValues((contract.workloadImagesRequired ?? []).map((image) => image.name), workloadNames)),
  check('offline bundle evidence keys exactly match the locked offline bundle contract', recordKeysMatchExactly(contract.offlineBundleEvidenceRequired, offlineBundleKeys)),
  check('signature/SBOM/provenance evidence keys exactly match the release-integrity contract', recordKeysMatchExactly(contract.signatureSbomProvenanceEvidenceRequired, signatureKeys)),
  check('Node runtime baseline evidence keys exactly match the approved runtime contract', recordKeysMatchExactly(contract.nodeRuntimeBaselineEvidenceRequired, nodeRuntimeKeys)),
  check('install runtime evidence keys exactly match the offline install contract', recordKeysMatchExactly(contract.installRuntimeEvidenceRequired, installRuntimeKeys)),
  check('contract has expected kind', contract.kind === 'secure-transmission.offline-supply-chain-acceptance.v1'),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('release candidate records version, source revision, evidence ID, bundle ID, registry, and Node runtime baseline', ['releaseVersion', 'sourceRevision', 'acceptanceEvidenceId', 'offlineBundleId', 'approvedImageRegistry', 'approvedNodeRuntimeVersion', 'approvedNodeRuntimePackageDigest'].every((key) => typeof contract.releaseCandidate?.[key] === 'string' && contract.releaseCandidate[key].length > 0)),
  check('contract lists the four project workload images with digest, signature, SBOM, provenance, and vulnerability requirements', workloadNames.every((name) => contract.workloadImagesRequired?.some((image) => image.name === name && image.requiresRuntimeDigestReference === true && image.requiresCanonicalDigest === true && image.requiresSignature === true && image.requiresSbom === true && image.requiresProvenance === true && image.requiresVulnerabilityDecision === true))),
  check('offline bundle evidence requires locked artifacts, local import/install, no Internet pulls, and chain of custody', allTrue(contract.offlineBundleEvidenceRequired, offlineBundleKeys)),
  check('signature, SBOM, provenance, vulnerability, and release-approval evidence are required', allTrue(contract.signatureSbomProvenanceEvidenceRequired, signatureKeys)),
  check('Node runtime baseline evidence covers host and container runtime pins plus scans', allTrue(contract.nodeRuntimeBaselineEvidenceRequired, nodeRuntimeKeys)),
  check('install runtime evidence covers Helm/Kubernetes/containerd pins, Never pulls, digest schema, and production evidence ID', allTrue(contract.installRuntimeEvidenceRequired, installRuntimeKeys)),
  check('retained evidence names every lock, signature, release approval, custody, SBOM, provenance, vuln, Node runtime, import, install, render, and version-pin artifact exactly once', hasExactlyValues(retainedArtifacts, retainedEvidenceArtifacts)),
  check('retained offline supply-chain evidence does not name PFX, password, private-key, raw-secret, signing-key, registry credential, Docker password, or npm token artifacts', !retainedArtifacts.some(retainedArtifactLooksLikeForbiddenSecretMaterial)),
  check('offline lock template has expected columns and project image rows', /^# kind\tname\trelative-path\tsha256\truntime-reference\tcanonical-digest$/mu.test(lockExample) && projectImageRows),
  check('offline lock template includes Kubernetes, containerd, chart, project image, kubeadm image, and CNI rows', ['kubeadm-v1.36.3', 'kubelet-v1.36.3', 'kubectl-v1.36.3', 'containerd', 'secure-transmission-0.1.0', 'kube-apiserver', 'kube-controller-manager', 'kube-scheduler', 'kube-proxy', 'site-cni'].every((name) => lockExample.includes(name))),
  check('offline verifier rejects sentinels, unsafe paths, duplicate/missing required rows, symlink payloads, malformed SHA-256, missing artifacts, and checksum mismatch', /grep -n -F CHANGE_ME/u.test(verifyBundle) && /unsafe relative path/u.test(verifyBundle) && /duplicate artifact lock row/u.test(verifyBundle) && /required_artifact_rows/u.test(verifyBundle) && /required artifact lock row missing/u.test(verifyBundle) && /regular, non-symlink file/u.test(verifyBundle) && /SHA-256 must be 64 hex characters/u.test(verifyBundle) && /missing artifact/u.test(verifyBundle) && /checksum mismatch/u.test(verifyBundle)),
  check('offline verifier requires image runtime references and canonical sha256 digests', /if test "\$\{kind\}" = image/u.test(verifyBundle) && /runtime_reference/u.test(verifyBundle) && /canonical_digest/u.test(verifyBundle) && /invalid image digest length/u.test(verifyBundle)),
  check('offline image importer verifies bundle, requires root, imports with ctr, and readbacks locked digest', /verify-bundle\.sh/u.test(importImages) && /id -u/u.test(importImages) && /images import/u.test(importImages) && /images info "\$\{runtime_reference\}"/u.test(importImages) && /locked digest/u.test(importImages)),
  check('offline chart installer verifies bundle, binds site image references to the lock, and uses locked Helm/chart with atomic wait', /verify-bundle\.sh/u.test(installChart) && /site values contain unresolved sentinels/u.test(installChart) && /require_site_image_matches_lock/u.test(installChart) && /must exactly match locked runtime reference/u.test(installChart) && /must match locked canonical digest/u.test(installChart) && /require_site_image_matches_lock api secure-transmission-api/u.test(installChart) && /require_site_image_matches_lock web secure-transmission-web/u.test(installChart) && /require_site_image_matches_lock firewall secure-transmission-firewall/u.test(installChart) && /require_site_image_matches_lock gateway secure-transmission-gateway/u.test(installChart) && /tool" && \$2=="helm"/u.test(installChart) && /chart" && \$2=="secure-transmission-0\.1\.0"/u.test(installChart) && /--atomic/u.test(installChart) && /--wait-for-jobs/u.test(installChart)),
  check('Dockerfile pins Node and NGINX base images by digest', /^ARG NODE_BASE_IMAGE=node:22\.\d+\.\d+-alpine\d+\.\d+@sha256:[a-f0-9]{64}$/mu.test(dockerfile) && /^ARG NGINX_BASE_IMAGE=nginx:\d+\.\d+\.\d+-alpine\d+\.\d+@sha256:[a-f0-9]{64}$/mu.test(dockerfile)),
  check('server, gateway, and firewall packages declare Node 22 or newer', packageDeclaresNode22(serverPackage) && packageDeclaresNode22(gatewayPackage) && packageDeclaresNode22(firewallPackage)),
  check('Dockerfile uses npm ci lockfile installs', /COPY server\/package\.json server\/package-lock\.json/u.test(dockerfile) && /RUN npm ci --no-audit --no-fund/u.test(dockerfile)),
  check('chart values default to imagePullPolicy Never and digest placeholders', /^  pullPolicy: Never$/mu.test(chartValues) && workloadNames.every((name) => chartValues.includes(`${name}@sha256:CHANGE_ME`) || chartValues.includes(`${name.replace('secure-transmission-', 'secure-transmission/')}@sha256:CHANGE_ME_64_HEX`))),
  check('chart schema requires workload images by @sha256 digest and pullPolicy Never', /"pullPolicy": \{"const": "Never"\}/u.test(chartSchema) && /@sha256:\[a-f0-9\]\{64\}/u.test(chartSchema)),
  check('chart production guard requires commissioned evidence ID and rejects pending evidence', /deploymentStage "production"/u.test(chartHelpers) && /PENDING_ACCEPTANCE/u.test(chartHelpers) && /production requires a commissioned acceptance-evidence identifier/u.test(chartHelpers)),
  check('Kubernetes README requires offline bundle build, scan, sign, SBOM/provenance, signature verification, and no Internet pulls', /Never let a production node improvise versions or download during install/u.test(kubernetesReadme) && /Scan,?\s+sign, and produce SBOM\/provenance evidence/iu.test(kubernetesReadme) && /verify signatures, provenance,\s+SBOMs, and vulnerability policy/iu.test(kubernetesReadme) && /imagePullPolicy: Never/u.test(kubernetesReadme)),
  check('end-to-end guide requires scan/SBOM/provenance/signing and Node 22 target runtime', /Scan all artifacts, generate SBOM\/provenance, sign the release/u.test(endToEndGuide) && /approved Node\.js 22 runtime/u.test(endToEndGuide) && /current patched base-image\/runtime provenance/u.test(endToEndGuide)),
  check('status page keeps offline bundle, signatures, SBOM, provenance, vulnerability policy, and Node runtime as stop condition', /Regenerate a locked offline bundle/u.test(status) && /verify signatures, SBOMs, provenance, and vulnerability policy/u.test(status) && /host Node\.js runtime/u.test(status)),
  check('version pins forbid stable/latest substitution and require new reviewed lock manifest for patches', /never silently substitute `stable` or `latest`/u.test(versionPins) && /new reviewed lock manifest/u.test(versionPins)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.offline-supply-chain-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    workload_images: contract.workloadImagesRequired?.length ?? 0,
    offline_bundle_evidence_requirements: countTrue(contract.offlineBundleEvidenceRequired),
    signature_sbom_provenance_requirements: countTrue(contract.signatureSbomProvenanceEvidenceRequired),
    node_runtime_baseline_requirements: countTrue(contract.nodeRuntimeBaselineEvidenceRequired),
    install_runtime_evidence_requirements: countTrue(contract.installRuntimeEvidenceRequired),
    retained_evidence_artifacts: retainedArtifacts.length,
    unique_retained_evidence_artifacts: new Set(retainedArtifacts).size,
    forbidden_secret_material_retained_artifacts: retainedArtifacts.filter(retainedArtifactLooksLikeForbiddenSecretMaterial).length,
  },
  checks,
  result,
  proof_boundary:
    'Static local offline supply-chain acceptance evidence. It proves the shipped contract, offline lock template, verifier/import/install scripts, chart schema, Dockerfile, package engines, and runbooks retain digest-pinned offline-only release requirements for images, tools, Node runtime, signatures, SBOMs, provenance, vulnerability policy, and production evidence IDs. It does not replace actual signed release artifacts, image signature verification, SBOM/provenance review, host package verification, vulnerability exception approval, media chain-of-custody, or per-node import/install logs.',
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
