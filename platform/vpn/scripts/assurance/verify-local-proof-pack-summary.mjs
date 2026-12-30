import { createHash } from 'node:crypto';
import { readdir, readFile, stat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const evidenceRoot = resolve(root, 'deploy', 'runtime', 'tunnel', 'evidence');
const requiredProductionDossierVerificationSuiteProofCheckedFiles = [
  'productionDossierVerificationSuite',
  'productionDossierVerificationSuiteTest',
  'localProofPack',
  'localProofPackSummaryVerifier',
  'manifestWriter',
  'manifestVerifier',
  'artifactSetAssembler',
  'staticGuardEvidenceVerifier',
  'signatureReportSetWriter',
  'liveEvidenceReadinessWriter',
  'artifactCustodyVerifier',
  'signerPolicyVerifier',
  'signatureReportsVerifier',
];
const requiredLocalProofPackSteps = [
  'server-gateway-policy-materialization',
  'gateway-revocation-latency',
  'firewall-tuple-removal',
  'revoke-to-firewall-policy',
  'firewall-production-config-guard',
  'gateway-production-config-guard',
  'gateway-ack-rotation',
  'firewall-gateway-ack-rotation',
  'systemd-dac-guard',
  'linux-dataplane-commissioning-guard',
  'target-packet-path-acceptance-guard',
  'target-packet-path-evidence-bundle-verification',
  'vpn-ha-traffic-acceptance-guard',
  'gateway-fleet-lifecycle-acceptance-guard',
  'gateway-production-config-guard',
  'kubeadm-ha-bootstrap-guard',
  'onprem-site-workbook-guard',
  'onprem-dependencies-commissioning-guard',
  'external-ha-services-acceptance-guard',
  'operations-resilience-acceptance-guard',
  'entropy-key-rotation-acceptance-guard',
  'security-assurance-acceptance-guard',
  'production-identity-pki-acceptance-guard',
  'broker-edge-mtls-crl-acceptance-guard',
  'admin-control-plane-acceptance-guard',
  'offline-supply-chain-acceptance-guard',
  'external-access-contract-guard',
  'kubernetes-dataplane-acceptance-guard',
  'windows-client-commissioning-guard',
  'windows-client-dotnet-acceptance',
  'windows-client-release-acceptance-guard',
  'windows-client-installer-enrollment-acceptance-guard',
  'windows-client-app-guard-dns-acceptance-guard',
  'windows-client-bypass-acceptance-guard',
  'windows-client-production-promotion-guard',
  'production-acceptance-dossier-guard',
  'production-promotion-preflight-guard',
  'production-dossier-verification-suite-proof',
  'write-demo-evidence-manifest',
  'verify-demo-evidence-manifest',
  'production-promotion-site-preflight-guard',
];

function parseArgs(argv) {
  const options = {
    summaryPath: undefined,
    allowSkippedHaRender: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--summary' || arg === '--summary-path' || arg === '-SummaryPath') {
      index += 1;
      if (!argv[index]) throw new Error(`${arg} requires a path`);
      options.summaryPath = argv[index];
    } else if (arg === '--allow-skipped-ha-render' || arg === '-AllowSkippedHaRender') {
      options.allowSkippedHaRender = true;
    } else if (!arg.startsWith('-') && options.summaryPath === undefined) {
      options.summaryPath = arg;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  return options;
}

function readJsonText(source) {
  return JSON.parse(source.replace(/^\uFEFF/u, ''));
}

async function readJson(path) {
  return readJsonText(await readFile(path, 'utf8'));
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function isSha256(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
}

function numberValue(value) {
  return Number(value ?? 0);
}

function stringArrayValue(value) {
  return Array.isArray(value) ? value.map((item) => String(item)) : [];
}

function assertStringArray(values, expectedCount, label) {
  assert(Array.isArray(values), `${label} must be retained as an array.`);
  assert(values.every((item) => typeof item === 'string' && item.trim().length > 0), `${label} must contain only non-empty strings.`);
  assert(new Set(values).size === values.length, `${label} must contain unique strings.`);
  assert(values.length === expectedCount, `${label} count mismatch.`);
}

function assertSameStringArray(actual, expected, label) {
  assert(Array.isArray(expected), `${label} summary values must be retained as an array.`);
  assert(Array.isArray(actual), `${label} evidence values must be retained as an array.`);
  assertStringArray(actual, expected.length, `${label} evidence values`);
  assertStringArray(expected, actual.length, `${label} summary values`);
  assert(actual.every((item, index) => item === expected[index]), `${label} value mismatch.`);
}

async function fileRecord(path, label, expectedSha256 = undefined) {
  const buffer = await readFile(path);
  const actualSha256 = sha256(buffer);
  if (expectedSha256 !== undefined) {
    assert(isSha256(expectedSha256), `${label} expected SHA-256 is invalid.`);
    assert(actualSha256 === expectedSha256, `${label} SHA-256 mismatch.`);
  }
  return {
    path,
    sha256: actualSha256,
  };
}

async function fileExists(path) {
  try {
    const info = await stat(path);
    return info.isFile();
  } catch {
    return false;
  }
}

async function resolveProofPackLocalFile(proofPackDirectory, recordedPath, relativePath, label) {
  const localPath = resolve(proofPackDirectory, relativePath);
  if (await fileExists(localPath)) {
    // Prefer the file embedded beside the supplied summary.json. A copied
    // proof pack may retain absolute paths from the original build
    // workstation; hash-binding the embedded file keeps Linux/offline
    // verification portable without trusting that workstation-specific path.
    return localPath;
  }

  assert(typeof recordedPath === 'string' && recordedPath.length > 0, `${label} path is missing.`);
  assert(await fileExists(recordedPath), `${label} file is missing.`);
  return recordedPath;
}

async function resolveLatestSummary() {
  const entries = await readdir(evidenceRoot, { withFileTypes: true }).catch(() => []);
  const candidates = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || !entry.name.startsWith('local-proof-pack-')) continue;
    const summaryPath = resolve(evidenceRoot, entry.name, 'summary.json');
    try {
      const summaryStat = await stat(summaryPath);
      const summary = await readJson(summaryPath);
      if (summary?.kind === 'secure-transmission.local-proof-pack.v1' && summary?.result === 'success') {
        candidates.push({ path: summaryPath, mtimeMs: summaryStat.mtimeMs });
      }
    } catch {
      // Retained failed or incomplete proof-pack attempts must not shadow the
      // latest successful handoff evidence.
    }
  }

  candidates.sort((left, right) => right.mtimeMs - left.mtimeMs);
  assert(candidates.length > 0, `No successful local proof-pack summary.json was found under ${evidenceRoot}.`);
  return candidates[0].path;
}

async function resolveSummaryPath(inputPath) {
  if (!inputPath) return resolveLatestSummary();
  const resolved = resolve(inputPath);
  const info = await stat(resolved);
  if (info.isDirectory()) return resolve(resolved, 'summary.json');
  return resolved;
}

function requireCheck(checks, name, label) {
  const matches = checks.filter((check) => check?.name === name);
  assert(matches.length === 1, `${label} evidence did not retain the ${name} policy check.`);
  assert(matches[0].passed === true, `${label} ${name} policy check did not pass.`);
}

function requireRejectedCheck(rejected, name, expectedCode, label) {
  const matches = rejected.filter((check) => check?.name === name);
  assert(matches.length === 1, `${label} evidence did not retain the ${name} rejection case.`);
  assert(matches[0].passed === true, `${label} ${name} rejection case did not pass.`);
  assert(matches[0].expected_code === expectedCode, `${label} ${name} rejection case expected code drifted.`);
  assert(matches[0].actual_code === expectedCode, `${label} ${name} rejection case actual code drifted.`);
}

async function verifyProofPackSteps(summary, proofPackDirectory) {
  const steps = summary.steps ?? [];
  const expectedSteps = [...requiredLocalProofPackSteps];
  if (summary.refreshed_demo_acceptance === true) {
    expectedSteps.splice(1, 0, 'demo-acceptance');
  }
  assert(Array.isArray(steps), 'Local proof-pack summary steps must be an array.');
  assert(steps.length === expectedSteps.length, 'Local proof-pack summary did not retain the exact required step orchestration.');
  const records = [];
  for (const [index, expectedName] of expectedSteps.entries()) {
    const step = steps[index];
    assert(step?.name === expectedName, `Local proof-pack step ${index + 1} drifted from ${expectedName}.`);
    assert(numberValue(step.exit_code) === 0, `Local proof-pack step ${expectedName} did not retain a zero exit code.`);
    const logPath = await resolveProofPackLocalFile(
      proofPackDirectory,
      step.log,
      `${expectedName}.log`,
      `Local proof-pack ${expectedName} step log`,
    );
    records.push({ name: expectedName, log: logPath });
  }
  return records;
}

async function verifySummary(summaryPath, options = {}) {
  const summary = await readJson(summaryPath);
  const proofPackDirectory = dirname(summaryPath);
  const expectedEmbeddedManifestPath = resolve(proofPackDirectory, 'demo-evidence-manifest', 'manifest.json');

  assert(summary?.kind === 'secure-transmission.local-proof-pack.v1', 'Local proof-pack summary has an unexpected kind.');
  assert(summary?.result === 'success', 'Local proof-pack summary did not report success.');
  const summaryHaRenderSkippedMode = summary.kubernetes_ha_render?.skipped === true;
  const summaryProductionGuardSkippedMode = summary.kubernetes_production_guard?.skipped === true;
  if (summaryHaRenderSkippedMode && options.allowSkippedHaRender !== true) {
    throw new Error('Local proof-pack summary reports Kubernetes HA render as skipped.');
  }
  if (summaryProductionGuardSkippedMode && options.allowSkippedHaRender !== true) {
    throw new Error('Local proof-pack summary reports Kubernetes production guard as skipped.');
  }
  const skippedRenderMode = summaryHaRenderSkippedMode || summaryProductionGuardSkippedMode;
  const minimumArtifactCount = skippedRenderMode ? 41 : 43;
  assert(
    numberValue(summary.artifact_count) >= minimumArtifactCount,
    skippedRenderMode
      ? 'Local proof-pack summary retained too few artifacts for a skipped Helm-render IPsec proof pack.'
      : 'Local proof-pack summary retained too few artifacts for a full Helm-render IPsec proof pack.',
  );
  assert(typeof summary.manifest?.path === 'string', 'Local proof-pack summary lacks a manifest path.');
  assert(isSha256(summary.manifest.sha256), 'Local proof-pack summary lacks a valid manifest SHA-256.');

  // Always verify the manifest embedded in the supplied proof-pack directory.
  // The recorded summary.manifest.path can be an absolute path from the build
  // workstation, which is not portable after copying the proof pack to a Linux
  // offline installer host. Hash-binding the embedded manifest closes the
  // "borrow a good external manifest" loophole without depending on that
  // workstation-specific path.
  const manifestRecord = await fileRecord(expectedEmbeddedManifestPath, 'local proof-pack manifest', summary.manifest.sha256);
  const manifest = await readJson(expectedEmbeddedManifestPath);
  assert(manifest?.kind === 'secure-transmission.demo-evidence-manifest.v1', 'Local proof-pack manifest has an unexpected kind.');
  assert(numberValue(manifest.artifact_count) === numberValue(summary.artifact_count), 'Local proof-pack summary artifact_count does not match the manifest.');
  const summaryDemoAcceptance = summary.demo_acceptance ?? {};
  const manifestDemoAcceptance = manifest.demo_acceptance ?? {};
  if (summary.refreshed_demo_acceptance === true) {
    assert(summaryDemoAcceptance.refreshed === true, 'Local proof-pack summary did not retain refreshed demo-acceptance status.');
    assert(typeof summary.require_prompt_free_demo_root === 'boolean', 'Local proof-pack summary did not retain the prompt-free demo root requirement flag.');
    assert(typeof summaryDemoAcceptance.require_prompt_free_demo_root === 'boolean', 'Local proof-pack summary demo acceptance did not retain the prompt-free demo root requirement flag.');
    assert(typeof manifestDemoAcceptance.require_prompt_free_demo_root === 'boolean', 'Local proof-pack manifest did not retain the prompt-free demo root requirement flag.');
    assert(summary.require_prompt_free_demo_root === summaryDemoAcceptance.require_prompt_free_demo_root, 'Local proof-pack summary prompt-free demo root requirement flag drifted between top-level and demo acceptance.');
    assert(summary.require_prompt_free_demo_root === manifestDemoAcceptance.require_prompt_free_demo_root, 'Local proof-pack manifest prompt-free demo root requirement flag did not match the summary.');
    assert(summaryDemoAcceptance.integrity_manifest_verified_all_bundles === true, 'Local proof-pack summary did not retain integrity-verified demo client bundles.');
    assert(manifestDemoAcceptance.integrity_manifest_verified_all_bundles === true, 'Local proof-pack manifest did not retain integrity-verified demo client bundles.');
    assert(summaryDemoAcceptance.required_demo_tcp_reachability_present_all_bundles === true, 'Local proof-pack summary did not retain TCP 8443/9443 reachability for demo client bundles.');
    assert(manifestDemoAcceptance.required_demo_tcp_reachability_present_all_bundles === true, 'Local proof-pack manifest did not retain TCP 8443/9443 reachability for demo client bundles.');
    assert(typeof summaryDemoAcceptance.prompt_free_demo_root_ready_all_bundles === 'boolean', 'Local proof-pack summary did not retain prompt-free demo root trust readiness status for demo client bundles.');
    assert(typeof manifestDemoAcceptance.prompt_free_demo_root_ready_all_bundles === 'boolean', 'Local proof-pack manifest did not retain prompt-free demo root trust readiness status for demo client bundles.');
    if (summary.require_prompt_free_demo_root === true) {
      assert(summaryDemoAcceptance.prompt_free_demo_root_ready_all_bundles === true, 'Local proof-pack summary required prompt-free demo root readiness but retained an unready client bundle.');
      assert(manifestDemoAcceptance.prompt_free_demo_root_ready_all_bundles === true, 'Local proof-pack manifest required prompt-free demo root readiness but retained an unready client bundle.');
    }
    assert(summaryDemoAcceptance.ready_for_browser_demo_all_bundles === true, 'Local proof-pack summary did not retain browser-demo readiness for demo client bundles.');
    assert(manifestDemoAcceptance.ready_for_browser_demo_all_bundles === true, 'Local proof-pack manifest did not retain browser-demo readiness for demo client bundles.');
    assert(summaryDemoAcceptance.production_enrollment_guard_rejected_all_bundles === true, 'Local proof-pack summary did not retain production-enrollment guard rejection for demo PFX bundles.');
    assert(manifestDemoAcceptance.production_enrollment_guard_rejected_all_bundles === true, 'Local proof-pack manifest did not retain production-enrollment guard rejection for demo PFX bundles.');
  }
  if (summaryDemoAcceptance.tunnel_login_proof_requested === true) {
    assert(manifestDemoAcceptance.tunnel_login_proof_requested === true, 'Local proof-pack manifest did not retain requested tunnel-login proof status.');
    assert(summaryDemoAcceptance.tunnel_login_proof_retained === true, 'Local proof-pack summary says requested tunnel-login proof was not retained.');
    assert(manifestDemoAcceptance.tunnel_login_proof?.retained === true, 'Local proof-pack manifest did not retain requested tunnel-login proof.');
    assert(manifestDemoAcceptance.tunnel_login_proof?.identity_source === 'demo-login', 'Local proof-pack manifest tunnel-login proof did not retain demo-login identity source.');
    assert(manifestDemoAcceptance.tunnel_login_proof?.tls_protocol === 'TLSv1.3', 'Local proof-pack manifest tunnel-login proof did not retain client-to-gateway TLS 1.3.');
  }
  const productionDossierLiveEvidenceReadiness = manifest.production_dossier_live_evidence_readiness;
  assert(productionDossierLiveEvidenceReadiness !== undefined, 'Local proof-pack manifest lacks production dossier live-evidence readiness source retention.');
  assert(
    numberValue(productionDossierLiveEvidenceReadiness.product_requirements) === 8,
    'Local proof-pack manifest did not retain the eight production product-requirement readiness rows.',
  );
  const requiredProductionDossierLiveEvidenceReadinessSourceLocks = [
    'productionProductRequirementTraceability',
    'product_requirement_live_evidence_readiness',
    'product_requirements_ready',
    'per-product-requirement live-evidence readiness',
    'semantic live-evidence artifact has evidenceArtifactSha256 map',
    'semantic evidence artifact ${evidenceArtifactName} has SHA-256 binding',
  ];
  const readinessWriterSourceRecord = productionDossierLiveEvidenceReadiness.writer_source;
  assert(typeof readinessWriterSourceRecord?.path === 'string', 'Local proof-pack manifest lacks the live-evidence readiness writer source path.');
  assert(isSha256(readinessWriterSourceRecord.sha256), 'Local proof-pack manifest lacks a valid live-evidence readiness writer source SHA-256.');
  const readinessWriterSourcePath = readinessWriterSourceRecord.path;
  await fileRecord(readinessWriterSourcePath, 'production dossier live-evidence readiness writer source', readinessWriterSourceRecord.sha256);
  const readinessWriterSource = await readFile(readinessWriterSourcePath, 'utf8');
  for (const requiredSourceLock of requiredProductionDossierLiveEvidenceReadinessSourceLocks) {
    assert(
      (productionDossierLiveEvidenceReadiness.required_source_locks ?? []).includes(requiredSourceLock),
      `Local proof-pack manifest is missing live-evidence readiness source lock: ${requiredSourceLock}`,
    );
    assert(
      readinessWriterSource.includes(requiredSourceLock),
      `Production dossier live-evidence readiness writer source is missing source lock: ${requiredSourceLock}`,
    );
  }
  assert(
    String(productionDossierLiveEvidenceReadiness.proof_boundary ?? '').includes('not itself completed live on-prem evidence'),
    'Local proof-pack manifest blurred live-evidence readiness source retention with completed live evidence.',
  );
  const proofPackStepRecords = await verifyProofPackSteps(summary, proofPackDirectory);

  const summaryHaRender = summary.kubernetes_ha_render;
  const manifestHaRender = manifest.kubernetes_ha_render;
  assert(summaryHaRender !== undefined, 'Local proof-pack summary lacks Kubernetes HA render evidence.');
  assert(manifestHaRender !== undefined, 'Local proof-pack manifest lacks Kubernetes HA render evidence.');
  const summaryHaRenderSkipped = summaryHaRender.skipped === true;
  const manifestHaRenderSkipped = manifestHaRender.skipped === true;
  let haRenderLogPath;
  if (summaryHaRenderSkipped || manifestHaRenderSkipped) {
    assert(options.allowSkippedHaRender === true, 'Local proof-pack summary reports Kubernetes HA render as skipped.');
    assert(summaryHaRenderSkipped && manifestHaRenderSkipped, 'Kubernetes HA render skipped status drifted between summary and manifest.');
    assert(summaryHaRender.reason === 'SkipHaRender was supplied', 'Local proof-pack summary did not retain the skipped HA render reason.');
    assert(manifestHaRender.reason === 'SkipHaRender was supplied', 'Local proof-pack manifest did not retain the skipped HA render reason.');
  } else {
    assert(manifestHaRender.result?.kind === 'secure-transmission.kubernetes-ha-render.validated.v1', 'Kubernetes HA render result kind mismatch.');
    assert(manifestHaRender.verifier_log?.path === summaryHaRender.verifier_log?.path, 'Kubernetes HA render verifier log path drifted between summary and manifest.');
    assert(manifestHaRender.verifier_log?.sha256 === summaryHaRender.verifier_log?.sha256, 'Kubernetes HA render verifier log SHA drifted between summary and manifest.');
    haRenderLogPath = await resolveProofPackLocalFile(
      proofPackDirectory,
      summaryHaRender.verifier_log.path,
      'demo-evidence-manifest/ha-render.log',
      'Kubernetes HA render verifier log',
    );
    await fileRecord(haRenderLogPath, 'Kubernetes HA render verifier log', summaryHaRender.verifier_log.sha256);
    assert(numberValue(summaryHaRender.resources) === numberValue(manifestHaRender.result.resources), 'Kubernetes HA render resource count drifted between summary and manifest.');
    assert(numberValue(summaryHaRender.resources) >= 23, 'Kubernetes HA render summary retained too few resources.');
    assert(numberValue(summaryHaRender.gateway_ids) === numberValue(manifestHaRender.result.gateway_ids), 'Kubernetes HA render gateway ID count drifted between summary and manifest.');
    assert(numberValue(summaryHaRender.gateway_ids) >= 4, 'Kubernetes HA render summary retained too few gateway IDs.');
    assert(numberValue(summaryHaRender.sessions_per_gateway_node) === numberValue(manifestHaRender.result.sessions_per_gateway_node), 'Kubernetes HA render sessions-per-gateway count drifted between summary and manifest.');
    assert(numberValue(summaryHaRender.sessions_per_gateway_node) === 100, 'Kubernetes HA render summary did not retain the 100-session gateway cap.');
    assert(numberValue(summaryHaRender.max_concurrent_authorizations_per_gateway) === numberValue(manifestHaRender.result.max_concurrent_authorizations_per_gateway), 'Kubernetes HA render per-gateway CONNECT authorization cap drifted between summary and manifest.');
    assert(numberValue(summaryHaRender.max_concurrent_authorizations_per_gateway) >= 1, 'Kubernetes HA render summary did not retain a positive per-gateway CONNECT authorization cap.');
    assert(numberValue(summaryHaRender.max_concurrent_authorizations_per_gateway) <= numberValue(summaryHaRender.sessions_per_gateway_node), 'Kubernetes HA render summary allowed per-gateway CONNECT authorization overcommit.');
    assert(numberValue(summaryHaRender.n_plus_one_surviving_gateway_nodes) === numberValue(manifestHaRender.result.n_plus_one_surviving_gateway_nodes), 'Kubernetes HA render surviving-node count drifted between summary and manifest.');
    assert(numberValue(summaryHaRender.n_plus_one_surviving_gateway_nodes) === 3, 'Kubernetes HA render summary did not retain three surviving gateway/firewall workers.');
    assert(numberValue(summaryHaRender.n_plus_one_surviving_capacity) === numberValue(manifestHaRender.result.n_plus_one_surviving_capacity), 'Kubernetes HA render surviving capacity drifted between summary and manifest.');
    assert(numberValue(summaryHaRender.n_plus_one_surviving_capacity) >= 300, 'Kubernetes HA render summary did not retain 300-session N+1 surviving capacity.');
  }

  const summaryProductionGuard = summary.kubernetes_production_guard;
  const manifestProductionGuard = manifest.kubernetes_production_guard;
  assert(summaryProductionGuard !== undefined, 'Local proof-pack summary lacks Kubernetes production guard evidence.');
  assert(manifestProductionGuard !== undefined, 'Local proof-pack manifest lacks Kubernetes production guard evidence.');
  const summaryProductionGuardSkipped = summaryProductionGuard.skipped === true;
  const manifestProductionGuardSkipped = manifestProductionGuard.skipped === true;
  let productionGuardLogPath;
  if (summaryProductionGuardSkipped || manifestProductionGuardSkipped) {
    assert(options.allowSkippedHaRender === true, 'Local proof-pack summary reports Kubernetes production guard as skipped.');
    assert(summaryProductionGuardSkipped && manifestProductionGuardSkipped, 'Kubernetes production guard skipped status drifted between summary and manifest.');
    assert(summaryProductionGuard.reason === 'SkipHaRender was supplied', 'Local proof-pack summary did not retain the skipped production guard reason.');
    assert(manifestProductionGuard.reason === 'SkipHaRender was supplied', 'Local proof-pack manifest did not retain the skipped production guard reason.');
  } else {
    assert(manifestProductionGuard.result?.kind === 'secure-transmission.kubernetes-production-guard.validated.v1', 'Kubernetes production guard result kind mismatch.');
    assert(manifestProductionGuard.verifier_log?.path === summaryProductionGuard.verifier_log?.path, 'Kubernetes production guard verifier log path drifted between summary and manifest.');
    assert(manifestProductionGuard.verifier_log?.sha256 === summaryProductionGuard.verifier_log?.sha256, 'Kubernetes production guard verifier log SHA drifted between summary and manifest.');
    productionGuardLogPath = await resolveProofPackLocalFile(
      proofPackDirectory,
      summaryProductionGuard.verifier_log.path,
      'demo-evidence-manifest/production-guard.log',
      'Kubernetes production guard verifier log',
    );
    await fileRecord(productionGuardLogPath, 'Kubernetes production guard verifier log', summaryProductionGuard.verifier_log.sha256);
    assert(numberValue(summaryProductionGuard.production_resource_count) === numberValue(manifestProductionGuard.result.production_resource_count), 'Kubernetes production guard resource count drifted between summary and manifest.');
    assert(numberValue(summaryProductionGuard.production_resource_count) >= 17, 'Kubernetes production guard summary retained too few production resources.');
    assert(numberValue(summaryProductionGuard.production_hostNetwork_count) === numberValue(manifestProductionGuard.result.production_hostNetwork_count), 'Kubernetes production guard hostNetwork count drifted between summary and manifest.');
    assert(numberValue(summaryProductionGuard.production_hostNetwork_count) === 0, 'Kubernetes production guard summary retained production hostNetwork pods.');
    assert(numberValue(summaryProductionGuard.production_daemonset_count) === numberValue(manifestProductionGuard.result.production_daemonset_count), 'Kubernetes production guard DaemonSet count drifted between summary and manifest.');
    assert(numberValue(summaryProductionGuard.production_daemonset_count) === 0, 'Kubernetes production guard summary retained production data-plane DaemonSets.');
    assert(numberValue(summaryProductionGuard.experimental_production_exit) !== 0, 'Kubernetes production guard summary did not retain experimental production rejection.');
    assert(numberValue(summaryProductionGuard.pending_evidence_exit) !== 0, 'Kubernetes production guard summary did not retain pending-evidence rejection.');
    assert(numberValue(summaryProductionGuard.placeholder_manifest_hash_exit) !== 0, 'Kubernetes production guard summary did not retain placeholder manifest-hash rejection.');
    assert(summaryProductionGuard.acceptance_evidence_manifest_sha256 === manifestProductionGuard.result.acceptance_evidence_manifest_sha256, 'Kubernetes production guard acceptance manifest SHA drifted between summary and manifest.');
    assert(isSha256(summaryProductionGuard.acceptance_evidence_manifest_sha256), 'Kubernetes production guard retained invalid acceptance manifest SHA.');
  }

  const serverGatewayPolicyMaterialization = summary.server_gateway_policy_materialization;
  assert(serverGatewayPolicyMaterialization !== undefined, 'Local proof-pack summary lacks server gateway policy materialization evidence.');
  assert(numberValue(serverGatewayPolicyMaterialization.target_sessions) >= 300, 'Server gateway policy materialization summary retained too few target sessions.');
  assert(numberValue(serverGatewayPolicyMaterialization.expected_tuple_count) >= 300, 'Server gateway policy materialization summary retained too few expected firewall tuples.');
  const serverGatewayPolicyMaterializationPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    serverGatewayPolicyMaterialization.evidence_file,
    'server-gateway-policy-materialization.log',
    'Server gateway policy materialization evidence',
  );
  const serverGatewayPolicyMaterializationEvidence = await readJson(serverGatewayPolicyMaterializationPath);
  assert(serverGatewayPolicyMaterializationEvidence?.kind === 'secure-transmission.server-gateway-policy-materialization-result.v1', 'Server gateway policy materialization evidence has an unexpected kind.');
  assert(serverGatewayPolicyMaterializationEvidence?.result === 'pass', 'Server gateway policy materialization evidence did not pass.');
  assert(numberValue(serverGatewayPolicyMaterializationEvidence.target_sessions) === numberValue(serverGatewayPolicyMaterialization.target_sessions), 'Server gateway policy materialization target session count mismatch.');
  assert(numberValue(serverGatewayPolicyMaterializationEvidence.expected_tuple_count) === numberValue(serverGatewayPolicyMaterialization.expected_tuple_count), 'Server gateway policy materialization tuple count mismatch.');
  assert(serverGatewayPolicyMaterializationEvidence.expected_protocol === 'tcp', 'Server gateway policy materialization did not retain TCP tuple protocol.');
  assert(numberValue(serverGatewayPolicyMaterializationEvidence.expected_destination_port) === 8443, 'Server gateway policy materialization did not retain protected application destination port.');
  assert(numberValue(serverGatewayPolicyMaterializationEvidence.test_exit) === 0, 'Server gateway policy materialization route test failed.');
  assert(numberValue(serverGatewayPolicyMaterializationEvidence.publication_safety_test_exit) === 0, 'Server gateway policy materialization publication safety tests failed.');
  assert(numberValue(serverGatewayPolicyMaterializationEvidence.policy_decision_safety_test_exit) === 0, 'Server gateway policy materialization policy decision safety tests failed.');
  assert(numberValue(serverGatewayPolicyMaterializationEvidence.artifact_safety_test_exit) === 0, 'Server gateway policy materialization artifact safety tests failed.');
  assert(numberValue(serverGatewayPolicyMaterializationEvidence.demo_device_access_test_exit) === 0, 'Server gateway policy materialization demo device access tests failed.');
  requireCheck(serverGatewayPolicyMaterializationEvidence.source_checks ?? [], '300 tuple count', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.source_checks ?? [], '300 unique source IPs', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.source_checks ?? [], 'signed firewall snapshot payload includes policy epoch', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.publication_safety_checks ?? [], 'unsafe publication is rejected before audited write', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.policy_decision_safety_checks ?? [], 'policy evaluation denies unsafe published manifests', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.artifact_safety_checks ?? [], 'artifact verifier enforces signed gateway policy epoch freshness', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.artifact_safety_checks ?? [], 'artifact verifier enforces exact firewall-rule to backend-pool tuples', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks ?? [], 'gateway policy route reads and signs current policy epoch', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks ?? [], 'gateway readiness requires positive signed policy epoch', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks ?? [], 'PostgreSQL policy materialization requires runtime-lease-bound gateway readiness', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks ?? [], 'policy cache deadline includes gateway runtime lease freshness', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks ?? [], 'PostgreSQL runtime test proves stale runtime lease drops policy material before heartbeat renewal', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.gateway_policy_snapshot_safety_checks ?? [], 'revalidation tests cap cache deadline at runtime lease and reject stale runtime state', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.demo_device_access_checks ?? [], 'demo domain applies grant and revoke idempotently to exact device IDs', 'Server gateway policy materialization');
  requireCheck(serverGatewayPolicyMaterializationEvidence.demo_device_access_checks ?? [], 'demo route returns the gateway policy epoch after list, grant, revoke, check, and user-scope operations', 'Server gateway policy materialization');

  const gatewayRevocationLatency = summary.gateway_revocation_latency;
  assert(gatewayRevocationLatency !== undefined, 'Local proof-pack summary lacks gateway revocation latency evidence.');
  assert(numberValue(gatewayRevocationLatency.target_sessions) >= 300, 'Gateway revocation latency summary retained too few target sessions.');
  assert(numberValue(gatewayRevocationLatency.duration_ms) <= numberValue(gatewayRevocationLatency.threshold_ms), 'Gateway revocation latency summary exceeded the threshold.');
  assert(numberValue(gatewayRevocationLatency.threshold_ms) <= 5000, 'Gateway revocation latency summary retained too-loose threshold.');
  const gatewayRevocationLatencyPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    gatewayRevocationLatency.evidence_file,
    'gateway-revocation-latency.log',
    'Gateway revocation latency evidence',
  );
  const gatewayRevocationLatencyEvidence = await readJson(gatewayRevocationLatencyPath);
  assert(gatewayRevocationLatencyEvidence?.kind === 'secure-transmission.gateway-revocation-latency-result.v1', 'Gateway revocation latency evidence has an unexpected kind.');
  assert(gatewayRevocationLatencyEvidence?.result === 'pass', 'Gateway revocation latency evidence did not pass.');
  assert(numberValue(gatewayRevocationLatencyEvidence.target_sessions) === numberValue(gatewayRevocationLatency.target_sessions), 'Gateway revocation latency target session count mismatch.');
  assert(numberValue(gatewayRevocationLatencyEvidence.killed_sessions) === numberValue(gatewayRevocationLatency.target_sessions), 'Gateway revocation latency did not kill every revoked session.');
  assert(numberValue(gatewayRevocationLatencyEvidence.terminating_sessions) === numberValue(gatewayRevocationLatency.target_sessions), 'Gateway revocation latency did not mark every revoked session terminating.');
  assert(numberValue(gatewayRevocationLatencyEvidence.pending_broker_termination_after_revocation) === 0, 'Gateway revocation latency retained pending broker terminations.');
  assert(numberValue(gatewayRevocationLatencyEvidence.policy_refreshes_after_revocation) >= 1, 'Gateway revocation latency did not retain a post-revocation policy refresh.');
  assert(numberValue(gatewayRevocationLatencyEvidence.duration_ms) === numberValue(gatewayRevocationLatency.duration_ms), 'Gateway revocation latency duration mismatch.');

  const firewallTupleRemoval = summary.firewall_tuple_removal;
  assert(firewallTupleRemoval !== undefined, 'Local proof-pack summary lacks firewall tuple removal evidence.');
  assert(numberValue(firewallTupleRemoval.target_sessions) >= 300, 'Firewall tuple removal summary retained too few target sessions.');
  assert(numberValue(firewallTupleRemoval.duration_ms) <= numberValue(firewallTupleRemoval.threshold_ms), 'Firewall tuple removal summary exceeded the threshold.');
  assert(numberValue(firewallTupleRemoval.threshold_ms) <= 5000, 'Firewall tuple removal summary retained too-loose threshold.');
  const firewallTupleRemovalPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    firewallTupleRemoval.evidence_file,
    'firewall-tuple-removal.log',
    'Firewall tuple removal evidence',
  );
  const firewallTupleRemovalEvidence = await readJson(firewallTupleRemovalPath);
  assert(firewallTupleRemovalEvidence?.kind === 'secure-transmission.firewall-tuple-removal-result.v1', 'Firewall tuple removal evidence has an unexpected kind.');
  assert(firewallTupleRemovalEvidence?.result === 'pass', 'Firewall tuple removal evidence did not pass.');
  assert(numberValue(firewallTupleRemovalEvidence.target_sessions) === numberValue(firewallTupleRemoval.target_sessions), 'Firewall tuple removal target session count mismatch.');
  assert(numberValue(firewallTupleRemovalEvidence.removed_tuple_count) === numberValue(firewallTupleRemoval.target_sessions), 'Firewall tuple removal did not remove every revoked tuple.');
  assert(numberValue(firewallTupleRemovalEvidence.conntrack_deletes) === numberValue(firewallTupleRemoval.target_sessions), 'Firewall tuple removal did not delete conntrack for every revoked tuple.');
  assert(firewallTupleRemovalEvidence.deleted_only_removed_tuples === true, 'Firewall tuple removal did not prove only revoked tuples were deleted.');
  assert(numberValue(firewallTupleRemovalEvidence.pending_conntrack_deletes) === 0, 'Firewall tuple removal retained pending conntrack deletes.');
  assert(numberValue(firewallTupleRemovalEvidence.final_kernel_tuple_count) === numberValue(firewallTupleRemovalEvidence.retained_tuple_count), 'Firewall tuple removal kernel tuple count mismatch.');
  assert(numberValue(firewallTupleRemovalEvidence.duration_ms) === numberValue(firewallTupleRemoval.duration_ms), 'Firewall tuple removal duration mismatch.');

  const revokeToFirewallPolicy = summary.revoke_to_firewall_policy;
  assert(revokeToFirewallPolicy !== undefined, 'Local proof-pack summary lacks revoke-to-firewall policy evidence.');
  assert(numberValue(revokeToFirewallPolicy.target_sessions) >= 300, 'Revoke-to-firewall policy summary retained too few target sessions.');
  assert(numberValue(revokeToFirewallPolicy.duration_ms) <= numberValue(revokeToFirewallPolicy.threshold_ms), 'Revoke-to-firewall policy summary exceeded the threshold.');
  assert(numberValue(revokeToFirewallPolicy.threshold_ms) <= 5000, 'Revoke-to-firewall policy summary retained too-loose threshold.');
  assert(revokeToFirewallPolicy.stale_policy_replay_code === 'REPLAY_ERROR', 'Revoke-to-firewall policy summary did not retain stale replay rejection.');
  const revokeToFirewallPolicyPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    revokeToFirewallPolicy.evidence_file,
    'revoke-to-firewall-policy.log',
    'Revoke-to-firewall policy evidence',
  );
  const revokeToFirewallPolicyEvidence = await readJson(revokeToFirewallPolicyPath);
  assert(revokeToFirewallPolicyEvidence?.kind === 'secure-transmission.revoke-to-firewall-policy-result.v1', 'Revoke-to-firewall policy evidence has an unexpected kind.');
  assert(revokeToFirewallPolicyEvidence?.result === 'pass', 'Revoke-to-firewall policy evidence did not pass.');
  assert(revokeToFirewallPolicyEvidence.admin_operation === 'application_policy_removed', 'Revoke-to-firewall policy did not retain policy-removal operation.');
  assert(numberValue(revokeToFirewallPolicyEvidence.target_sessions) === numberValue(revokeToFirewallPolicy.target_sessions), 'Revoke-to-firewall policy target session count mismatch.');
  assert(numberValue(revokeToFirewallPolicyEvidence.post_revoke_generation) > numberValue(revokeToFirewallPolicyEvidence.initial_generation), 'Revoke-to-firewall policy generation did not advance.');
  assert(numberValue(revokeToFirewallPolicyEvidence.post_revoke_policy_epoch) > numberValue(revokeToFirewallPolicyEvidence.initial_policy_epoch), 'Revoke-to-firewall policy epoch did not advance.');
  assert(revokeToFirewallPolicyEvidence.applied_policy_payload_sha256 === revokeToFirewallPolicyEvidence.post_revoke_payload_sha256, 'Revoke-to-firewall policy did not apply the post-revoke payload.');
  assert(numberValue(revokeToFirewallPolicyEvidence.removed_tuple_count) === numberValue(revokeToFirewallPolicy.target_sessions), 'Revoke-to-firewall policy did not remove every revoked tuple.');
  assert(numberValue(revokeToFirewallPolicyEvidence.conntrack_deletes) === numberValue(revokeToFirewallPolicy.target_sessions), 'Revoke-to-firewall policy did not delete conntrack for every revoked tuple.');
  assert(revokeToFirewallPolicyEvidence.deleted_only_revoked_tuples === true, 'Revoke-to-firewall policy did not prove only revoked tuples were deleted.');
  assert(revokeToFirewallPolicyEvidence.stale_policy_replay_status === 'rejected', 'Revoke-to-firewall policy did not reject stale policy replay.');
  assert(revokeToFirewallPolicyEvidence.stale_policy_replay_code === revokeToFirewallPolicy.stale_policy_replay_code, 'Revoke-to-firewall policy stale replay code mismatch.');
  assert(revokeToFirewallPolicyEvidence.stale_policy_epoch_status === 'rejected', 'Revoke-to-firewall policy did not reject stale policy epoch.');
  assert(revokeToFirewallPolicyEvidence.stale_policy_epoch_code === 'VALIDATION_ERROR', 'Revoke-to-firewall policy stale epoch code mismatch.');
  assert(numberValue(revokeToFirewallPolicyEvidence.pending_conntrack_deletes) === 0, 'Revoke-to-firewall policy retained pending conntrack deletes.');

  const gatewayAckRotation = summary.gateway_ack_rotation;
  assert(gatewayAckRotation !== undefined, 'Local proof-pack summary lacks gateway ACK rotation evidence.');
  assert(gatewayAckRotation.old_key_id !== gatewayAckRotation.new_key_id, 'Gateway ACK rotation summary reused the same old and new key IDs.');
  assert(gatewayAckRotation.retired_key_status === 'rejected', 'Gateway ACK rotation summary did not retain retired-key rejection.');
  assert(gatewayAckRotation.fail_closed_generation_coverage_status === 'rejected', 'Gateway ACK rotation summary did not retain fail-closed generation-coverage rejection.');
  assert(gatewayAckRotation.fail_closed_runtime_heartbeat_status === 'unavailable', 'Gateway ACK rotation summary did not retain unavailable fail-closed runtime heartbeat.');
  assert(numberValue(gatewayAckRotation.fail_closed_runtime_firewall_generation) === 0, 'Gateway ACK rotation summary did not retain fail-closed firewall generation zero.');
  assert(gatewayAckRotation.runtime_heartbeat_policy_epoch_status === 'reported', 'Gateway ACK rotation summary did not retain runtime policy epoch reporting.');
  assert(gatewayAckRotation.misbound_acknowledgement_reader_status === 'rejected', 'Gateway ACK rotation summary did not retain misbound acknowledgement reader rejection.');
  assert(gatewayAckRotation.misbound_acknowledgement_reader_error === 'FIREWALL_POLICY_ACKNOWLEDGEMENT_MISMATCH', 'Gateway ACK rotation summary did not retain misbound acknowledgement reader rejection reason.');
  assert(gatewayAckRotation.fail_closed_runtime_admission_status === 'denied', 'Gateway ACK rotation summary did not retain fail-closed admission denial.');
  assert(gatewayAckRotation.fail_closed_runtime_admission_reason === 'gateway_not_ready', 'Gateway ACK rotation summary did not retain fail-closed gateway_not_ready reason.');
  const gatewayAckRotationPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    gatewayAckRotation.evidence_file,
    'gateway-ack-rotation.log',
    'Gateway ACK rotation evidence',
  );
  const gatewayAckRotationEvidence = await readJson(gatewayAckRotationPath);
  assert(gatewayAckRotationEvidence?.kind === 'secure-transmission.gateway-ack-rotation-result.v1', 'Gateway ACK rotation evidence has an unexpected kind.');
  assert(gatewayAckRotationEvidence?.result === 'pass', 'Gateway ACK rotation evidence did not pass.');
  assert(gatewayAckRotationEvidence.old_key_id === gatewayAckRotation.old_key_id, 'Gateway ACK rotation old key ID mismatch.');
  assert(gatewayAckRotationEvidence.new_key_id === gatewayAckRotation.new_key_id, 'Gateway ACK rotation new key ID mismatch.');
  assert(gatewayAckRotationEvidence.retired_key_status === gatewayAckRotation.retired_key_status, 'Gateway ACK rotation retired key status mismatch.');
  assert(gatewayAckRotationEvidence.fail_closed_generation_coverage_status === gatewayAckRotation.fail_closed_generation_coverage_status, 'Gateway ACK rotation fail-closed generation coverage status mismatch.');
  assert(gatewayAckRotationEvidence.fail_closed_runtime_admission_reason === gatewayAckRotation.fail_closed_runtime_admission_reason, 'Gateway ACK rotation fail-closed admission reason mismatch.');
  assert(gatewayAckRotationEvidence.misbound_acknowledgement_reader_status === gatewayAckRotation.misbound_acknowledgement_reader_status, 'Gateway ACK rotation misbound acknowledgement reader status mismatch.');
  assert(gatewayAckRotationEvidence.misbound_acknowledgement_reader_error === gatewayAckRotation.misbound_acknowledgement_reader_error, 'Gateway ACK rotation misbound acknowledgement reader error mismatch.');
  assert(numberValue(gatewayAckRotationEvidence.test_exit) === 0, 'Gateway ACK rotation tests failed.');
  requireCheck(gatewayAckRotationEvidence.source_checks ?? [], 'planned rotation overlap test', 'Gateway ACK rotation');
  requireCheck(gatewayAckRotationEvidence.source_checks ?? [], 'retired key rejection', 'Gateway ACK rotation');
  requireCheck(gatewayAckRotationEvidence.source_checks ?? [], 'fail-closed acknowledgement generation coverage rejection', 'Gateway ACK rotation');
  requireCheck(gatewayAckRotationEvidence.source_checks ?? [], 'fail-closed runtime heartbeat unavailable', 'Gateway ACK rotation');
  requireCheck(gatewayAckRotationEvidence.source_checks ?? [], 'fail-closed runtime denial reason', 'Gateway ACK rotation');
  requireCheck(gatewayAckRotationEvidence.source_checks ?? [], 'runtime heartbeat publishes signed policy epoch', 'Gateway ACK rotation');

  const firewallGatewayAckRotation = summary.firewall_gateway_ack_rotation;
  assert(firewallGatewayAckRotation !== undefined, 'Local proof-pack summary lacks firewall/gateway ACK rotation evidence.');
  assert(firewallGatewayAckRotation.old_key_id !== firewallGatewayAckRotation.new_key_id, 'Firewall/gateway ACK rotation summary reused the same old and new key IDs.');
  assert(numberValue(firewallGatewayAckRotation.policy_epoch) > 0, 'Firewall/gateway ACK rotation summary did not retain a positive policy epoch.');
  assert(firewallGatewayAckRotation.retired_old_key_status === 'rejected', 'Firewall/gateway ACK rotation summary did not retain retired old-key rejection.');
  const firewallGatewayAckRotationPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    firewallGatewayAckRotation.evidence_file,
    'firewall-gateway-ack-rotation.log',
    'Firewall/gateway ACK rotation evidence',
  );
  const firewallGatewayAckRotationEvidence = await readJson(firewallGatewayAckRotationPath);
  assert(firewallGatewayAckRotationEvidence?.kind === 'secure-transmission.firewall-gateway-ack-rotation-result.v1', 'Firewall/gateway ACK rotation evidence has an unexpected kind.');
  assert(firewallGatewayAckRotationEvidence?.result === 'pass', 'Firewall/gateway ACK rotation evidence did not pass.');
  assert(firewallGatewayAckRotationEvidence.old_key_id === firewallGatewayAckRotation.old_key_id, 'Firewall/gateway ACK rotation old key ID mismatch.');
  assert(firewallGatewayAckRotationEvidence.new_key_id === firewallGatewayAckRotation.new_key_id, 'Firewall/gateway ACK rotation new key ID mismatch.');
  assert(numberValue(firewallGatewayAckRotationEvidence.policy_epoch) === numberValue(firewallGatewayAckRotation.policy_epoch), 'Firewall/gateway ACK rotation policy epoch mismatch.');
  assert(firewallGatewayAckRotationEvidence.old_key_overlap_status === 'applied', 'Firewall/gateway ACK rotation did not apply old key during overlap.');
  assert(firewallGatewayAckRotationEvidence.new_key_overlap_status === 'applied', 'Firewall/gateway ACK rotation did not apply new key during overlap.');
  assert(firewallGatewayAckRotationEvidence.retired_old_key_status === firewallGatewayAckRotation.retired_old_key_status, 'Firewall/gateway ACK rotation retired old-key status mismatch.');
  assert(firewallGatewayAckRotationEvidence.retired_old_key_code === 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT', 'Firewall/gateway ACK rotation retired old-key code mismatch.');

  const gatewayProductionConfigGuard = summary.gateway_production_config_guard;
  assert(gatewayProductionConfigGuard !== undefined, 'Local proof-pack summary lacks gateway production config guard evidence.');
  assert(gatewayProductionConfigGuard.mode === 'self-contained-fixtures', 'Gateway production config guard summary did not retain fixture mode.');
  assert(typeof gatewayProductionConfigGuard.gateway_id === 'string' && gatewayProductionConfigGuard.gateway_id.length > 0, 'Gateway production config guard summary lacks gateway ID.');
  assert(numberValue(gatewayProductionConfigGuard.rejected_checks) >= 13, 'Gateway production config guard summary retained too few rejection checks.');
  assert(numberValue(gatewayProductionConfigGuard.source_checks) >= 17, 'Gateway production config guard summary retained too few source checks.');
  const gatewayProductionConfigGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    gatewayProductionConfigGuard.evidence_file,
    'gateway-production-config-guard.log',
    'Gateway production config guard evidence',
  );
  const gatewayProductionConfigEvidence = await readJson(gatewayProductionConfigGuardPath);
  assert(gatewayProductionConfigEvidence?.kind === 'secure-transmission.gateway-production-config-guard-result.v1', 'Gateway production config guard evidence has an unexpected kind.');
  assert(gatewayProductionConfigEvidence?.result === 'pass', 'Gateway production config guard evidence did not pass.');
  assert(gatewayProductionConfigEvidence.mode === gatewayProductionConfigGuard.mode, 'Gateway production config guard mode mismatch.');
  assert(gatewayProductionConfigEvidence.accepted?.gateway_id === gatewayProductionConfigGuard.gateway_id, 'Gateway production config guard gateway ID mismatch.');
  assert(numberValue(gatewayProductionConfigEvidence.accepted?.policy_poll_interval_ms) <= 3000, 'Gateway production config guard did not retain the three-second policy freshness ceiling.');
  assert(gatewayProductionConfigEvidence.accepted?.firewall_ack_signature_algorithm === 'SignedEnvelopeV2', 'Gateway production config guard did not require SignedEnvelopeV2 firewall ACK verification.');
  assert(gatewayProductionConfigEvidence.accepted?.firewall_ack_signed_envelope_v2_mode === 'ga', 'Gateway production config guard did not require SignedEnvelopeV2 firewall ACK GA mode.');
  assert(Array.isArray(gatewayProductionConfigEvidence.accepted?.firewall_ack_accepted_ml_dsa65_key_ids) && gatewayProductionConfigEvidence.accepted.firewall_ack_accepted_ml_dsa65_key_ids.length >= 1, 'Gateway production config guard did not retain accepted ML-DSA-65 acknowledgement key IDs.');
  assert(gatewayProductionConfigGuard.firewall_ack_signature_algorithm === gatewayProductionConfigEvidence.accepted.firewall_ack_signature_algorithm, 'Gateway production config guard summary ACK algorithm mismatch.');
  assert(gatewayProductionConfigGuard.firewall_ack_signed_envelope_v2_mode === gatewayProductionConfigEvidence.accepted.firewall_ack_signed_envelope_v2_mode, 'Gateway production config guard summary ACK mode mismatch.');
  assert(numberValue(gatewayProductionConfigEvidence.accepted?.firewall_ack_maximum_staleness_ms) <= 5000, 'Gateway production config guard did not retain the five-second firewall ACK freshness ceiling.');
  assert(numberValue(gatewayProductionConfigEvidence.accepted?.runtime_heartbeat_interval_ms) <= 5000, 'Gateway production config guard did not retain the five-second runtime heartbeat interval.');
  assert(numberValue(gatewayProductionConfigEvidence.accepted?.runtime_heartbeat_maximum_lease_ms) <= 20000, 'Gateway production config guard did not retain the twenty-second runtime heartbeat lease ceiling.');
  assert(numberValue(gatewayProductionConfigEvidence.accepted?.runtime_heartbeat_maximum_sessions) === 100, 'Gateway production config guard did not retain the 100-session per-gateway ceiling.');
  assert(numberValue(gatewayProductionConfigGuard.runtime_heartbeat_maximum_sessions) === numberValue(gatewayProductionConfigEvidence.accepted?.runtime_heartbeat_maximum_sessions), 'Gateway production config guard summary maximum sessions mismatch.');
  assert(numberValue(gatewayProductionConfigGuard.max_concurrent_authorizations) === numberValue(gatewayProductionConfigEvidence.accepted?.max_concurrent_authorizations), 'Gateway production config guard summary max concurrent authorizations mismatch.');
  assert(numberValue(gatewayProductionConfigEvidence.accepted?.max_concurrent_authorizations) <= numberValue(gatewayProductionConfigEvidence.accepted?.runtime_heartbeat_maximum_sessions), 'Gateway production config guard accepted overcommitted concurrent authorizations.');
  assert(numberValue(gatewayProductionConfigEvidence.accepted?.revocation_poll_interval_ms) <= 3000, 'Gateway production config guard did not retain the three-second revocation polling ceiling.');
  assert(numberValue(gatewayProductionConfigEvidence.accepted?.revocation_max_staleness_ms) <= 30000, 'Gateway production config guard did not retain the thirty-second revocation staleness ceiling.');
  assert((gatewayProductionConfigEvidence.rejected ?? []).length === numberValue(gatewayProductionConfigGuard.rejected_checks), 'Gateway production config guard rejection count mismatch.');
  assert((gatewayProductionConfigEvidence.source_checks ?? []).length === numberValue(gatewayProductionConfigGuard.source_checks), 'Gateway production config guard source-check count mismatch.');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'legacy config omits runtime heartbeat and firewall acknowledgement', 'FIREWALL_ACKNOWLEDGEMENT_REQUIRED', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'runtime heartbeat omitted', 'RUNTIME_HEARTBEAT_REQUIRED', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'policy polling slower than three seconds', 'POLICY_POLL_TOO_SLOW', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'firewall acknowledgement staleness is too loose', 'FIREWALL_ACK_STALENESS_TOO_LOOSE', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'SignedEnvelopeV2 firewall acknowledgement profile is missing', 'FIREWALL_ACK_SIGNED_ENVELOPE_V2_REQUIRED', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'SignedEnvelopeV2 firewall acknowledgement is not GA', 'FIREWALL_ACK_SIGNED_ENVELOPE_V2_GA_REQUIRED', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'SignedEnvelopeV2 ML-DSA provider command is malformed', 'INVALID_CONFIG', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'runtime heartbeat lease is too slow', 'RUNTIME_HEARTBEAT_TOO_SLOW', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'revocation polling is too loose', 'REVOCATION_FRESHNESS_TOO_LOOSE', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'concurrent authorization limit exceeds runtime session capacity', 'GATEWAY_ADMISSION_OVERCOMMITTED', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'firewall acknowledgement keyring reuses broker token path', 'ACK_KEYRING_REUSES_BROKER_SECRET_PATH', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'broker URL host and TLS server name are split', 'BROKER_SERVER_NAME_MISMATCH', 'Gateway production config guard');
  requireRejectedCheck(gatewayProductionConfigEvidence.rejected ?? [], 'unknown production shortcut keys are rejected', 'PRODUCTION_CONFIG_KEYS_MISMATCH', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway state regression rejects off-pool and replayed local session bindings before runtime trust', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway durable state write queue recovers after a failed persistence attempt', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway strongSwan control terminates IKE SAs through swanctl without a shell', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway service-token emergency revocation terminates active sessions immediately', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway runtime admission reserves in-flight authorizations against maximum session capacity', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway configuration caps concurrent authorizations at runtime maximum sessions', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway broker URL and TLS server name are bound to one canonical host', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway service-token revocation withdraws runtime readiness immediately', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway assertion admission requires current runtime service-token binding', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway assertion redemption requires runtime token-bound readiness', 'Gateway production config guard');
  requireCheck(gatewayProductionConfigEvidence.source_checks ?? [], 'gateway session heartbeat renewal requires current runtime lease and firewall generation', 'Gateway production config guard');

  const firewallProductionConfigGuard = summary.firewall_production_config_guard;
  assert(firewallProductionConfigGuard !== undefined, 'Local proof-pack summary lacks firewall production config guard evidence.');
  assert(firewallProductionConfigGuard.mode === 'self-contained-fixtures', 'Firewall production config guard summary did not retain fixture mode.');
  assert(typeof firewallProductionConfigGuard.acknowledgement_key_id === 'string' && firewallProductionConfigGuard.acknowledgement_key_id.length > 0, 'Firewall production config guard summary lacks acknowledgement key ID.');
  assert(numberValue(firewallProductionConfigGuard.rejected_checks) >= 9, 'Firewall production config guard summary retained too few rejection checks.');
  assert(numberValue(firewallProductionConfigGuard.source_checks) >= 7, 'Firewall production config guard summary retained too few source checks.');
  const firewallProductionConfigGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    firewallProductionConfigGuard.evidence_file,
    'firewall-production-config-guard.log',
    'Firewall production config guard evidence',
  );
  const firewallProductionConfigEvidence = await readJson(firewallProductionConfigGuardPath);
  assert(firewallProductionConfigEvidence?.kind === 'secure-transmission.firewall-production-config-guard-result.v1', 'Firewall production config guard evidence has an unexpected kind.');
  assert(firewallProductionConfigEvidence?.result === 'pass', 'Firewall production config guard evidence did not pass.');
  assert(firewallProductionConfigEvidence.mode === firewallProductionConfigGuard.mode, 'Firewall production config guard mode mismatch.');
  assert(firewallProductionConfigEvidence.accepted?.acknowledgement_key_id === firewallProductionConfigGuard.acknowledgement_key_id, 'Firewall production config guard acknowledgement key ID mismatch.');
  assert(firewallProductionConfigEvidence.accepted?.acknowledgement_signature_algorithm === 'SignedEnvelopeV2', 'Firewall production config guard did not require SignedEnvelopeV2 ACK publication.');
  assert(typeof firewallProductionConfigEvidence.accepted?.acknowledgement_ml_dsa65_key_id === 'string' && firewallProductionConfigEvidence.accepted.acknowledgement_ml_dsa65_key_id.length > 0, 'Firewall production config guard did not retain an ML-DSA-65 acknowledgement key ID.');
  assert(firewallProductionConfigGuard.acknowledgement_signature_algorithm === firewallProductionConfigEvidence.accepted.acknowledgement_signature_algorithm, 'Firewall production config guard summary ACK algorithm mismatch.');
  assert(firewallProductionConfigGuard.acknowledgement_ml_dsa65_key_id === firewallProductionConfigEvidence.accepted.acknowledgement_ml_dsa65_key_id, 'Firewall production config guard summary ML-DSA-65 key ID mismatch.');
  assert(numberValue(firewallProductionConfigEvidence.accepted?.watchdog_interval_ms) <= 1000, 'Firewall production config guard did not retain the one-second watchdog ceiling.');
  assert(numberValue(firewallProductionConfigEvidence.accepted?.minimum_policy_epoch) >= 1, 'Firewall production config guard did not retain a pinned policy epoch floor.');
  assert(firewallProductionConfigEvidence.accepted?.allow_ipv6_tuples === false, 'Firewall production config guard did not retain disabled IPv6 tuple application.');
  assert(numberValue(firewallProductionConfigEvidence.accepted?.policy_key_count) >= 1, 'Firewall production config guard did not retain a policy verification key.');
  assert((firewallProductionConfigEvidence.rejected ?? []).length === numberValue(firewallProductionConfigGuard.rejected_checks), 'Firewall production config guard rejection count mismatch.');
  assert((firewallProductionConfigEvidence.source_checks ?? []).length === numberValue(firewallProductionConfigGuard.source_checks), 'Firewall production config guard source-check count mismatch.');
  requireRejectedCheck(firewallProductionConfigEvidence.rejected ?? [], 'missing acknowledgement block', 'ACKNOWLEDGEMENT_REQUIRED', 'Firewall production config guard');
  requireRejectedCheck(firewallProductionConfigEvidence.rejected ?? [], 'acknowledgement key ID overlaps policy keyring', 'ACK_KEY_ID_OVERLAPS_POLICY_KEYRING', 'Firewall production config guard');
  requireRejectedCheck(firewallProductionConfigEvidence.rejected ?? [], 'SignedEnvelopeV2 acknowledgement profile is missing', 'ACK_SIGNED_ENVELOPE_V2_REQUIRED', 'Firewall production config guard');
  requireRejectedCheck(firewallProductionConfigEvidence.rejected ?? [], 'SignedEnvelopeV2 ML-DSA provider command is malformed', 'VALIDATION_ERROR', 'Firewall production config guard');
  requireRejectedCheck(firewallProductionConfigEvidence.rejected ?? [], 'acknowledgement private key path reuses policy keyring', 'ACK_PRIVATE_KEY_PATH_REUSED', 'Firewall production config guard');
  requireRejectedCheck(firewallProductionConfigEvidence.rejected ?? [], 'watchdog interval is too slow for production', 'WATCHDOG_TOO_SLOW', 'Firewall production config guard');
  requireRejectedCheck(firewallProductionConfigEvidence.rejected ?? [], 'minimum signed policy epoch is not pinned for production', 'POLICY_EPOCH_FLOOR_REQUIRED', 'Firewall production config guard');
  requireRejectedCheck(firewallProductionConfigEvidence.rejected ?? [], 'IPv6 tuple application is enabled without commissioned evidence', 'IPV6_TUPLES_NOT_COMMISSIONED', 'Firewall production config guard');
  requireRejectedCheck(firewallProductionConfigEvidence.rejected ?? [], 'unknown production shortcut keys are rejected', 'PRODUCTION_FIREWALL_CONFIG_KEYS_MISMATCH', 'Firewall production config guard');
  requireCheck(firewallProductionConfigEvidence.source_checks ?? [], 'firewall lock regression rejects malformed live-PID locks before trusting ownership', 'Firewall production config guard');
  requireCheck(firewallProductionConfigEvidence.source_checks ?? [], 'firewall acknowledgement publisher queue recovers after failed publication', 'Firewall production config guard');
  requireCheck(firewallProductionConfigEvidence.source_checks ?? [], 'firewall conntrack cleanup drops re-authorized tuples from stale retry state', 'Firewall production config guard');
  requireCheck(firewallProductionConfigEvidence.source_checks ?? [], 'firewall reserved state rejects unbound retained policy material before acknowledgement', 'Firewall production config guard');

  const systemdDacGuard = summary.systemd_dac_guard;
  assert(systemdDacGuard !== undefined, 'Local proof-pack summary lacks systemd DAC guard evidence.');
  assert(numberValue(systemdDacGuard.checks) >= 22, 'Systemd DAC guard summary retained too few checks.');
  const systemdDacGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    systemdDacGuard.evidence_file,
    'systemd-dac-guard.log',
    'Systemd DAC guard evidence',
  );
  const systemdDacEvidence = await readJson(systemdDacGuardPath);
  assert(systemdDacEvidence?.kind === 'secure-transmission.systemd-dac-guard-result.v1', 'Systemd DAC guard evidence has an unexpected kind.');
  assert(systemdDacEvidence?.result === 'pass', 'Systemd DAC guard evidence did not pass.');
  assert((systemdDacEvidence.checks ?? []).length === numberValue(systemdDacGuard.checks), 'Systemd DAC guard summary check count mismatch.');
  requireCheck(systemdDacEvidence.checks ?? [], 'gateway agent runs unprivileged', 'Systemd DAC guard');
  requireCheck(systemdDacEvidence.checks ?? [], 'gateway agent has no Linux capabilities', 'Systemd DAC guard');
  requireCheck(systemdDacEvidence.checks ?? [], 'gateway agent loads ACK keyring through systemd credentials', 'Systemd DAC guard');
  requireCheck(systemdDacEvidence.checks ?? [], 'strongSwan drop-in cannot outlive authorization agent or firewall', 'Systemd DAC guard');
  requireCheck(systemdDacEvidence.checks ?? [], 'firewall unit starts before strongSwan and gateway agent', 'Systemd DAC guard');
  requireCheck(systemdDacEvidence.checks ?? [], 'firewall unit enforces fail-closed baseline before watch', 'Systemd DAC guard');
  requireCheck(systemdDacEvidence.checks ?? [], 'firewall unit has only CAP_NET_ADMIN', 'Systemd DAC guard');
  requireCheck(systemdDacEvidence.checks ?? [], 'firewall unit exposes ACK private key through systemd credentials', 'Systemd DAC guard');
  requireCheck(systemdDacEvidence.checks ?? [], 'firewall drop-in grants read-only inbox group', 'Systemd DAC guard');

  const linuxDataplaneCommissioningGuard = summary.linux_dataplane_commissioning_guard;
  assert(linuxDataplaneCommissioningGuard !== undefined, 'Local proof-pack summary lacks Linux dataplane commissioning guard evidence.');
  assert(numberValue(linuxDataplaneCommissioningGuard.self_checks) >= 8, 'Linux dataplane commissioning guard summary retained too few self-check requirements.');
  assert(numberValue(linuxDataplaneCommissioningGuard.systemd_evidence_requirements) >= 8, 'Linux dataplane commissioning guard summary retained too few systemd requirements.');
  assert(numberValue(linuxDataplaneCommissioningGuard.firewall_kernel_evidence_requirements) >= 9, 'Linux dataplane commissioning guard summary retained too few firewall/kernel requirements.');
  assert(numberValue(linuxDataplaneCommissioningGuard.tunnel_gateway_evidence_requirements) >= 8, 'Linux dataplane commissioning guard summary retained too few tunnel/gateway requirements.');
  assert(numberValue(linuxDataplaneCommissioningGuard.ha_no_bypass_evidence_requirements) >= 9, 'Linux dataplane commissioning guard summary retained too few HA/no-bypass requirements.');
  assert(numberValue(linuxDataplaneCommissioningGuard.checks) >= 42, 'Linux dataplane commissioning guard summary retained too few checks.');
  const linuxDataplaneCommissioningGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    linuxDataplaneCommissioningGuard.evidence_file,
    'linux-dataplane-commissioning-guard.log',
    'Linux dataplane commissioning guard evidence',
  );
  const linuxDataplaneCommissioningEvidence = await readJson(linuxDataplaneCommissioningGuardPath);
  assert(linuxDataplaneCommissioningEvidence?.kind === 'secure-transmission.linux-dataplane-commissioning-guard-result.v1', 'Linux dataplane commissioning guard evidence has an unexpected kind.');
  assert(linuxDataplaneCommissioningEvidence?.result === 'pass', 'Linux dataplane commissioning guard evidence did not pass.');
  assert(numberValue(linuxDataplaneCommissioningEvidence.contract_summary?.self_checks) === numberValue(linuxDataplaneCommissioningGuard.self_checks), 'Linux dataplane commissioning guard self-check count mismatch.');
  assert(numberValue(linuxDataplaneCommissioningEvidence.contract_summary?.systemd_evidence_requirements) === numberValue(linuxDataplaneCommissioningGuard.systemd_evidence_requirements), 'Linux dataplane commissioning guard systemd requirement count mismatch.');
  assert(numberValue(linuxDataplaneCommissioningEvidence.contract_summary?.firewall_kernel_evidence_requirements) === numberValue(linuxDataplaneCommissioningGuard.firewall_kernel_evidence_requirements), 'Linux dataplane commissioning guard firewall/kernel requirement count mismatch.');
  assert(numberValue(linuxDataplaneCommissioningEvidence.contract_summary?.tunnel_gateway_evidence_requirements) === numberValue(linuxDataplaneCommissioningGuard.tunnel_gateway_evidence_requirements), 'Linux dataplane commissioning guard tunnel/gateway requirement count mismatch.');
  assert(numberValue(linuxDataplaneCommissioningEvidence.contract_summary?.ha_no_bypass_evidence_requirements) === numberValue(linuxDataplaneCommissioningGuard.ha_no_bypass_evidence_requirements), 'Linux dataplane commissioning guard HA/no-bypass requirement count mismatch.');
  assert((linuxDataplaneCommissioningEvidence.checks ?? []).length === numberValue(linuxDataplaneCommissioningGuard.checks), 'Linux dataplane commissioning guard summary check count mismatch.');
  requireCheck(linuxDataplaneCommissioningEvidence.checks ?? [], 'contract requires fail-closed systemd ordering and gateway withdrawal evidence', 'Linux dataplane commissioning guard');
  requireCheck(linuxDataplaneCommissioningEvidence.checks ?? [], 'contract requires nftables default-drop, tuple, conntrack, expiry, replay, crash, and tamper evidence', 'Linux dataplane commissioning guard');
  requireCheck(linuxDataplaneCommissioningEvidence.checks ?? [], 'contract requires reviewed strongSwan/IKEv2, XFRM, PQ/rekey, CRL, broker-address, assertion, and revocation evidence', 'Linux dataplane commissioning guard');
  requireCheck(linuxDataplaneCommissioningEvidence.checks ?? [], 'contract requires HA, local-health withdrawal, and no-bypass evidence', 'Linux dataplane commissioning guard');
  requireCheck(linuxDataplaneCommissioningEvidence.checks ?? [], 'contract requires pinned package, permissions, unique ACK key, rollback, rotation, and monitoring evidence', 'Linux dataplane commissioning guard');
  requireCheck(linuxDataplaneCommissioningEvidence.checks ?? [], 'retained target-host evidence artifact names do not imply retained secret material, ACK keys, tunnel profiles, or client bundles', 'Linux dataplane commissioning guard');
  requireCheck(linuxDataplaneCommissioningEvidence.checks ?? [], 'firewall operations require deny-all before VPN accepts clients', 'Linux dataplane commissioning guard');
  requireCheck(linuxDataplaneCommissioningEvidence.checks ?? [], 'firewall operations require unique per-gateway ACK private key', 'Linux dataplane commissioning guard');
  requireCheck(linuxDataplaneCommissioningEvidence.checks ?? [], 'firewall operations require 300-tunnel N-1 workload and soak evidence', 'Linux dataplane commissioning guard');
  requireCheck(linuxDataplaneCommissioningEvidence.checks ?? [], 'firewall operations require CNI, kube-proxy, load-balancer/BGP, and physical no-bypass composition', 'Linux dataplane commissioning guard');

  const kubernetesDataplaneAcceptanceGuard = summary.kubernetes_dataplane_acceptance_guard;
  assert(kubernetesDataplaneAcceptanceGuard !== undefined, 'Local proof-pack summary lacks Kubernetes dataplane acceptance guard evidence.');
  assert(numberValue(kubernetesDataplaneAcceptanceGuard.daemonsets) === 2, 'Kubernetes dataplane acceptance guard summary did not retain two dataplane DaemonSets.');
  assert(numberValue(kubernetesDataplaneAcceptanceGuard.host_network_pods) === 2, 'Kubernetes dataplane acceptance guard summary did not retain two host-network pods.');
  assert(numberValue(kubernetesDataplaneAcceptanceGuard.maximum_unavailable_per_daemonset) === 1, 'Kubernetes dataplane acceptance guard summary did not retain maxUnavailable one.');
  assert(kubernetesDataplaneAcceptanceGuard.production_kubernetes_managed_dataplane === 'rejected', 'Kubernetes dataplane acceptance guard summary did not retain production rejection.');
  assert(numberValue(kubernetesDataplaneAcceptanceGuard.checks) >= 29, 'Kubernetes dataplane acceptance guard summary retained too few checks.');
  const kubernetesDataplaneAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    kubernetesDataplaneAcceptanceGuard.evidence_file,
    'kubernetes-dataplane-acceptance-guard.log',
    'Kubernetes dataplane acceptance guard evidence',
  );
  const kubernetesDataplaneAcceptanceEvidence = await readJson(kubernetesDataplaneAcceptanceGuardPath);
  assert(kubernetesDataplaneAcceptanceEvidence?.kind === 'secure-transmission.kubernetes-dataplane-acceptance-guard-result.v1', 'Kubernetes dataplane acceptance guard evidence has an unexpected kind.');
  assert(kubernetesDataplaneAcceptanceEvidence?.result === 'pass', 'Kubernetes dataplane acceptance guard evidence did not pass.');
  assert(numberValue(kubernetesDataplaneAcceptanceEvidence.contract_summary?.daemonsets) === numberValue(kubernetesDataplaneAcceptanceGuard.daemonsets), 'Kubernetes dataplane acceptance guard DaemonSet count mismatch.');
  assert(numberValue(kubernetesDataplaneAcceptanceEvidence.contract_summary?.host_network_pods) === numberValue(kubernetesDataplaneAcceptanceGuard.host_network_pods), 'Kubernetes dataplane acceptance guard host-network pod count mismatch.');
  assert(numberValue(kubernetesDataplaneAcceptanceEvidence.contract_summary?.maximum_unavailable_per_daemonset) === numberValue(kubernetesDataplaneAcceptanceGuard.maximum_unavailable_per_daemonset), 'Kubernetes dataplane acceptance guard maxUnavailable mismatch.');
  assert(kubernetesDataplaneAcceptanceEvidence.contract_summary?.production_kubernetes_managed_dataplane === kubernetesDataplaneAcceptanceGuard.production_kubernetes_managed_dataplane, 'Kubernetes dataplane acceptance guard production rejection mismatch.');
  assert((kubernetesDataplaneAcceptanceEvidence.checks ?? []).length === numberValue(kubernetesDataplaneAcceptanceGuard.checks), 'Kubernetes dataplane acceptance guard summary check count mismatch.');
  requireCheck(kubernetesDataplaneAcceptanceEvidence.checks ?? [], 'firewall and gateway DaemonSets are hostNetwork-only data-plane pods', 'Kubernetes dataplane acceptance guard');
  requireCheck(kubernetesDataplaneAcceptanceEvidence.checks ?? [], 'both data-plane pods refuse service-account token automount', 'Kubernetes dataplane acceptance guard');
  requireCheck(kubernetesDataplaneAcceptanceEvidence.checks ?? [], 'firewall writes a default-drop readiness marker only after enforce and watch are running', 'Kubernetes dataplane acceptance guard');
  requireCheck(kubernetesDataplaneAcceptanceEvidence.checks ?? [], 'gateway init container waits for the firewall default-drop marker', 'Kubernetes dataplane acceptance guard');
  requireCheck(kubernetesDataplaneAcceptanceEvidence.checks ?? [], 'gateway init container rejects stale firewall readiness markers', 'Kubernetes dataplane acceptance guard');
  requireCheck(kubernetesDataplaneAcceptanceEvidence.checks ?? [], 'gateway readiness checks require both gateway-ready and fresh firewall readiness', 'Kubernetes dataplane acceptance guard');
  requireCheck(kubernetesDataplaneAcceptanceEvidence.checks ?? [], 'gateway preStop withdraws readiness before termination', 'Kubernetes dataplane acceptance guard');
  requireCheck(kubernetesDataplaneAcceptanceEvidence.checks ?? [], 'schema caps firewall and gateway maxUnavailable to exactly one', 'Kubernetes dataplane acceptance guard');
  requireCheck(kubernetesDataplaneAcceptanceEvidence.checks ?? [], 'production guard rejects Kubernetes-managed data plane in production', 'Kubernetes dataplane acceptance guard');

  const kubeadmHaBootstrapGuard = summary.kubeadm_ha_bootstrap_guard;
  assert(kubeadmHaBootstrapGuard !== undefined, 'Local proof-pack summary lacks kubeadm HA bootstrap guard evidence.');
  assert(numberValue(kubeadmHaBootstrapGuard.control_planes) === 3, 'Kubeadm HA bootstrap guard summary did not retain three control planes.');
  assert(numberValue(kubeadmHaBootstrapGuard.control_workers) === 3, 'Kubeadm HA bootstrap guard summary did not retain three control workers.');
  assert(numberValue(kubeadmHaBootstrapGuard.gateway_workers) >= 4, 'Kubeadm HA bootstrap guard summary retained too few gateway/firewall workers.');
  assert(numberValue(kubeadmHaBootstrapGuard.checks) >= 40, 'Kubeadm HA bootstrap guard summary retained too few checks.');
  const kubeadmHaBootstrapGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    kubeadmHaBootstrapGuard.evidence_file,
    'kubeadm-ha-bootstrap-guard.log',
    'Kubeadm HA bootstrap guard evidence',
  );
  const kubeadmHaBootstrapEvidence = await readJson(kubeadmHaBootstrapGuardPath);
  assert(kubeadmHaBootstrapEvidence?.kind === 'secure-transmission.kubeadm-ha-bootstrap-guard-result.v1', 'Kubeadm HA bootstrap guard evidence has an unexpected kind.');
  assert(kubeadmHaBootstrapEvidence?.result === 'pass', 'Kubeadm HA bootstrap guard evidence did not pass.');
  assert((kubeadmHaBootstrapEvidence.checks ?? []).length === numberValue(kubeadmHaBootstrapGuard.checks), 'Kubeadm HA bootstrap guard summary check count mismatch.');
  requireCheck(kubeadmHaBootstrapEvidence.checks ?? [], 'cluster template uses external API load-balancer endpoint', 'Kubeadm HA bootstrap guard');
  requireCheck(kubeadmHaBootstrapEvidence.checks ?? [], 'API server disables anonymous auth', 'Kubeadm HA bootstrap guard');
  requireCheck(kubeadmHaBootstrapEvidence.checks ?? [], 'kubelet protects kernel defaults and uses seccomp default', 'Kubeadm HA bootstrap guard');
  requireCheck(kubeadmHaBootstrapEvidence.checks ?? [], 'node layout has three control planes', 'Kubeadm HA bootstrap guard');
  requireCheck(kubeadmHaBootstrapEvidence.checks ?? [], 'node layout has three control workers', 'Kubeadm HA bootstrap guard');
  requireCheck(kubeadmHaBootstrapEvidence.checks ?? [], 'node layout has four gateway/firewall workers', 'Kubeadm HA bootstrap guard');
  requireCheck(kubeadmHaBootstrapEvidence.checks ?? [], 'node layout spans three topology zones', 'Kubeadm HA bootstrap guard');
  requireCheck(kubeadmHaBootstrapEvidence.checks ?? [], 'cluster validator verifies gateway/firewall capacity after largest zone loss', 'Kubeadm HA bootstrap guard');
  requireCheck(kubeadmHaBootstrapEvidence.checks ?? [], 'cluster validator requires default-deny namespaces', 'Kubeadm HA bootstrap guard');
  requireCheck(kubeadmHaBootstrapEvidence.checks ?? [], 'gateway/firewall workers retain at least two nodes after the largest single-zone loss', 'Kubeadm HA bootstrap guard');

  const onpremDependenciesCommissioningGuard = summary.onprem_dependencies_commissioning_guard;
  assert(onpremDependenciesCommissioningGuard !== undefined, 'Local proof-pack summary lacks on-prem dependencies commissioning guard evidence.');
  assert(numberValue(onpremDependenciesCommissioningGuard.site_prerequisites) >= 8, 'On-prem dependencies guard summary retained too few site prerequisites.');
  assert(numberValue(onpremDependenciesCommissioningGuard.postgres_ha_evidence_requirements) >= 7, 'On-prem dependencies guard summary retained too few PostgreSQL HA requirements.');
  assert(numberValue(onpremDependenciesCommissioningGuard.ca_revocation_evidence_requirements) >= 7, 'On-prem dependencies guard summary retained too few CA/revocation requirements.');
  assert(numberValue(onpremDependenciesCommissioningGuard.idp_mfa_evidence_requirements) >= 7, 'On-prem dependencies guard summary retained too few IdP/MFA requirements.');
  assert(numberValue(onpremDependenciesCommissioningGuard.dns_ntp_evidence_requirements) >= 7, 'On-prem dependencies guard summary retained too few DNS/NTP requirements.');
  assert(numberValue(onpremDependenciesCommissioningGuard.checks) >= 32, 'On-prem dependencies guard summary retained too few checks.');
  const onpremDependenciesCommissioningGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    onpremDependenciesCommissioningGuard.evidence_file,
    'onprem-dependencies-commissioning-guard.log',
    'On-prem dependencies commissioning guard evidence',
  );
  const onpremDependenciesCommissioningEvidence = await readJson(onpremDependenciesCommissioningGuardPath);
  assert(onpremDependenciesCommissioningEvidence?.kind === 'secure-transmission.onprem-dependencies-commissioning-guard-result.v1', 'On-prem dependencies commissioning guard evidence has an unexpected kind.');
  assert(onpremDependenciesCommissioningEvidence?.result === 'pass', 'On-prem dependencies commissioning guard evidence did not pass.');
  assert(numberValue(onpremDependenciesCommissioningEvidence.contract_summary?.site_prerequisites) === numberValue(onpremDependenciesCommissioningGuard.site_prerequisites), 'On-prem dependencies guard site prerequisite count mismatch.');
  assert(numberValue(onpremDependenciesCommissioningEvidence.contract_summary?.postgres_ha_evidence_requirements) === numberValue(onpremDependenciesCommissioningGuard.postgres_ha_evidence_requirements), 'On-prem dependencies guard PostgreSQL HA count mismatch.');
  assert(numberValue(onpremDependenciesCommissioningEvidence.contract_summary?.ca_revocation_evidence_requirements) === numberValue(onpremDependenciesCommissioningGuard.ca_revocation_evidence_requirements), 'On-prem dependencies guard CA/revocation count mismatch.');
  assert(numberValue(onpremDependenciesCommissioningEvidence.contract_summary?.idp_mfa_evidence_requirements) === numberValue(onpremDependenciesCommissioningGuard.idp_mfa_evidence_requirements), 'On-prem dependencies guard IdP/MFA count mismatch.');
  assert(numberValue(onpremDependenciesCommissioningEvidence.contract_summary?.dns_ntp_evidence_requirements) === numberValue(onpremDependenciesCommissioningGuard.dns_ntp_evidence_requirements), 'On-prem dependencies guard DNS/NTP count mismatch.');
  assert(numberValue(onpremDependenciesCommissioningEvidence.contract_summary?.forbidden_secret_material_retained_artifacts) === 0, 'On-prem dependencies guard evidence retained secret-material-looking artifacts.');
  assert((onpremDependenciesCommissioningEvidence.checks ?? []).length === numberValue(onpremDependenciesCommissioningGuard.checks), 'On-prem dependencies guard summary check count mismatch.');
  requireCheck(onpremDependenciesCommissioningEvidence.checks ?? [], 'contract requires every chart site prerequisite', 'On-prem dependencies guard');
  requireCheck(onpremDependenciesCommissioningEvidence.checks ?? [], 'PostgreSQL HA evidence covers TLS, migrations through 015, failover, restore, capacity, and RPO/RTO', 'On-prem dependencies guard');
  requireCheck(onpremDependenciesCommissioningEvidence.checks ?? [], 'CA/revocation evidence covers offline root, issuing HA, lifecycle CA, CRL, monitoring, key protection, and compromise runbook', 'On-prem dependencies guard');
  requireCheck(onpremDependenciesCommissioningEvidence.checks ?? [], 'IdP/MFA evidence covers production IdP, token contract, MFA freshness, admin MFA, mappings, fail-closed, and break-glass', 'On-prem dependencies guard');
  requireCheck(onpremDependenciesCommissioningEvidence.checks ?? [], 'DNS/NTP evidence covers redundancy, controlled VIP names, AXFR/recursion denial, NTP redundancy, and clock skew', 'On-prem dependencies guard');
  requireCheck(onpremDependenciesCommissioningEvidence.checks ?? [], 'network no-bypass evidence covers API LB, TLS pass-through, per-gateway endpoints, VIP/backend denies, ACLs, and CNI default deny', 'On-prem dependencies guard');
  requireCheck(onpremDependenciesCommissioningEvidence.checks ?? [], 'retained on-prem dependency evidence does not name PFX, password, private-key, raw-secret, database-dump, CA private-key, IdP secret, or registry credential artifacts', 'On-prem dependencies guard');
  requireCheck(onpremDependenciesCommissioningEvidence.checks ?? [], 'chart helper fails render on any unmet prerequisite', 'On-prem dependencies guard');

  const externalHaServicesAcceptanceGuard = summary.external_ha_services_acceptance_guard;
  assert(externalHaServicesAcceptanceGuard !== undefined, 'Local proof-pack summary lacks external HA services acceptance guard evidence.');
  assert(numberValue(externalHaServicesAcceptanceGuard.postgres_requirements) >= 8, 'External HA services guard summary retained too few PostgreSQL requirements.');
  assert(numberValue(externalHaServicesAcceptanceGuard.identity_pki_requirements) >= 8, 'External HA services guard summary retained too few identity/PKI requirements.');
  assert(numberValue(externalHaServicesAcceptanceGuard.dns_ntp_requirements) >= 6, 'External HA services guard summary retained too few DNS/NTP requirements.');
  assert(numberValue(externalHaServicesAcceptanceGuard.kubernetes_network_requirements) >= 8, 'External HA services guard summary retained too few Kubernetes/network requirements.');
  assert(numberValue(externalHaServicesAcceptanceGuard.registry_monitoring_backup_requirements) >= 8, 'External HA services guard summary retained too few registry/monitoring/backup requirements.');
  assert(numberValue(externalHaServicesAcceptanceGuard.target_matrix_requirements) >= 5, 'External HA services guard summary retained too few target matrix requirements.');
  assert(numberValue(externalHaServicesAcceptanceGuard.retained_evidence_artifacts) >= 14, 'External HA services guard summary retained too few evidence artifacts.');
  assert(numberValue(externalHaServicesAcceptanceGuard.checks) >= 27, 'External HA services guard summary retained too few checks.');
  const externalHaServicesAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    externalHaServicesAcceptanceGuard.evidence_file,
    'external-ha-services-acceptance-guard.log',
    'External HA services acceptance guard evidence',
  );
  const externalHaServicesAcceptanceEvidence = await readJson(externalHaServicesAcceptanceGuardPath);
  assert(externalHaServicesAcceptanceEvidence?.kind === 'secure-transmission.external-ha-services-acceptance-guard-result.v1', 'External HA services acceptance guard evidence has an unexpected kind.');
  assert(externalHaServicesAcceptanceEvidence?.result === 'pass', 'External HA services acceptance guard evidence did not pass.');
  assert(numberValue(externalHaServicesAcceptanceEvidence.contract_summary?.postgres_requirements) === numberValue(externalHaServicesAcceptanceGuard.postgres_requirements), 'External HA services guard PostgreSQL count mismatch.');
  assert(numberValue(externalHaServicesAcceptanceEvidence.contract_summary?.identity_pki_requirements) === numberValue(externalHaServicesAcceptanceGuard.identity_pki_requirements), 'External HA services guard identity/PKI count mismatch.');
  assert(numberValue(externalHaServicesAcceptanceEvidence.contract_summary?.dns_ntp_requirements) === numberValue(externalHaServicesAcceptanceGuard.dns_ntp_requirements), 'External HA services guard DNS/NTP count mismatch.');
  assert(numberValue(externalHaServicesAcceptanceEvidence.contract_summary?.kubernetes_network_requirements) === numberValue(externalHaServicesAcceptanceGuard.kubernetes_network_requirements), 'External HA services guard Kubernetes/network count mismatch.');
  assert(numberValue(externalHaServicesAcceptanceEvidence.contract_summary?.registry_monitoring_backup_requirements) === numberValue(externalHaServicesAcceptanceGuard.registry_monitoring_backup_requirements), 'External HA services guard registry/monitoring/backup count mismatch.');
  assert(numberValue(externalHaServicesAcceptanceEvidence.contract_summary?.target_matrix_requirements) === numberValue(externalHaServicesAcceptanceGuard.target_matrix_requirements), 'External HA services guard target matrix count mismatch.');
  assert(numberValue(externalHaServicesAcceptanceEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(externalHaServicesAcceptanceGuard.retained_evidence_artifacts), 'External HA services guard retained artifact count mismatch.');
  assert(numberValue(externalHaServicesAcceptanceEvidence.contract_summary?.forbidden_secret_bundle_retained_artifacts) === 0, 'External HA services guard evidence retained PFX/password/private-key artifacts.');
  assert((externalHaServicesAcceptanceEvidence.checks ?? []).length === numberValue(externalHaServicesAcceptanceGuard.checks), 'External HA services guard summary check count mismatch.');
  requireCheck(externalHaServicesAcceptanceEvidence.checks ?? [], 'PostgreSQL external HA acceptance retains topology, TLS, failover, readiness withdrawal, restore, PITR, capacity, and RPO/RTO requirements', 'External HA services guard');
  requireCheck(externalHaServicesAcceptanceEvidence.checks ?? [], 'identity/PKI acceptance retains production IdP/MFA, OIDC/JWKS claim behavior, MFA/admin freshness, fail-closed outage, CA key protection, TPM/RA, CRL/OCSP, and broker denial requirements', 'External HA services guard');
  requireCheck(externalHaServicesAcceptanceEvidence.checks ?? [], 'DNS/NTP acceptance retains authoritative and resolver failover, controlled VIP answers, AXFR/recursion denial, NTP failover, and clock-skew requirements', 'External HA services guard');
  requireCheck(externalHaServicesAcceptanceEvidence.checks ?? [], 'Kubernetes/network acceptance retains API/etcd, CNI, load-balancer SNI/client IP, broker mTLS passthrough, per-gateway endpoint health, admin CIDR, no-bypass, and physical ACL requirements', 'External HA services guard');
  requireCheck(externalHaServicesAcceptanceEvidence.checks ?? [], 'offline registry/monitoring/backup acceptance retains registry HA, chain of custody, dashboards, SIEM/WORM, support bundle, backup/rollback/break-glass, alert firing, and signed acceptance requirements', 'External HA services guard');
  requireCheck(externalHaServicesAcceptanceEvidence.checks ?? [], 'retained external HA services evidence does not name PFX, password, or private-key bundle artifacts', 'External HA services guard');
  requireCheck(externalHaServicesAcceptanceEvidence.checks ?? [], 'site values keeps production prerequisites false until evidence is attached', 'External HA services guard');

  const operationsResilienceAcceptanceGuard = summary.operations_resilience_acceptance_guard;
  assert(operationsResilienceAcceptanceGuard !== undefined, 'Local proof-pack summary lacks operations resilience acceptance guard evidence.');
  assert(numberValue(operationsResilienceAcceptanceGuard.observability_audit_requirements) >= 8, 'Operations resilience guard summary retained too few observability/audit requirements.');
  assert(numberValue(operationsResilienceAcceptanceGuard.backup_restore_requirements) >= 8, 'Operations resilience guard summary retained too few backup/restore requirements.');
  assert(numberValue(operationsResilienceAcceptanceGuard.rollback_break_glass_requirements) >= 8, 'Operations resilience guard summary retained too few rollback/break-glass requirements.');
  assert(numberValue(operationsResilienceAcceptanceGuard.support_incident_requirements) >= 6, 'Operations resilience guard summary retained too few support/incident requirements.');
  assert(numberValue(operationsResilienceAcceptanceGuard.retained_evidence_artifacts) >= 11, 'Operations resilience guard summary retained too few evidence artifacts.');
  assert(numberValue(operationsResilienceAcceptanceGuard.checks) >= 27, 'Operations resilience guard summary retained too few checks.');
  const operationsResilienceAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    operationsResilienceAcceptanceGuard.evidence_file,
    'operations-resilience-acceptance-guard.log',
    'Operations resilience acceptance guard evidence',
  );
  const operationsResilienceAcceptanceEvidence = await readJson(operationsResilienceAcceptanceGuardPath);
  assert(operationsResilienceAcceptanceEvidence?.kind === 'secure-transmission.operations-resilience-acceptance-guard-result.v1', 'Operations resilience acceptance guard evidence has an unexpected kind.');
  assert(operationsResilienceAcceptanceEvidence?.result === 'pass', 'Operations resilience acceptance guard evidence did not pass.');
  assert(numberValue(operationsResilienceAcceptanceEvidence.contract_summary?.observability_audit_requirements) === numberValue(operationsResilienceAcceptanceGuard.observability_audit_requirements), 'Operations resilience guard observability/audit count mismatch.');
  assert(numberValue(operationsResilienceAcceptanceEvidence.contract_summary?.backup_restore_requirements) === numberValue(operationsResilienceAcceptanceGuard.backup_restore_requirements), 'Operations resilience guard backup/restore count mismatch.');
  assert(numberValue(operationsResilienceAcceptanceEvidence.contract_summary?.rollback_break_glass_requirements) === numberValue(operationsResilienceAcceptanceGuard.rollback_break_glass_requirements), 'Operations resilience guard rollback/break-glass count mismatch.');
  assert(numberValue(operationsResilienceAcceptanceEvidence.contract_summary?.support_incident_requirements) === numberValue(operationsResilienceAcceptanceGuard.support_incident_requirements), 'Operations resilience guard support/incident count mismatch.');
  assert(numberValue(operationsResilienceAcceptanceEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(operationsResilienceAcceptanceGuard.retained_evidence_artifacts), 'Operations resilience guard retained artifact count mismatch.');
  assert(numberValue(operationsResilienceAcceptanceEvidence.contract_summary?.forbidden_secret_bundle_retained_artifacts) === 0, 'Operations resilience guard evidence retained PFX/password/private-key artifacts.');
  assert((operationsResilienceAcceptanceEvidence.checks ?? []).length === numberValue(operationsResilienceAcceptanceGuard.checks), 'Operations resilience guard summary check count mismatch.');
  for (const requiredCheckName of [
    'observability/audit acceptance retains dashboard, alert, audit-chain, SIEM/WORM, dropped-event, time-sync, certificate, CRL, and OCSP requirements',
    'backup/restore acceptance retains PostgreSQL, isolated restore, etcd, release media, CA/HSM, DNS, RPO/RTO, and audit continuity requirements',
    'rollback/break-glass acceptance retains offline bundle, Helm values, database restore, high-water, retired key, dual-control, cleanup, and handover requirements',
    'support/incident acceptance retains encrypted bundle, secret exclusion, redaction, incident identifiers, approved channel, and post-incident retention requirements',
    'retained operations evidence does not name PFX, password, or private-key bundle artifacts',
    'support bundle script encrypts to age recipient, writes manifest, redacts sensitive headers/fields, and excludes secret/private-key/database material',
    'production dossier requires operations resilience static guard and existing live SIEM/backup/security drill reports',
  ]) {
    requireCheck(operationsResilienceAcceptanceEvidence.checks ?? [], requiredCheckName, 'Operations resilience acceptance guard');
  }

  const entropyKeyRotationAcceptanceGuard = summary.entropy_key_rotation_acceptance_guard;
  assert(entropyKeyRotationAcceptanceGuard !== undefined, 'Local proof-pack summary lacks entropy/key-rotation acceptance guard evidence.');
  assert(numberValue(entropyKeyRotationAcceptanceGuard.crypto_claim_requirements) >= 8, 'Entropy/key-rotation guard summary retained too few crypto-claim requirements.');
  assert(numberValue(entropyKeyRotationAcceptanceGuard.entropy_source_requirements) >= 9, 'Entropy/key-rotation guard summary retained too few entropy-source requirements.');
  assert(numberValue(entropyKeyRotationAcceptanceGuard.rotation_rekey_requirements) >= 10, 'Entropy/key-rotation guard summary retained too few rotation/rekey requirements.');
  assert(numberValue(entropyKeyRotationAcceptanceGuard.retained_evidence_artifacts) >= 18, 'Entropy/key-rotation guard summary retained too few evidence artifacts.');
  assert(numberValue(entropyKeyRotationAcceptanceGuard.checks) >= 25, 'Entropy/key-rotation guard summary retained too few checks.');
  const entropyKeyRotationAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    entropyKeyRotationAcceptanceGuard.evidence_file,
    'entropy-key-rotation-acceptance-guard.log',
    'Entropy/key-rotation acceptance guard evidence',
  );
  const entropyKeyRotationAcceptanceEvidence = await readJson(entropyKeyRotationAcceptanceGuardPath);
  assert(entropyKeyRotationAcceptanceEvidence?.kind === 'secure-transmission.entropy-key-rotation-acceptance-guard-result.v1', 'Entropy/key-rotation acceptance guard evidence has an unexpected kind.');
  assert(entropyKeyRotationAcceptanceEvidence?.result === 'pass', 'Entropy/key-rotation acceptance guard evidence did not pass.');
  assert(numberValue(entropyKeyRotationAcceptanceEvidence.contract_summary?.crypto_claim_requirements) === numberValue(entropyKeyRotationAcceptanceGuard.crypto_claim_requirements), 'Entropy/key-rotation guard crypto-claim count mismatch.');
  assert(numberValue(entropyKeyRotationAcceptanceEvidence.contract_summary?.entropy_source_requirements) === numberValue(entropyKeyRotationAcceptanceGuard.entropy_source_requirements), 'Entropy/key-rotation guard entropy-source count mismatch.');
  assert(numberValue(entropyKeyRotationAcceptanceEvidence.contract_summary?.rotation_rekey_requirements) === numberValue(entropyKeyRotationAcceptanceGuard.rotation_rekey_requirements), 'Entropy/key-rotation guard rotation/rekey count mismatch.');
  assert(numberValue(entropyKeyRotationAcceptanceEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(entropyKeyRotationAcceptanceGuard.retained_evidence_artifacts), 'Entropy/key-rotation guard retained artifact count mismatch.');
  assert(numberValue(entropyKeyRotationAcceptanceEvidence.contract_summary?.forbidden_key_material_retained_artifacts) === 0, 'Entropy/key-rotation guard evidence retained key-material-looking artifacts.');
  assert((entropyKeyRotationAcceptanceEvidence.checks ?? []).length === numberValue(entropyKeyRotationAcceptanceGuard.checks), 'Entropy/key-rotation guard summary check count mismatch.');
  for (const requiredCheckName of [
    'all crypto claim requirements are retained',
    'all entropy source requirements are retained',
    'all rotation and rekey requirements are retained',
    'retained entropy/key-rotation evidence does not name raw QRNG key/seed, dummy-seed use, PFX, password, or private-key bundle artifacts',
    'product charter forbids quantum-encrypted marketing and defines the approved claim',
    'strongSwan architecture retains IKEv2, ML-KEM/RFC 9370, AES-256-GCM, bounded rekey, and no silent PQ fallback',
    'ACK rotation gates prove overlap and retired-key rejection',
  ]) {
    requireCheck(entropyKeyRotationAcceptanceEvidence.checks ?? [], requiredCheckName, 'Entropy/key-rotation acceptance guard');
  }

  const securityAssuranceAcceptanceGuard = summary.security_assurance_acceptance_guard;
  assert(securityAssuranceAcceptanceGuard !== undefined, 'Local proof-pack summary lacks security assurance acceptance guard evidence.');
  assert(numberValue(securityAssuranceAcceptanceGuard.assurance_review_requirements) >= 8, 'Security assurance guard summary retained too few assurance-review requirements.');
  assert(numberValue(securityAssuranceAcceptanceGuard.penetration_testing_requirements) >= 7, 'Security assurance guard summary retained too few penetration-testing requirements.');
  assert(numberValue(securityAssuranceAcceptanceGuard.key_ceremony_secret_requirements) >= 7, 'Security assurance guard summary retained too few key-ceremony/secret requirements.');
  assert(numberValue(securityAssuranceAcceptanceGuard.failure_rollback_drill_requirements) >= 8, 'Security assurance guard summary retained too few failure/rollback drill requirements.');
  assert(numberValue(securityAssuranceAcceptanceGuard.risk_customer_acceptance_requirements) >= 6, 'Security assurance guard summary retained too few risk/customer acceptance requirements.');
  assert(numberValue(securityAssuranceAcceptanceGuard.retained_evidence_artifacts) >= 20, 'Security assurance guard summary retained too few evidence artifacts.');
  assert(numberValue(securityAssuranceAcceptanceGuard.checks) >= 27, 'Security assurance guard summary retained too few checks.');
  const securityAssuranceAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    securityAssuranceAcceptanceGuard.evidence_file,
    'security-assurance-acceptance-guard.log',
    'Security assurance acceptance guard evidence',
  );
  const securityAssuranceAcceptanceEvidence = await readJson(securityAssuranceAcceptanceGuardPath);
  assert(securityAssuranceAcceptanceEvidence?.kind === 'secure-transmission.security-assurance-acceptance-guard-result.v1', 'Security assurance acceptance guard evidence has an unexpected kind.');
  assert(securityAssuranceAcceptanceEvidence?.result === 'pass', 'Security assurance acceptance guard evidence did not pass.');
  assert(numberValue(securityAssuranceAcceptanceEvidence.contract_summary?.assurance_review_requirements) === numberValue(securityAssuranceAcceptanceGuard.assurance_review_requirements), 'Security assurance guard assurance-review count mismatch.');
  assert(numberValue(securityAssuranceAcceptanceEvidence.contract_summary?.penetration_testing_requirements) === numberValue(securityAssuranceAcceptanceGuard.penetration_testing_requirements), 'Security assurance guard penetration-testing count mismatch.');
  assert(numberValue(securityAssuranceAcceptanceEvidence.contract_summary?.key_ceremony_secret_requirements) === numberValue(securityAssuranceAcceptanceGuard.key_ceremony_secret_requirements), 'Security assurance guard key-ceremony/secret count mismatch.');
  assert(numberValue(securityAssuranceAcceptanceEvidence.contract_summary?.failure_rollback_drill_requirements) === numberValue(securityAssuranceAcceptanceGuard.failure_rollback_drill_requirements), 'Security assurance guard failure/rollback drill count mismatch.');
  assert(numberValue(securityAssuranceAcceptanceEvidence.contract_summary?.risk_customer_acceptance_requirements) === numberValue(securityAssuranceAcceptanceGuard.risk_customer_acceptance_requirements), 'Security assurance guard risk/customer acceptance count mismatch.');
  assert(numberValue(securityAssuranceAcceptanceEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(securityAssuranceAcceptanceGuard.retained_evidence_artifacts), 'Security assurance guard retained artifact count mismatch.');
  assert(numberValue(securityAssuranceAcceptanceEvidence.contract_summary?.forbidden_secret_material_retained_artifacts) === 0, 'Security assurance guard evidence retained secret-material-looking artifacts.');
  assert((securityAssuranceAcceptanceEvidence.checks ?? []).length === numberValue(securityAssuranceAcceptanceGuard.checks), 'Security assurance guard summary check count mismatch.');
  for (const requiredCheckName of [
    'all assurance review requirements are retained',
    'all penetration-test requirements are retained',
    'all key-ceremony and secrets requirements are retained',
    'all failure and rollback drill requirements are retained',
    'retained security-assurance evidence does not name PFX, password, private-key, raw-secret, database-dump, or unencrypted-key artifacts',
    'production dossier requires signed security assurance live evidence',
    'status page keeps final assurance stop condition explicit',
  ]) {
    requireCheck(securityAssuranceAcceptanceEvidence.checks ?? [], requiredCheckName, 'Security assurance acceptance guard');
  }

  const offlineSupplyChainAcceptanceGuard = summary.offline_supply_chain_acceptance_guard;
  assert(offlineSupplyChainAcceptanceGuard !== undefined, 'Local proof-pack summary lacks offline supply-chain acceptance guard evidence.');
  assert(numberValue(offlineSupplyChainAcceptanceGuard.workload_images) === 4, 'Offline supply-chain guard summary did not retain the four workload images.');
  assert(numberValue(offlineSupplyChainAcceptanceGuard.offline_bundle_evidence_requirements) >= 12, 'Offline supply-chain guard summary retained too few offline-bundle requirements.');
  assert(numberValue(offlineSupplyChainAcceptanceGuard.signature_sbom_provenance_requirements) >= 10, 'Offline supply-chain guard summary retained too few signature/SBOM/provenance requirements.');
  assert(numberValue(offlineSupplyChainAcceptanceGuard.node_runtime_baseline_requirements) >= 8, 'Offline supply-chain guard summary retained too few Node runtime baseline requirements.');
  assert(numberValue(offlineSupplyChainAcceptanceGuard.install_runtime_evidence_requirements) >= 8, 'Offline supply-chain guard summary retained too few install/runtime evidence requirements.');
  assert(numberValue(offlineSupplyChainAcceptanceGuard.retained_evidence_artifacts) >= 16, 'Offline supply-chain guard summary retained too few evidence artifacts.');
  assert(numberValue(offlineSupplyChainAcceptanceGuard.checks) >= 35, 'Offline supply-chain guard summary retained too few checks.');
  const offlineSupplyChainAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    offlineSupplyChainAcceptanceGuard.evidence_file,
    'offline-supply-chain-acceptance-guard.log',
    'Offline supply-chain acceptance guard evidence',
  );
  const offlineSupplyChainAcceptanceEvidence = await readJson(offlineSupplyChainAcceptanceGuardPath);
  assert(offlineSupplyChainAcceptanceEvidence?.kind === 'secure-transmission.offline-supply-chain-acceptance-guard-result.v1', 'Offline supply-chain acceptance guard evidence has an unexpected kind.');
  assert(offlineSupplyChainAcceptanceEvidence?.result === 'pass', 'Offline supply-chain acceptance guard evidence did not pass.');
  assert(numberValue(offlineSupplyChainAcceptanceEvidence.contract_summary?.workload_images) === numberValue(offlineSupplyChainAcceptanceGuard.workload_images), 'Offline supply-chain guard workload image count mismatch.');
  assert(numberValue(offlineSupplyChainAcceptanceEvidence.contract_summary?.offline_bundle_evidence_requirements) === numberValue(offlineSupplyChainAcceptanceGuard.offline_bundle_evidence_requirements), 'Offline supply-chain guard offline-bundle count mismatch.');
  assert(numberValue(offlineSupplyChainAcceptanceEvidence.contract_summary?.signature_sbom_provenance_requirements) === numberValue(offlineSupplyChainAcceptanceGuard.signature_sbom_provenance_requirements), 'Offline supply-chain guard signature/SBOM/provenance count mismatch.');
  assert(numberValue(offlineSupplyChainAcceptanceEvidence.contract_summary?.node_runtime_baseline_requirements) === numberValue(offlineSupplyChainAcceptanceGuard.node_runtime_baseline_requirements), 'Offline supply-chain guard Node runtime baseline count mismatch.');
  assert(numberValue(offlineSupplyChainAcceptanceEvidence.contract_summary?.install_runtime_evidence_requirements) === numberValue(offlineSupplyChainAcceptanceGuard.install_runtime_evidence_requirements), 'Offline supply-chain guard install/runtime evidence count mismatch.');
  assert(numberValue(offlineSupplyChainAcceptanceEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(offlineSupplyChainAcceptanceGuard.retained_evidence_artifacts), 'Offline supply-chain guard retained artifact count mismatch.');
  assert(numberValue(offlineSupplyChainAcceptanceEvidence.contract_summary?.forbidden_secret_material_retained_artifacts) === 0, 'Offline supply-chain guard evidence retained secret-material-looking artifacts.');
  assert((offlineSupplyChainAcceptanceEvidence.checks ?? []).length === numberValue(offlineSupplyChainAcceptanceGuard.checks), 'Offline supply-chain guard summary check count mismatch.');
  for (const requiredCheckName of [
    'workload image names exactly match the four project workloads',
    'offline bundle evidence requires locked artifacts, local import/install, no Internet pulls, and chain of custody',
    'signature, SBOM, provenance, vulnerability, and release-approval evidence are required',
    'retained offline supply-chain evidence does not name PFX, password, private-key, raw-secret, signing-key, registry credential, Docker password, or npm token artifacts',
    'offline verifier rejects sentinels, unsafe paths, duplicate/missing required rows, symlink payloads, malformed SHA-256, missing artifacts, and checksum mismatch',
    'chart values default to imagePullPolicy Never and digest placeholders',
    'version pins forbid stable/latest substitution and require new reviewed lock manifest for patches',
  ]) {
    requireCheck(offlineSupplyChainAcceptanceEvidence.checks ?? [], requiredCheckName, 'Offline supply-chain acceptance guard');
  }

  const sourcePreflight = summary.production_promotion_source_preflight ?? summary.production_promotion_preflight_guard;
  assert(sourcePreflight !== undefined, 'Local proof-pack summary lacks source-mode production preflight evidence.');
  assert(sourcePreflight.site_mode_enabled === false, 'Source-mode production preflight unexpectedly ran in site mode.');
  assert(numberValue(sourcePreflight.site_mode_checks) === 0, 'Source-mode production preflight unexpectedly retained site-mode checks.');
  assert(numberValue(sourcePreflight.source_requirements) >= 21, 'Source-mode production preflight retained too few source requirements.');
  assert(numberValue(sourcePreflight.synthetic_binding_checks) >= 28, 'Source-mode production preflight retained too few binding checks.');
  assert(numberValue(sourcePreflight.synthetic_negative_cases) >= 10, 'Source-mode production preflight retained too few negative cases.');
  assert(numberValue(sourcePreflight.checks) >= 30, 'Source-mode production preflight retained too few checks.');
  const sourcePreflightEvidencePath = await resolveProofPackLocalFile(
    proofPackDirectory,
    sourcePreflight.evidence_file,
    'production-promotion-preflight-guard.log',
    'Source-mode production preflight evidence',
  );
  const sourcePreflightEvidence = await readJson(sourcePreflightEvidencePath);
  assert(sourcePreflightEvidence?.kind === 'secure-transmission.production-promotion-preflight-guard-result.v1', 'Source-mode production preflight evidence has an unexpected kind.');
  assert(sourcePreflightEvidence?.result === 'pass', 'Source-mode production preflight evidence did not pass.');
  assert(sourcePreflightEvidence.contract_summary?.site_mode_enabled === false, 'Source-mode production preflight evidence unexpectedly ran in site mode.');
  assert(numberValue(sourcePreflightEvidence.contract_summary?.site_mode_checks) === numberValue(sourcePreflight.site_mode_checks), 'Source-mode production preflight site-mode check count mismatch.');
  assert(numberValue(sourcePreflightEvidence.contract_summary?.source_requirements) === numberValue(sourcePreflight.source_requirements), 'Source-mode production preflight source requirement count mismatch.');
  assert(numberValue(sourcePreflightEvidence.contract_summary?.synthetic_binding_checks) === numberValue(sourcePreflight.synthetic_binding_checks), 'Source-mode production preflight synthetic binding check count mismatch.');
  assert(numberValue(sourcePreflightEvidence.contract_summary?.synthetic_negative_cases) === numberValue(sourcePreflight.synthetic_negative_cases), 'Source-mode production preflight synthetic negative case count mismatch.');
  assert((sourcePreflightEvidence.checks ?? []).length === numberValue(sourcePreflight.checks), 'Source-mode production preflight check count mismatch.');

  const sitePreflight = summary.production_promotion_site_preflight ?? summary.production_promotion_site_preflight_guard;
  assert(sitePreflight !== undefined, 'Local proof-pack summary lacks post-manifest production site preflight evidence.');
  assert(sitePreflight.site_mode_enabled === true, 'Post-manifest production site preflight did not run in site mode.');
  assert(numberValue(sitePreflight.site_mode_checks) >= 27, 'Post-manifest production site preflight retained too few site-mode checks.');
  assert(numberValue(sitePreflight.checks) >= 54, 'Post-manifest production site preflight retained too few checks.');
  assert(numberValue(sitePreflight.source_requirements) >= 21, 'Post-manifest production site preflight retained too few source requirements.');
  assert(numberValue(sitePreflight.synthetic_binding_checks) >= 28, 'Post-manifest production site preflight retained too few synthetic binding checks.');
  assert(numberValue(sitePreflight.synthetic_negative_cases) >= 10, 'Post-manifest production site preflight retained too few synthetic negative cases.');
  const promotionManifestPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    sitePreflight.manifest_file,
    'production-promotion-manifest.proof.json',
    'post-manifest production promotion manifest fixture',
  );
  await fileRecord(promotionManifestPath, 'post-manifest production promotion manifest fixture', sitePreflight.manifest_sha256);
  const promotionManifest = await readJson(promotionManifestPath);
  assert(promotionManifest?.kind === 'secure-transmission.demo-evidence-manifest.v1', 'Post-manifest production promotion manifest fixture has an unexpected kind.');
  assert(numberValue(promotionManifest.artifact_count) === numberValue(manifest.artifact_count), 'Post-manifest production promotion manifest fixture artifact_count drifted from the verified local manifest.');
  const sitePreflightEvidencePath = await resolveProofPackLocalFile(
    proofPackDirectory,
    sitePreflight.evidence_file,
    'production-promotion-site-preflight-guard.log',
    'Post-manifest production site preflight evidence',
  );
  const sitePreflightEvidence = await readJson(sitePreflightEvidencePath);
  assert(sitePreflightEvidence?.kind === 'secure-transmission.production-promotion-preflight-guard-result.v1', 'Post-manifest production site preflight evidence has an unexpected kind.');
  assert(sitePreflightEvidence?.result === 'pass', 'Post-manifest production site preflight evidence did not pass.');
  assert(sitePreflightEvidence.contract_summary?.site_mode_enabled === true, 'Post-manifest production site preflight evidence did not retain site-mode enabled.');
  assert(numberValue(sitePreflightEvidence.contract_summary?.site_mode_checks) === numberValue(sitePreflight.site_mode_checks), 'Post-manifest production site preflight site-mode check count mismatch.');
  assert(sitePreflightEvidence.site_mode?.manifest_sha256 === sitePreflight.manifest_sha256, 'Post-manifest production site preflight evidence manifest SHA mismatch.');
  assert(sitePreflightEvidence.site_mode?.require_no_sentinels === true, 'Post-manifest production site preflight evidence did not require no sentinels.');

  const windowsClientCommissioningGuard = summary.windows_client_commissioning_guard;
  assert(windowsClientCommissioningGuard !== undefined, 'Local proof-pack summary lacks Windows client commissioning guard evidence.');
  assert(numberValue(windowsClientCommissioningGuard.self_checks) >= 7, 'Windows client commissioning guard summary retained too few self-check requirements.');
  assert(numberValue(windowsClientCommissioningGuard.wfp_evidence_requirements) >= 9, 'Windows client commissioning guard summary retained too few WFP evidence requirements.');
  assert(numberValue(windowsClientCommissioningGuard.tunnel_evidence_requirements) >= 6, 'Windows client commissioning guard summary retained too few tunnel evidence requirements.');
  assert(numberValue(windowsClientCommissioningGuard.installer_evidence_requirements) >= 7, 'Windows client commissioning guard summary retained too few installer evidence requirements.');
  assert(numberValue(windowsClientCommissioningGuard.checks) >= 51, 'Windows client commissioning guard summary did not retain the 51-check exact production commissioning policy.');
  const windowsEvidencePath = await resolveProofPackLocalFile(
    proofPackDirectory,
    windowsClientCommissioningGuard.evidence_file,
    'windows-client-commissioning-guard.log',
    'Windows client commissioning guard evidence',
  );
  const windowsEvidence = await readJson(windowsEvidencePath);
  assert(windowsEvidence?.kind === 'secure-transmission.windows-client-commissioning-guard-result.v1', 'Windows client commissioning guard evidence has an unexpected kind.');
  assert(windowsEvidence?.result === 'pass', 'Windows client commissioning guard evidence did not pass.');
  assert(numberValue(windowsEvidence.contract_summary?.self_checks) === numberValue(windowsClientCommissioningGuard.self_checks), 'Windows client commissioning guard self-check count mismatch.');
  assert(numberValue(windowsEvidence.contract_summary?.wfp_evidence_requirements) === numberValue(windowsClientCommissioningGuard.wfp_evidence_requirements), 'Windows client commissioning guard WFP evidence requirement count mismatch.');
  assert(numberValue(windowsEvidence.contract_summary?.tunnel_evidence_requirements) === numberValue(windowsClientCommissioningGuard.tunnel_evidence_requirements), 'Windows client commissioning guard tunnel evidence requirement count mismatch.');
  assert(numberValue(windowsEvidence.contract_summary?.installer_evidence_requirements) === numberValue(windowsClientCommissioningGuard.installer_evidence_requirements), 'Windows client commissioning guard installer evidence requirement count mismatch.');
  assert((windowsEvidence.checks ?? []).length === numberValue(windowsClientCommissioningGuard.checks), 'Windows client commissioning guard summary check count mismatch.');
  requireCheck(windowsEvidence.checks ?? [], 'service configuration rejects unsafe executable inventory paths before runtime digest or WFP application-ID use', 'Windows client commissioning guard');
  requireCheck(windowsEvidence.checks ?? [], 'checked file keys exactly match the Windows client commissioning source contract', 'Windows client commissioning guard');
  requireCheck(windowsEvidence.checks ?? [], 'contract top-level keys exactly match the Windows client commissioning contract', 'Windows client commissioning guard');
  requireCheck(windowsEvidence.checks ?? [], 'self-check names exactly match the required Windows client self-check set', 'Windows client commissioning guard');
  requireCheck(windowsEvidence.checks ?? [], 'WFP evidence keys exactly match the Windows no-bypass evidence contract', 'Windows client commissioning guard');
  requireCheck(windowsEvidence.checks ?? [], 'certificate and identity evidence keys exactly match the no-PFX TPM identity contract', 'Windows client commissioning guard');
  requireCheck(windowsEvidence.checks ?? [], 'tunnel evidence keys exactly match the IKEv2/IPsec and protected-DNS contract', 'Windows client commissioning guard');
  requireCheck(windowsEvidence.checks ?? [], 'installer evidence keys exactly match the signed fail-closed package contract', 'Windows client commissioning guard');

  const windowsClientDotnetAcceptance = summary.windows_client_dotnet_acceptance;
  assert(windowsClientDotnetAcceptance !== undefined, 'Local proof-pack summary lacks Windows client dotnet acceptance evidence.');
  assert(windowsClientDotnetAcceptance.sdk_version === '10.0.302', 'Windows client dotnet acceptance summary did not retain the pinned SDK version.');
  assert(numberValue(windowsClientDotnetAcceptance.total_tests) >= 204, 'Windows client dotnet acceptance summary retained too few tests.');
  assert(numberValue(windowsClientDotnetAcceptance.passed_tests) === numberValue(windowsClientDotnetAcceptance.total_tests), 'Windows client dotnet acceptance summary did not pass all tests.');
  assert(numberValue(windowsClientDotnetAcceptance.failed_tests) === 0, 'Windows client dotnet acceptance summary retained failed tests.');
  assert(numberValue(windowsClientDotnetAcceptance.checks) >= 7, 'Windows client dotnet acceptance summary retained too few checks.');
  const windowsDotnetEvidencePath = await resolveProofPackLocalFile(
    proofPackDirectory,
    windowsClientDotnetAcceptance.evidence_file,
    'windows-client-dotnet-acceptance.log',
    'Windows client dotnet acceptance evidence',
  );
  const windowsDotnetEvidence = await readJson(windowsDotnetEvidencePath);
  assert(windowsDotnetEvidence?.kind === 'secure-transmission.windows-client-dotnet-acceptance-result.v1', 'Windows client dotnet acceptance evidence has an unexpected kind.');
  assert(windowsDotnetEvidence?.result === 'pass', 'Windows client dotnet acceptance evidence did not pass.');
  assert(windowsDotnetEvidence.dotnet?.sdk_version === windowsClientDotnetAcceptance.sdk_version, 'Windows client dotnet acceptance SDK version mismatch.');
  assert(numberValue(windowsDotnetEvidence.test_summary?.total) === numberValue(windowsClientDotnetAcceptance.total_tests), 'Windows client dotnet acceptance total test count mismatch.');
  assert(numberValue(windowsDotnetEvidence.test_summary?.passed) === numberValue(windowsClientDotnetAcceptance.passed_tests), 'Windows client dotnet acceptance passed test count mismatch.');
  assert(numberValue(windowsDotnetEvidence.test_summary?.failed) === numberValue(windowsClientDotnetAcceptance.failed_tests), 'Windows client dotnet acceptance failed test count mismatch.');
  assert((windowsDotnetEvidence.checks ?? []).length === numberValue(windowsClientDotnetAcceptance.checks), 'Windows client dotnet acceptance check count mismatch.');
  requireCheck(windowsDotnetEvidence.checks ?? [], 'Release test TRX retained and all tests pass', 'Windows client dotnet acceptance');
  assert(windowsDotnetEvidence.retained_trx?.path === windowsClientDotnetAcceptance.retained_trx, 'Windows client dotnet acceptance retained TRX path mismatch.');
  assert(isSha256(windowsDotnetEvidence.retained_trx?.sha256), 'Windows client dotnet acceptance retained TRX SHA-256 is invalid.');

  const onpremSiteWorkbookGuard = summary.onprem_site_workbook_guard;
  assert(onpremSiteWorkbookGuard !== undefined, 'Local proof-pack summary lacks on-prem site workbook guard evidence.');
  assert(onpremSiteWorkbookGuard.availability_mode === 'external_failure_domains', 'On-prem site workbook guard summary did not retain external failure domains.');
  assert(numberValue(onpremSiteWorkbookGuard.failure_domains) >= 3, 'On-prem site workbook guard summary retained too few failure domains.');
  assert(onpremSiteWorkbookGuard.database_mode === 'external_ha_postgresql', 'On-prem site workbook guard summary did not retain external HA PostgreSQL.');
  assert(onpremSiteWorkbookGuard.database_tls_mode === 'verify-full', 'On-prem site workbook guard summary did not retain verify-full database TLS identity validation.');
  assert(typeof onpremSiteWorkbookGuard.database_tls_server_name === 'string' && onpremSiteWorkbookGuard.database_tls_server_name.length > 0, 'On-prem site workbook guard summary lost the pinned database TLS server name.');
  assert(numberValue(onpremSiteWorkbookGuard.vpn_gateway_instances) >= 4, 'On-prem site workbook guard summary retained too few VPN gateway instances.');
  assert(numberValue(onpremSiteWorkbookGuard.firewall_instances) >= 4, 'On-prem site workbook guard summary retained too few firewall instances.');
  assert(numberValue(onpremSiteWorkbookGuard.vpn_surviving_capacity_after_one_loss) >= 300, 'On-prem site workbook guard summary did not retain N+1 300-session surviving capacity.');
  assert(numberValue(onpremSiteWorkbookGuard.forbidden_secret_material_names) === 0, 'On-prem site workbook guard summary retained secret-material-looking names.');
  assert(numberValue(onpremSiteWorkbookGuard.checks) >= 39, 'On-prem site workbook guard summary retained too few checks.');
  const onpremSiteWorkbookEvidencePath = await resolveProofPackLocalFile(
    proofPackDirectory,
    onpremSiteWorkbookGuard.evidence_file,
    'onprem-site-workbook-guard.log',
    'On-prem site workbook guard evidence',
  );
  const onpremSiteWorkbookEvidence = await readJson(onpremSiteWorkbookEvidencePath);
  assert(onpremSiteWorkbookEvidence?.kind === 'secure-transmission.onprem-site-workbook-guard-result.v1', 'On-prem site workbook guard evidence has an unexpected kind.');
  assert(onpremSiteWorkbookEvidence?.result === 'pass', 'On-prem site workbook guard evidence did not pass.');
  assert(onpremSiteWorkbookEvidence.contract_summary?.availability_mode === onpremSiteWorkbookGuard.availability_mode, 'On-prem site workbook guard availability mode mismatch.');
  assert(numberValue(onpremSiteWorkbookEvidence.contract_summary?.failure_domains) === numberValue(onpremSiteWorkbookGuard.failure_domains), 'On-prem site workbook guard failure-domain count mismatch.');
  assert(onpremSiteWorkbookEvidence.contract_summary?.database_mode === onpremSiteWorkbookGuard.database_mode, 'On-prem site workbook guard database mode mismatch.');
  assert(onpremSiteWorkbookEvidence.contract_summary?.database_tls_mode === onpremSiteWorkbookGuard.database_tls_mode, 'On-prem site workbook guard database TLS mode mismatch.');
  assert(onpremSiteWorkbookEvidence.contract_summary?.database_tls_server_name === onpremSiteWorkbookGuard.database_tls_server_name, 'On-prem site workbook guard database TLS server-name mismatch.');
  assert(numberValue(onpremSiteWorkbookEvidence.contract_summary?.vpn_gateway_instances) === numberValue(onpremSiteWorkbookGuard.vpn_gateway_instances), 'On-prem site workbook guard VPN gateway count mismatch.');
  assert(numberValue(onpremSiteWorkbookEvidence.contract_summary?.firewall_instances) === numberValue(onpremSiteWorkbookGuard.firewall_instances), 'On-prem site workbook guard firewall count mismatch.');
  assert(numberValue(onpremSiteWorkbookEvidence.contract_summary?.vpn_surviving_capacity_after_one_loss) === numberValue(onpremSiteWorkbookGuard.vpn_surviving_capacity_after_one_loss), 'On-prem site workbook guard surviving capacity mismatch.');
  assert(numberValue(onpremSiteWorkbookEvidence.contract_summary?.forbidden_secret_material_names) === numberValue(onpremSiteWorkbookGuard.forbidden_secret_material_names), 'On-prem site workbook guard forbidden name count mismatch.');
  assert((onpremSiteWorkbookEvidence.checks ?? []).length === numberValue(onpremSiteWorkbookGuard.checks), 'On-prem site workbook guard summary check count mismatch.');

  const productionAcceptanceDossierGuard = summary.production_acceptance_dossier_guard;
  assert(productionAcceptanceDossierGuard !== undefined, 'Local proof-pack summary lacks production acceptance dossier guard evidence.');
  const productionAcceptanceDossierEvidencePath = await resolveProofPackLocalFile(
    proofPackDirectory,
    productionAcceptanceDossierGuard.evidence_file,
    'production-acceptance-dossier-guard.log',
    'Production acceptance dossier guard evidence',
  );
  const productionAcceptanceDossierEvidence = await readJson(productionAcceptanceDossierEvidencePath);
  assert(productionAcceptanceDossierEvidence?.kind === 'secure-transmission.production-acceptance-dossier-guard-result.v1', 'Production acceptance dossier guard evidence has an unexpected kind.');
  assert(productionAcceptanceDossierEvidence?.result === 'pass', 'Production acceptance dossier guard evidence did not pass.');
  const productionStopConditions = numberValue(productionAcceptanceDossierGuard.production_stop_conditions ?? productionAcceptanceDossierEvidence.contract_summary?.production_stop_conditions);
  const unmappedProductionStopConditions = numberValue(productionAcceptanceDossierGuard.unmapped_production_stop_conditions ?? productionAcceptanceDossierEvidence.contract_summary?.unmapped_production_stop_conditions);
  const duplicateProductionStopConditionNumbers = numberValue(productionAcceptanceDossierGuard.duplicate_production_stop_condition_numbers ?? productionAcceptanceDossierEvidence.contract_summary?.duplicate_production_stop_condition_numbers);
  const stopConditionLiveEvidenceLinks = numberValue(productionAcceptanceDossierGuard.stop_condition_live_evidence_links ?? productionAcceptanceDossierEvidence.contract_summary?.stop_condition_live_evidence_links);
  const stopConditionStaticGuardLinks = numberValue(productionAcceptanceDossierGuard.stop_condition_static_guard_links ?? productionAcceptanceDossierEvidence.contract_summary?.stop_condition_static_guard_links);
  const stopConditionInvariantLinks = numberValue(productionAcceptanceDossierGuard.stop_condition_invariant_links ?? productionAcceptanceDossierEvidence.contract_summary?.stop_condition_invariant_links);
  const stopConditionRetainedArtifactLinks = numberValue(productionAcceptanceDossierGuard.stop_condition_retained_artifact_links ?? productionAcceptanceDossierEvidence.contract_summary?.stop_condition_retained_artifact_links);
  const productRequirements = numberValue(productionAcceptanceDossierGuard.product_requirements);
  const productRequirementStopConditionLinks = numberValue(productionAcceptanceDossierGuard.product_requirement_stop_condition_links);
  const productRequirementStaticGuardLinks = numberValue(productionAcceptanceDossierGuard.product_requirement_static_guard_links);
  const productRequirementLiveEvidenceLinks = numberValue(productionAcceptanceDossierGuard.product_requirement_live_evidence_links);
  const productRequirementInvariantLinks = numberValue(productionAcceptanceDossierGuard.product_requirement_invariant_links);
  const productRequirementRetainedArtifactLinks = numberValue(productionAcceptanceDossierGuard.product_requirement_retained_artifact_links);
  assert(productionStopConditions === 10, 'Production acceptance dossier guard summary did not retain all ten stop conditions.');
  assert(unmappedProductionStopConditions === 0, 'Production acceptance dossier guard summary retained unmapped stop conditions.');
  assert(duplicateProductionStopConditionNumbers === 0, 'Production acceptance dossier guard summary retained duplicate stop-condition numbers.');
  assert(stopConditionLiveEvidenceLinks >= 36, 'Production acceptance dossier guard summary retained too few stop-condition live-evidence links.');
  assert(stopConditionStaticGuardLinks >= 31, 'Production acceptance dossier guard summary retained too few stop-condition static-guard links.');
  assert(stopConditionInvariantLinks >= 19, 'Production acceptance dossier guard summary retained too few stop-condition invariant links.');
  assert(stopConditionRetainedArtifactLinks >= 26, 'Production acceptance dossier guard summary retained too few stop-condition retained-artifact links.');
  assert(productRequirements === 8, 'Production acceptance dossier guard summary did not retain the eight product-requirement traceability rows.');
  assert(productRequirementStopConditionLinks >= 30, 'Production acceptance dossier guard summary retained too few product-requirement stop-condition links.');
  assert(productRequirementStaticGuardLinks >= 40, 'Production acceptance dossier guard summary retained too few product-requirement static-guard links.');
  assert(productRequirementLiveEvidenceLinks >= 33, 'Production acceptance dossier guard summary retained too few product-requirement live-evidence links.');
  assert(productRequirementInvariantLinks >= 21, 'Production acceptance dossier guard summary retained too few product-requirement invariant links.');
  assert(productRequirementRetainedArtifactLinks >= 27, 'Production acceptance dossier guard summary retained too few product-requirement retained-artifact links.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.production_stop_conditions) === productionStopConditions, 'Production acceptance dossier guard stop-condition count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.unmapped_production_stop_conditions) === unmappedProductionStopConditions, 'Production acceptance dossier guard unmapped stop-condition count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.duplicate_production_stop_condition_numbers) === duplicateProductionStopConditionNumbers, 'Production acceptance dossier guard duplicate stop-condition count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.stop_condition_live_evidence_links) === stopConditionLiveEvidenceLinks, 'Production acceptance dossier guard live-evidence link count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.stop_condition_static_guard_links) === stopConditionStaticGuardLinks, 'Production acceptance dossier guard static-guard link count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.stop_condition_invariant_links) === stopConditionInvariantLinks, 'Production acceptance dossier guard invariant link count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.stop_condition_retained_artifact_links) === stopConditionRetainedArtifactLinks, 'Production acceptance dossier guard retained-artifact link count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.product_requirements) === productRequirements, 'Production acceptance dossier guard product-requirement count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.product_requirement_stop_condition_links) === productRequirementStopConditionLinks, 'Production acceptance dossier guard product-requirement stop-condition link count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.product_requirement_static_guard_links) === productRequirementStaticGuardLinks, 'Production acceptance dossier guard product-requirement static-guard link count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.product_requirement_live_evidence_links) === productRequirementLiveEvidenceLinks, 'Production acceptance dossier guard product-requirement live-evidence link count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.product_requirement_invariant_links) === productRequirementInvariantLinks, 'Production acceptance dossier guard product-requirement invariant link count mismatch.');
  assert(numberValue(productionAcceptanceDossierEvidence.contract_summary?.product_requirement_retained_artifact_links) === productRequirementRetainedArtifactLinks, 'Production acceptance dossier guard product-requirement retained-artifact link count mismatch.');
  assert((productionAcceptanceDossierEvidence.production_stop_condition_coverage ?? []).length === 10, 'Production acceptance dossier guard evidence did not retain the ten-entry stop-condition coverage map.');
  const productRequirementTraceability = productionAcceptanceDossierEvidence.product_requirement_traceability ?? [];
  const productRequirementIds = [
    'admin-controlled-devices-users-applications',
    'no-direct-protected-application-access',
    'no-pfx-passwordless-tpm-enrollment',
    'mfa-user-identity-session-binding',
    'secure-encrypted-tunnel-key-rotation',
    'high-availability-300-users',
    'onprem-kubernetes-ha-and-external-services',
    'offline-production-promotion-custody',
  ];
  assert(productRequirementTraceability.length === productRequirementIds.length, 'Production acceptance dossier guard evidence did not retain the eight product-requirement traceability rows.');
  assert(productRequirementTraceability.map((item) => item.id).join('|') === productRequirementIds.join('|'), 'Production acceptance dossier guard product-requirement traceability IDs drifted.');
  requireCheck(productionAcceptanceDossierEvidence.checks ?? [], 'production stop-condition coverage maps exactly the ten status blockers with no duplicate or unmapped blocker numbers', 'Production acceptance dossier guard');
  requireCheck(productionAcceptanceDossierEvidence.checks ?? [], 'product requirement traceability maps admin/device/user/application control, no-direct-access, no-PFX enrollment, MFA, encrypted tunnel rotation, 300-user HA, on-prem HA, and offline custody promises', 'Production acceptance dossier guard');
  requireCheck(productionAcceptanceDossierEvidence.checks ?? [], 'product requirement traceability references only known stop conditions, static guards, live evidence, approvals, invariants, and retained artifacts', 'Production acceptance dossier guard');

  const productionDossierVerificationSuiteProof = summary.production_dossier_verification_suite_proof;
  assert(productionDossierVerificationSuiteProof !== undefined, 'Local proof-pack summary lacks production dossier verification-suite proof evidence.');
  assert(numberValue(productionDossierVerificationSuiteProof.test_exit_code) === 0, 'Production dossier verification-suite proof summary did not retain a passing test exit code.');
  assert(numberValue(productionDossierVerificationSuiteProof.source_checks) >= 23, 'Production dossier verification-suite proof summary retained too few source checks.');
  const productionDossierVerificationSuiteProofEvidencePath = await resolveProofPackLocalFile(
    proofPackDirectory,
    productionDossierVerificationSuiteProof.evidence_file,
    'production-dossier-verification-suite-proof.log',
    'Production dossier verification-suite proof evidence',
  );
  const productionDossierVerificationSuiteProofEvidence = await readJson(productionDossierVerificationSuiteProofEvidencePath);
  assert(productionDossierVerificationSuiteProofEvidence?.kind === 'secure-transmission.production-dossier-verification-suite-proof.v1', 'Production dossier verification-suite proof evidence has an unexpected kind.');
  assert(productionDossierVerificationSuiteProofEvidence?.result === 'pass', 'Production dossier verification-suite proof evidence did not pass.');
  assert(numberValue(productionDossierVerificationSuiteProofEvidence.test_exit_code) === numberValue(productionDossierVerificationSuiteProof.test_exit_code), 'Production dossier verification-suite proof test exit-code mismatch.');
  assert(numberValue(productionDossierVerificationSuiteProofEvidence.check_count) === numberValue(productionDossierVerificationSuiteProof.source_checks), 'Production dossier verification-suite proof source-check count mismatch.');
  for (const checkedFileName of requiredProductionDossierVerificationSuiteProofCheckedFiles) {
    assert(productionDossierVerificationSuiteProofEvidence.checked_files?.[checkedFileName] !== undefined, `Production dossier verification-suite proof did not retain the ${checkedFileName} checked file.`);
  }
  requireCheck(
    productionDossierVerificationSuiteProofEvidence.source_checks ?? [],
    'suite invokes hardened exact-contract dossier verifiers and retains their source locks',
    'Production dossier verification-suite proof',
  );
  requireCheck(
    productionDossierVerificationSuiteProofEvidence.source_checks ?? [],
    'suite proof binds proof-pack summary verifier to firewall reserved-state retained-policy source check',
    'Production dossier verification-suite proof',
  );
  requireCheck(
    productionDossierVerificationSuiteProofEvidence.source_checks ?? [],
    'suite proof binds proof-pack summary verifier to HA CONNECT admission-cap overcommit source check',
    'Production dossier verification-suite proof',
  );
  assert((productionDossierVerificationSuiteProofEvidence.source_checks ?? []).filter((check) => check?.passed !== true).length === 0, 'Production dossier verification-suite proof retained failing source checks.');

  const targetPacketPathAcceptanceGuard = summary.target_packet_path_acceptance_guard;
  assert(targetPacketPathAcceptanceGuard !== undefined, 'Local proof-pack summary lacks target packet-path acceptance guard evidence.');
  assert(numberValue(targetPacketPathAcceptanceGuard.gateway_firewall_target_requirements) >= 8, 'Target packet-path acceptance guard summary retained too few gateway/firewall target requirements.');
  assert(numberValue(targetPacketPathAcceptanceGuard.windows_client_target_requirements) >= 8, 'Target packet-path acceptance guard summary retained too few Windows client target requirements.');
  assert(numberValue(targetPacketPathAcceptanceGuard.traffic_matrix_requirements) >= 10, 'Target packet-path acceptance guard summary retained too few traffic-matrix requirements.');
  assert(numberValue(targetPacketPathAcceptanceGuard.resilience_matrix_requirements) >= 10, 'Target packet-path acceptance guard summary retained too few resilience-matrix requirements.');
  assert(numberValue(targetPacketPathAcceptanceGuard.minimum_concurrent_users) >= 300, 'Target packet-path acceptance guard summary did not retain 300 concurrent-user target evidence.');
  assert(numberValue(targetPacketPathAcceptanceGuard.retained_evidence_artifacts) >= 23, 'Target packet-path acceptance guard summary retained too few packet-path artifacts.');
  assert(numberValue(targetPacketPathAcceptanceGuard.checks) >= 31, 'Target packet-path acceptance guard summary retained too few checks.');
  const targetPacketPathAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    targetPacketPathAcceptanceGuard.evidence_file,
    'target-packet-path-acceptance-guard.log',
    'Target packet-path acceptance guard evidence',
  );
  const targetPacketPathAcceptanceGuardEvidence = await readJson(targetPacketPathAcceptanceGuardPath);
  assert(targetPacketPathAcceptanceGuardEvidence?.kind === 'secure-transmission.target-packet-path-acceptance-guard-result.v1', 'Target packet-path acceptance guard evidence has an unexpected kind.');
  assert(targetPacketPathAcceptanceGuardEvidence?.result === 'pass', 'Target packet-path acceptance guard evidence did not pass.');
  assert(numberValue(targetPacketPathAcceptanceGuardEvidence.contract_summary?.gateway_firewall_target_requirements) === numberValue(targetPacketPathAcceptanceGuard.gateway_firewall_target_requirements), 'Target packet-path acceptance guard gateway/firewall target count mismatch.');
  assert(numberValue(targetPacketPathAcceptanceGuardEvidence.contract_summary?.windows_client_target_requirements) === numberValue(targetPacketPathAcceptanceGuard.windows_client_target_requirements), 'Target packet-path acceptance guard Windows client target count mismatch.');
  assert(numberValue(targetPacketPathAcceptanceGuardEvidence.contract_summary?.traffic_matrix_requirements) === numberValue(targetPacketPathAcceptanceGuard.traffic_matrix_requirements), 'Target packet-path acceptance guard traffic-matrix count mismatch.');
  assert(numberValue(targetPacketPathAcceptanceGuardEvidence.contract_summary?.resilience_matrix_requirements) === numberValue(targetPacketPathAcceptanceGuard.resilience_matrix_requirements), 'Target packet-path acceptance guard resilience-matrix count mismatch.');
  assert(numberValue(targetPacketPathAcceptanceGuardEvidence.contract_summary?.minimum_concurrent_users) === numberValue(targetPacketPathAcceptanceGuard.minimum_concurrent_users), 'Target packet-path acceptance guard minimum concurrent-user count mismatch.');
  assert(numberValue(targetPacketPathAcceptanceGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(targetPacketPathAcceptanceGuard.retained_evidence_artifacts), 'Target packet-path acceptance guard retained artifact count mismatch.');
  assert(numberValue(targetPacketPathAcceptanceGuardEvidence.contract_summary?.forbidden_secret_material_evidence_artifacts) === 0, 'Target packet-path acceptance guard evidence retained secret-material-looking artifacts.');
  assert((targetPacketPathAcceptanceGuardEvidence.checks ?? []).length === numberValue(targetPacketPathAcceptanceGuard.checks), 'Target packet-path acceptance guard summary check count mismatch.');
  for (const requiredCheckName of [
    'traffic matrix proves protected apps are reachable only through tunnel and direct VIP/backend paths are denied',
    'resilience matrix covers rekey, gateway restart, firewall restart, IPsec/XFRM failure, node loss, policy removal, revocation, client crash, sleep/resume, and load-balancer withdrawal',
    'performance thresholds retain 300 users, two protected apps, sixty-minute traffic, and numeric latency/loss/throughput/reconnect/rekey/firewall/revocation objectives in completed site contracts',
    'target packet-path evidence bundle verifier requires exact retained artifacts, hashes every file, validates collector report kinds, Windows IKEv2/IPsec/WFP/DNS/capture/acceptance shape, direct VIP/backend denial rows, entitlement/revocation/resilience behavior, and 300-user performance evidence, and rejects secret-bearing names',
  ]) {
    requireCheck(targetPacketPathAcceptanceGuardEvidence.checks ?? [], requiredCheckName, 'Target packet-path acceptance guard');
  }

  const vpnHaTrafficAcceptanceGuard = summary.vpn_ha_traffic_acceptance_guard;
  assert(vpnHaTrafficAcceptanceGuard !== undefined, 'Local proof-pack summary lacks VPN HA traffic acceptance guard evidence.');
  assert(numberValue(vpnHaTrafficAcceptanceGuard.gateway_firewall_workers) >= 4, 'VPN HA traffic acceptance guard summary retained too few gateway/firewall workers.');
  assert(numberValue(vpnHaTrafficAcceptanceGuard.required_sessions_after_failure) >= 300, 'VPN HA traffic acceptance guard summary did not retain 300 sessions after one gateway failure.');
  assert(numberValue(vpnHaTrafficAcceptanceGuard.acceptance_evidence_requirements) >= 13, 'VPN HA traffic acceptance guard summary retained too few acceptance evidence requirements.');
  assert(numberValue(vpnHaTrafficAcceptanceGuard.retained_evidence_artifacts) >= 15, 'VPN HA traffic acceptance guard summary retained too few artifacts.');
  assert(numberValue(vpnHaTrafficAcceptanceGuard.checks) >= 27, 'VPN HA traffic acceptance guard summary retained too few checks.');
  const vpnHaTrafficAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    vpnHaTrafficAcceptanceGuard.evidence_file,
    'vpn-ha-traffic-acceptance-guard.log',
    'VPN HA traffic acceptance guard evidence',
  );
  const vpnHaTrafficAcceptanceGuardEvidence = await readJson(vpnHaTrafficAcceptanceGuardPath);
  assert(vpnHaTrafficAcceptanceGuardEvidence?.kind === 'secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1', 'VPN HA traffic acceptance guard evidence has an unexpected kind.');
  assert(vpnHaTrafficAcceptanceGuardEvidence?.result === 'pass', 'VPN HA traffic acceptance guard evidence did not pass.');
  assert(numberValue(vpnHaTrafficAcceptanceGuardEvidence.contract_summary?.gateway_firewall_workers) === numberValue(vpnHaTrafficAcceptanceGuard.gateway_firewall_workers), 'VPN HA traffic acceptance guard gateway worker count mismatch.');
  assert(numberValue(vpnHaTrafficAcceptanceGuardEvidence.contract_summary?.required_sessions_after_failure) === numberValue(vpnHaTrafficAcceptanceGuard.required_sessions_after_failure), 'VPN HA traffic acceptance guard after-failure session count mismatch.');
  assert(numberValue(vpnHaTrafficAcceptanceGuardEvidence.contract_summary?.acceptance_evidence_requirements) === numberValue(vpnHaTrafficAcceptanceGuard.acceptance_evidence_requirements), 'VPN HA traffic acceptance guard acceptance-evidence count mismatch.');
  assert(numberValue(vpnHaTrafficAcceptanceGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(vpnHaTrafficAcceptanceGuard.retained_evidence_artifacts), 'VPN HA traffic acceptance guard retained artifact count mismatch.');
  assert(numberValue(vpnHaTrafficAcceptanceGuardEvidence.contract_summary?.forbidden_secret_material_evidence_artifacts) === 0, 'VPN HA traffic acceptance guard evidence retained secret-material-looking artifacts.');
  assert((vpnHaTrafficAcceptanceGuardEvidence.checks ?? []).length === numberValue(vpnHaTrafficAcceptanceGuard.checks), 'VPN HA traffic acceptance guard summary check count mismatch.');
  for (const requiredCheckName of [
    'topology requires 300 sessions before and after one gateway loss',
    'workload profile requires rekey, reconnect storm, policy removal, and revocation under load',
    'firewall apply and revocation targets remain bounded to five seconds',
    'Kubernetes runbook requires 300 sessions, loss of one gateway, and 24-72 hour soak before production',
  ]) {
    requireCheck(vpnHaTrafficAcceptanceGuardEvidence.checks ?? [], requiredCheckName, 'VPN HA traffic acceptance guard');
  }

  const gatewayFleetLifecycleAcceptanceGuard = summary.gateway_fleet_lifecycle_acceptance_guard;
  assert(gatewayFleetLifecycleAcceptanceGuard !== undefined, 'Local proof-pack summary lacks gateway fleet lifecycle acceptance guard evidence.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuard.fleet_topology_requirements) >= 5, 'Gateway fleet lifecycle acceptance guard summary retained too few fleet topology requirements.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuard.admin_lifecycle_requirements) >= 8, 'Gateway fleet lifecycle acceptance guard summary retained too few admin lifecycle requirements.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuard.readiness_lease_capacity_requirements) >= 6, 'Gateway fleet lifecycle acceptance guard summary retained too few readiness/lease/capacity requirements.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuard.failover_policy_requirements) >= 7, 'Gateway fleet lifecycle acceptance guard summary retained too few failover policy requirements.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuard.retained_evidence_artifacts) >= 14, 'Gateway fleet lifecycle acceptance guard summary retained too few artifacts.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuard.checks) >= 29, 'Gateway fleet lifecycle acceptance guard summary retained too few checks.');
  const gatewayFleetLifecycleAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    gatewayFleetLifecycleAcceptanceGuard.evidence_file,
    'gateway-fleet-lifecycle-acceptance-guard.log',
    'Gateway fleet lifecycle acceptance guard evidence',
  );
  const gatewayFleetLifecycleAcceptanceGuardEvidence = await readJson(gatewayFleetLifecycleAcceptanceGuardPath);
  assert(gatewayFleetLifecycleAcceptanceGuardEvidence?.kind === 'secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1', 'Gateway fleet lifecycle acceptance guard evidence has an unexpected kind.');
  assert(gatewayFleetLifecycleAcceptanceGuardEvidence?.result === 'pass', 'Gateway fleet lifecycle acceptance guard evidence did not pass.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary?.fleet_topology_requirements) === numberValue(gatewayFleetLifecycleAcceptanceGuard.fleet_topology_requirements), 'Gateway fleet lifecycle acceptance guard fleet topology count mismatch.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary?.admin_lifecycle_requirements) === numberValue(gatewayFleetLifecycleAcceptanceGuard.admin_lifecycle_requirements), 'Gateway fleet lifecycle acceptance guard admin lifecycle count mismatch.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary?.readiness_lease_capacity_requirements) === numberValue(gatewayFleetLifecycleAcceptanceGuard.readiness_lease_capacity_requirements), 'Gateway fleet lifecycle acceptance guard readiness/lease/capacity count mismatch.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary?.failover_policy_requirements) === numberValue(gatewayFleetLifecycleAcceptanceGuard.failover_policy_requirements), 'Gateway fleet lifecycle acceptance guard failover policy count mismatch.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(gatewayFleetLifecycleAcceptanceGuard.retained_evidence_artifacts), 'Gateway fleet lifecycle acceptance guard retained artifact count mismatch.');
  assert(numberValue(gatewayFleetLifecycleAcceptanceGuardEvidence.contract_summary?.forbidden_secret_material_evidence_artifacts) === 0, 'Gateway fleet lifecycle acceptance guard evidence retained secret-material-looking artifacts.');
  assert((gatewayFleetLifecycleAcceptanceGuardEvidence.checks ?? []).length === numberValue(gatewayFleetLifecycleAcceptanceGuard.checks), 'Gateway fleet lifecycle acceptance guard summary check count mismatch.');
  for (const requiredCheckName of [
    'admin lifecycle requires disabled-by-default gateways, activate/drain/disable, MFA admin, audit, optimistic conflict, and disabled redemption rejection',
    'readiness, lease, capacity, and ACK requirements have positive finite heartbeat/lease bounds and fail closed',
    'failover policy requires fresh gateway assertions, no arbitrary selection, token revocation, endpoint withdrawal, 300 surviving sessions, no bypass, and audit export',
    'server route code gates admission on active ready lease-current ACK-fresh below-capacity gateway state',
    'server route code requires current MFA administrator evidence before gateway lifecycle mutation',
  ]) {
    requireCheck(gatewayFleetLifecycleAcceptanceGuardEvidence.checks ?? [], requiredCheckName, 'Gateway fleet lifecycle acceptance guard');
  }

  const adminControlPlaneAcceptanceGuard = summary.admin_control_plane_acceptance_guard;
  assert(adminControlPlaneAcceptanceGuard !== undefined, 'Local proof-pack summary lacks admin control-plane acceptance guard evidence.');
  assert(numberValue(adminControlPlaneAcceptanceGuard.administrator_access_requirements) >= 12, 'Admin control-plane acceptance guard summary retained too few administrator access requirements.');
  assert(numberValue(adminControlPlaneAcceptanceGuard.commissioned_admin_source_cidrs) >= 1, 'Admin control-plane acceptance guard summary retained no commissioned admin source CIDRs.');
  assert(numberValue(adminControlPlaneAcceptanceGuard.commissioned_admin_jump_hosts) >= 1, 'Admin control-plane acceptance guard summary retained no commissioned admin jump hosts.');
  assert(numberValue(adminControlPlaneAcceptanceGuard.commissioned_administrator_devices) >= 2, 'Admin control-plane acceptance guard summary retained too few commissioned administrator devices.');
  const commissionedAdminSourceCidrValues = adminControlPlaneAcceptanceGuard.commissioned_admin_source_cidr_values;
  const commissionedAdminJumpHostIds = adminControlPlaneAcceptanceGuard.commissioned_admin_jump_host_ids;
  const commissionedAdministratorDeviceIds = adminControlPlaneAcceptanceGuard.commissioned_administrator_device_ids;
  assertStringArray(
    commissionedAdminSourceCidrValues,
    numberValue(adminControlPlaneAcceptanceGuard.commissioned_admin_source_cidrs),
    'Admin control-plane acceptance guard summary commissioned admin source CIDR values',
  );
  assertStringArray(
    commissionedAdminJumpHostIds,
    numberValue(adminControlPlaneAcceptanceGuard.commissioned_admin_jump_hosts),
    'Admin control-plane acceptance guard summary commissioned admin jump-host IDs',
  );
  assertStringArray(
    commissionedAdministratorDeviceIds,
    numberValue(adminControlPlaneAcceptanceGuard.commissioned_administrator_devices),
    'Admin control-plane acceptance guard summary commissioned administrator-device IDs',
  );
  assert(numberValue(adminControlPlaneAcceptanceGuard.kubernetes_ingress_requirements) >= 10, 'Admin control-plane acceptance guard summary retained too few Kubernetes ingress requirements.');
  assert(numberValue(adminControlPlaneAcceptanceGuard.administrator_device_requirements) >= 8, 'Admin control-plane acceptance guard summary retained too few administrator-device requirements.');
  assert(numberValue(adminControlPlaneAcceptanceGuard.retained_evidence_artifacts) >= 16, 'Admin control-plane acceptance guard summary retained too few evidence artifacts.');
  assert(numberValue(adminControlPlaneAcceptanceGuard.forbidden_secret_bundle_retained_artifacts) === 0, 'Admin control-plane acceptance guard summary retained secret-bundle-looking artifacts.');
  assert(numberValue(adminControlPlaneAcceptanceGuard.checks) >= 37, 'Admin control-plane acceptance guard summary retained too few checks.');
  const adminControlPlaneAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    adminControlPlaneAcceptanceGuard.evidence_file,
    'admin-control-plane-acceptance-guard.log',
    'Admin control-plane acceptance guard evidence',
  );
  const adminControlPlaneAcceptanceGuardEvidence = await readJson(adminControlPlaneAcceptanceGuardPath);
  assert(adminControlPlaneAcceptanceGuardEvidence?.kind === 'secure-transmission.admin-control-plane-acceptance-guard-result.v1', 'Admin control-plane acceptance guard evidence has an unexpected kind.');
  assert(adminControlPlaneAcceptanceGuardEvidence?.result === 'pass', 'Admin control-plane acceptance guard evidence did not pass.');
  assert(numberValue(adminControlPlaneAcceptanceGuardEvidence.contract_summary?.administrator_access_requirements) === numberValue(adminControlPlaneAcceptanceGuard.administrator_access_requirements), 'Admin control-plane acceptance guard administrator access count mismatch.');
  assert(numberValue(adminControlPlaneAcceptanceGuardEvidence.contract_summary?.commissioned_admin_source_cidrs) === numberValue(adminControlPlaneAcceptanceGuard.commissioned_admin_source_cidrs), 'Admin control-plane acceptance guard source CIDR count mismatch.');
  assert(numberValue(adminControlPlaneAcceptanceGuardEvidence.contract_summary?.commissioned_admin_jump_hosts) === numberValue(adminControlPlaneAcceptanceGuard.commissioned_admin_jump_hosts), 'Admin control-plane acceptance guard jump-host count mismatch.');
  assert(numberValue(adminControlPlaneAcceptanceGuardEvidence.contract_summary?.commissioned_administrator_devices) === numberValue(adminControlPlaneAcceptanceGuard.commissioned_administrator_devices), 'Admin control-plane acceptance guard administrator-device count mismatch.');
  assertSameStringArray(
    adminControlPlaneAcceptanceGuardEvidence.contract_summary?.commissioned_admin_source_cidr_values,
    commissionedAdminSourceCidrValues,
    'Admin control-plane acceptance guard commissioned admin source CIDRs',
  );
  assertSameStringArray(
    adminControlPlaneAcceptanceGuardEvidence.contract_summary?.commissioned_admin_jump_host_ids,
    commissionedAdminJumpHostIds,
    'Admin control-plane acceptance guard commissioned admin jump-host IDs',
  );
  assertSameStringArray(
    adminControlPlaneAcceptanceGuardEvidence.contract_summary?.commissioned_administrator_device_ids,
    commissionedAdministratorDeviceIds,
    'Admin control-plane acceptance guard commissioned administrator-device IDs',
  );
  assert(numberValue(adminControlPlaneAcceptanceGuardEvidence.contract_summary?.kubernetes_ingress_requirements) === numberValue(adminControlPlaneAcceptanceGuard.kubernetes_ingress_requirements), 'Admin control-plane acceptance guard Kubernetes ingress count mismatch.');
  assert(numberValue(adminControlPlaneAcceptanceGuardEvidence.contract_summary?.administrator_device_requirements) === numberValue(adminControlPlaneAcceptanceGuard.administrator_device_requirements), 'Admin control-plane acceptance guard administrator-device requirement count mismatch.');
  assert(numberValue(adminControlPlaneAcceptanceGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(adminControlPlaneAcceptanceGuard.retained_evidence_artifacts), 'Admin control-plane acceptance guard retained artifact count mismatch.');
  assert(numberValue(adminControlPlaneAcceptanceGuardEvidence.contract_summary?.forbidden_secret_bundle_retained_artifacts) === numberValue(adminControlPlaneAcceptanceGuard.forbidden_secret_bundle_retained_artifacts), 'Admin control-plane acceptance guard forbidden secret-bundle artifact count mismatch.');
  assert((adminControlPlaneAcceptanceGuardEvidence.checks ?? []).length === numberValue(adminControlPlaneAcceptanceGuard.checks), 'Admin control-plane acceptance guard summary check count mismatch.');
  for (const requiredCheckName of [
    'contract top-level keys exactly match the admin control-plane contract',
    'site acceptance keys exactly match the admin control-plane contract',
    'administrator access acceptance requires jump host, CIDR, negative tests, MFA, reauth, CSRF, and audit evidence',
    'contract forbids loopback, link-local, multicast, reserved, or unspecified admin source CIDRs',
    'Kubernetes ingress acceptance requires Helm, NGINX, NetworkPolicy, and no broad admin CIDR evidence',
    'administrator device acceptance requires inventory, posture, trust, break-glass, loss, and positive/negative tests',
    'server binds production OIDC administrator sessions to commissioned administrator-device IDs and rejects password-admin bypass',
    'product charter requires approved admin devices, named MFA administrators, management-network access, audit, second approval, and no single admin-PC dependency',
  ]) {
    requireCheck(adminControlPlaneAcceptanceGuardEvidence.checks ?? [], requiredCheckName, 'Admin control-plane acceptance guard');
  }

  const externalAccessContractGuard = summary.external_access_contract_guard;
  assert(externalAccessContractGuard !== undefined, 'Local proof-pack summary lacks external access contract guard evidence.');
  assert(numberValue(externalAccessContractGuard.gateway_endpoints) >= 4, 'External access contract guard summary retained too few gateway endpoints.');
  assert(numberValue(externalAccessContractGuard.gateway_zones) >= 3, 'External access contract guard summary retained too few gateway zones.');
  assert(numberValue(externalAccessContractGuard.allowed_source_cidrs) >= 1, 'External access contract guard summary retained no portal/broker source CIDRs.');
  assert(numberValue(externalAccessContractGuard.site_values_admin_source_cidrs) >= 1, 'External access contract guard summary retained no site-values admin source CIDRs.');
  assert(numberValue(externalAccessContractGuard.denied_direct_network_classes) >= 7, 'External access contract guard summary retained too few denied direct network classes.');
  assert(numberValue(externalAccessContractGuard.direct_denial_matrix_entries) >= 14, 'External access contract guard summary retained too few direct-denial matrix entries.');
  assert(numberValue(externalAccessContractGuard.retained_no_bypass_artifacts) >= 10, 'External access contract guard summary retained too few no-bypass artifacts.');
  assert(numberValue(externalAccessContractGuard.checks) >= 57, 'External access contract guard summary retained too few checks.');
  const externalAccessContractGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    externalAccessContractGuard.evidence_file,
    'external-access-contract-guard.log',
    'External access contract guard evidence',
  );
  const externalAccessContractGuardEvidence = await readJson(externalAccessContractGuardPath);
  assert(externalAccessContractGuardEvidence?.kind === 'secure-transmission.external-access-contract-guard-result.v1', 'External access contract guard evidence has an unexpected kind.');
  assert(externalAccessContractGuardEvidence?.result === 'pass', 'External access contract guard evidence did not pass.');
  assert(numberValue(externalAccessContractGuardEvidence.contract_summary?.gateway_endpoints) === numberValue(externalAccessContractGuard.gateway_endpoints), 'External access contract guard gateway endpoint count mismatch.');
  assert(numberValue(externalAccessContractGuardEvidence.contract_summary?.gateway_zones) === numberValue(externalAccessContractGuard.gateway_zones), 'External access contract guard gateway zone count mismatch.');
  assert(numberValue(externalAccessContractGuardEvidence.contract_summary?.allowed_source_cidrs) === numberValue(externalAccessContractGuard.allowed_source_cidrs), 'External access contract guard source CIDR count mismatch.');
  assert(numberValue(externalAccessContractGuardEvidence.contract_summary?.site_values_admin_source_cidrs) === numberValue(externalAccessContractGuard.site_values_admin_source_cidrs), 'External access contract guard site-values source CIDR count mismatch.');
  assert(numberValue(externalAccessContractGuardEvidence.contract_summary?.denied_direct_network_classes) === numberValue(externalAccessContractGuard.denied_direct_network_classes), 'External access contract guard denied direct class count mismatch.');
  assert(numberValue(externalAccessContractGuardEvidence.contract_summary?.direct_denial_matrix_entries) === numberValue(externalAccessContractGuard.direct_denial_matrix_entries), 'External access contract guard direct-denial matrix entry count mismatch.');
  assert(numberValue(externalAccessContractGuardEvidence.contract_summary?.retained_no_bypass_artifacts) === numberValue(externalAccessContractGuard.retained_no_bypass_artifacts), 'External access contract guard retained no-bypass artifact count mismatch.');
  assert((externalAccessContractGuardEvidence.checks ?? []).length === numberValue(externalAccessContractGuard.checks), 'External access contract guard summary check count mismatch.');
  for (const requiredCheckName of [
    'portal/broker rejects wrong SNI and unapproved source CIDRs',
    'completed site contract forbids all-sources portal/broker allowed source CIDRs',
    'protected application VIPs route only behind gateway/firewall',
    'direct access is denied from all non-tunnel and infrastructure network classes',
    'direct-denial test matrix covers every source class against VIP and backend destinations',
    'backend default drop, route, source-IP preservation, physical ACL, packet capture, and firewall-log evidence are required',
    'product charter requires protected applications only through tunnel/firewall and forbids routed or firewall-allowed direct paths',
  ]) {
    requireCheck(externalAccessContractGuardEvidence.checks ?? [], requiredCheckName, 'External access contract guard');
  }

  const productionIdentityPkiAcceptanceGuard = summary.production_identity_pki_acceptance_guard;
  assert(productionIdentityPkiAcceptanceGuard !== undefined, 'Local proof-pack summary lacks production identity/PKI acceptance guard evidence.');
  assert(numberValue(productionIdentityPkiAcceptanceGuard.identity_mfa_requirements) >= 12, 'Production identity/PKI acceptance guard summary retained too few identity/MFA requirements.');
  assert(numberValue(productionIdentityPkiAcceptanceGuard.device_certificate_requirements) >= 14, 'Production identity/PKI acceptance guard summary retained too few device certificate requirements.');
  assert(numberValue(productionIdentityPkiAcceptanceGuard.admin_user_access_requirements) >= 10, 'Production identity/PKI acceptance guard summary retained too few admin/user access requirements.');
  assert(numberValue(productionIdentityPkiAcceptanceGuard.pki_revocation_monitoring_requirements) >= 8, 'Production identity/PKI acceptance guard summary retained too few PKI revocation monitoring requirements.');
  assert(numberValue(productionIdentityPkiAcceptanceGuard.retained_evidence_artifacts) >= 18, 'Production identity/PKI acceptance guard summary retained too few evidence artifacts.');
  assert(numberValue(productionIdentityPkiAcceptanceGuard.checks) >= 45, 'Production identity/PKI acceptance guard summary retained too few checks.');
  const productionIdentityPkiAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    productionIdentityPkiAcceptanceGuard.evidence_file,
    'production-identity-pki-acceptance-guard.log',
    'Production identity/PKI acceptance guard evidence',
  );
  const productionIdentityPkiAcceptanceGuardEvidence = await readJson(productionIdentityPkiAcceptanceGuardPath);
  assert(productionIdentityPkiAcceptanceGuardEvidence?.kind === 'secure-transmission.production-identity-pki-acceptance-guard-result.v1', 'Production identity/PKI acceptance guard evidence has an unexpected kind.');
  assert(productionIdentityPkiAcceptanceGuardEvidence?.result === 'pass', 'Production identity/PKI acceptance guard evidence did not pass.');
  assert(numberValue(productionIdentityPkiAcceptanceGuardEvidence.contract_summary?.identity_mfa_requirements) === numberValue(productionIdentityPkiAcceptanceGuard.identity_mfa_requirements), 'Production identity/PKI acceptance guard identity/MFA count mismatch.');
  assert(numberValue(productionIdentityPkiAcceptanceGuardEvidence.contract_summary?.device_certificate_requirements) === numberValue(productionIdentityPkiAcceptanceGuard.device_certificate_requirements), 'Production identity/PKI acceptance guard device certificate count mismatch.');
  assert(numberValue(productionIdentityPkiAcceptanceGuardEvidence.contract_summary?.admin_user_access_requirements) === numberValue(productionIdentityPkiAcceptanceGuard.admin_user_access_requirements), 'Production identity/PKI acceptance guard admin/user access count mismatch.');
  assert(numberValue(productionIdentityPkiAcceptanceGuardEvidence.contract_summary?.pki_revocation_monitoring_requirements) === numberValue(productionIdentityPkiAcceptanceGuard.pki_revocation_monitoring_requirements), 'Production identity/PKI acceptance guard revocation monitoring count mismatch.');
  assert(numberValue(productionIdentityPkiAcceptanceGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(productionIdentityPkiAcceptanceGuard.retained_evidence_artifacts), 'Production identity/PKI acceptance guard retained artifact count mismatch.');
  assert(numberValue(productionIdentityPkiAcceptanceGuardEvidence.contract_summary?.forbidden_secret_bundle_retained_artifacts) === 0, 'Production identity/PKI acceptance guard evidence retained PFX/password/private-key artifacts.');
  assert((productionIdentityPkiAcceptanceGuardEvidence.checks ?? []).length === numberValue(productionIdentityPkiAcceptanceGuard.checks), 'Production identity/PKI acceptance guard summary check count mismatch.');
  for (const requiredCheckName of [
    'identity/MFA acceptance requires production IdP, OIDC claims, MFA freshness, admin session, and session invalidation evidence',
    'device certificate acceptance requires no-PFX CSR lifecycle, RA attestation, mTLS renewal/revocation, CRL, and revocation evidence',
    'certificate renewal requires RA-attested rotated CSR keys before CA issuance',
    'device tunnel credential mutation requires current MFA administrator evidence before audited write',
    'admin tunnel session termination requires current MFA administrator evidence before audited revocation',
    'certificate schemas/source reject lifecycle PFX/private-key material and accept CSR/attestation only',
    'tests cover one-time MFA QR provisioning and service-identity rejection',
    'tests cover device quarantine, posture, and certificate-revocation route updates reaching database revocation triggers',
    'root README says production distributes no PFX and uses TPM-generated non-exportable keys plus OIDC MFA',
  ]) {
    requireCheck(productionIdentityPkiAcceptanceGuardEvidence.checks ?? [], requiredCheckName, 'Production identity/PKI acceptance guard');
  }

  const brokerEdgeMtlsCrlAcceptanceGuard = summary.broker_edge_mtls_crl_acceptance_guard;
  assert(brokerEdgeMtlsCrlAcceptanceGuard !== undefined, 'Local proof-pack summary lacks broker edge mTLS/CRL acceptance guard evidence.');
  assert(numberValue(brokerEdgeMtlsCrlAcceptanceGuard.sni_load_balancer_requirements) >= 8, 'Broker edge mTLS/CRL acceptance guard summary retained too few SNI/load-balancer requirements.');
  assert(numberValue(brokerEdgeMtlsCrlAcceptanceGuard.nginx_mtls_requirements) >= 9, 'Broker edge mTLS/CRL acceptance guard summary retained too few NGINX mTLS requirements.');
  assert(numberValue(brokerEdgeMtlsCrlAcceptanceGuard.revocation_rollover_requirements) >= 8, 'Broker edge mTLS/CRL acceptance guard summary retained too few revocation rollover requirements.');
  assert(numberValue(brokerEdgeMtlsCrlAcceptanceGuard.retained_evidence_artifacts) >= 16, 'Broker edge mTLS/CRL acceptance guard summary retained too few evidence artifacts.');
  assert(numberValue(brokerEdgeMtlsCrlAcceptanceGuard.checks) >= 31, 'Broker edge mTLS/CRL acceptance guard summary retained too few checks.');
  const brokerEdgeMtlsCrlAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    brokerEdgeMtlsCrlAcceptanceGuard.evidence_file,
    'broker-edge-mtls-crl-acceptance-guard.log',
    'Broker edge mTLS/CRL acceptance guard evidence',
  );
  const brokerEdgeMtlsCrlAcceptanceGuardEvidence = await readJson(brokerEdgeMtlsCrlAcceptanceGuardPath);
  assert(brokerEdgeMtlsCrlAcceptanceGuardEvidence?.kind === 'secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1', 'Broker edge mTLS/CRL acceptance guard evidence has an unexpected kind.');
  assert(brokerEdgeMtlsCrlAcceptanceGuardEvidence?.result === 'pass', 'Broker edge mTLS/CRL acceptance guard evidence did not pass.');
  assert(numberValue(brokerEdgeMtlsCrlAcceptanceGuardEvidence.contract_summary?.sni_load_balancer_requirements) === numberValue(brokerEdgeMtlsCrlAcceptanceGuard.sni_load_balancer_requirements), 'Broker edge mTLS/CRL acceptance guard SNI/load-balancer count mismatch.');
  assert(numberValue(brokerEdgeMtlsCrlAcceptanceGuardEvidence.contract_summary?.nginx_mtls_requirements) === numberValue(brokerEdgeMtlsCrlAcceptanceGuard.nginx_mtls_requirements), 'Broker edge mTLS/CRL acceptance guard NGINX mTLS count mismatch.');
  assert(numberValue(brokerEdgeMtlsCrlAcceptanceGuardEvidence.contract_summary?.revocation_rollover_requirements) === numberValue(brokerEdgeMtlsCrlAcceptanceGuard.revocation_rollover_requirements), 'Broker edge mTLS/CRL acceptance guard revocation rollover count mismatch.');
  assert(numberValue(brokerEdgeMtlsCrlAcceptanceGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(brokerEdgeMtlsCrlAcceptanceGuard.retained_evidence_artifacts), 'Broker edge mTLS/CRL acceptance guard retained artifact count mismatch.');
  assert(numberValue(brokerEdgeMtlsCrlAcceptanceGuardEvidence.contract_summary?.forbidden_secret_bundle_retained_artifacts) === 0, 'Broker edge mTLS/CRL acceptance guard evidence retained PFX/password/private-key artifacts.');
  assert((brokerEdgeMtlsCrlAcceptanceGuardEvidence.checks ?? []).length === numberValue(brokerEdgeMtlsCrlAcceptanceGuard.checks), 'Broker edge mTLS/CRL acceptance guard summary check count mismatch.');
  for (const requiredCheckName of [
    'SNI/load-balancer acceptance requires dedicated broker SNI, L4 TLS pass-through, source IP preservation, SNI rejection, and two Ready replicas',
    'NGINX mTLS acceptance requires client CA/CRL, broker-only verification, disabled session resumption, recomputed forwarded leaf, exact proxy CIDRs, and hostile-header rejection',
    'revocation rollout acceptance requires current/no/revoked/expired certificate tests, CRL digest rollout, maxUnavailable=0, CRL freshness alerting, and fail-closed behavior',
    'NGINX broker requires client CA, client CRL, and verify_client when enabled and fails closed when disabled',
    'tunnel tests cover device certificate requirement and hostile forwarded certificate header rejection',
  ]) {
    requireCheck(brokerEdgeMtlsCrlAcceptanceGuardEvidence.checks ?? [], requiredCheckName, 'Broker edge mTLS/CRL acceptance guard');
  }

  const windowsClientInstallerEnrollmentAcceptanceGuard = summary.windows_client_installer_enrollment_acceptance_guard;
  assert(windowsClientInstallerEnrollmentAcceptanceGuard !== undefined, 'Local proof-pack summary lacks Windows client installer/enrollment acceptance guard evidence.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.installer_trust_anchor_requirements) >= 8, 'Windows client installer/enrollment guard summary retained too few installer trust-anchor requirements.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.tpm_enrollment_requirements) >= 8, 'Windows client installer/enrollment guard summary retained too few TPM enrollment requirements.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.certificate_lifecycle_requirements) >= 8, 'Windows client installer/enrollment guard summary retained too few certificate lifecycle requirements.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.package_lifecycle_requirements) >= 8, 'Windows client installer/enrollment guard summary retained too few package lifecycle requirements.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.target_matrix_requirements) >= 6, 'Windows client installer/enrollment guard summary retained too few target matrix requirements.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.retained_evidence_artifacts) >= 14, 'Windows client installer/enrollment guard summary retained too few evidence artifacts.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.checks) >= 32, 'Windows client installer/enrollment guard summary retained too few checks.');
  const windowsClientInstallerEnrollmentAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    windowsClientInstallerEnrollmentAcceptanceGuard.evidence_file,
    'windows-client-installer-enrollment-acceptance-guard.log',
    'Windows client installer/enrollment acceptance guard evidence',
  );
  const windowsClientInstallerEnrollmentAcceptanceGuardEvidence = await readJson(windowsClientInstallerEnrollmentAcceptanceGuardPath);
  assert(windowsClientInstallerEnrollmentAcceptanceGuardEvidence?.kind === 'secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1', 'Windows client installer/enrollment acceptance guard evidence has an unexpected kind.');
  assert(windowsClientInstallerEnrollmentAcceptanceGuardEvidence?.result === 'pass', 'Windows client installer/enrollment acceptance guard evidence did not pass.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary?.installer_trust_anchor_requirements) === numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.installer_trust_anchor_requirements), 'Windows client installer/enrollment trust-anchor count mismatch.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary?.tpm_enrollment_requirements) === numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.tpm_enrollment_requirements), 'Windows client installer/enrollment TPM enrollment count mismatch.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary?.certificate_lifecycle_requirements) === numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.certificate_lifecycle_requirements), 'Windows client installer/enrollment certificate lifecycle count mismatch.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary?.package_lifecycle_requirements) === numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.package_lifecycle_requirements), 'Windows client installer/enrollment package lifecycle count mismatch.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary?.target_matrix_requirements) === numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.target_matrix_requirements), 'Windows client installer/enrollment target matrix count mismatch.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.retained_evidence_artifacts), 'Windows client installer/enrollment retained artifact count mismatch.');
  assert(numberValue(windowsClientInstallerEnrollmentAcceptanceGuardEvidence.contract_summary?.forbidden_secret_bundle_retained_artifacts) === 0, 'Windows client installer/enrollment guard evidence retained PFX/password/private-key artifacts.');
  assert((windowsClientInstallerEnrollmentAcceptanceGuardEvidence.checks ?? []).length === numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.checks), 'Windows client installer/enrollment guard summary check count mismatch.');
  for (const requiredCheckName of [
    'installer trust-anchor requirements forbid PFX/password bundles and require prompt-free public trust anchors, ACL evidence, manifest validation, and audit',
    'TPM enrollment requirements retain Microsoft Platform Crypto Provider, non-exportable LocalMachine key, public CSR, RA attestation, cleanup, exact selector, and no prompt evidence',
    'certificate lifecycle requirements retain pinned endpoints, returned-chain validation, client-auth profile, mTLS renewal, 204 revocation, broker denial, CRL/OCSP, and SIEM evidence',
    'installer manifest source enforces signature, protected ACL, rollback fail-closed, signed elevated uninstall, and no partial-failure success',
    'TPM key store validates issued LocalMachine leaf certificate profile before install',
    'Windows client UI tells users passwords and authenticator codes stay in the system browser and no certificate bundle password is requested',
  ]) {
    requireCheck(windowsClientInstallerEnrollmentAcceptanceGuardEvidence.checks ?? [], requiredCheckName, 'Windows client installer/enrollment acceptance guard');
  }

  const windowsClientBypassAcceptanceGuard = summary.windows_client_bypass_acceptance_guard;
  assert(windowsClientBypassAcceptanceGuard !== undefined, 'Local proof-pack summary lacks Windows client bypass acceptance guard evidence.');
  assert(numberValue(windowsClientBypassAcceptanceGuard.target_matrix_requirements) >= 6, 'Windows client bypass guard summary retained too few target matrix requirements.');
  assert(numberValue(windowsClientBypassAcceptanceGuard.wfp_network_bypass_requirements) >= 12, 'Windows client bypass guard summary retained too few WFP/network bypass requirements.');
  assert(numberValue(windowsClientBypassAcceptanceGuard.identity_certificate_tunnel_requirements) >= 6, 'Windows client bypass guard summary retained too few identity/certificate/tunnel requirements.');
  assert(numberValue(windowsClientBypassAcceptanceGuard.installer_operations_requirements) >= 6, 'Windows client bypass guard summary retained too few installer/operations requirements.');
  assert(numberValue(windowsClientBypassAcceptanceGuard.retained_evidence_artifacts) >= 18, 'Windows client bypass guard summary retained too few evidence artifacts.');
  assert(numberValue(windowsClientBypassAcceptanceGuard.checks) >= 22, 'Windows client bypass guard summary retained too few checks.');
  const windowsClientBypassAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    windowsClientBypassAcceptanceGuard.evidence_file,
    'windows-client-bypass-acceptance-guard.log',
    'Windows client bypass acceptance guard evidence',
  );
  const windowsClientBypassAcceptanceGuardEvidence = await readJson(windowsClientBypassAcceptanceGuardPath);
  assert(windowsClientBypassAcceptanceGuardEvidence?.kind === 'secure-transmission.windows-client-bypass-acceptance-guard-result.v1', 'Windows client bypass acceptance guard evidence has an unexpected kind.');
  assert(windowsClientBypassAcceptanceGuardEvidence?.result === 'pass', 'Windows client bypass acceptance guard evidence did not pass.');
  assert(numberValue(windowsClientBypassAcceptanceGuardEvidence.contract_summary?.target_matrix_requirements) === numberValue(windowsClientBypassAcceptanceGuard.target_matrix_requirements), 'Windows client bypass target matrix count mismatch.');
  assert(numberValue(windowsClientBypassAcceptanceGuardEvidence.contract_summary?.wfp_network_bypass_requirements) === numberValue(windowsClientBypassAcceptanceGuard.wfp_network_bypass_requirements), 'Windows client bypass WFP/network bypass count mismatch.');
  assert(numberValue(windowsClientBypassAcceptanceGuardEvidence.contract_summary?.identity_certificate_tunnel_requirements) === numberValue(windowsClientBypassAcceptanceGuard.identity_certificate_tunnel_requirements), 'Windows client bypass identity/certificate/tunnel count mismatch.');
  assert(numberValue(windowsClientBypassAcceptanceGuardEvidence.contract_summary?.installer_operations_requirements) === numberValue(windowsClientBypassAcceptanceGuard.installer_operations_requirements), 'Windows client bypass installer/operations count mismatch.');
  assert(numberValue(windowsClientBypassAcceptanceGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(windowsClientBypassAcceptanceGuard.retained_evidence_artifacts), 'Windows client bypass retained artifact count mismatch.');
  assert(numberValue(windowsClientBypassAcceptanceGuardEvidence.contract_summary?.forbidden_secret_bundle_retained_artifacts) === 0, 'Windows client bypass guard evidence retained PFX/password/private-key artifacts.');
  assert((windowsClientBypassAcceptanceGuardEvidence.checks ?? []).length === numberValue(windowsClientBypassAcceptanceGuard.checks), 'Windows client bypass guard summary check count mismatch.');
  for (const requiredCheckName of [
    'WFP and network bypass matrix covers early boot, IPv4, IPv6, route, adapter, DNS transition, encrypted DNS/QUIC, sleep, process kill, local admin, hostile driver, and failover',
    'identity, certificate, and tunnel matrix forbids PFX/password enrollment and requires TPM, MFA, IKEv2/IPsec binding, revocation, and protected DNS evidence',
    'installer and operations matrix requires signed package, executable inventory/WFP parity, rollback/uninstall, SIEM/WORM, health containment, and signed customer acceptance',
    'strongSwan architecture keeps no-bypass, WFP, IPsec gateway binding, TPM, and target packet path explicit',
  ]) {
    requireCheck(windowsClientBypassAcceptanceGuardEvidence.checks ?? [], requiredCheckName, 'Windows client bypass acceptance guard');
  }

  const windowsClientReleaseAcceptanceGuard = summary.windows_client_release_acceptance_guard;
  assert(windowsClientReleaseAcceptanceGuard !== undefined, 'Local proof-pack summary lacks Windows client release acceptance guard evidence.');
  assert(numberValue(windowsClientReleaseAcceptanceGuard.package_acceptance_requirements) >= 10, 'Windows client release guard summary retained too few package acceptance requirements.');
  assert(numberValue(windowsClientReleaseAcceptanceGuard.identity_certificate_acceptance_requirements) >= 8, 'Windows client release guard summary retained too few identity/certificate requirements.');
  assert(numberValue(windowsClientReleaseAcceptanceGuard.network_bypass_acceptance_requirements) >= 8, 'Windows client release guard summary retained too few network bypass requirements.');
  assert(numberValue(windowsClientReleaseAcceptanceGuard.tunnel_acceptance_requirements) >= 8, 'Windows client release guard summary retained too few tunnel acceptance requirements.');
  assert(numberValue(windowsClientReleaseAcceptanceGuard.retained_evidence_artifacts) >= 12, 'Windows client release guard summary retained too few evidence artifacts.');
  assert(numberValue(windowsClientReleaseAcceptanceGuard.checks) >= 24, 'Windows client release guard summary retained too few checks.');
  const windowsClientReleaseAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    windowsClientReleaseAcceptanceGuard.evidence_file,
    'windows-client-release-acceptance-guard.log',
    'Windows client release acceptance guard evidence',
  );
  const windowsClientReleaseAcceptanceGuardEvidence = await readJson(windowsClientReleaseAcceptanceGuardPath);
  assert(windowsClientReleaseAcceptanceGuardEvidence?.kind === 'secure-transmission.windows-client-release-acceptance-guard-result.v1', 'Windows client release acceptance guard evidence has an unexpected kind.');
  assert(windowsClientReleaseAcceptanceGuardEvidence?.result === 'pass', 'Windows client release acceptance guard evidence did not pass.');
  assert(numberValue(windowsClientReleaseAcceptanceGuardEvidence.contract_summary?.package_acceptance_requirements) === numberValue(windowsClientReleaseAcceptanceGuard.package_acceptance_requirements), 'Windows client release package acceptance count mismatch.');
  assert(numberValue(windowsClientReleaseAcceptanceGuardEvidence.contract_summary?.identity_certificate_acceptance_requirements) === numberValue(windowsClientReleaseAcceptanceGuard.identity_certificate_acceptance_requirements), 'Windows client release identity/certificate count mismatch.');
  assert(numberValue(windowsClientReleaseAcceptanceGuardEvidence.contract_summary?.network_bypass_acceptance_requirements) === numberValue(windowsClientReleaseAcceptanceGuard.network_bypass_acceptance_requirements), 'Windows client release network bypass count mismatch.');
  assert(numberValue(windowsClientReleaseAcceptanceGuardEvidence.contract_summary?.tunnel_acceptance_requirements) === numberValue(windowsClientReleaseAcceptanceGuard.tunnel_acceptance_requirements), 'Windows client release tunnel acceptance count mismatch.');
  assert(numberValue(windowsClientReleaseAcceptanceGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(windowsClientReleaseAcceptanceGuard.retained_evidence_artifacts), 'Windows client release retained artifact count mismatch.');
  assert(numberValue(windowsClientReleaseAcceptanceGuardEvidence.contract_summary?.forbidden_secret_bundle_retained_artifacts) === 0, 'Windows client release guard evidence retained PFX/password/private-key artifacts.');
  assert((windowsClientReleaseAcceptanceGuardEvidence.checks ?? []).length === numberValue(windowsClientReleaseAcceptanceGuard.checks), 'Windows client release guard summary check count mismatch.');
  for (const requiredCheckName of [
    'identity acceptance forbids PFX/password prompts and requires TPM/RA, lifecycle, CRL/OCSP, OIDC/MFA, and broker bridge evidence',
    'network bypass acceptance requires WFP pre-readiness, early boot, ACL, leak, churn, local-admin, protected DNS, and disconnect evidence',
    'tunnel acceptance requires reviewed IKEv2/IPsec, exact gateway binding, failover assertion, packet path, XFRM/rekey/reconnect/revocation evidence',
    'client README states no PFX importer or bundle password exists',
    'status page records no Windows MSI is approved for deployment',
  ]) {
    requireCheck(windowsClientReleaseAcceptanceGuardEvidence.checks ?? [], requiredCheckName, 'Windows client release acceptance guard');
  }

  const windowsClientAppGuardDnsAcceptanceGuard = summary.windows_client_app_guard_dns_acceptance_guard;
  assert(windowsClientAppGuardDnsAcceptanceGuard !== undefined, 'Local proof-pack summary lacks Windows client app-guard/DNS acceptance guard evidence.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuard.final_executable_inventory_requirements) >= 8, 'Windows client app-guard/DNS guard summary retained too few executable inventory requirements.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuard.wfp_ale_application_guard_requirements) >= 8, 'Windows client app-guard/DNS guard summary retained too few WFP ALE requirements.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuard.user_scope_session_requirements) >= 8, 'Windows client app-guard/DNS guard summary retained too few user-scope session requirements.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuard.protected_dns_transition_requirements) >= 8, 'Windows client app-guard/DNS guard summary retained too few protected DNS transition requirements.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuard.dns_abuse_negative_matrix_requirements) >= 8, 'Windows client app-guard/DNS guard summary retained too few DNS abuse negative matrix requirements.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuard.retained_evidence_artifacts) >= 16, 'Windows client app-guard/DNS guard summary retained too few evidence artifacts.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuard.checks) >= 27, 'Windows client app-guard/DNS guard summary retained too few checks.');
  const windowsClientAppGuardDnsAcceptanceGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    windowsClientAppGuardDnsAcceptanceGuard.evidence_file,
    'windows-client-app-guard-dns-acceptance-guard.log',
    'Windows client app-guard/DNS acceptance guard evidence',
  );
  const windowsClientAppGuardDnsAcceptanceGuardEvidence = await readJson(windowsClientAppGuardDnsAcceptanceGuardPath);
  assert(windowsClientAppGuardDnsAcceptanceGuardEvidence?.kind === 'secure-transmission.windows-client-app-guard-dns-acceptance-guard-result.v1', 'Windows client app-guard/DNS acceptance guard evidence has an unexpected kind.');
  assert(windowsClientAppGuardDnsAcceptanceGuardEvidence?.result === 'pass', 'Windows client app-guard/DNS acceptance guard evidence did not pass.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary?.final_executable_inventory_requirements) === numberValue(windowsClientAppGuardDnsAcceptanceGuard.final_executable_inventory_requirements), 'Windows client app-guard/DNS executable inventory count mismatch.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary?.wfp_ale_application_guard_requirements) === numberValue(windowsClientAppGuardDnsAcceptanceGuard.wfp_ale_application_guard_requirements), 'Windows client app-guard/DNS WFP ALE count mismatch.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary?.user_scope_session_requirements) === numberValue(windowsClientAppGuardDnsAcceptanceGuard.user_scope_session_requirements), 'Windows client app-guard/DNS user-scope count mismatch.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary?.protected_dns_transition_requirements) === numberValue(windowsClientAppGuardDnsAcceptanceGuard.protected_dns_transition_requirements), 'Windows client app-guard/DNS protected DNS count mismatch.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary?.dns_abuse_negative_matrix_requirements) === numberValue(windowsClientAppGuardDnsAcceptanceGuard.dns_abuse_negative_matrix_requirements), 'Windows client app-guard/DNS negative DNS count mismatch.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(windowsClientAppGuardDnsAcceptanceGuard.retained_evidence_artifacts), 'Windows client app-guard/DNS retained artifact count mismatch.');
  assert(numberValue(windowsClientAppGuardDnsAcceptanceGuardEvidence.contract_summary?.forbidden_secret_bundle_retained_artifacts) === 0, 'Windows client app-guard/DNS guard evidence retained PFX/password/private-key artifacts.');
  assert((windowsClientAppGuardDnsAcceptanceGuardEvidence.checks ?? []).length === numberValue(windowsClientAppGuardDnsAcceptanceGuard.checks), 'Windows client app-guard/DNS guard summary check count mismatch.');
  for (const requiredCheckName of [
    'final executable inventory requires signed installer-maintained inventory, roles, SHA-256, Authenticode publisher approval, runtime recheck, fail-closed inventory change, manifest parity, and WFP parity evidence',
    'WFP ALE application guard requires ALE_AUTH_CONNECT v4/v6, exact native application IDs, fingerprints, endpoint-bound permits, all-process block, shape readback, DACL repair/readback, and rollback rejection',
    'protected DNS transition requires exact signed bootstrap resolvers, only port 53, tunnel/gateway proof before protected DNS, bootstrap permit removal, signed protected resolver IPs, commissioned interface alias, rollback, and fail-closed disable behavior',
    'DNS abuse negative matrix covers spoofing, resolver exfiltration, DoH/DoT/DoQ/QUIC, resolver failover, IPv4/IPv6 DNS leaks, route/adapter tamper, executable swap, and local-admin bypass attempts',
    'runtime source applies WFP before readiness, requires healthy endpoint matching WFP policy, uses commissioned protected DNS, validates DNS interface/server inputs, and leaves WFP active on cleanup failure',
  ]) {
    requireCheck(windowsClientAppGuardDnsAcceptanceGuardEvidence.checks ?? [], requiredCheckName, 'Windows client app-guard/DNS acceptance guard');
  }

  const windowsClientProductionPromotionGuard = summary.windows_client_production_promotion_guard;
  assert(windowsClientProductionPromotionGuard !== undefined, 'Local proof-pack summary lacks Windows client production promotion guard evidence.');
  assert(numberValue(windowsClientProductionPromotionGuard.identity_enrollment_requirements) >= 8, 'Windows client production promotion guard summary retained too few identity/enrollment requirements.');
  assert(numberValue(windowsClientProductionPromotionGuard.tunnel_ipsec_requirements) >= 8, 'Windows client production promotion guard summary retained too few tunnel/IPsec requirements.');
  assert(numberValue(windowsClientProductionPromotionGuard.wfp_dns_no_bypass_requirements) >= 9, 'Windows client production promotion guard summary retained too few WFP/DNS/no-bypass requirements.');
  assert(numberValue(windowsClientProductionPromotionGuard.package_lifecycle_requirements) >= 8, 'Windows client production promotion guard summary retained too few package lifecycle requirements.');
  assert(numberValue(windowsClientProductionPromotionGuard.operator_acceptance_requirements) >= 6, 'Windows client production promotion guard summary retained too few operator acceptance requirements.');
  assert(numberValue(windowsClientProductionPromotionGuard.retained_evidence_artifacts) >= 12, 'Windows client production promotion guard summary retained too few evidence artifacts.');
  assert(numberValue(windowsClientProductionPromotionGuard.forbidden_certificate_import_api_hits) === 0, 'Windows client production promotion guard summary retained forbidden certificate-import API hits.');
  assert(numberValue(windowsClientProductionPromotionGuard.checks) >= 36, 'Windows client production promotion guard summary retained too few checks.');
  const windowsClientProductionPromotionGuardPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    windowsClientProductionPromotionGuard.evidence_file,
    'windows-client-production-promotion-guard.log',
    'Windows client production promotion guard evidence',
  );
  const windowsClientProductionPromotionGuardEvidence = await readJson(windowsClientProductionPromotionGuardPath);
  assert(windowsClientProductionPromotionGuardEvidence?.kind === 'secure-transmission.windows-client-production-promotion-guard-result.v1', 'Windows client production promotion guard evidence has an unexpected kind.');
  assert(windowsClientProductionPromotionGuardEvidence?.result === 'pass', 'Windows client production promotion guard evidence did not pass.');
  assert(numberValue(windowsClientProductionPromotionGuardEvidence.contract_summary?.identity_enrollment_requirements) === numberValue(windowsClientProductionPromotionGuard.identity_enrollment_requirements), 'Windows client production promotion identity/enrollment count mismatch.');
  assert(numberValue(windowsClientProductionPromotionGuardEvidence.contract_summary?.tunnel_ipsec_requirements) === numberValue(windowsClientProductionPromotionGuard.tunnel_ipsec_requirements), 'Windows client production promotion tunnel/IPsec count mismatch.');
  assert(numberValue(windowsClientProductionPromotionGuardEvidence.contract_summary?.wfp_dns_no_bypass_requirements) === numberValue(windowsClientProductionPromotionGuard.wfp_dns_no_bypass_requirements), 'Windows client production promotion WFP/DNS/no-bypass count mismatch.');
  assert(numberValue(windowsClientProductionPromotionGuardEvidence.contract_summary?.package_lifecycle_requirements) === numberValue(windowsClientProductionPromotionGuard.package_lifecycle_requirements), 'Windows client production promotion package lifecycle count mismatch.');
  assert(numberValue(windowsClientProductionPromotionGuardEvidence.contract_summary?.operator_acceptance_requirements) === numberValue(windowsClientProductionPromotionGuard.operator_acceptance_requirements), 'Windows client production promotion operator acceptance count mismatch.');
  assert(numberValue(windowsClientProductionPromotionGuardEvidence.contract_summary?.retained_evidence_artifacts) === numberValue(windowsClientProductionPromotionGuard.retained_evidence_artifacts), 'Windows client production promotion retained artifact count mismatch.');
  assert(numberValue(windowsClientProductionPromotionGuardEvidence.contract_summary?.forbidden_secret_bundle_retained_artifacts) === 0, 'Windows client production promotion guard evidence retained PFX/password/private-key artifacts.');
  assert(numberValue(windowsClientProductionPromotionGuardEvidence.contract_summary?.forbidden_certificate_import_api_hits) === numberValue(windowsClientProductionPromotionGuard.forbidden_certificate_import_api_hits), 'Windows client production promotion forbidden certificate-import API count mismatch.');
  assert(numberValue(windowsClientProductionPromotionGuardEvidence.contract_summary?.forbidden_certificate_import_api_hits) === 0, 'Windows client production promotion guard evidence found forbidden PFX/PKCS#12 certificate import APIs.');
  assert((windowsClientProductionPromotionGuardEvidence.checks ?? []).length === numberValue(windowsClientProductionPromotionGuard.checks), 'Windows client production promotion guard summary check count mismatch.');
  for (const requiredCheckName of [
    'identity and enrollment promotion requires IdP/MFA, signed claims, TPM RA, no PFX/password distribution, non-exportable key, renewal/revocation, and CRL/OCSP denial evidence',
    'tunnel and IPsec promotion requires approved IKEv2/IPsec, negotiated IKE profile, target packet path, no non-IPsec fallback, gateway binding, rekey, failover, and capacity evidence',
    'WFP, DNS, and no-bypass promotion requires early boot fail-closed, persistent WFP, exact app permits, DACL readback, retained native-operation fault injection, protected DNS transition, leak denial, tamper denial, and local-admin/driver assessment evidence',
    'client service runtime configuration exposes only public trust anchors, CSR enrollment endpoints, exact machine-certificate selector, protected DNS, exact IKEv2 transport binding, forbidden secret field/value rejection, and no PFX/password schema fields',
    'Windows production client source contains no PFX/PKCS#12 import APIs, password-bearing certificate constructors, SecureString certificate-password plumbing, or X509KeyStorageFlags import policy',
    'tunnel coordinator verifies the applied fail-closed WFP inventory before tunnel startup and refuses inactive or wrong-generation protection health',
    'tunnel coordinator tests assert inactive WFP health stops before tunnel startup and successful startup orders apply, inspect, tunnel, then DNS',
    'production dossier requires Windows client production promotion static guard, live report, and retained evidence bundle',
  ]) {
    requireCheck(windowsClientProductionPromotionGuardEvidence.checks ?? [], requiredCheckName, 'Windows client production promotion guard');
  }

  const targetPacketPathEvidenceBundleVerification = summary.target_packet_path_evidence_bundle_verification;
  assert(targetPacketPathEvidenceBundleVerification !== undefined, 'Local proof-pack summary lacks target packet-path evidence bundle verification.');
  assert(numberValue(targetPacketPathEvidenceBundleVerification.bundle_artifact_count) === 23, 'Target packet-path evidence bundle verification summary did not retain 23 bundle artifacts.');
  assert(numberValue(targetPacketPathEvidenceBundleVerification.expected_artifact_count) === 23, 'Target packet-path evidence bundle verification summary did not retain 23 expected artifacts.');
  assert(numberValue(targetPacketPathEvidenceBundleVerification.artifact_hashes) === 23, 'Target packet-path evidence bundle verification summary did not hash-bind 23 artifacts.');
  assert(numberValue(targetPacketPathEvidenceBundleVerification.checks) >= 85, 'Target packet-path evidence bundle verification retained too few checks.');
  const targetPacketPathEvidenceBundleVerificationPath = await resolveProofPackLocalFile(
    proofPackDirectory,
    targetPacketPathEvidenceBundleVerification.evidence_file,
    'target-packet-path-evidence-bundle.proof/target-packet-path-evidence-bundle-verification.json',
    'Target packet-path evidence bundle verification',
  );
  const targetPacketPathEvidenceBundleVerificationEvidence = await readJson(targetPacketPathEvidenceBundleVerificationPath);
  assert(targetPacketPathEvidenceBundleVerificationEvidence?.kind === 'secure-transmission.target-packet-path-evidence-bundle-verification.v1', 'Target packet-path evidence bundle verification evidence has an unexpected kind.');
  assert(targetPacketPathEvidenceBundleVerificationEvidence?.result === 'pass', 'Target packet-path evidence bundle verification evidence did not pass.');
  assert(numberValue(targetPacketPathEvidenceBundleVerificationEvidence.bundle?.artifactCount) === numberValue(targetPacketPathEvidenceBundleVerification.bundle_artifact_count), 'Target packet-path evidence bundle artifact count mismatch.');
  assert(numberValue(targetPacketPathEvidenceBundleVerificationEvidence.bundle?.expectedArtifactCount) === numberValue(targetPacketPathEvidenceBundleVerification.expected_artifact_count), 'Target packet-path evidence bundle expected artifact count mismatch.');
  assert((targetPacketPathEvidenceBundleVerificationEvidence.artifactHashes ?? []).length === numberValue(targetPacketPathEvidenceBundleVerification.artifact_hashes), 'Target packet-path evidence bundle artifact hash count mismatch.');
  assert((targetPacketPathEvidenceBundleVerificationEvidence.checks ?? []).length === numberValue(targetPacketPathEvidenceBundleVerification.checks), 'Target packet-path evidence bundle verification check count mismatch.');
  for (const requiredCheckName of [
    'contract top-level keys exactly match the target packet-path acceptance contract',
    'gateway/firewall target keys exactly match the target packet-path acceptance contract',
    'gateway/firewall target requirements are all explicitly true',
    'Windows client target keys exactly match the target packet-path acceptance contract',
    'Windows client target requirements are all explicitly true',
    'traffic-matrix keys exactly match the target packet-path acceptance contract',
    'traffic-matrix requirements are all explicitly true',
    'resilience-matrix keys exactly match the target packet-path acceptance contract',
    'resilience-matrix requirements are all explicitly true',
    'performance-threshold keys exactly match the target packet-path acceptance contract',
    'retained-evidence keys exactly match the target packet-path evidence bundle contract',
    'targetHostInventory requires Linux hostname, kernel, OS/interface/route hashes, hash-bound host command evidence, and no failed inventory commands',
    'nftablesConntrackApplyReport requires firewall, gateway-agent, and strongSwan units active and enabled for boot-persistent target evidence',
    'windowsTargetHostInventory requires recorded OS, ready TPM, Secure Boot, running automatic BFE and SecureTransmission.VpnClient services, hash-bound host command evidence, and no failed inventory commands',
    'windowsClientSelfCheckReport requires every named Windows client self-check to pass with hash-bound redacted command evidence and no failed self-check list',
    'windowsNetworkWfpDnsReport requires adapter, route, protected DNS, and Secure Transmission WFP rule hash-bound command evidence',
    'windowsCertificateExecutableReport requires LocalMachine certificate inventory, trusted currently valid device-bound client-auth end-entity Digital Signature private-key certificate, and fully signed service/UI/IKEv2 transport/protected-DNS hash-bound executable command evidence',
  ]) {
    requireCheck(targetPacketPathEvidenceBundleVerificationEvidence.checks ?? [], requiredCheckName, 'Target packet-path evidence bundle verification');
  }

  const result = {
    kind: 'secure-transmission.local-proof-pack-summary.verified.v1',
    verified_at_utc: new Date().toISOString(),
    summary: await fileRecord(summaryPath, 'local proof-pack summary'),
    manifest: {
      ...manifestRecord,
      artifact_count: numberValue(summary.artifact_count),
    },
    proof_pack_steps: {
      count: proofPackStepRecords.length,
      first_step: proofPackStepRecords[0]?.name,
      last_step: proofPackStepRecords.at(-1)?.name,
      logs: proofPackStepRecords,
    },
    production_promotion_source_preflight: {
      evidence_file: sourcePreflightEvidencePath,
      source_requirements: numberValue(sourcePreflight.source_requirements),
      synthetic_binding_checks: numberValue(sourcePreflight.synthetic_binding_checks),
      synthetic_negative_cases: numberValue(sourcePreflight.synthetic_negative_cases),
      checks: numberValue(sourcePreflight.checks),
    },
    production_promotion_site_preflight: {
      evidence_file: sitePreflightEvidencePath,
      manifest_file: promotionManifestPath,
      manifest_sha256: sitePreflight.manifest_sha256,
      site_mode_checks: numberValue(sitePreflight.site_mode_checks),
      checks: numberValue(sitePreflight.checks),
    },
    production_promotion_preflight_guard: {
      evidence_file: sourcePreflightEvidencePath,
      source_requirements: numberValue(sourcePreflight.source_requirements),
      synthetic_binding_checks: numberValue(sourcePreflight.synthetic_binding_checks),
      synthetic_negative_cases: numberValue(sourcePreflight.synthetic_negative_cases),
      checks: numberValue(sourcePreflight.checks),
    },
    production_promotion_site_preflight_guard: {
      evidence_file: sitePreflightEvidencePath,
      manifest_file: promotionManifestPath,
      manifest_sha256: sitePreflight.manifest_sha256,
      site_mode_checks: numberValue(sitePreflight.site_mode_checks),
      checks: numberValue(sitePreflight.checks),
    },
    kubernetes_ha_render: summaryHaRenderSkipped
      ? {
          skipped: true,
          reason: summaryHaRender.reason,
        }
      : {
          skipped: false,
          verifier_log: haRenderLogPath,
          resources: numberValue(summaryHaRender.resources),
          gateway_ids: numberValue(summaryHaRender.gateway_ids),
          sessions_per_gateway_node: numberValue(summaryHaRender.sessions_per_gateway_node),
          max_concurrent_authorizations_per_gateway: numberValue(summaryHaRender.max_concurrent_authorizations_per_gateway),
          n_plus_one_surviving_gateway_nodes: numberValue(summaryHaRender.n_plus_one_surviving_gateway_nodes),
          n_plus_one_surviving_capacity: numberValue(summaryHaRender.n_plus_one_surviving_capacity),
        },
    kubernetes_production_guard: summaryProductionGuardSkipped
      ? {
          skipped: true,
          reason: summaryProductionGuard.reason,
        }
      : {
          skipped: false,
          verifier_log: productionGuardLogPath,
          production_resource_count: numberValue(summaryProductionGuard.production_resource_count),
          production_hostNetwork_count: numberValue(summaryProductionGuard.production_hostNetwork_count),
          production_daemonset_count: numberValue(summaryProductionGuard.production_daemonset_count),
          experimental_production_exit: numberValue(summaryProductionGuard.experimental_production_exit),
          pending_evidence_exit: numberValue(summaryProductionGuard.pending_evidence_exit),
          placeholder_manifest_hash_exit: numberValue(summaryProductionGuard.placeholder_manifest_hash_exit),
          acceptance_evidence_manifest_sha256: summaryProductionGuard.acceptance_evidence_manifest_sha256,
        },
    server_gateway_policy_materialization: {
      evidence_file: serverGatewayPolicyMaterializationPath,
      target_sessions: numberValue(serverGatewayPolicyMaterialization.target_sessions),
      expected_tuple_count: numberValue(serverGatewayPolicyMaterialization.expected_tuple_count),
      expected_destination_port: numberValue(serverGatewayPolicyMaterializationEvidence.expected_destination_port),
      test_exit: numberValue(serverGatewayPolicyMaterializationEvidence.test_exit),
      publication_safety_test_exit: numberValue(serverGatewayPolicyMaterializationEvidence.publication_safety_test_exit),
      policy_decision_safety_test_exit: numberValue(serverGatewayPolicyMaterializationEvidence.policy_decision_safety_test_exit),
      artifact_safety_test_exit: numberValue(serverGatewayPolicyMaterializationEvidence.artifact_safety_test_exit),
      demo_device_access_test_exit: numberValue(serverGatewayPolicyMaterializationEvidence.demo_device_access_test_exit),
    },
    gateway_revocation_latency: {
      evidence_file: gatewayRevocationLatencyPath,
      target_sessions: numberValue(gatewayRevocationLatency.target_sessions),
      duration_ms: numberValue(gatewayRevocationLatency.duration_ms),
      threshold_ms: numberValue(gatewayRevocationLatency.threshold_ms),
      killed_sessions: numberValue(gatewayRevocationLatencyEvidence.killed_sessions),
      terminating_sessions: numberValue(gatewayRevocationLatencyEvidence.terminating_sessions),
      pending_broker_termination_after_revocation: numberValue(gatewayRevocationLatencyEvidence.pending_broker_termination_after_revocation),
      policy_refreshes_after_revocation: numberValue(gatewayRevocationLatencyEvidence.policy_refreshes_after_revocation),
    },
    firewall_tuple_removal: {
      evidence_file: firewallTupleRemovalPath,
      target_sessions: numberValue(firewallTupleRemoval.target_sessions),
      duration_ms: numberValue(firewallTupleRemoval.duration_ms),
      threshold_ms: numberValue(firewallTupleRemoval.threshold_ms),
      removed_tuple_count: numberValue(firewallTupleRemovalEvidence.removed_tuple_count),
      conntrack_deletes: numberValue(firewallTupleRemovalEvidence.conntrack_deletes),
      pending_conntrack_deletes: numberValue(firewallTupleRemovalEvidence.pending_conntrack_deletes),
      final_kernel_tuple_count: numberValue(firewallTupleRemovalEvidence.final_kernel_tuple_count),
    },
    revoke_to_firewall_policy: {
      evidence_file: revokeToFirewallPolicyPath,
      target_sessions: numberValue(revokeToFirewallPolicy.target_sessions),
      duration_ms: numberValue(revokeToFirewallPolicy.duration_ms),
      threshold_ms: numberValue(revokeToFirewallPolicy.threshold_ms),
      initial_generation: numberValue(revokeToFirewallPolicyEvidence.initial_generation),
      post_revoke_generation: numberValue(revokeToFirewallPolicyEvidence.post_revoke_generation),
      initial_policy_epoch: numberValue(revokeToFirewallPolicyEvidence.initial_policy_epoch),
      post_revoke_policy_epoch: numberValue(revokeToFirewallPolicyEvidence.post_revoke_policy_epoch),
      removed_tuple_count: numberValue(revokeToFirewallPolicyEvidence.removed_tuple_count),
      conntrack_deletes: numberValue(revokeToFirewallPolicyEvidence.conntrack_deletes),
      stale_policy_replay_code: revokeToFirewallPolicy.stale_policy_replay_code,
      stale_policy_epoch_code: revokeToFirewallPolicyEvidence.stale_policy_epoch_code,
    },
    gateway_ack_rotation: {
      evidence_file: gatewayAckRotationPath,
      old_key_id: gatewayAckRotation.old_key_id,
      new_key_id: gatewayAckRotation.new_key_id,
      retired_key_status: gatewayAckRotation.retired_key_status,
      fail_closed_generation_coverage_status: gatewayAckRotation.fail_closed_generation_coverage_status,
      fail_closed_runtime_heartbeat_status: gatewayAckRotation.fail_closed_runtime_heartbeat_status,
      runtime_heartbeat_policy_epoch_status: gatewayAckRotation.runtime_heartbeat_policy_epoch_status,
      misbound_acknowledgement_reader_status: gatewayAckRotation.misbound_acknowledgement_reader_status,
      misbound_acknowledgement_reader_error: gatewayAckRotation.misbound_acknowledgement_reader_error,
      fail_closed_runtime_admission_status: gatewayAckRotation.fail_closed_runtime_admission_status,
      fail_closed_runtime_admission_reason: gatewayAckRotation.fail_closed_runtime_admission_reason,
      test_exit: numberValue(gatewayAckRotationEvidence.test_exit),
    },
    firewall_gateway_ack_rotation: {
      evidence_file: firewallGatewayAckRotationPath,
      old_key_id: firewallGatewayAckRotation.old_key_id,
      new_key_id: firewallGatewayAckRotation.new_key_id,
      policy_epoch: numberValue(firewallGatewayAckRotation.policy_epoch),
      old_key_overlap_status: firewallGatewayAckRotationEvidence.old_key_overlap_status,
      new_key_overlap_status: firewallGatewayAckRotationEvidence.new_key_overlap_status,
      retired_old_key_status: firewallGatewayAckRotation.retired_old_key_status,
      retired_old_key_code: firewallGatewayAckRotationEvidence.retired_old_key_code,
    },
    gateway_production_config_guard: {
      evidence_file: gatewayProductionConfigGuardPath,
      mode: gatewayProductionConfigGuard.mode,
      gateway_id: gatewayProductionConfigGuard.gateway_id,
      policy_poll_interval_ms: numberValue(gatewayProductionConfigEvidence.accepted?.policy_poll_interval_ms),
      firewall_ack_signature_algorithm: gatewayProductionConfigEvidence.accepted?.firewall_ack_signature_algorithm,
      firewall_ack_signed_envelope_v2_mode: gatewayProductionConfigEvidence.accepted?.firewall_ack_signed_envelope_v2_mode,
      firewall_ack_accepted_ml_dsa65_key_ids: [
        ...(gatewayProductionConfigEvidence.accepted?.firewall_ack_accepted_ml_dsa65_key_ids ?? []),
      ],
      firewall_ack_minimum_generation_exclusive: numberValue(gatewayProductionConfigEvidence.accepted?.firewall_ack_minimum_generation_exclusive),
      firewall_ack_maximum_staleness_ms: numberValue(gatewayProductionConfigEvidence.accepted?.firewall_ack_maximum_staleness_ms),
      runtime_heartbeat_interval_ms: numberValue(gatewayProductionConfigEvidence.accepted?.runtime_heartbeat_interval_ms),
      runtime_heartbeat_maximum_lease_ms: numberValue(gatewayProductionConfigEvidence.accepted?.runtime_heartbeat_maximum_lease_ms),
      runtime_heartbeat_maximum_sessions: numberValue(gatewayProductionConfigEvidence.accepted?.runtime_heartbeat_maximum_sessions),
      max_concurrent_authorizations: numberValue(gatewayProductionConfigEvidence.accepted?.max_concurrent_authorizations),
      revocation_poll_interval_ms: numberValue(gatewayProductionConfigEvidence.accepted?.revocation_poll_interval_ms),
      revocation_max_staleness_ms: numberValue(gatewayProductionConfigEvidence.accepted?.revocation_max_staleness_ms),
      rejected_checks: numberValue(gatewayProductionConfigGuard.rejected_checks),
      source_checks: numberValue(gatewayProductionConfigGuard.source_checks),
    },
    firewall_production_config_guard: {
      evidence_file: firewallProductionConfigGuardPath,
      mode: firewallProductionConfigGuard.mode,
      acknowledgement_signature_algorithm: firewallProductionConfigEvidence.accepted?.acknowledgement_signature_algorithm,
      acknowledgement_key_id: firewallProductionConfigGuard.acknowledgement_key_id,
      acknowledgement_ml_dsa65_key_id: firewallProductionConfigEvidence.accepted?.acknowledgement_ml_dsa65_key_id,
      acknowledgement_previous_generation: firewallProductionConfigEvidence.accepted?.acknowledgement_previous_generation ?? null,
      watchdog_interval_ms: numberValue(firewallProductionConfigEvidence.accepted?.watchdog_interval_ms),
      minimum_policy_epoch: numberValue(firewallProductionConfigEvidence.accepted?.minimum_policy_epoch),
      allow_ipv6_tuples: firewallProductionConfigEvidence.accepted?.allow_ipv6_tuples,
      policy_key_count: numberValue(firewallProductionConfigEvidence.accepted?.policy_key_count),
      rejected_checks: numberValue(firewallProductionConfigGuard.rejected_checks),
      source_checks: numberValue(firewallProductionConfigGuard.source_checks),
    },
    systemd_dac_guard: {
      evidence_file: systemdDacGuardPath,
      checks: numberValue(systemdDacGuard.checks),
    },
    linux_dataplane_commissioning_guard: {
      evidence_file: linuxDataplaneCommissioningGuardPath,
      self_checks: numberValue(linuxDataplaneCommissioningGuard.self_checks),
      systemd_evidence_requirements: numberValue(linuxDataplaneCommissioningGuard.systemd_evidence_requirements),
      firewall_kernel_evidence_requirements: numberValue(linuxDataplaneCommissioningGuard.firewall_kernel_evidence_requirements),
      tunnel_gateway_evidence_requirements: numberValue(linuxDataplaneCommissioningGuard.tunnel_gateway_evidence_requirements),
      ha_no_bypass_evidence_requirements: numberValue(linuxDataplaneCommissioningGuard.ha_no_bypass_evidence_requirements),
      checks: numberValue(linuxDataplaneCommissioningGuard.checks),
    },
    kubernetes_dataplane_acceptance_guard: {
      evidence_file: kubernetesDataplaneAcceptanceGuardPath,
      daemonsets: numberValue(kubernetesDataplaneAcceptanceGuard.daemonsets),
      host_network_pods: numberValue(kubernetesDataplaneAcceptanceGuard.host_network_pods),
      maximum_unavailable_per_daemonset: numberValue(kubernetesDataplaneAcceptanceGuard.maximum_unavailable_per_daemonset),
      production_kubernetes_managed_dataplane: kubernetesDataplaneAcceptanceGuard.production_kubernetes_managed_dataplane,
      checks: numberValue(kubernetesDataplaneAcceptanceGuard.checks),
    },
    kubeadm_ha_bootstrap_guard: {
      evidence_file: kubeadmHaBootstrapGuardPath,
      control_planes: numberValue(kubeadmHaBootstrapGuard.control_planes),
      control_workers: numberValue(kubeadmHaBootstrapGuard.control_workers),
      gateway_workers: numberValue(kubeadmHaBootstrapGuard.gateway_workers),
      checks: numberValue(kubeadmHaBootstrapGuard.checks),
    },
    onprem_dependencies_commissioning_guard: {
      evidence_file: onpremDependenciesCommissioningGuardPath,
      site_prerequisites: numberValue(onpremDependenciesCommissioningGuard.site_prerequisites),
      postgres_ha_evidence_requirements: numberValue(onpremDependenciesCommissioningGuard.postgres_ha_evidence_requirements),
      ca_revocation_evidence_requirements: numberValue(onpremDependenciesCommissioningGuard.ca_revocation_evidence_requirements),
      idp_mfa_evidence_requirements: numberValue(onpremDependenciesCommissioningGuard.idp_mfa_evidence_requirements),
      dns_ntp_evidence_requirements: numberValue(onpremDependenciesCommissioningGuard.dns_ntp_evidence_requirements),
      checks: numberValue(onpremDependenciesCommissioningGuard.checks),
    },
    external_ha_services_acceptance_guard: {
      evidence_file: externalHaServicesAcceptanceGuardPath,
      postgres_requirements: numberValue(externalHaServicesAcceptanceGuard.postgres_requirements),
      identity_pki_requirements: numberValue(externalHaServicesAcceptanceGuard.identity_pki_requirements),
      dns_ntp_requirements: numberValue(externalHaServicesAcceptanceGuard.dns_ntp_requirements),
      kubernetes_network_requirements: numberValue(externalHaServicesAcceptanceGuard.kubernetes_network_requirements),
      registry_monitoring_backup_requirements: numberValue(externalHaServicesAcceptanceGuard.registry_monitoring_backup_requirements),
      target_matrix_requirements: numberValue(externalHaServicesAcceptanceGuard.target_matrix_requirements),
      retained_evidence_artifacts: numberValue(externalHaServicesAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(externalHaServicesAcceptanceGuard.checks),
    },
    operations_resilience_acceptance_guard: {
      evidence_file: operationsResilienceAcceptanceGuardPath,
      observability_audit_requirements: numberValue(operationsResilienceAcceptanceGuard.observability_audit_requirements),
      backup_restore_requirements: numberValue(operationsResilienceAcceptanceGuard.backup_restore_requirements),
      rollback_break_glass_requirements: numberValue(operationsResilienceAcceptanceGuard.rollback_break_glass_requirements),
      support_incident_requirements: numberValue(operationsResilienceAcceptanceGuard.support_incident_requirements),
      retained_evidence_artifacts: numberValue(operationsResilienceAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(operationsResilienceAcceptanceGuard.checks),
    },
    entropy_key_rotation_acceptance_guard: {
      evidence_file: entropyKeyRotationAcceptanceGuardPath,
      crypto_claim_requirements: numberValue(entropyKeyRotationAcceptanceGuard.crypto_claim_requirements),
      entropy_source_requirements: numberValue(entropyKeyRotationAcceptanceGuard.entropy_source_requirements),
      rotation_rekey_requirements: numberValue(entropyKeyRotationAcceptanceGuard.rotation_rekey_requirements),
      retained_evidence_artifacts: numberValue(entropyKeyRotationAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(entropyKeyRotationAcceptanceGuard.checks),
    },
    security_assurance_acceptance_guard: {
      evidence_file: securityAssuranceAcceptanceGuardPath,
      assurance_review_requirements: numberValue(securityAssuranceAcceptanceGuard.assurance_review_requirements),
      penetration_testing_requirements: numberValue(securityAssuranceAcceptanceGuard.penetration_testing_requirements),
      key_ceremony_secret_requirements: numberValue(securityAssuranceAcceptanceGuard.key_ceremony_secret_requirements),
      failure_rollback_drill_requirements: numberValue(securityAssuranceAcceptanceGuard.failure_rollback_drill_requirements),
      risk_customer_acceptance_requirements: numberValue(securityAssuranceAcceptanceGuard.risk_customer_acceptance_requirements),
      retained_evidence_artifacts: numberValue(securityAssuranceAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(securityAssuranceAcceptanceGuard.checks),
    },
    offline_supply_chain_acceptance_guard: {
      evidence_file: offlineSupplyChainAcceptanceGuardPath,
      workload_images: numberValue(offlineSupplyChainAcceptanceGuard.workload_images),
      offline_bundle_evidence_requirements: numberValue(offlineSupplyChainAcceptanceGuard.offline_bundle_evidence_requirements),
      signature_sbom_provenance_requirements: numberValue(offlineSupplyChainAcceptanceGuard.signature_sbom_provenance_requirements),
      node_runtime_baseline_requirements: numberValue(offlineSupplyChainAcceptanceGuard.node_runtime_baseline_requirements),
      install_runtime_evidence_requirements: numberValue(offlineSupplyChainAcceptanceGuard.install_runtime_evidence_requirements),
      retained_evidence_artifacts: numberValue(offlineSupplyChainAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(offlineSupplyChainAcceptanceGuard.checks),
    },
    windows_client_commissioning_guard: {
      evidence_file: windowsEvidencePath,
      self_checks: numberValue(windowsClientCommissioningGuard.self_checks),
      wfp_evidence_requirements: numberValue(windowsClientCommissioningGuard.wfp_evidence_requirements),
      tunnel_evidence_requirements: numberValue(windowsClientCommissioningGuard.tunnel_evidence_requirements),
      installer_evidence_requirements: numberValue(windowsClientCommissioningGuard.installer_evidence_requirements),
      checks: numberValue(windowsClientCommissioningGuard.checks),
    },
    windows_client_dotnet_acceptance: {
      evidence_file: windowsDotnetEvidencePath,
      sdk_version: windowsClientDotnetAcceptance.sdk_version,
      total_tests: numberValue(windowsClientDotnetAcceptance.total_tests),
      passed_tests: numberValue(windowsClientDotnetAcceptance.passed_tests),
      failed_tests: numberValue(windowsClientDotnetAcceptance.failed_tests),
      checks: numberValue(windowsClientDotnetAcceptance.checks),
      retained_trx: windowsClientDotnetAcceptance.retained_trx,
    },
    onprem_site_workbook_guard: {
      evidence_file: onpremSiteWorkbookEvidencePath,
      availability_mode: onpremSiteWorkbookGuard.availability_mode,
      failure_domains: numberValue(onpremSiteWorkbookGuard.failure_domains),
      database_mode: onpremSiteWorkbookGuard.database_mode,
      database_tls_mode: onpremSiteWorkbookGuard.database_tls_mode,
      database_tls_server_name: onpremSiteWorkbookGuard.database_tls_server_name,
      vpn_gateway_instances: numberValue(onpremSiteWorkbookGuard.vpn_gateway_instances),
      firewall_instances: numberValue(onpremSiteWorkbookGuard.firewall_instances),
      vpn_surviving_capacity_after_one_loss: numberValue(onpremSiteWorkbookGuard.vpn_surviving_capacity_after_one_loss),
      forbidden_secret_material_names: numberValue(onpremSiteWorkbookGuard.forbidden_secret_material_names),
      checks: numberValue(onpremSiteWorkbookGuard.checks),
    },
    production_acceptance_dossier_guard: {
      evidence_file: productionAcceptanceDossierEvidencePath,
      production_stop_conditions: productionStopConditions,
      unmapped_production_stop_conditions: unmappedProductionStopConditions,
      duplicate_production_stop_condition_numbers: duplicateProductionStopConditionNumbers,
      stop_condition_live_evidence_links: stopConditionLiveEvidenceLinks,
      stop_condition_static_guard_links: stopConditionStaticGuardLinks,
      stop_condition_invariant_links: stopConditionInvariantLinks,
      stop_condition_retained_artifact_links: stopConditionRetainedArtifactLinks,
      product_requirements: productRequirements,
      product_requirement_stop_condition_links: productRequirementStopConditionLinks,
      product_requirement_static_guard_links: productRequirementStaticGuardLinks,
      product_requirement_live_evidence_links: productRequirementLiveEvidenceLinks,
      product_requirement_invariant_links: productRequirementInvariantLinks,
      product_requirement_retained_artifact_links: productRequirementRetainedArtifactLinks,
      checks: numberValue(productionAcceptanceDossierGuard.checks),
    },
    production_dossier_verification_suite_proof: {
      evidence_file: productionDossierVerificationSuiteProofEvidencePath,
      test_exit_code: numberValue(productionDossierVerificationSuiteProof.test_exit_code),
      source_checks: numberValue(productionDossierVerificationSuiteProof.source_checks),
      stdout_line_count: numberValue(productionDossierVerificationSuiteProof.stdout_line_count),
    },
    target_packet_path_acceptance_guard: {
      evidence_file: targetPacketPathAcceptanceGuardPath,
      gateway_firewall_target_requirements: numberValue(targetPacketPathAcceptanceGuard.gateway_firewall_target_requirements),
      windows_client_target_requirements: numberValue(targetPacketPathAcceptanceGuard.windows_client_target_requirements),
      traffic_matrix_requirements: numberValue(targetPacketPathAcceptanceGuard.traffic_matrix_requirements),
      resilience_matrix_requirements: numberValue(targetPacketPathAcceptanceGuard.resilience_matrix_requirements),
      minimum_concurrent_users: numberValue(targetPacketPathAcceptanceGuard.minimum_concurrent_users),
      retained_evidence_artifacts: numberValue(targetPacketPathAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(targetPacketPathAcceptanceGuard.checks),
    },
    vpn_ha_traffic_acceptance_guard: {
      evidence_file: vpnHaTrafficAcceptanceGuardPath,
      gateway_firewall_workers: numberValue(vpnHaTrafficAcceptanceGuard.gateway_firewall_workers),
      required_sessions_after_failure: numberValue(vpnHaTrafficAcceptanceGuard.required_sessions_after_failure),
      acceptance_evidence_requirements: numberValue(vpnHaTrafficAcceptanceGuard.acceptance_evidence_requirements),
      retained_evidence_artifacts: numberValue(vpnHaTrafficAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(vpnHaTrafficAcceptanceGuard.checks),
    },
    gateway_fleet_lifecycle_acceptance_guard: {
      evidence_file: gatewayFleetLifecycleAcceptanceGuardPath,
      fleet_topology_requirements: numberValue(gatewayFleetLifecycleAcceptanceGuard.fleet_topology_requirements),
      admin_lifecycle_requirements: numberValue(gatewayFleetLifecycleAcceptanceGuard.admin_lifecycle_requirements),
      readiness_lease_capacity_requirements: numberValue(gatewayFleetLifecycleAcceptanceGuard.readiness_lease_capacity_requirements),
      failover_policy_requirements: numberValue(gatewayFleetLifecycleAcceptanceGuard.failover_policy_requirements),
      retained_evidence_artifacts: numberValue(gatewayFleetLifecycleAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(gatewayFleetLifecycleAcceptanceGuard.checks),
    },
    admin_control_plane_acceptance_guard: {
      evidence_file: adminControlPlaneAcceptanceGuardPath,
      administrator_access_requirements: numberValue(adminControlPlaneAcceptanceGuard.administrator_access_requirements),
      commissioned_admin_source_cidrs: numberValue(adminControlPlaneAcceptanceGuard.commissioned_admin_source_cidrs),
      commissioned_admin_source_cidr_values: stringArrayValue(adminControlPlaneAcceptanceGuard.commissioned_admin_source_cidr_values),
      commissioned_admin_jump_hosts: numberValue(adminControlPlaneAcceptanceGuard.commissioned_admin_jump_hosts),
      commissioned_admin_jump_host_ids: stringArrayValue(adminControlPlaneAcceptanceGuard.commissioned_admin_jump_host_ids),
      commissioned_administrator_devices: numberValue(adminControlPlaneAcceptanceGuard.commissioned_administrator_devices),
      commissioned_administrator_device_ids: stringArrayValue(adminControlPlaneAcceptanceGuard.commissioned_administrator_device_ids),
      kubernetes_ingress_requirements: numberValue(adminControlPlaneAcceptanceGuard.kubernetes_ingress_requirements),
      administrator_device_requirements: numberValue(adminControlPlaneAcceptanceGuard.administrator_device_requirements),
      retained_evidence_artifacts: numberValue(adminControlPlaneAcceptanceGuard.retained_evidence_artifacts),
      forbidden_secret_bundle_retained_artifacts: numberValue(adminControlPlaneAcceptanceGuard.forbidden_secret_bundle_retained_artifacts),
      checks: numberValue(adminControlPlaneAcceptanceGuard.checks),
    },
    external_access_contract_guard: {
      evidence_file: externalAccessContractGuardPath,
      gateway_endpoints: numberValue(externalAccessContractGuard.gateway_endpoints),
      gateway_zones: numberValue(externalAccessContractGuard.gateway_zones),
      allowed_source_cidrs: numberValue(externalAccessContractGuard.allowed_source_cidrs),
      site_values_admin_source_cidrs: numberValue(externalAccessContractGuard.site_values_admin_source_cidrs),
      denied_direct_network_classes: numberValue(externalAccessContractGuard.denied_direct_network_classes),
      direct_denial_matrix_entries: numberValue(externalAccessContractGuard.direct_denial_matrix_entries),
      retained_no_bypass_artifacts: numberValue(externalAccessContractGuard.retained_no_bypass_artifacts),
      checks: numberValue(externalAccessContractGuard.checks),
    },
    production_identity_pki_acceptance_guard: {
      evidence_file: productionIdentityPkiAcceptanceGuardPath,
      identity_mfa_requirements: numberValue(productionIdentityPkiAcceptanceGuard.identity_mfa_requirements),
      device_certificate_requirements: numberValue(productionIdentityPkiAcceptanceGuard.device_certificate_requirements),
      admin_user_access_requirements: numberValue(productionIdentityPkiAcceptanceGuard.admin_user_access_requirements),
      pki_revocation_monitoring_requirements: numberValue(productionIdentityPkiAcceptanceGuard.pki_revocation_monitoring_requirements),
      retained_evidence_artifacts: numberValue(productionIdentityPkiAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(productionIdentityPkiAcceptanceGuard.checks),
    },
    broker_edge_mtls_crl_acceptance_guard: {
      evidence_file: brokerEdgeMtlsCrlAcceptanceGuardPath,
      sni_load_balancer_requirements: numberValue(brokerEdgeMtlsCrlAcceptanceGuard.sni_load_balancer_requirements),
      nginx_mtls_requirements: numberValue(brokerEdgeMtlsCrlAcceptanceGuard.nginx_mtls_requirements),
      revocation_rollover_requirements: numberValue(brokerEdgeMtlsCrlAcceptanceGuard.revocation_rollover_requirements),
      retained_evidence_artifacts: numberValue(brokerEdgeMtlsCrlAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(brokerEdgeMtlsCrlAcceptanceGuard.checks),
    },
    windows_client_installer_enrollment_acceptance_guard: {
      evidence_file: windowsClientInstallerEnrollmentAcceptanceGuardPath,
      installer_trust_anchor_requirements: numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.installer_trust_anchor_requirements),
      tpm_enrollment_requirements: numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.tpm_enrollment_requirements),
      certificate_lifecycle_requirements: numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.certificate_lifecycle_requirements),
      package_lifecycle_requirements: numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.package_lifecycle_requirements),
      target_matrix_requirements: numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.target_matrix_requirements),
      retained_evidence_artifacts: numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(windowsClientInstallerEnrollmentAcceptanceGuard.checks),
    },
    windows_client_bypass_acceptance_guard: {
      evidence_file: windowsClientBypassAcceptanceGuardPath,
      target_matrix_requirements: numberValue(windowsClientBypassAcceptanceGuard.target_matrix_requirements),
      wfp_network_bypass_requirements: numberValue(windowsClientBypassAcceptanceGuard.wfp_network_bypass_requirements),
      identity_certificate_tunnel_requirements: numberValue(windowsClientBypassAcceptanceGuard.identity_certificate_tunnel_requirements),
      installer_operations_requirements: numberValue(windowsClientBypassAcceptanceGuard.installer_operations_requirements),
      retained_evidence_artifacts: numberValue(windowsClientBypassAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(windowsClientBypassAcceptanceGuard.checks),
    },
    windows_client_release_acceptance_guard: {
      evidence_file: windowsClientReleaseAcceptanceGuardPath,
      package_acceptance_requirements: numberValue(windowsClientReleaseAcceptanceGuard.package_acceptance_requirements),
      identity_certificate_acceptance_requirements: numberValue(windowsClientReleaseAcceptanceGuard.identity_certificate_acceptance_requirements),
      network_bypass_acceptance_requirements: numberValue(windowsClientReleaseAcceptanceGuard.network_bypass_acceptance_requirements),
      tunnel_acceptance_requirements: numberValue(windowsClientReleaseAcceptanceGuard.tunnel_acceptance_requirements),
      retained_evidence_artifacts: numberValue(windowsClientReleaseAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(windowsClientReleaseAcceptanceGuard.checks),
    },
    windows_client_app_guard_dns_acceptance_guard: {
      evidence_file: windowsClientAppGuardDnsAcceptanceGuardPath,
      final_executable_inventory_requirements: numberValue(windowsClientAppGuardDnsAcceptanceGuard.final_executable_inventory_requirements),
      wfp_ale_application_guard_requirements: numberValue(windowsClientAppGuardDnsAcceptanceGuard.wfp_ale_application_guard_requirements),
      user_scope_session_requirements: numberValue(windowsClientAppGuardDnsAcceptanceGuard.user_scope_session_requirements),
      protected_dns_transition_requirements: numberValue(windowsClientAppGuardDnsAcceptanceGuard.protected_dns_transition_requirements),
      dns_abuse_negative_matrix_requirements: numberValue(windowsClientAppGuardDnsAcceptanceGuard.dns_abuse_negative_matrix_requirements),
      retained_evidence_artifacts: numberValue(windowsClientAppGuardDnsAcceptanceGuard.retained_evidence_artifacts),
      checks: numberValue(windowsClientAppGuardDnsAcceptanceGuard.checks),
    },
    windows_client_production_promotion_guard: {
      evidence_file: windowsClientProductionPromotionGuardPath,
      identity_enrollment_requirements: numberValue(windowsClientProductionPromotionGuard.identity_enrollment_requirements),
      tunnel_ipsec_requirements: numberValue(windowsClientProductionPromotionGuard.tunnel_ipsec_requirements),
      wfp_dns_no_bypass_requirements: numberValue(windowsClientProductionPromotionGuard.wfp_dns_no_bypass_requirements),
      package_lifecycle_requirements: numberValue(windowsClientProductionPromotionGuard.package_lifecycle_requirements),
      operator_acceptance_requirements: numberValue(windowsClientProductionPromotionGuard.operator_acceptance_requirements),
      retained_evidence_artifacts: numberValue(windowsClientProductionPromotionGuard.retained_evidence_artifacts),
      forbidden_certificate_import_api_hits: numberValue(windowsClientProductionPromotionGuard.forbidden_certificate_import_api_hits),
      checks: numberValue(windowsClientProductionPromotionGuard.checks),
    },
    target_packet_path_evidence_bundle_verification: {
      evidence_file: targetPacketPathEvidenceBundleVerificationPath,
      bundle_artifact_count: numberValue(targetPacketPathEvidenceBundleVerification.bundle_artifact_count),
      expected_artifact_count: numberValue(targetPacketPathEvidenceBundleVerification.expected_artifact_count),
      artifact_hashes: numberValue(targetPacketPathEvidenceBundleVerification.artifact_hashes),
      checks: numberValue(targetPacketPathEvidenceBundleVerification.checks),
    },
    result: 'pass',
    proof_boundary: 'Cross-platform local proof-pack summary integrity verification only. Production still requires signed on-prem owner acceptance and live target evidence.',
  };

  return result;
}

try {
  const options = parseArgs(process.argv.slice(2));
  const summaryPath = await resolveSummaryPath(options.summaryPath);
  const result = await verifySummary(summaryPath, options);
  process.stdout.write(`${JSON.stringify(result)}\n`);
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
}
