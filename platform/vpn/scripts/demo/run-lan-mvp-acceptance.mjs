#!/usr/bin/env node

import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const requiredRevocationScenarios = [
  'user_disable',
  'device_quarantine',
  'certificate_revocation',
  'signout',
];
const requiredBaselineProbes = [
  'user_a_device_a_catalog',
  'user_a_device_a_open',
  'user_b_device_a_catalog',
  'user_b_device_a_open',
  'user_a_device_b_catalog',
  'user_a_device_b_open',
  'direct_lan',
  'direct_backend',
];
const secretHeaderNames = new Set(['authorization', 'cookie', 'x-csrf-token']);
const directNetworkDenialCodes = new Set(['ECONNREFUSED', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH']);

export class AcceptanceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AcceptanceError';
    this.code = code;
  }
}

export function parseArguments(argv) {
  const result = {
    mode: 'contract',
    config: null,
    output: null,
    confirmStateChanges: false,
    help: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--mode') result.mode = requiredValue(argv, ++index, '--mode');
    else if (argument === '--config') result.config = requiredValue(argv, ++index, '--config');
    else if (argument === '--output') result.output = requiredValue(argv, ++index, '--output');
    else if (argument === '--confirm-state-changes') result.confirmStateChanges = true;
    else if (argument === '--help' || argument === '-h') result.help = true;
    else throw new AcceptanceError('INVALID_ARGUMENT', `Unknown argument: ${argument}`);
  }
  if (!['contract', 'live'].includes(result.mode)) {
    throw new AcceptanceError('INVALID_MODE', '--mode must be contract or live');
  }
  if (result.mode === 'live' && !result.config) {
    throw new AcceptanceError('LIVE_CONFIG_REQUIRED', '--config is required in live mode');
  }
  if (result.mode === 'live' && !result.confirmStateChanges) {
    throw new AcceptanceError(
      'STATE_CHANGE_CONFIRMATION_REQUIRED',
      'Live acceptance mutates dedicated test identities, devices, sessions, and assignments; pass --confirm-state-changes.',
    );
  }
  if (result.mode === 'contract' && result.config) {
    throw new AcceptanceError('CONTRACT_CONFIG_REJECTED', '--config is only valid in live mode');
  }
  return result;
}

export function validateLiveConfig(value) {
  requireObject(value, 'live configuration');
  if (value.kind !== 'secure-transmission.lan-mvp-live-input.v1') {
    throw new AcceptanceError('LIVE_CONFIG_KIND_INVALID', 'Live configuration kind must be secure-transmission.lan-mvp-live-input.v1');
  }
  if (typeof value.application_id !== 'string' || value.application_id.length < 1 || value.application_id.length > 128) {
    throw new AcceptanceError('APPLICATION_ID_INVALID', 'application_id must be a non-empty string of at most 128 characters');
  }
  const thresholdMs = value.threshold_ms ?? 5_000;
  if (!Number.isSafeInteger(thresholdMs) || thresholdMs < 1 || thresholdMs > 5_000) {
    throw new AcceptanceError('THRESHOLD_INVALID', 'threshold_ms must be an integer from 1 through 5000');
  }
  requireObject(value.data_plane, 'data_plane');
  if (value.data_plane.ike_exact_tuple_enforcement !== 'wired') {
    throw new AcceptanceError(
      'IKE_DATA_PLANE_UNWIRED',
      'Live acceptance cannot pass until the IKE gateway-agent/firewall-reconciler data plane is wired and declared as wired.',
    );
  }
  const tuple = validateTuple(value.data_plane.tuple, 'data_plane.tuple');

  requireObject(value.baseline, 'baseline');
  for (const name of requiredBaselineProbes) validateProbe(value.baseline[name], `baseline.${name}`);
  requireCatalogExact(value.baseline.user_a_device_a_catalog.expect, value.application_id, 'baseline.user_a_device_a_catalog');
  requireAllow(value.baseline.user_a_device_a_open.expect, 'baseline.user_a_device_a_open');
  requireCatalogExclusion(value.baseline.user_b_device_a_catalog.expect, value.application_id, 'baseline.user_b_device_a_catalog');
  requireDeny(value.baseline.user_b_device_a_open.expect, 'baseline.user_b_device_a_open');
  requireCatalogExclusion(value.baseline.user_a_device_b_catalog.expect, value.application_id, 'baseline.user_a_device_b_catalog');
  requireDeny(value.baseline.user_a_device_b_open.expect, 'baseline.user_a_device_b_open');
  requireDirectDeny(value.baseline.direct_lan.expect, 'baseline.direct_lan');
  requireDirectDeny(value.baseline.direct_backend.expect, 'baseline.direct_backend');
  const userADeviceARequest = value.baseline.user_a_device_a_catalog.request;
  const userBDeviceARequest = value.baseline.user_b_device_a_catalog.request;
  const userADeviceBRequest = value.baseline.user_a_device_b_catalog.request;
  requireMtlsCredential(userADeviceARequest, 'baseline.user_a_device_a_catalog');
  requireMtlsCredential(userBDeviceARequest, 'baseline.user_b_device_a_catalog');
  requireMtlsCredential(userADeviceBRequest, 'baseline.user_a_device_b_catalog');
  requireCookieCredential(userADeviceARequest, 'baseline.user_a_device_a_catalog');
  requireCookieCredential(userBDeviceARequest, 'baseline.user_b_device_a_catalog');
  requireCookieCredential(userADeviceBRequest, 'baseline.user_a_device_b_catalog');
  if (mtlsCredentialKey(userADeviceARequest) !== mtlsCredentialKey(userBDeviceARequest)) {
    throw new AcceptanceError('SAME_DEVICE_PROOF_INVALID', 'User A and User B same-device probes must present the same Device A certificate');
  }
  if (mtlsCredentialKey(userADeviceARequest) === mtlsCredentialKey(userADeviceBRequest)) {
    throw new AcceptanceError('SECOND_DEVICE_PROOF_INVALID', 'Device B probes must present a different client certificate from Device A');
  }
  if (userADeviceARequest.cookie_file === userBDeviceARequest.cookie_file
    || userADeviceARequest.cookie_file === userADeviceBRequest.cookie_file
    || userBDeviceARequest.cookie_file === userADeviceBRequest.cookie_file) {
    throw new AcceptanceError('SESSION_PROOF_INVALID', 'Each user/device catalog context must load a distinct device-bound session cookie file');
  }
  for (const name of ['direct_lan', 'direct_backend']) {
    const directRequest = value.baseline[name].request;
    if (mtlsCredentialKey(directRequest) !== null) {
      throw new AcceptanceError('DIRECT_PATH_CLIENT_CERT_REJECTED', `baseline.${name} must not present a client certificate`);
    }
    if (directRequest.cookie_file || directRequest.bearer_token_file || directRequest.csrf_token_file) {
      throw new AcceptanceError('DIRECT_PATH_AUTH_REJECTED', `baseline.${name} must not present user or service authentication`);
    }
    if (isIP(new URL(directRequest.url).hostname) !== 4) {
      throw new AcceptanceError('DIRECT_PATH_IP_REQUIRED', `baseline.${name} must probe the commissioned IPv4 address, not a DNS placeholder`);
    }
    const networkCodes = directRequest && value.baseline[name].expect.network_error_codes;
    if (Array.isArray(networkCodes) && networkCodes.some((code) => !directNetworkDenialCodes.has(code))) {
      throw new AcceptanceError('DIRECT_PATH_ERROR_CODE_INVALID', `baseline.${name} contains a network error that does not prove routing or TCP denial`);
    }
  }

  const cycle = value.device_b_assignment_cycle;
  requireObject(cycle, 'device_b_assignment_cycle');
  validateProbeArray(cycle.before, 'device_b_assignment_cycle.before');
  validateProbe(cycle.grant, 'device_b_assignment_cycle.grant');
  validateProbeArray(cycle.after_grant, 'device_b_assignment_cycle.after_grant');
  validateProbe(cycle.remove, 'device_b_assignment_cycle.remove');
  validateProbeArray(cycle.after_remove, 'device_b_assignment_cycle.after_remove');
  requireProbeCoverage(cycle.before, value.application_id, {
    catalogDenied: true,
    accessDenied: true,
  }, 'device_b_assignment_cycle.before');
  requireMutationSuccess(cycle.grant.expect, 'device_b_assignment_cycle.grant');
  requireProbeCoverage(cycle.after_grant, value.application_id, {
    catalogAllowed: true,
    accessAllowed: true,
    tuplePresent: true,
  }, 'device_b_assignment_cycle.after_grant');
  requireMutationSuccess(cycle.remove.expect, 'device_b_assignment_cycle.remove');
  requireProbeCoverage(cycle.after_remove, value.application_id, {
    catalogDenied: true,
    accessDenied: true,
    tupleAbsent: true,
  }, 'device_b_assignment_cycle.after_remove');

  if (!Array.isArray(value.revocation_scenarios)) {
    throw new AcceptanceError('REVOCATION_SCENARIOS_INVALID', 'revocation_scenarios must be an array');
  }
  const scenarios = new Map();
  for (const [index, scenario] of value.revocation_scenarios.entries()) {
    requireObject(scenario, `revocation_scenarios[${index}]`);
    if (!requiredRevocationScenarios.includes(scenario.name) || scenarios.has(scenario.name)) {
      throw new AcceptanceError('REVOCATION_SCENARIO_INVALID', `Unexpected or duplicate revocation scenario: ${String(scenario.name)}`);
    }
    validateProbeArray(scenario.before, `revocation_scenarios.${scenario.name}.before`);
    validateProbe(scenario.trigger, `revocation_scenarios.${scenario.name}.trigger`);
    validateProbeArray(scenario.after, `revocation_scenarios.${scenario.name}.after`);
    requireProbeCoverage(scenario.before, value.application_id, {
      accessAllowed: true,
      tuplePresent: true,
    }, `revocation_scenarios.${scenario.name}.before`);
    requireMutationSuccess(scenario.trigger.expect, `revocation_scenarios.${scenario.name}.trigger`);
    requireProbeCoverage(scenario.after, value.application_id, {
      accessDenied: true,
      tupleAbsent: true,
    }, `revocation_scenarios.${scenario.name}.after`);
    if (scenario.name === 'signout') {
      const equals = scenario.trigger.expect.json_equals;
      if (equals?.['/signed_out'] !== true || equals?.['/portal_uri'] !== '/access/?prompt=login') {
        throw new AcceptanceError(
          'SIGNOUT_EXPECTATION_INCOMPLETE',
          'The signout trigger must require signed_out=true and portal_uri=/access/?prompt=login.',
        );
      }
    }
    scenarios.set(scenario.name, scenario);
  }
  for (const name of requiredRevocationScenarios) {
    if (!scenarios.has(name)) throw new AcceptanceError('REVOCATION_SCENARIO_MISSING', `Missing revocation scenario: ${name}`);
  }

  return { ...value, threshold_ms: thresholdMs, data_plane: { ...value.data_plane, tuple } };
}

export function evaluateProbeResult(result, expectation, tuple) {
  const failures = [];
  if (result.kind === 'network_error') {
    if (!Array.isArray(expectation.network_error_codes) || !expectation.network_error_codes.includes(result.code)) {
      failures.push(`unexpected network error ${result.code ?? 'UNKNOWN'}`);
    }
    if (expectation.json_equals
      || expectation.catalog_exact_application_ids
      || expectation.catalog_includes_application_ids
      || expectation.catalog_excludes_application_ids
      || expectation.tuple_state) {
      failures.push('a network error cannot satisfy a structured response expectation');
    }
    return failures;
  }
  if (!Array.isArray(expectation.status_in) || !expectation.status_in.includes(result.status)) {
    failures.push(`HTTP status ${result.status} was not accepted`);
  }
  if (expectation.json_equals) {
    if (result.json === null) failures.push('response was not JSON');
    else {
      for (const [pointer, expected] of Object.entries(expectation.json_equals)) {
        const actual = jsonPointer(result.json, pointer);
        if (!sameJsonValue(actual, expected)) failures.push(`JSON value ${pointer} did not match`);
      }
    }
  }
  const ids = catalogIds(result.json);
  if (expectation.catalog_exact_application_ids) {
    if (!sameStringSet(ids, expectation.catalog_exact_application_ids)) failures.push('catalog did not contain exactly the expected applications');
  }
  if (expectation.catalog_includes_application_ids) {
    for (const id of expectation.catalog_includes_application_ids) {
      if (!ids.includes(id)) failures.push(`catalog did not include ${id}`);
    }
  }
  if (expectation.catalog_excludes_application_ids) {
    for (const id of expectation.catalog_excludes_application_ids) {
      if (ids.includes(id)) failures.push(`catalog unexpectedly included ${id}`);
    }
  }
  if (expectation.tuple_state) {
    const expectedTuple = expectation.exact_tuple ?? tuple;
    const tuples = jsonPointer(result.json, expectation.tuple_json_pointer ?? '/tuples');
    if (!Array.isArray(tuples)) failures.push('tuple observer response did not contain an array');
    else {
      const present = tuples.some((candidate) => tuplesEqual(candidate, expectedTuple));
      if (expectation.tuple_state === 'present' && !present) failures.push('exact policy tuple was absent');
      if (expectation.tuple_state === 'absent' && present) failures.push('exact policy tuple was still present');
    }
  }
  return failures;
}

export async function runOfflineContract({ outputPath = null } = {}) {
  const started = performance.now();
  const evidenceDirectory = await mkdtemp(join(tmpdir(), 'st-lan-mvp-contract-'));
  try {
    const serverResult = await runProcess({
      name: 'two-user-two-device-policy-routes',
      executable: process.execPath,
      arguments: [join(root, 'server', 'node_modules', 'vitest', 'vitest.mjs'), 'run', 'test/lan-mvp-acceptance.test.ts'],
      cwd: join(root, 'server'),
    });
    const gatewayEvidenceFile = join(evidenceDirectory, 'gateway-revocation.json');
    const gatewayResult = await runProcess({
      name: 'gateway-session-revocation-component',
      executable: process.execPath,
      arguments: [join(root, 'scripts', 'assurance', 'run-gateway-revocation-latency-gate.mjs')],
      cwd: root,
      env: {
        GATEWAY_REVOCATION_LATENCY_SESSIONS: '2',
        GATEWAY_REVOCATION_LATENCY_THRESHOLD_MS: '5000',
        GATEWAY_REVOCATION_LATENCY_EVIDENCE_FILE: gatewayEvidenceFile,
      },
      parseJson: true,
    });
    const firewallEvidenceFile = join(evidenceDirectory, 'firewall-tuple-removal.json');
    const firewallResult = await runProcess({
      name: 'exact-firewall-tuple-removal-component',
      executable: process.execPath,
      arguments: [join(root, 'scripts', 'assurance', 'run-firewall-tuple-removal-gate.mjs')],
      cwd: root,
      env: {
        FIREWALL_TUPLE_REMOVAL_SESSIONS: '2',
        FIREWALL_TUPLE_REMOVAL_THRESHOLD_MS: '5000',
        FIREWALL_TUPLE_REMOVAL_EVIDENCE_FILE: firewallEvidenceFile,
      },
      parseJson: true,
    });
    const handoffEvidenceFile = join(evidenceDirectory, 'revoke-to-firewall.json');
    const handoffResult = await runProcess({
      name: 'signed-revoke-to-firewall-handoff-component',
      executable: process.execPath,
      arguments: [join(root, 'scripts', 'assurance', 'run-revoke-to-firewall-policy-gate.mjs')],
      cwd: root,
      env: {
        REVOKE_TO_FIREWALL_SESSIONS: '2',
        REVOKE_TO_FIREWALL_THRESHOLD_MS: '5000',
        REVOKE_TO_FIREWALL_EVIDENCE_FILE: handoffEvidenceFile,
      },
      parseJson: true,
    });
    const topology = await inspectFailClosedTopology();
    const result = {
      kind: 'secure-transmission.lan-mvp-acceptance-result.v1',
      mode: 'contract',
      generated_at_utc: new Date().toISOString(),
      result: 'pass',
      duration_ms: rounded(performance.now() - started),
      threshold_ms: 5_000,
      contract_assertions: [
        'user_a_device_a_catalog_contains_only_assigned_application',
        'user_b_device_a_catalog_and_binding_denied',
        'user_a_device_b_denied_until_exact_assignment_then_denied_after_removal',
        'assignment_identity_device_certificate_and_signout_revocation_contracts_within_5000ms',
        'signed_policy_epoch_advancement_exact_tuple_removal_and_conntrack_cleanup_within_5000ms',
        'direct_lan_and_backend_fail_closed_checks_present_in_current_topology',
      ],
      checks: {
        access_matrix: serverResult,
        gateway_revocation: gatewayResult,
        firewall_tuple_removal: firewallResult,
        signed_revoke_to_firewall_handoff: handoffResult,
        fail_closed_topology: topology,
      },
      live_claims: {
        two_physical_devices: false,
        two_enrolled_device_identities: false,
        direct_lan_packet_path: false,
        direct_backend_packet_path: false,
        integrated_ike_tuple_enforcement: false,
      },
      proof_boundary:
        'Deterministic offline contract evidence: real catalog/policy/signout routes, fail-closed integrated composition, and in-memory gateway/firewall components are exercised. Contract mode does not execute the host XFRM preflight or a live Windows packet path and is not claimed as a live pass.',
    };
    if (outputPath) await writeEvidence(outputPath, result);
    return result;
  } finally {
    await rm(evidenceDirectory, { recursive: true, force: true });
  }
}

export async function runLiveAcceptance(config, configDirectory, options = {}) {
  const accepted = validateLiveConfig(config);
  const xfrmHostPreflight = options.xfrmHostPreflight ?? runXfrmHostPreflight;
  const hostXfrmPreflightPassed = await xfrmHostPreflight();
  if (typeof hostXfrmPreflightPassed !== 'boolean') {
    throw new AcceptanceError(
      'XFRM_PREFLIGHT_RESULT_INVALID',
      'The integrated IKE host preflight must return one boolean result.',
    );
  }
  const topology = await inspectFailClosedTopology({ hostXfrmPreflightPassed });
  if (!topology.integrated_ike_tuple_path_claimed) {
    throw new AcceptanceError(
      'IKE_TOPOLOGY_UNCOMMISSIONED',
      `Live acceptance is disabled until every integrated IKE readiness gate is wired: ${topology.integrated_blockers.join(', ')}.`,
    );
  }
  const started = performance.now();
  const records = [];
  await runProbeMap(accepted.baseline, accepted, configDirectory, records, 'baseline');

  const cycle = accepted.device_b_assignment_cycle;
  await runProbeSet(cycle.before, accepted, configDirectory, records, 'device_b_assignment.before', false);
  const grantStarted = performance.now();
  await runProbe(cycle.grant, accepted, configDirectory, records, 'device_b_assignment.grant');
  let grantFailure = null;
  try {
    await runProbeSet(cycle.after_grant, accepted, configDirectory, records, 'device_b_assignment.after_grant', true, grantStarted);
  } catch (error) {
    grantFailure = error;
  }
  const removalStarted = performance.now();
  await runProbe(cycle.remove, accepted, configDirectory, records, 'device_b_assignment.remove');
  await runProbeSet(cycle.after_remove, accepted, configDirectory, records, 'device_b_assignment.after_remove', true, removalStarted);
  if (grantFailure) throw grantFailure;

  for (const scenario of accepted.revocation_scenarios) {
    await runProbeSet(scenario.before, accepted, configDirectory, records, `${scenario.name}.before`, false);
    const revocationStarted = performance.now();
    await runProbe(scenario.trigger, accepted, configDirectory, records, `${scenario.name}.trigger`);
    await runProbeSet(scenario.after, accepted, configDirectory, records, `${scenario.name}.after`, true, revocationStarted);
  }

  return {
    kind: 'secure-transmission.lan-mvp-acceptance-result.v1',
    mode: 'live',
    generated_at_utc: new Date().toISOString(),
    result: 'pass',
    duration_ms: rounded(performance.now() - started),
    threshold_ms: accepted.threshold_ms,
    application_id: accepted.application_id,
    exact_tuple: accepted.data_plane.tuple,
    checks: records,
    live_claims: {
      two_physical_devices: false,
      two_enrolled_device_identities: true,
      direct_lan_packet_path_from_runner: true,
      direct_backend_packet_path_from_runner: true,
      integrated_ike_tuple_enforcement: true,
    },
    proof_boundary: 'Live result applies only to the explicit endpoints, credentials, identities, devices, application, and exact tuple in the supplied input file.',
  };
}

async function runProbeMap(map, config, configDirectory, records, prefix) {
  for (const name of requiredBaselineProbes) {
    await runProbe(map[name], config, configDirectory, records, `${prefix}.${name}`);
  }
}

async function runProbeSet(probes, config, configDirectory, records, prefix, poll, deadlineOrigin = null) {
  if (!poll) {
    for (const [index, probe] of probes.entries()) {
      await runProbe(probe, config, configDirectory, records, `${prefix}.${probe.label ?? index}`);
    }
    return;
  }
  const pending = new Map(probes.map((probe, index) => [index, probe]));
  const pollingStarted = deadlineOrigin ?? performance.now();
  const deadline = pollingStarted + config.threshold_ms;
  const lastFailures = new Map();
  while (pending.size > 0 && performance.now() <= deadline) {
    for (const [index, probe] of [...pending]) {
      const label = `${prefix}.${probe.label ?? index}`;
      const observation = await requestProbe(probe, configDirectory);
      const failures = evaluateProbeResult(observation.raw, probe.expect, config.data_plane.tuple);
      const observedWithinMs = performance.now() - pollingStarted;
      if (failures.length === 0 && observedWithinMs <= config.threshold_ms) {
        records.push(evidenceRecord(label, observation.raw, observedWithinMs, probe, config.data_plane.tuple));
        pending.delete(index);
        lastFailures.delete(index);
      } else {
        lastFailures.set(index, failures.length > 0 ? failures : ['observation arrived after the deadline']);
      }
    }
    if (pending.size > 0 && performance.now() <= deadline) await delay(100);
  }
  if (pending.size > 0) {
    const descriptions = [...pending.keys()].map((index) => {
      const probe = pending.get(index);
      return `${probe.label ?? index}: ${(lastFailures.get(index) ?? ['not observed']).join('; ')}`;
    });
    throw new AcceptanceError('REVOCATION_DEADLINE_EXCEEDED', `${prefix} did not converge within ${config.threshold_ms}ms (${descriptions.join(' | ')})`);
  }
}

async function runProbe(probe, config, configDirectory, records, label) {
  const observation = await requestProbe(probe, configDirectory);
  const failures = evaluateProbeResult(observation.raw, probe.expect, config.data_plane.tuple);
  if (failures.length > 0) throw new AcceptanceError('PROBE_FAILED', `${label} failed: ${failures.join('; ')}`);
  records.push(evidenceRecord(label, observation.raw, observation.raw.duration_ms, probe, config.data_plane.tuple));
}

function evidenceRecord(label, result, observedWithinMs, probe, defaultTuple) {
  const expectation = probe.expect;
  return {
    label,
    request_target_sha256: createHash('sha256')
      .update(`${probe.request.method ?? 'GET'}\n${probe.request.url}`, 'utf8')
      .digest('hex'),
    outcome: result.kind,
    status: result.kind === 'http' ? result.status : null,
    network_error_code: result.kind === 'network_error' ? result.code : null,
    response_body_sha256: result.kind === 'http' ? result.body_sha256 : null,
    request_duration_ms: result.duration_ms,
    observed_within_ms: rounded(observedWithinMs),
    expectation: {
      status_in: expectation.status_in ?? null,
      network_error_codes: expectation.network_error_codes ?? null,
      catalog_exact_application_ids: expectation.catalog_exact_application_ids ?? null,
      catalog_includes_application_ids: expectation.catalog_includes_application_ids ?? null,
      catalog_excludes_application_ids: expectation.catalog_excludes_application_ids ?? null,
      tuple_state: expectation.tuple_state ?? null,
      exact_tuple: expectation.tuple_state ? (expectation.exact_tuple ?? defaultTuple) : null,
      required_json_pointers: expectation.json_equals ? Object.keys(expectation.json_equals).sort() : [],
    },
    result: 'pass',
  };
}

async function requestProbe(probe, configDirectory) {
  return { raw: await makeRequest(probe.request, configDirectory) };
}

async function makeRequest(spec, configDirectory) {
  const target = new URL(spec.url);
  const secure = target.protocol === 'https:';
  const headers = { accept: 'application/json', ...(spec.headers ?? {}) };
  if (spec.bearer_token_file) headers.authorization = `Bearer ${await readSecretFile(spec.bearer_token_file, configDirectory, 'bearer token')}`;
  if (spec.cookie_file) headers.cookie = await readSecretFile(spec.cookie_file, configDirectory, 'cookie');
  if (spec.csrf_token_file) headers['x-csrf-token'] = await readSecretFile(spec.csrf_token_file, configDirectory, 'CSRF token');
  const body = spec.body === undefined ? null : Buffer.from(JSON.stringify(spec.body), 'utf8');
  if (body) {
    headers['content-type'] = 'application/json';
    headers['content-length'] = String(body.length);
  }
  const options = {
    protocol: target.protocol,
    hostname: target.hostname,
    port: target.port || undefined,
    path: `${target.pathname}${target.search}`,
    method: spec.method ?? 'GET',
    headers,
    timeout: spec.timeout_ms ?? 1_500,
    ...(secure ? {
      rejectUnauthorized: true,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      ...(spec.ca_file ? { ca: await readCredentialFile(spec.ca_file, configDirectory, 'CA') } : {}),
      ...(spec.pfx_file ? {
        pfx: await readCredentialFile(spec.pfx_file, configDirectory, 'PFX'),
        passphrase: await readSecretFile(
          spec.pfx_password_file,
          configDirectory,
          'certificate bundle passphrase',
        ),
      } : {}),
      ...(spec.cert_file ? {
        cert: await readCredentialFile(spec.cert_file, configDirectory, 'client certificate'),
        key: await readCredentialFile(spec.key_file, configDirectory, 'client key'),
      } : {}),
      ...(spec.server_name ? { servername: spec.server_name } : {}),
    } : {}),
  };
  const started = performance.now();
  return new Promise((resolveRequest) => {
    const transport = secure ? https : http;
    const request = transport.request(options, (response) => {
      const chunks = [];
      response.on('data', (chunk) => {
        if (chunks.reduce((total, current) => total + current.length, 0) <= 1_048_576) chunks.push(chunk);
      });
      response.on('end', () => {
        const bytes = Buffer.concat(chunks).subarray(0, 1_048_576);
        const text = bytes.toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* A protected application need not return JSON. */ }
        resolveRequest({
          kind: 'http',
          status: response.statusCode ?? 0,
          json,
          body_sha256: createHash('sha256').update(bytes).digest('hex'),
          duration_ms: rounded(performance.now() - started),
        });
      });
    });
    request.on('timeout', () => request.destroy(Object.assign(new Error('request timed out'), { code: 'ETIMEDOUT' })));
    request.on('error', (error) => resolveRequest({
      kind: 'network_error',
      code: typeof error.code === 'string' ? error.code : 'NETWORK_ERROR',
      duration_ms: rounded(performance.now() - started),
    }));
    if (body) request.end(body);
    else request.end();
  });
}

async function runXfrmHostPreflight() {
  try {
    await execFileAsync('docker', [
      'run', '--rm',
      '--network', 'none',
      '--cap-drop', 'ALL',
      '--cap-add', 'NET_ADMIN',
      '--entrypoint', 'sh',
      'secure-transmission-strongswan:local',
      '-c',
      'ip link add stxfrmcheck type xfrm if_id 4294967294 && ip -d link show stxfrmcheck | grep -q xfrm',
    ], {
      timeout: 30_000,
      maxBuffer: 64 * 1024,
      windowsHide: true,
    });
    return true;
  } catch {
    return false;
  }
}

async function inspectFailClosedTopology({ hostXfrmPreflightPassed = false } = {}) {
  const [
    compose,
    nginx,
    strongSwan,
    strongSwanConfiguration,
    nftCompiler,
    integrationClient,
    directDeny,
    windowsIpsecClient,
    gatewayAdmissionServer,
  ] = await Promise.all([
    readFile(join(root, 'compose.demo-access.yaml'), 'utf8'),
    readFile(join(root, 'deploy', 'nginx', 'site.conf.template'), 'utf8'),
    readFile(join(root, 'deploy', 'local-strongswan', 'entrypoint.sh'), 'utf8'),
    readFile(join(root, 'deploy', 'local-strongswan', 'swanctl.conf'), 'utf8'),
    readFile(join(root, 'firewall-reconciler', 'src', 'nft-compiler.mjs'), 'utf8'),
    readFile(join(root, 'deploy', 'local-strongswan', 'integration-client.sh'), 'utf8'),
    readFile(join(root, 'scripts', 'demo', 'test-secure-app-direct-deny.mjs'), 'utf8'),
    readFile(join(root, 'client', 'windows', 'src', 'SecureTransmission.IpsecClient', 'Program.cs'), 'utf8'),
    readFile(join(root, 'gateway-agent', 'src', 'strongswan-admission-server.mjs'), 'utf8'),
  ]);
  const demoAppBlock = /^  demo-app:[\s\S]*?(?=^  demo-gateway:)/mu.exec(compose)?.[0] ?? '';
  const checks = {
    broker_mtls_listener: /TUNNEL_MTLS_PROXY_ENABLED:\s*"true"/u.test(compose) && /published:\s*9444/u.test(compose),
    catalog_blocked_on_public_listener: /location = \/api\/v1\/client\/applications \{\s*return 404;/u.test(nginx),
    catalog_available_on_mtls_listener: (nginx.match(/location = \/api\/v1\/client\/applications/gu) ?? []).length >= 2,
    backend_network_internal: /^  demo-tunnel:\s*\n\s*driver: bridge\s*\n\s*internal: true/mu.test(compose),
    demo_backend_not_host_published: !/^\s{4}ports:/mu.test(demoAppBlock),
    strongswan_forward_default_drop:
      /table inet st_demo_gateway[\s\S]*chain forward[\s\S]*policy drop;[\s\S]*st-bootstrap-default-drop/u.test(strongSwan),
    no_static_forward_accept:
      !/chain forward \{[^}]*\baccept\b/u.test(strongSwan),
    narrow_return_path_snat_only:
      (strongSwan.match(/\bsnat to\b/gu) ?? []).length === 1
      && /ip saddr 10\.82\.0\.0\/24 ip daddr 10\.80\.0\.10 tcp dport 9443 snat to 10\.80\.0\.53/u.test(strongSwan)
      && !/\bmasquerade\b/iu.test(strongSwan),
    reconciler_compiles_only_exact_forward_and_reverse_tuples:
      /iifname "\$\{config\.tunnelInterface\}"[\s\S]*oifname "\$\{config\.protectedInterface\}"[\s\S]*\$\{family\} saddr \$\{tuple\.sourceIp\}[\s\S]*\$\{family\} daddr \$\{tuple\.destinationIp\}[\s\S]*\$\{tuple\.protocol\} dport \$\{tuple\.destinationPort\}/u.test(nftCompiler)
      && /iifname "\$\{config\.protectedInterface\}"[\s\S]*oifname "\$\{config\.tunnelInterface\}"[\s\S]*\$\{family\} saddr \$\{tuple\.destinationIp\}[\s\S]*\$\{family\} daddr \$\{tuple\.sourceIp\}[\s\S]*\$\{tuple\.protocol\} sport \$\{tuple\.destinationPort\}[\s\S]*ct state established/u.test(nftCompiler),
    direct_lan_denial_probe_present: /validateDirectDenialEvidence/u.test(directDeny),
    ike_app_forwarding_fail_closed_probe_present: /application forwarding remains closed without an exact authenticated policy tuple/u.test(integrationClient),
  };
  const failures = Object.entries(checks).filter(([, passed]) => !passed).map(([name]) => name);
  if (failures.length > 0) throw new AcceptanceError('TOPOLOGY_CONTRACT_FAILED', `Fail-closed topology checks failed: ${failures.join(', ')}`);
  const integratedReadiness = {
    gateway_agent_service_wired: /^  gateway-agent:/mu.test(compose),
    firewall_reconciler_service_wired: /^  firewall-reconciler:/mu.test(compose),
    windows_assertion_delivery_wired:
      /["']admissions["']/u.test(windowsIpsecClient)
      && /HttpClient|HttpWebRequest/u.test(windowsIpsecClient),
    gateway_mtls_admission_ingress_wired:
      /#createHttpsServer/u.test(gatewayAdmissionServer)
      && /requestCert:\s*true/u.test(gatewayAdmissionServer)
      && /rejectUnauthorized:\s*true/u.test(gatewayAdmissionServer)
      && /target:\s*9445[\s\S]*published:\s*9445/u.test(compose),
    xfrm_interface_packet_path_wired:
      /ip\s+link\s+add\s+stxfrm0\s+type\s+xfrm/u.test(strongSwan)
      && /if_id_in\s*=\s*42/u.test(strongSwanConfiguration)
      && /if_id_out\s*=\s*42/u.test(strongSwanConfiguration),
    commissioned_vip_route_wired:
      /local_ts\s*=\s*10\.80\.0\.0\/24/u.test(strongSwanConfiguration)
      && /LISTEN_HOST:\s*10\.80\.0\.10/u.test(compose),
    xfrm_host_preflight_passed: hostXfrmPreflightPassed === true,
  };
  const integratedBlockers = Object.entries(integratedReadiness)
    .filter(([, ready]) => !ready)
    .map(([name]) => name);
  return {
    result: 'pass',
    checks,
    integrated_readiness: integratedReadiness,
    integrated_blockers: integratedBlockers,
    integrated_ike_tuple_path_claimed: integratedBlockers.length === 0,
  };
}

async function runProcess({ name, executable, arguments: args, cwd, env = {}, parseJson = false }) {
  const started = performance.now();
  let stdout;
  try {
    ({ stdout } = await execFileAsync(executable, args, {
      cwd,
      env: { ...process.env, ...env },
      maxBuffer: 10 * 1024 * 1024,
      windowsHide: true,
    }));
  } catch (error) {
    throw new AcceptanceError('CONTRACT_PROCESS_FAILED', `${name} failed with exit code ${error.code ?? 'unknown'}`);
  }
  const record = {
    result: 'pass',
    duration_ms: rounded(performance.now() - started),
    output_sha256: createHash('sha256').update(stdout).digest('hex'),
  };
  if (parseJson) {
    const jsonLine = stdout.split(/\r?\n/u).filter((line) => line.trim().startsWith('{')).at(-1);
    if (!jsonLine) throw new AcceptanceError('CONTRACT_EVIDENCE_MISSING', `${name} did not emit JSON evidence`);
    const evidence = JSON.parse(jsonLine);
    if (evidence.result !== 'pass' || evidence.threshold_ms !== 5_000 || evidence.duration_ms > 5_000) {
      throw new AcceptanceError('CONTRACT_EVIDENCE_FAILED', `${name} did not meet the five-second component threshold`);
    }
    record.component_evidence = Object.fromEntries(Object.entries(evidence).filter(([key]) => key !== 'evidence_file'));
  }
  return record;
}

function validateProbe(probe, path) {
  requireObject(probe, path);
  requireObject(probe.request, `${path}.request`);
  requireObject(probe.expect, `${path}.expect`);
  const request = probe.request;
  let parsed;
  try { parsed = new URL(request.url); } catch { throw new AcceptanceError('REQUEST_URL_INVALID', `${path}.request.url must be an absolute URL`); }
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new AcceptanceError('REQUEST_PROTOCOL_INVALID', `${path}.request.url must use HTTP or HTTPS`);
  if ([...parsed.searchParams.keys()].some(isSensitiveName)) {
    throw new AcceptanceError('INLINE_SECRET_REJECTED', `${path}.request.url contains a secret-shaped query parameter`);
  }
  if (!path.includes('baseline.direct_') && parsed.protocol !== 'https:') {
    throw new AcceptanceError('SECURE_REQUEST_REQUIRED', `${path}.request.url must use HTTPS`);
  }
  const method = request.method ?? 'GET';
  if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) throw new AcceptanceError('REQUEST_METHOD_INVALID', `${path}.request.method is invalid`);
  if (request.timeout_ms !== undefined && (!Number.isSafeInteger(request.timeout_ms) || request.timeout_ms < 250 || request.timeout_ms > 2_000)) {
    throw new AcceptanceError('REQUEST_TIMEOUT_INVALID', `${path}.request.timeout_ms must be from 250 through 2000`);
  }
  if (request.headers !== undefined) {
    requireObject(request.headers, `${path}.request.headers`);
    for (const [name, value] of Object.entries(request.headers)) {
      if (secretHeaderNames.has(name.toLowerCase())) throw new AcceptanceError('INLINE_SECRET_REJECTED', `${path} must load ${name} from a dedicated secret file field`);
      if (typeof value !== 'string' || /[\r\n]/u.test(value)) throw new AcceptanceError('REQUEST_HEADER_INVALID', `${path}.request.headers contains an invalid value`);
    }
  }
  if (request.body !== undefined && containsSensitiveBodyKey(request.body)) {
    throw new AcceptanceError('INLINE_SECRET_REJECTED', `${path}.request.body contains a secret-shaped field; acceptance actions must use pre-established sessions and dedicated secret files`);
  }
  const hasPfx = Boolean(request.pfx_file || request.pfx_password_file);
  if (hasPfx && !(request.pfx_file && request.pfx_password_file)) throw new AcceptanceError('PFX_INPUT_INCOMPLETE', `${path} requires pfx_file and pfx_password_file together`);
  const hasPem = Boolean(request.cert_file || request.key_file);
  if (hasPem && !(request.cert_file && request.key_file)) throw new AcceptanceError('PEM_INPUT_INCOMPLETE', `${path} requires cert_file and key_file together`);
  if (hasPfx && hasPem) throw new AcceptanceError('CLIENT_CREDENTIAL_AMBIGUOUS', `${path} cannot use both PFX and PEM client credentials`);
  for (const field of ['ca_file', 'pfx_file', 'pfx_password_file', 'cert_file', 'key_file', 'bearer_token_file', 'cookie_file', 'csrf_token_file']) {
    if (request[field] !== undefined && (typeof request[field] !== 'string' || request[field].length < 1)) {
      throw new AcceptanceError('REQUEST_FILE_INVALID', `${path}.request.${field} must be a non-empty path`);
    }
  }
  validateExpectation(probe.expect, path);
  if (!path.includes('baseline.direct_') && probe.expect.network_error_codes !== undefined) {
    throw new AcceptanceError('NETWORK_ERROR_EXPECTATION_REJECTED', `${path} must receive an authenticated HTTP decision; network rejection is accepted only for direct-path probes`);
  }
}

function validateExpectation(expectation, path) {
  const hasStatus = Array.isArray(expectation.status_in) && expectation.status_in.length > 0;
  const hasNetwork = Array.isArray(expectation.network_error_codes) && expectation.network_error_codes.length > 0;
  if (!hasStatus && !hasNetwork) throw new AcceptanceError('EXPECTATION_OUTCOME_MISSING', `${path}.expect requires status_in or network_error_codes`);
  if (hasStatus && !expectation.status_in.every((status) => Number.isInteger(status) && status >= 100 && status <= 599)) {
    throw new AcceptanceError('EXPECTATION_STATUS_INVALID', `${path}.expect.status_in contains an invalid HTTP status`);
  }
  if (expectation.tuple_state !== undefined && !['present', 'absent'].includes(expectation.tuple_state)) {
    throw new AcceptanceError('EXPECTATION_TUPLE_STATE_INVALID', `${path}.expect.tuple_state must be present or absent`);
  }
  if (expectation.exact_tuple !== undefined) validateTuple(expectation.exact_tuple, `${path}.expect.exact_tuple`);
  for (const field of ['catalog_exact_application_ids', 'catalog_includes_application_ids', 'catalog_excludes_application_ids']) {
    if (expectation[field] !== undefined && (!Array.isArray(expectation[field]) || !expectation[field].every((id) => typeof id === 'string'))) {
      throw new AcceptanceError('EXPECTATION_CATALOG_INVALID', `${path}.expect.${field} must be an array of strings`);
    }
  }
}

function validateProbeArray(value, path) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 20) throw new AcceptanceError('PROBE_ARRAY_INVALID', `${path} must contain 1 through 20 probes`);
  value.forEach((probe, index) => validateProbe(probe, `${path}[${index}]`));
}

function validateTuple(value, path) {
  requireObject(value, path);
  if (isIP(value.source_ip) !== 4 || isIP(value.destination_ip) !== 4 || value.protocol !== 'tcp'
    || !Number.isSafeInteger(value.destination_port) || value.destination_port < 1 || value.destination_port > 65_535) {
    throw new AcceptanceError('TUPLE_INVALID', `${path} must contain source_ip, destination_ip, protocol=tcp, and a valid destination_port`);
  }
  return {
    source_ip: value.source_ip,
    destination_ip: value.destination_ip,
    protocol: 'tcp',
    destination_port: value.destination_port,
  };
}

function requireProbeCoverage(probes, applicationId, required, path) {
  const coverage = {
    catalogAllowed: probes.some((probe) => catalogAllows(probe.expect, applicationId)),
    catalogDenied: probes.some((probe) => catalogDenies(probe.expect, applicationId)),
    accessAllowed: probes.some((probe) => allows(probe.expect)),
    accessDenied: probes.some((probe) => denies(probe.expect)),
    tuplePresent: probes.some((probe) => probe.expect.tuple_state === 'present'),
    tupleAbsent: probes.some((probe) => probe.expect.tuple_state === 'absent'),
  };
  const missing = Object.entries(required).filter(([name, needed]) => needed && !coverage[name]).map(([name]) => name);
  if (missing.length > 0) throw new AcceptanceError('PROBE_COVERAGE_INCOMPLETE', `${path} is missing: ${missing.join(', ')}`);
}

function requireCatalogExact(expectation, applicationId, path) {
  if (!sameStringSet(expectation.catalog_exact_application_ids ?? [], [applicationId])) {
    throw new AcceptanceError('CATALOG_EXACT_EXPECTATION_REQUIRED', `${path} must require exactly the assigned application`);
  }
}

function requireCatalogExclusion(expectation, applicationId, path) {
  if (!catalogDenies(expectation, applicationId)) throw new AcceptanceError('CATALOG_DENY_EXPECTATION_REQUIRED', `${path} must exclude the assigned application`);
}

function requireAllow(expectation, path) {
  if (!allows(expectation)) throw new AcceptanceError('ALLOW_EXPECTATION_REQUIRED', `${path} must require a successful HTTP response`);
}

function requireDeny(expectation, path) {
  if (!denies(expectation)) throw new AcceptanceError('DENY_EXPECTATION_REQUIRED', `${path} must require fail-closed HTTP denial`);
}

function requireDirectDeny(expectation, path) {
  if (!denies(expectation) && !(Array.isArray(expectation.network_error_codes) && expectation.network_error_codes.length > 0)) {
    throw new AcceptanceError('DIRECT_DENY_EXPECTATION_REQUIRED', `${path} must require an explicit HTTP denial or allowlisted network rejection`);
  }
}

function requireMutationSuccess(expectation, path) {
  if (!allows(expectation)) throw new AcceptanceError('MUTATION_SUCCESS_EXPECTATION_REQUIRED', `${path} must require a successful mutation response`);
}

function requireMtlsCredential(request, path) {
  if (mtlsCredentialKey(request) === null) {
    throw new AcceptanceError('MTLS_CREDENTIAL_REQUIRED', `${path} must present an enrolled device certificate`);
  }
}

function requireCookieCredential(request, path) {
  if (typeof request.cookie_file !== 'string' || request.cookie_file.length < 1) {
    throw new AcceptanceError('SESSION_COOKIE_REQUIRED', `${path} must load its device-bound user session from cookie_file`);
  }
}

function mtlsCredentialKey(request) {
  if (request.pfx_file && request.pfx_password_file) return `pfx:${request.pfx_file}|${request.pfx_password_file}`;
  if (request.cert_file && request.key_file) return `pem:${request.cert_file}|${request.key_file}`;
  return null;
}

function containsSensitiveBodyKey(value) {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some(containsSensitiveBodyKey);
  return Object.entries(value).some(([key, nested]) => (
    isSensitiveName(key)
    || containsSensitiveBodyKey(nested)
  ));
}

function isSensitiveName(value) {
  return /(?:password|secret|token|cookie|authorization|mfa|totp|activation[_-]?code)/iu.test(value);
}

function allows(expectation) {
  return Array.isArray(expectation.status_in) && expectation.status_in.length > 0
    && expectation.status_in.every((status) => status >= 200 && status < 300);
}

function denies(expectation) {
  return Array.isArray(expectation.status_in) && expectation.status_in.length > 0
    && expectation.status_in.every((status) => [401, 403, 422].includes(status));
}

function catalogAllows(expectation, applicationId) {
  return expectation.catalog_exact_application_ids?.includes(applicationId)
    || expectation.catalog_includes_application_ids?.includes(applicationId);
}

function catalogDenies(expectation, applicationId) {
  return expectation.catalog_excludes_application_ids?.includes(applicationId)
    || (Array.isArray(expectation.catalog_exact_application_ids) && !expectation.catalog_exact_application_ids.includes(applicationId));
}

function catalogIds(json) {
  if (!json || typeof json !== 'object' || !Array.isArray(json.items)) return [];
  return [...new Set(json.items.map((item) => item?.applicationId ?? item?.application_id ?? item?.id).filter((id) => typeof id === 'string'))];
}

function tuplesEqual(candidate, expected) {
  if (!candidate || typeof candidate !== 'object' || !expected) return false;
  return (candidate.source_ip ?? candidate.sourceIp) === expected.source_ip
    && (candidate.destination_ip ?? candidate.destinationIp ?? candidate.vip) === expected.destination_ip
    && String(candidate.protocol ?? '').toLowerCase() === expected.protocol
    && Number(candidate.destination_port ?? candidate.destinationPort ?? candidate.port) === expected.destination_port;
}

function jsonPointer(value, pointer) {
  if (pointer === '') return value;
  if (typeof pointer !== 'string' || !pointer.startsWith('/')) return undefined;
  return pointer.slice(1).split('/').reduce((current, segment) => {
    if (current === null || current === undefined) return undefined;
    const key = segment.replaceAll('~1', '/').replaceAll('~0', '~');
    return current[key];
  }, value);
}

function sameJsonValue(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function sameStringSet(left, right) {
  return Array.isArray(left) && Array.isArray(right)
    && left.length === right.length
    && [...left].sort().every((value, index) => value === [...right].sort()[index]);
}

async function readCredentialFile(path, baseDirectory, description) {
  const resolved = resolveInputPath(path, baseDirectory);
  const stats = await lstat(resolved);
  if (!stats.isFile() || stats.isSymbolicLink()) throw new AcceptanceError('CREDENTIAL_FILE_INVALID', `${description} must be a regular non-symlink file`);
  return readFile(resolved);
}

async function readSecretFile(path, baseDirectory, description) {
  const value = (await readCredentialFile(path, baseDirectory, description)).toString('utf8').trim();
  if (!value || /[\r\n]/u.test(value)) throw new AcceptanceError('SECRET_FILE_INVALID', `${description} file must contain one non-empty line`);
  return value;
}

function resolveInputPath(path, baseDirectory) {
  const resolvedPath = isAbsolute(path) ? resolve(path) : resolve(baseDirectory, path);
  const workspaceRelativePath = relative(root, resolvedPath);
  if (workspaceRelativePath.startsWith('..') || isAbsolute(workspaceRelativePath)) {
    throw new AcceptanceError('INPUT_PATH_OUTSIDE_WORKSPACE', 'Credential and secret inputs must remain inside the repository workspace');
  }
  return resolvedPath;
}

async function writeEvidence(path, value) {
  const resolvedPath = resolve(path);
  const relativePath = relative(root, resolvedPath);
  if (relativePath.startsWith('..') || isAbsolute(relativePath)) {
    throw new AcceptanceError('OUTPUT_PATH_OUTSIDE_WORKSPACE', 'Evidence output must remain inside the repository workspace');
  }
  await mkdir(dirname(resolvedPath), { recursive: true });
  await writeFile(resolvedPath, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
}

async function readLiveConfig(path) {
  const resolvedPath = resolve(path);
  const workspaceRelativePath = relative(root, resolvedPath);
  if (workspaceRelativePath.startsWith('..') || isAbsolute(workspaceRelativePath)) {
    throw new AcceptanceError('LIVE_CONFIG_OUTSIDE_WORKSPACE', 'Live configuration must remain inside the repository workspace');
  }
  const stats = await lstat(resolvedPath);
  if (!stats.isFile() || stats.isSymbolicLink()) throw new AcceptanceError('LIVE_CONFIG_FILE_INVALID', 'Live configuration must be a regular non-symlink file');
  return { value: JSON.parse(await readFile(resolvedPath, 'utf8')), directory: dirname(resolvedPath) };
}

function defaultOutputPath(mode) {
  const stamp = new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z');
  return join(root, 'deploy', 'runtime', 'tunnel', 'evidence', `lan-mvp-${mode}-${stamp}.json`);
}

function requiredValue(argv, index, name) {
  const value = argv[index];
  if (!value || value.startsWith('--')) throw new AcceptanceError('ARGUMENT_VALUE_MISSING', `${name} requires a value`);
  return value;
}

function requireObject(value, path) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new AcceptanceError('OBJECT_REQUIRED', `${path} must be an object`);
}

function rounded(value) {
  return Number(value.toFixed(3));
}

function delay(milliseconds) {
  return new Promise((resolveDelay) => setTimeout(resolveDelay, milliseconds));
}

function usage() {
  return `Secure Transmission LAN MVP acceptance\n\nContract mode (CI-safe):\n  node scripts/demo/run-lan-mvp-acceptance.mjs --mode contract [--output <workspace-path>]\n\nLive mode (state-changing, requires an integrated exact-tuple observer):\n  node scripts/demo/run-lan-mvp-acceptance.mjs --mode live --config <input.json> --confirm-state-changes [--output <workspace-path>]\n`;
}

async function main() {
  const args = parseArguments(process.argv.slice(2));
  if (args.help) {
    process.stdout.write(usage());
    return;
  }
  const outputPath = args.output ? resolve(args.output) : defaultOutputPath(args.mode);
  let result;
  try {
    if (args.mode === 'contract') result = await runOfflineContract();
    else {
      const config = await readLiveConfig(args.config);
      result = await runLiveAcceptance(config.value, config.directory);
    }
  } catch (error) {
    result = {
      kind: 'secure-transmission.lan-mvp-acceptance-result.v1',
      mode: args.mode,
      generated_at_utc: new Date().toISOString(),
      result: 'fail',
      error: {
        code: error instanceof AcceptanceError ? error.code : 'UNEXPECTED_ERROR',
        message: error instanceof Error ? error.message : String(error),
      },
      live_claims: {
        two_physical_devices: false,
        two_enrolled_device_identities: false,
        direct_lan_packet_path: false,
        direct_backend_packet_path: false,
        integrated_ike_tuple_enforcement: false,
      },
    };
  }
  await writeEvidence(outputPath, result);
  process.stdout.write(`${JSON.stringify({ ...result, evidence_file: outputPath })}\n`);
  if (result.result !== 'pass') process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
