import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../assurance/run-server-gateway-policy-materialization-gate.mjs', import.meta.url));

test('server gateway-policy materialization gate emits machine-readable evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-server-policy-materialization-'));
  const evidenceFile = join(directory, 'evidence.json');
  try {
    const { stdout } = await execFileAsync(
      process.execPath,
      [scriptPath],
      {
        env: {
          ...process.env,
          SERVER_GATEWAY_POLICY_MATERIALIZATION_EVIDENCE_FILE: evidenceFile,
        },
        maxBuffer: 4 * 1024 * 1024,
      },
    );
    const printed = JSON.parse(stdout);
    const evidence = JSON.parse(await readFile(evidenceFile, 'utf8'));

    assert.equal(evidence.kind, 'secure-transmission.server-gateway-policy-materialization-result.v1');
    assert.equal(evidence.result, 'pass');
    assert.equal(evidence.target_sessions, 300);
    assert.equal(evidence.expected_tuple_count, 900);
    assert.equal(evidence.expected_first_source_ip, '10.90.10.2');
    assert.equal(evidence.expected_last_source_ip, '10.90.11.47');
    assert.equal(evidence.expected_destination_ip, '10.80.0.20');
    assert.equal(evidence.expected_protocol, 'tcp');
    assert.equal(evidence.expected_destination_port, 8443);
    assert.equal(evidence.expected_protected_dns_ip, '10.80.0.53');
    assert.deepEqual(evidence.expected_protected_dns_protocols, ['tcp', 'udp']);
    assert.equal(evidence.expected_protected_dns_port, 53);
    assert.ok(evidence.source_checks.every((check) => check.passed));
    assert.equal(evidence.application_manifest_file, 'server/src/domain/application-manifest.ts');
    assert.equal(evidence.application_manifest_test_file, 'server/test/application-manifest.test.ts');
    assert.ok(evidence.publication_safety_checks.every((check) => check.passed));
    assert.equal(evidence.policy_file, 'server/src/domain/policy.ts');
    assert.equal(evidence.policy_test_file, 'server/test/policy.test.ts');
    assert.equal(evidence.policy_routes_test_file, 'server/test/policy-routes.test.ts');
    assert.ok(evidence.policy_decision_safety_checks.every((check) => check.passed));
    assert.equal(evidence.artifact_generator_file, 'server/src/domain/artifacts.ts');
    assert.equal(evidence.artifact_verifier_file, 'server/src/cli/verify-artifact.ts');
    assert.equal(evidence.artifact_verifier_test_file, 'server/test/verify-artifact-cli.test.ts');
    assert.equal(evidence.artifact_route_test_file, 'server/test/artifact-routes.test.ts');
    assert.ok(evidence.artifact_safety_checks.every((check) => check.passed));
    assert.equal(evidence.gateway_policy_snapshot_file, 'server/src/domain/gateway-policy-snapshot.ts');
    assert.equal(evidence.tunnel_route_file, 'server/src/routes/tunnel.ts');
    assert.ok(evidence.gateway_policy_snapshot_safety_checks.every((check) => check.passed));
    assert.ok(
      evidence.gateway_policy_snapshot_safety_checks.some((check) =>
        check.name === 'PostgreSQL policy materialization requires runtime-lease-bound gateway readiness',
      ),
    );
    assert.ok(
      evidence.gateway_policy_snapshot_safety_checks.some((check) =>
        check.name === 'policy cache deadline includes gateway runtime lease freshness',
      ),
    );
    assert.ok(
      evidence.gateway_policy_snapshot_safety_checks.some((check) =>
        check.name === 'PostgreSQL runtime test proves stale runtime lease drops policy material before heartbeat renewal',
      ),
    );
    assert.ok(
      evidence.gateway_policy_snapshot_safety_checks.some((check) =>
        check.name === 'revalidation tests cap cache deadline at runtime lease and reject stale runtime state',
      ),
    );
    assert.ok(evidence.endpoint_discovery_safety_checks.every((check) => check.passed));
    assert.ok(
      evidence.endpoint_discovery_safety_checks.some((check) =>
        check.name === 'endpoint discovery and assertion issue require a current runtime service-token binding',
      ),
    );
    assert.ok(
      evidence.endpoint_discovery_safety_checks.some((check) =>
        check.name === 'PostgreSQL assertion admission joins runtime readiness to an active gateway service token',
      ),
    );
    assert.equal(evidence.demo_device_access_domain_file, 'server/src/domain/demo-device-access.ts');
    assert.equal(evidence.demo_device_access_route_file, 'server/src/routes/demo-device-access.ts');
    assert.equal(evidence.demo_device_access_domain_test_file, 'server/test/demo-device-access.test.ts');
    assert.equal(evidence.demo_device_access_route_test_file, 'server/test/demo-device-access-routes.test.ts');
    assert.ok(evidence.demo_device_access_checks.every((check) => check.passed));
    assert.equal(evidence.test_exit, 0);
    assert.equal(evidence.publication_safety_test_exit, 0);
    assert.equal(evidence.policy_decision_safety_test_exit, 0);
    assert.equal(evidence.artifact_safety_test_exit, 0);
    assert.equal(evidence.demo_device_access_test_exit, 0);
    assert.equal(printed.evidence_file, evidenceFile);
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('server gateway-policy materialization gate source locks route-level checks', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /server-gateway-policy-materialization-result\.v1/u);
  assert.match(source, /materializes and signs 300 active sessions/u);
  assert.match(source, /verifyGatewayPolicyEnvelopeSignature/u);
  assert.match(source, /10\.90\.10\.2/u);
  assert.match(source, /10\.90\.11\.47/u);
  assert.match(source, /application-manifest\.ts/u);
  assert.match(source, /site-routable unicast IPv4 VIP/u);
  assert.match(source, /backend targets with site-routable unicast IPv4 addresses/u);
  assert.match(source, /backend targets that are separate from the protected VIP/u);
  assert.match(source, /rejects unsafe approved-to-published backend targets before any audited write/u);
  assert.match(source, /policy\.ts/u);
  assert.match(source, /policy-routes\.test\.ts/u);
  assert.match(source, /application_manifest_invalid/u);
  assert.match(source, /denies legacy unsafe published applications without returning backend targets/u);
  assert.match(source, /malformed stored device certificate validity windows/u);
  assert.match(source, /certificate_validity_malformed/u);
  assert.match(source, /policy write validation rejects malformed time conditions before signing/u);
  assert.match(source, /policy evaluation rejects malformed stored policy condition objects and weekdays/u);
  assert.match(source, /gateway-policy-revalidation\.ts/u);
  assert.match(source, /gateway-policy-revalidation\.test\.ts/u);
  assert.match(source, /gateway policy cache revalidates immediately on malformed stored policy conditions/u);
  assert.match(source, /optionalConditionTimestampIsString/u);
  assert.match(source, /INVALID_POLICY_CONDITIONS/u);
  assert.match(source, /Policy time conditions must be well-formed finite instants/u);
  assert.match(source, /function childVitestRunSucceeded/u);
  assert.match(source, /Test Files\\s\+\\d\+ passed/u);
  assert.match(source, /Tests\\s\+\[\\s\\S\]\*\\d\+ passed/u);
  assert.match(source, /\\b\\d\+ failed\\b/u);
  assert.match(source, /artifacts\.ts/u);
  assert.match(source, /verify-artifact-cli\.test\.ts/u);
  assert.match(source, /artifact-routes\.test\.ts/u);
  assert.match(source, /tls_mode: application\\\.tls_mode/u);
  assert.match(source, /certificate_profile: application\\\.certificate_profile/u);
  assert.match(source, /gateway_policy_epoch: signing\\\.gatewayPolicyEpoch/u);
  assert.match(source, /artifact verifier validates signed policy selectors posture and conditions/u);
  assert.match(source, /policyConditions\\\(policy\\\.conditions\\\)/u);
  assert.match(source, /gateway-policy-snapshot\.ts/u);
  assert.match(source, /policyEpoch: input\\\.policyEpoch/u);
  assert.match(source, /signedGatewayPolicyEpoch\\\(input\\\.snapshot\\\.envelope\\\) !== input\\\.policyEpoch/u);
  assert.match(source, /gateway policy route verifies reusable snapshot signature and current key before reuse/u);
  assert.match(source, /gateway policy route binds reusable snapshot payload to row tuple digest and metadata/u);
  assert.match(source, /reusableGatewayPolicySnapshotIsCurrentAndAuthentic/u);
  assert.match(source, /normalizeGatewayPolicyTuples\\\(payload\\\.tuples as unknown as GatewayPolicyTuple\\\[\\\]\\\)/u);
  assert.match(source, /canonicalJson\\\(payload\\\.tuples\\\) === canonicalJson\\\(normalizedTuples\\\)/u);
  assert.match(source, /input\\\.snapshot\\\.tuple_sha256 === input\\\.tupleSha256/u);
  assert.match(source, /input\\\.snapshot\\\.tuple_count === normalizedTuples\\\.length/u);
  assert.match(source, /verifyGatewayPolicyEnvelopeSignature\\\(/u);
  assert.match(source, /signingPublicKeyPem/u);
  assert.match(source, /does not reuse a stored gateway snapshot whose signature no longer verifies/u);
  assert.match(source, /tamperReusableGatewayPolicyEnvelope/u);
  assert.match(source, /does not reuse a validly signed stored gateway snapshot whose payload does not match the row/u);
  assert.match(source, /replaceReusableGatewayPolicyEnvelopeWithSignedTupleMismatch/u);
  assert.match(source, /changedEpochPayload\\\.policyEpoch\\\)\\\.toBe\\\(2\\\)/u);
  assert.match(source, /policy_epoch:\\s\+request\\\.body\\\.policy_epoch/u);
  assert.match(source, /state\\\.policy_epoch\\s\*<=\\s\*0/u);
  assert.match(source, /UNSAFE_GATEWAY_READINESS/u);
  assert.match(source, /PostgreSQL policy materialization requires runtime-lease-bound gateway readiness/u);
  assert.match(source, /policy cache deadline includes gateway runtime lease freshness/u);
  assert.match(source, /PostgreSQL runtime test proves stale runtime lease drops policy material before heartbeat renewal/u);
  assert.match(source, /revalidation tests cap cache deadline at runtime lease and reject stale runtime state/u);
  assert.match(source, /endpoint_discovery_safety_checks/u);
  assert.match(source, /hasActiveTimeWindow/u);
  assert.match(source, /malformed stored credential/u);
  assert.match(source, /DEVICE_SECURITY_STATE_INVALID/u);
  assert.match(source, /endpoint discovery and assertion issue require a current runtime service-token binding/u);
  assert.match(source, /PostgreSQL assertion admission joins runtime readiness to an active gateway service token/u);
  assert.match(source, /serviceTokenId: null/u);
  assert.match(source, /runtime_token\\\.revoked_at IS NULL/u);
  assert.match(source, /const passedText = childVitestRunSucceeded\(testRun\.stdout\)/u);
  assert.match(source, /minimum-gateway-policy-epoch/u);
  assert.match(source, /refuses to sign unsafe deployable application manifests or unsafe allow policies/u);
  assert.match(source, /rejects a validly signed version-4 policy with malformed time conditions/u);
  assert.match(source, /Policy time conditions must be well-formed finite instants/u);
  assert.match(source, /const artifactSafetyPassedText = childVitestRunSucceeded\(artifactSafetyTestRun\.stdout\)/u);
  assert.match(source, /rejects a validly signed version-4 artifact that omits enabled policy content/u);
  assert.match(source, /rejects a validly signed version-4 artifact that includes disabled policy content/u);
  assert.match(source, /rejects a validly signed version-4 artifact without a signed gateway policy epoch/u);
  assert.match(source, /rejects a validly signed version-4 artifact below the required gateway policy epoch/u);
  assert.match(source, /enabledRevisionCount/u);
  assert.match(source, /rejects a validly signed version-4 artifact with unsafe backend members/u);
  assert.match(source, /rejects a validly signed version-4 artifact whose DNS record drifts from the application manifest/u);
  assert.match(source, /rejects a validly signed version-4 artifact whose certificate request drifts from the application manifest/u);
  assert.match(source, /rejects a validly signed version-4 artifact whose virtual service drifts from the application manifest/u);
  assert.match(source, /certificateRequest\\\.subject_alt_names\\\[0\\\] !== application\\\.fqdn/u);
  assert.match(source, /rejects a validly signed version-4 artifact whose firewall rules drift from the backend pool/u);
  assert.match(source, /rule\\\.destination !== backend\\\.host/u);
  assert.match(source, /signs the current gateway policy epoch into generated artifacts/u);
  assert.match(source, /rejects unsafe deployable backend targets before creating a signed artifact/u);
  assert.match(source, /demo-device-access\.ts/u);
  assert.match(source, /demo-device-access-routes\.test\.ts/u);
  assert.match(source, /DEMO_BOOTSTRAP_DISABLED/u);
  assert.match(source, /DEMO_SESSION_REQUIRED/u);
  assert.match(source, /MFA_REQUIRED/u);
  assert.match(source, /policies:write/u);
  assert.match(source, /missing-policy-write rejection/u);
  assert.match(source, /exact-device grant\/check\/revoke advances the gateway policy epoch/u);
  assert.match(source, /selected-user-on-device/u);
  assert.match(source, /demo_device_access_checks/u);
});
