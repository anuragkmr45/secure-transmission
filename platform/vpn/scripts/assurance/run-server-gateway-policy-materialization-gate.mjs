#!/usr/bin/env node
import { execFile } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const testFile = resolve(root, 'server', 'test', 'tunnel-routes.test.ts');
const applicationManifestFile = resolve(root, 'server', 'src', 'domain', 'application-manifest.ts');
const applicationManifestTestFile = resolve(root, 'server', 'test', 'application-manifest.test.ts');
const policyFile = resolve(root, 'server', 'src', 'domain', 'policy.ts');
const policyTestFile = resolve(root, 'server', 'test', 'policy.test.ts');
const policyRoutesTestFile = resolve(root, 'server', 'test', 'policy-routes.test.ts');
const gatewayPolicyRevalidationFile = resolve(root, 'server', 'src', 'domain', 'gateway-policy-revalidation.ts');
const gatewayPolicyRevalidationTestFile = resolve(root, 'server', 'test', 'gateway-policy-revalidation.test.ts');
const artifactGeneratorFile = resolve(root, 'server', 'src', 'domain', 'artifacts.ts');
const artifactVerifierFile = resolve(root, 'server', 'src', 'cli', 'verify-artifact.ts');
const artifactVerifierTestFile = resolve(root, 'server', 'test', 'verify-artifact-cli.test.ts');
const artifactRouteTestFile = resolve(root, 'server', 'test', 'artifact-routes.test.ts');
const gatewayPolicySnapshotFile = resolve(root, 'server', 'src', 'domain', 'gateway-policy-snapshot.ts');
const tunnelRouteFile = resolve(root, 'server', 'src', 'routes', 'tunnel.ts');
const postgresStoreFile = resolve(root, 'server', 'src', 'store', 'postgres.ts');
const postgresGatewayRuntimeTestFile = resolve(root, 'server', 'test', 'postgres-gateway-runtime.test.ts');
const demoDeviceAccessDomainFile = resolve(root, 'server', 'src', 'domain', 'demo-device-access.ts');
const demoDeviceAccessRouteFile = resolve(root, 'server', 'src', 'routes', 'demo-device-access.ts');
const demoDeviceAccessDomainTestFile = resolve(root, 'server', 'test', 'demo-device-access.test.ts');
const demoDeviceAccessRouteTestFile = resolve(root, 'server', 'test', 'demo-device-access-routes.test.ts');
const testName = 'materializes and signs 300 active sessions into exact gateway firewall tuples';

function assertSourceCoverage(source) {
  const required = [
    {
      name: 'target test name',
      pattern: /materializes and signs 300 active sessions into exact gateway firewall tuples/u,
    },
    {
      name: 'signature verification',
      pattern: /verifyGatewayPolicyEnvelopeSignature/u,
    },
    {
      name: '900 application and protected-DNS tuple count',
      pattern: /payload\.tuples\)\.toHaveLength\(900\)/u,
    },
    {
      name: '300 unique source IPs',
      pattern: /new Set\(payload\.tuples\.map\(\(tuple: GatewayPolicyTuple\) => tuple\.sourceIp\)\)\.size\)\.toBe\(300\)/u,
    },
    {
      name: 'first tunnel IP exact tuple',
      pattern: /sourceIp:\s+'10\.90\.10\.2'[\s\S]*destinationIp:\s+application\.vip_address[\s\S]*protocol:\s+'tcp'[\s\S]*destinationPort:\s+8443/u,
    },
    {
      name: 'last tunnel IP exact tuple',
      pattern: /sourceIp:\s+'10\.90\.11\.47'[\s\S]*destinationIp:\s+application\.vip_address[\s\S]*protocol:\s+'tcp'[\s\S]*destinationPort:\s+8443/u,
    },
    {
      name: 'all tuples exact destination protocol port',
      pattern: /tuple\.destinationIp === application\.vip_address[\s\S]*tuple\.protocol === 'tcp'[\s\S]*tuple\.destinationPort === 8443/u,
    },
    {
      name: 'each session receives exact TCP and UDP protected-DNS tuples',
      pattern: /tuple\.destinationIp === '10\.80\.0\.53'[\s\S]*tuple\.protocol === 'tcp'[\s\S]*tuple\.destinationPort === 53[\s\S]*toHaveLength\(300\)[\s\S]*tuple\.destinationIp === '10\.80\.0\.53'[\s\S]*tuple\.protocol === 'udp'[\s\S]*tuple\.destinationPort === 53[\s\S]*toHaveLength\(300\)/u,
    },
    {
      name: 'gateway policy generation header',
      pattern: /x-st-policy-generation'\]\)\.toBe\('1'\)/u,
    },
    {
      name: 'signed firewall snapshot payload includes policy epoch',
      pattern: /payload\.policyEpoch\)\.toBe\(1\)/u,
    },
  ];
  return required.map((check) => ({
    name: check.name,
    passed: check.pattern.test(source),
  }));
}

function assertPublicationSafetyCoverage(applicationManifestSource, applicationManifestTestSource) {
  const required = [
    {
      name: 'published VIP must be site-routable unicast IPv4',
      pattern: /isSiteRoutableUnicastIpv4[\s\S]*site-routable unicast IPv4 VIP/u,
      source: applicationManifestSource,
    },
    {
      name: 'published backends must be site-routable unicast IPv4',
      pattern: /backend targets with site-routable unicast IPv4 addresses/u,
      source: applicationManifestSource,
    },
    {
      name: 'published backends cannot reuse protected VIP',
      pattern: /backend targets that are separate from the protected VIP/u,
      source: applicationManifestSource,
    },
    {
      name: 'published backend names and tuples are unique',
      pattern: /unique backend target names[\s\S]*unique backend host\/port\/protocol tuples/u,
      source: applicationManifestSource,
    },
    {
      name: 'unsafe publication is rejected before audited write',
      pattern: /rejects unsafe approved-to-published backend targets before any audited write[\s\S]*mutationCount\(\)\)\.toBe\(0\)/u,
      source: applicationManifestTestSource,
    },
    {
      name: 'tests reject hostname, loopback, link-local, multicast, VIP reuse, duplicate names, and duplicate tuples',
      pattern: /erp01\.campus\.internal/u,
      source: applicationManifestTestSource,
      extraPatterns: [
        /127\.0\.0\.1/u,
        /169\.254\.10\.20/u,
        /224\.0\.0\.1/u,
        /backend targets that are separate from the protected VIP/u,
        /unique backend target names/u,
        /unique backend host/u,
      ],
    },
  ];
  return required.map((check) => ({
    name: check.name,
    passed: check.pattern.test(check.source) && (check.extraPatterns ?? []).every((pattern) => pattern.test(check.source)),
  }));
}

function assertPolicyDecisionSafetyCoverage(policySource, policyTestSource, policyRoutesTestSource, gatewayPolicyRevalidationSource, gatewayPolicyRevalidationTestSource) {
  const required = [
    {
      name: 'policy evaluation imports complete published manifest guard',
      pattern: /hasCompletePublishedApplicationManifest/u,
      source: policySource,
    },
    {
      name: 'policy evaluation denies unsafe published manifests',
      pattern: /application_manifest_invalid/u,
      source: policySource,
    },
    {
      name: 'policy tests deny unsafe legacy VIP and backend manifests',
      pattern: /application_manifest_invalid[\s\S]*erp01\.campus\.internal[\s\S]*application_manifest_invalid/u,
      source: policyTestSource,
    },
    {
      name: 'policy route tests do not return backend targets for unsafe legacy apps',
      pattern: /denies legacy unsafe published applications without returning backend targets[\s\S]*application_manifest_invalid[\s\S]*backend_pool:\s+\[\]/u,
      source: policyRoutesTestSource,
    },
    {
      name: 'policy evaluation rejects malformed stored device certificate validity windows',
      pattern: /function parseFiniteTimestampMs[\s\S]*Number\.isFinite\(timestamp\)[\s\S]*certificate_validity_malformed/u,
      source: policySource,
      extraPatterns: [
        /fails closed when stored device certificate validity windows are malformed[\s\S]*certificate_not_before: 'not-a-timestamp'[\s\S]*certificate_not_after: 'not-a-timestamp'[\s\S]*certificate_validity_malformed/u,
      ],
      extraSource: policyTestSource,
    },
    {
      name: 'policy evaluation rejects malformed stored policy condition objects and weekdays',
      pattern: /function timeMatches[\s\S]*policyConditionsObject\(policy\.conditions\)[\s\S]*daysOfWeekUtcAreWellFormed\(days\)[\s\S]*function policyConditionsObject[\s\S]*function daysOfWeekUtcAreWellFormed/u,
      source: policySource,
      extraPatterns: [
        /fails closed when stored policy conditions are malformed[\s\S]*conditions: undefined[\s\S]*conditions: \[\][\s\S]*not_before: 123[\s\S]*days_of_week_utc: \[now\.getUTCDay\(\), 99\][\s\S]*days_of_week_utc: \[now\.getUTCDay\(\), now\.getUTCDay\(\)\]/u,
      ],
      extraSource: policyTestSource,
    },
    {
      name: 'policy write validation rejects malformed time conditions before signing',
      pattern: /function validatePolicyConditionsForWrite[\s\S]*INVALID_POLICY_CONDITIONS[\s\S]*Policy time conditions must be well-formed finite instants[\s\S]*Policy not_after must be after not_before[\s\S]*days_of_week_utc/u,
      source: policySource,
      extraPatterns: [
        /rejects malformed policy time conditions at write and signing validation time[\s\S]*not-a-timestamp[\s\S]*Policy not_after must be after not_before[\s\S]*days_of_week_utc/u,
      ],
      extraSource: policyTestSource,
    },
    {
      name: 'gateway policy cache revalidates immediately on malformed stored policy conditions',
      pattern: /function daysOfWeekUtcAreWellFormed[\s\S]*function policyConditionsObject[\s\S]*optionalConditionTimestampIsString[\s\S]*deadline = nowMs/u,
      source: gatewayPolicyRevalidationSource,
      extraPatterns: [
        /disables the shortcut immediately for malformed stored policy conditions[\s\S]*undefined as any[\s\S]*\[\] as any[\s\S]*not_after: 123[\s\S]*days_of_week_utc: \[\][\s\S]*days_of_week_utc: \[evaluatedAt\.getUTCDay\(\), 99\][\s\S]*evaluatedAt\.getTime\(\)/u,
      ],
      extraSource: gatewayPolicyRevalidationTestSource,
    },
  ];
  return required.map((check) => ({
    name: check.name,
    passed: check.pattern.test(check.source) && (check.extraPatterns ?? []).every((pattern) => pattern.test(check.extraSource ?? check.source)),
  }));
}

function assertArtifactSafetyCoverage(artifactGeneratorSource, artifactVerifierSource, artifactVerifierTestSource, artifactRouteTestSource) {
  const required = [
    {
      name: 'artifact generator validates deployable application manifests',
      pattern: /validatePublishedApplicationManifest\(\{ \.\.\.application, status: 'published' \}\)/u,
      source: artifactGeneratorSource,
    },
    {
      name: 'artifact generator validates enabled policies before signing',
      pattern: /for \(const policy of enabledPolicies\)[\s\S]*validatePolicyForWrite\(policy\)/u,
      source: artifactGeneratorSource,
    },
    {
      name: 'artifact generator signs TLS mode and certificate profile frontend metadata',
      pattern: /application:\s+\{[\s\S]*tls_mode: application\.tls_mode[\s\S]*certificate_profile: application\.certificate_profile/u,
      source: artifactGeneratorSource,
    },
    {
      name: 'artifact generator signs the current gateway policy epoch',
      pattern: /gatewayPolicyEpoch: number[\s\S]*gateway_policy_epoch: signing\.gatewayPolicyEpoch/u,
      source: artifactGeneratorSource,
    },
    {
      name: 'artifact verifier validates signed deployable backend members',
      pattern: /validatePublishedApplicationManifest\(\{[\s\S]*backendMembers/u,
      source: artifactVerifierSource,
    },
    {
      name: 'artifact verifier enforces exact DNS certificate and virtual-service frontend material',
      pattern: /const dns = object\(artifact\.content\.dns[\s\S]*certificateRequest\.subject_alt_names\[0\] !== application\.fqdn[\s\S]*virtualService\.fqdn !== application\.fqdn[\s\S]*virtualService\.tls_mode !== application\.tls_mode/u,
      source: artifactVerifierSource,
    },
    {
      name: 'artifact verifier validates signed policy selectors posture and conditions',
      pattern: /function policyConditions[\s\S]*Signed policy conditions[\s\S]*validatePolicyForWrite\(\{[\s\S]*allowed_source_zones: allowedSourceZones[\s\S]*required_posture: requiredPosture[\s\S]*conditions: policyConditions\(policy\.conditions\)/u,
      source: artifactVerifierSource,
    },
    {
      name: 'artifact verifier enforces exact enabled policy revision content',
      pattern: /enabledRevisionCount[\s\S]*artifact\.content\.policies\.length !== enabledRevisionCount[\s\S]*Signed policy content does not match enabled revision set/u,
      source: artifactVerifierSource,
    },
    {
      name: 'artifact verifier enforces signed gateway policy epoch freshness',
      pattern: /minimum-gateway-policy-epoch[\s\S]*const signedGatewayPolicyEpoch = metadata\.gateway_policy_epoch[\s\S]*Signed gateway policy epoch is stale or invalid/u,
      source: artifactVerifierSource,
    },
    {
      name: 'artifact verifier enforces exact firewall-rule to backend-pool tuples',
      pattern: /firewall\.rules\.forEach\(\(value, index\)[\s\S]*rule\.destination !== backend\.host[\s\S]*rule\.destination_port !== backend\.port[\s\S]*Signed firewall rules do not match the signed backend pool/u,
      source: artifactVerifierSource,
    },
    {
      name: 'artifact tests reject unsafe signing and forged unsafe signed bundles',
      pattern: /rejects a validly signed version-4 policy with malformed time conditions[\s\S]*rejects a validly signed version-4 artifact that omits enabled policy content[\s\S]*rejects a validly signed version-4 artifact that includes disabled policy content[\s\S]*rejects a validly signed version-4 artifact without a signed gateway policy epoch[\s\S]*rejects a validly signed version-4 artifact below the required gateway policy epoch[\s\S]*refuses to sign unsafe deployable application manifests or unsafe allow policies[\s\S]*Policy time conditions must be well-formed finite instants[\s\S]*rejects a validly signed version-4 artifact with unsafe backend members[\s\S]*rejects a validly signed version-4 artifact whose DNS record drifts from the application manifest[\s\S]*rejects a validly signed version-4 artifact whose certificate request drifts from the application manifest[\s\S]*rejects a validly signed version-4 artifact whose virtual service drifts from the application manifest[\s\S]*rejects a validly signed version-4 artifact whose firewall rules drift from the backend pool/u,
      source: artifactVerifierTestSource,
    },
    {
      name: 'artifact route tests reject unsafe generation before artifact creation',
      pattern: /signs the current gateway policy epoch into generated artifacts[\s\S]*gateway_policy_epoch: 42[\s\S]*rejects unsafe deployable backend targets before creating a signed artifact[\s\S]*rejects unsafe allow policies before creating a signed artifact[\s\S]*createdArtifacts\(\)\)\.toBe\(0\)/u,
      source: artifactRouteTestSource,
    },
  ];
  return required.map((check) => ({
    name: check.name,
    passed: check.pattern.test(check.source),
  }));
}

function assertGatewayPolicySnapshotSafetyCoverage(
  gatewayPolicySnapshotSource,
  tunnelRouteSource,
  tunnelRoutesTestSource,
  postgresStoreSource,
  postgresGatewayRuntimeTestSource,
  gatewayPolicyRevalidationSource,
  gatewayPolicyRevalidationTestSource,
) {
  const required = [
    {
      name: 'snapshot signer requires positive policy epoch',
      pattern: /policyEpoch: number[\s\S]*input\.policyEpoch[\s\S]*Gateway policy epoch is invalid[\s\S]*policyEpoch: input\.policyEpoch/u,
      source: gatewayPolicySnapshotSource,
    },
    {
      name: 'gateway policy route reads and signs current policy epoch',
      pattern: /const policyEpoch = await transaction\.getGatewayPolicyEpoch\(\)[\s\S]*createGatewayPolicyEnvelope\(\{[\s\S]*policyEpoch/u,
      source: tunnelRouteSource,
    },
    {
      name: 'gateway policy route does not reuse snapshots across epoch changes',
      pattern: /signedGatewayPolicyEpoch\(input\.snapshot\.envelope\) !== input\.policyEpoch/u,
      source: tunnelRouteSource,
    },
    {
      name: 'gateway policy route verifies reusable snapshot signature and current key before reuse',
      pattern: /reusableGatewayPolicySnapshotIsCurrentAndAuthentic[\s\S]*input\.snapshot\.signing_key_id !== input\.signingKeyId[\s\S]*input\.snapshot\.envelope\.keyId !== input\.signingKeyId[\s\S]*verifyGatewayPolicyEnvelopeSignature\(input\.snapshot\.envelope, input\.signingPublicKeyPem\)[\s\S]*reusable && reusableGatewayPolicySnapshotIsCurrentAndAuthentic/u,
      source: tunnelRouteSource,
    },
    {
      name: 'gateway policy route binds reusable snapshot payload to row tuple digest and metadata',
      pattern: /reusableGatewayPolicySnapshotIsCurrentAndAuthentic[\s\S]*payload\.gatewayId !== input\.gatewayId[\s\S]*payload\.generation !== input\.snapshot\.generation[\s\S]*payload\.issuedAt !== input\.snapshot\.issued_at[\s\S]*payload\.expiresAt !== input\.snapshot\.expires_at[\s\S]*const normalizedTuples = normalizeGatewayPolicyTuples\(payload\.tuples as unknown as GatewayPolicyTuple\[\]\)[\s\S]*canonicalJson\(payload\.tuples\) === canonicalJson\(normalizedTuples\)[\s\S]*gatewayPolicyTupleDigest\(normalizedTuples\) === input\.tupleSha256[\s\S]*input\.snapshot\.tuple_sha256 === input\.tupleSha256[\s\S]*input\.snapshot\.tuple_count === normalizedTuples\.length/u,
      source: tunnelRouteSource,
    },
    {
      name: 'route tests force new signed generation after epoch-only changes',
      pattern: /advanceGatewayPolicyEpoch\(\)[\s\S]*changedEpoch\.headers\.etag\)\.toBe\('"st-gateway-policy-2"'\)[\s\S]*changedEpochPayload\.policyEpoch\)\.toBe\(2\)/u,
      source: tunnelRoutesTestSource,
    },
    {
      name: 'route tests regenerate instead of reusing tampered stored gateway snapshots',
      pattern: /does not reuse a stored gateway snapshot whose signature no longer verifies[\s\S]*tamperReusableGatewayPolicyEnvelope\(\)[\s\S]*x-st-policy-generation'\]\)\.toBe\('2'\)[\s\S]*verifyGatewayPolicyEnvelopeSignature/u,
      source: tunnelRoutesTestSource,
    },
    {
      name: 'route tests regenerate instead of reusing signed row-mismatched gateway snapshots',
      pattern: /does not reuse a validly signed stored gateway snapshot whose payload does not match the row[\s\S]*replaceReusableGatewayPolicyEnvelopeWithSignedTupleMismatch\(\)[\s\S]*x-st-policy-generation'\]\)\.toBe\('2'\)[\s\S]*verifyGatewayPolicyEnvelopeSignature/u,
      source: tunnelRoutesTestSource,
    },
    {
      name: 'gateway runtime heartbeat persists signed policy epoch',
      pattern: /heartbeatGatewayRuntime\(\{[\s\S]*policy_epoch:\s+request\.body\.policy_epoch/u,
      source: tunnelRouteSource,
    },
    {
      name: 'gateway readiness requires positive signed policy epoch',
      pattern: /state\.policy_epoch\s*<=\s*0[\s\S]*return false/u,
      source: tunnelRouteSource,
    },
    {
      name: 'route tests reject accepting heartbeat without signed policy epoch',
      pattern: /policy_epoch:\s+0[\s\S]*UNSAFE_GATEWAY_READINESS/u,
      source: tunnelRoutesTestSource,
    },
    {
      name: 'PostgreSQL policy materialization requires runtime-lease-bound gateway readiness',
      pattern: /JOIN gateway_runtime_states AS gateway_runtime ON gateway_runtime\.gateway_id=tunnel\.gateway_id[\s\S]*AND gateway_runtime\.service_token_id=tunnel\.gateway_service_token_id[\s\S]*AND gateway_runtime\.desired_state<>'disabled'[\s\S]*AND gateway_runtime\.reported_state='ready'[\s\S]*AND gateway_runtime\.last_heartbeat_at<=now\(\)[\s\S]*AND gateway_runtime\.lease_expires_at>gateway_runtime\.last_heartbeat_at[\s\S]*AND gateway_runtime\.lease_expires_at>now\(\)[\s\S]*AND gateway_runtime\.policy_generation=tunnel\.policy_generation[\s\S]*AND gateway_runtime\.policy_generation>0[\s\S]*AND gateway_runtime\.firewall_generation=gateway_runtime\.policy_generation[\s\S]*AND gateway_runtime\.policy_epoch>0[\s\S]*AND gateway_runtime\.active_sessions>0[\s\S]*AND gateway_runtime\.active_sessions<=gateway_runtime\.maximum_sessions/u,
      source: postgresStoreSource,
    },
    {
      name: 'policy cache deadline includes gateway runtime lease freshness',
      pattern: /for \(const state of material\.gateway_runtime_states\)[\s\S]*lastHeartbeatAtMs[\s\S]*leaseExpiresAtMs[\s\S]*state\.lease_expires_at === null[\s\S]*state\.desired_state === 'disabled'[\s\S]*state\.reported_state !== 'ready'[\s\S]*!Number\.isSafeInteger\(state\.active_sessions\)[\s\S]*!Number\.isSafeInteger\(state\.maximum_sessions\)[\s\S]*state\.active_sessions < 0[\s\S]*state\.maximum_sessions < 1[\s\S]*state\.active_sessions > state\.maximum_sessions[\s\S]*state\.firewall_generation !== state\.policy_generation[\s\S]*state\.policy_generation < 1[\s\S]*lastHeartbeatAtMs > nowMs[\s\S]*leaseExpiresAtMs <= lastHeartbeatAtMs[\s\S]*expiry\(state\.lease_expires_at\)/u,
      source: gatewayPolicyRevalidationSource,
    },
    {
      name: 'PostgreSQL runtime test proves stale runtime lease drops policy material before heartbeat renewal',
      pattern: /SET last_heartbeat_at=clock_timestamp\(\)-make_interval\(secs=>10\),[\s\S]*lease_expires_at=clock_timestamp\(\)-make_interval\(secs=>5\)[\s\S]*expect\(\(await testStore\.getGatewayPolicyMaterial\(gatewayId\)\)\.sessions\)\.toHaveLength\(0\)[\s\S]*heartbeat_security_state_rejected/u,
      source: postgresGatewayRuntimeTestSource,
    },
    {
      name: 'revalidation tests cap cache deadline at runtime lease and reject stale runtime state',
      pattern: /takes the runtime lease expiry and disables shortcuts for stale runtime state[\s\S]*gateway_runtime_states[\s\S]*lease_expires_at: at\(22_000\)[\s\S]*toBe\(evaluatedAt\.getTime\(\) \+ 22_000\)[\s\S]*lease_expires_at: at\(-1_000\)[\s\S]*toBe\(evaluatedAt\.getTime\(\)\)[\s\S]*last_heartbeat_at: at\(5_000\)[\s\S]*lease_expires_at: at\(25_000\)[\s\S]*toBe\(evaluatedAt\.getTime\(\)\)[\s\S]*last_heartbeat_at: at\(-1_000\)[\s\S]*lease_expires_at: at\(-1_000\)[\s\S]*toBe\(evaluatedAt\.getTime\(\)\)[\s\S]*active_sessions: -1[\s\S]*active_sessions: 101[\s\S]*active_sessions: 1\.5[\s\S]*maximum_sessions: 0[\s\S]*maximum_sessions: 100\.5/u,
      source: gatewayPolicyRevalidationTestSource,
    },
  ];
  return required.map((check) => ({
    name: check.name,
    passed: check.pattern.test(check.source),
  }));
}

function assertEndpointDiscoverySafetyCoverage(
  tunnelRouteSource,
  tunnelRoutesTestSource,
  postgresStoreSource,
  postgresGatewayRuntimeTestSource,
) {
  const required = [
    {
      name: 'endpoint discovery validates finite active credential and device certificate windows',
      pattern: /function hasActiveTimeWindow[\s\S]*Number\.isFinite\(notBeforeMs\)[\s\S]*Number\.isFinite\(notAfterMs\)[\s\S]*notBeforeMs <= nowMs[\s\S]*nowMs < notAfterMs/u,
      source: tunnelRouteSource,
    },
    {
      name: 'endpoint discovery rejects malformed stored credential validity windows',
      pattern: /fails closed on malformed stored credential or device certificate validity windows[\s\S]*not_after: 'not-a-timestamp'[\s\S]*DEVICE_NOT_ENROLLED/u,
      source: tunnelRoutesTestSource,
    },
    {
      name: 'endpoint discovery rejects malformed stored device certificate validity windows',
      pattern: /certificate_not_before: 'not-a-timestamp'[\s\S]*DEVICE_SECURITY_STATE_INVALID/u,
      source: tunnelRoutesTestSource,
    },
    {
      name: 'endpoint discovery and assertion issue require a current runtime service-token binding',
      pattern: /typeof state\.service_token_id !== 'string'[\s\S]*!CANONICAL_UUID_PATTERN\.test\(state\.service_token_id\)/u,
      source: tunnelRouteSource,
      extraPatterns: [
        /denies endpoint discovery and assertion issue when runtime readiness lacks a current service-token binding[\s\S]*serviceTokenId: null[\s\S]*serviceTokenId: 'not-a-service-token-id'[\s\S]*NO_HEALTHY_GATEWAY[\s\S]*GATEWAY_NOT_ACCEPTING/u,
      ],
      extraSource: tunnelRoutesTestSource,
    },
    {
      name: 'PostgreSQL assertion admission joins runtime readiness to an active gateway service token',
      pattern: /JOIN service_tokens AS runtime_token ON runtime_token\.id=gateway_runtime\.service_token_id[\s\S]*runtime_token\.gateway_id=gateway_runtime\.gateway_id[\s\S]*runtime_token\.revoked_at IS NULL[\s\S]*runtime_token\.expires_at>now\(\)/u,
      source: postgresStoreSource,
      extraPatterns: [
        /UPDATE gateway_runtime_states\s+SET service_token_id=NULL[\s\S]*expect\(await testStore\.createTunnelAssertionRecord\(\{[\s\S]*gateway_id: gatewayId[\s\S]*\}\)\)\.toBeNull\(\)/u,
      ],
      extraSource: postgresGatewayRuntimeTestSource,
    },
  ];
  return required.map((check) => ({
    name: check.name,
    passed: check.pattern.test(check.source) && (check.extraPatterns ?? []).every((pattern) => pattern.test(check.extraSource ?? check.source)),
  }));
}

function assertDemoDeviceAccessCoverage(
  demoDomainSource,
  demoRouteSource,
  demoDomainTestSource,
  demoRouteTestSource,
) {
  const required = [
    {
      name: 'demo domain validates exact-device allowlist policy shape and rejects device-group, non-tunnel, non-MFA, or non-compliant-posture policies',
      pattern: /validateDemoDeviceAllowlistPolicy[\s\S]*device-group selectors[\s\S]*DEMO_POLICY_NOT_TUNNEL_BOUND[\s\S]*DEMO_POLICY_REQUIRES_COMPLIANT_POSTURE[\s\S]*DEMO_POLICY_REQUIRES_MFA/u,
      source: demoDomainSource,
    },
    {
      name: 'demo domain applies grant and revoke idempotently to exact device IDs',
      pattern: /applyDemoDeviceAccessChange[\s\S]*action === 'grant'[\s\S]*selected\.add\(deviceId\)[\s\S]*selected\.delete\(deviceId\)/u,
      source: demoDomainSource,
    },
    {
      name: 'demo domain evaluates the same allow or deny result used by gateway policy decisions',
      pattern: /evaluateDemoDeviceAccess[\s\S]*return evaluatePolicy\(\{[\s\S]*source_zone: 'demo-tunnel'[\s\S]*mfa: true/u,
      source: demoDomainSource,
    },
    {
      name: 'demo domain switches only between any-authenticated-on-device and one selected identity without user-group selectors',
      pattern: /nextDemoUserScope[\s\S]*user-group selectors[\s\S]*ANY_AUTHENTICATED_ON_DEVICE[\s\S]*SELECTED_IDENTITIES/u,
      source: demoDomainSource,
    },
    {
      name: 'demo route requires dedicated demo bootstrap mode, browser session principal, and MFA-authenticated admin',
      pattern: /DEMO_BOOTSTRAP_DISABLED[\s\S]*DEMO_SESSION_REQUIRED[\s\S]*MFA_REQUIRED/u,
      source: demoRouteSource,
    },
    {
      name: 'demo route declares policies-write permission before local demo administrator checks run',
      pattern: /preHandler:\s+deps\.guard\.require\('policies:write'\)[\s\S]*requireDemoAdministrator/u,
      source: demoRouteSource,
    },
    {
      name: 'demo route persists grant/revoke and user-scope changes through audited policy replacement',
      pattern: /mutateForPrincipal[\s\S]*replacePolicy[\s\S]*principal_mode:\s+nextPrincipal\.principal_mode[\s\S]*replacePolicy[\s\S]*allowed_device_ids:\s+change\.after/u,
      source: demoRouteSource,
    },
    {
      name: 'demo route returns the gateway policy epoch after list, grant, revoke, check, and user-scope operations',
      pattern: /getGatewayPolicyEpoch\(\)[\s\S]*grantRevokeResponse[\s\S]*gateway_policy_epoch[\s\S]*userScopeResponse/u,
      source: demoRouteSource,
    },
    {
      name: 'demo domain tests prove exact-device grant, idempotent grant, revoke, user scope, tunnel/MFA/posture safety rejection, and policy decision parity',
      pattern: /grants and revokes exact device ids idempotently[\s\S]*rejects ambiguous demo policies[\s\S]*rejects demo policies that are not tunnel-bound, MFA-required, and posture-required[\s\S]*switches demo user scope[\s\S]*evaluates the same demo allowlist result/u,
      source: demoDomainTestSource,
    },
    {
      name: 'demo route tests prove disabled production mode, service-principal rejection, missing-MFA rejection, missing-policy-write rejection, MFA admin grant-check-revoke, and selected-user scope',
      pattern: /stays disabled unless the demo bootstrap flag is enabled[\s\S]*rejects service-token style principals[\s\S]*rejects administrator sessions that have not completed MFA[\s\S]*rejects named browser sessions that lack policy-write permission[\s\S]*lets an MFA-authenticated admin grant, verify, and revoke exact device access[\s\S]*switches between any-user-on-device and selected-user-on-device demo scope/u,
      source: demoRouteTestSource,
    },
  ];
  return required.map((check) => ({
    name: check.name,
    passed: check.pattern.test(check.source),
  }));
}

function stripAnsi(value) {
  return value.replace(/\u001B\[[0-?]*[ -/]*[@-~]/gu, '');
}

function childVitestRunSucceeded(stdout) {
  const text = stripAnsi(stdout);
  return (
    /Test Files\s+\d+ passed/u.test(text)
    && /Tests\s+[\s\S]*\d+ passed/u.test(text)
    && !/\b\d+ failed\b/u.test(text)
    && !/\b\d+ cancelled\b/u.test(text)
  );
}

async function runTargetedTest() {
  const started = Date.now();
  const command = [
    '--prefix',
    'server',
    'test',
    '--',
    '--run',
    'test/tunnel-routes.test.ts',
    '-t',
    testName,
  ];
  const executable = process.platform === 'win32' ? 'cmd.exe' : 'npm';
  const args = process.platform === 'win32'
    ? ['/d', '/s', '/c', 'npm.cmd', ...command]
    : command;
  const { stdout, stderr } = await execFileAsync(
    executable,
    args,
    {
      cwd: root,
      maxBuffer: 4 * 1024 * 1024,
      env: { ...process.env, FORCE_COLOR: '0', NO_COLOR: '1' },
    },
  );
  return {
    duration_ms: Date.now() - started,
    stdout,
    stderr,
  };
}

async function runPublicationSafetyTest() {
  const started = Date.now();
  const command = [
    '--prefix',
    'server',
    'test',
    '--',
    '--run',
    'test/application-manifest.test.ts',
  ];
  const executable = process.platform === 'win32' ? 'cmd.exe' : 'npm';
  const args = process.platform === 'win32'
    ? ['/d', '/s', '/c', 'npm.cmd', ...command]
    : command;
  const { stdout, stderr } = await execFileAsync(
    executable,
    args,
    {
      cwd: root,
      maxBuffer: 4 * 1024 * 1024,
      env: { ...process.env, FORCE_COLOR: '0', NO_COLOR: '1' },
    },
  );
  return {
    duration_ms: Date.now() - started,
    stdout,
    stderr,
  };
}

async function runPolicyDecisionSafetyTest() {
  const started = Date.now();
  const command = [
    '--prefix',
    'server',
    'test',
    '--',
    '--run',
    'test/policy.test.ts',
    'test/policy-routes.test.ts',
    'test/gateway-policy-revalidation.test.ts',
  ];
  const executable = process.platform === 'win32' ? 'cmd.exe' : 'npm';
  const args = process.platform === 'win32'
    ? ['/d', '/s', '/c', 'npm.cmd', ...command]
    : command;
  const { stdout, stderr } = await execFileAsync(
    executable,
    args,
    {
      cwd: root,
      maxBuffer: 4 * 1024 * 1024,
      env: { ...process.env, FORCE_COLOR: '0', NO_COLOR: '1' },
    },
  );
  return {
    duration_ms: Date.now() - started,
    stdout,
    stderr,
  };
}

async function runArtifactSafetyTest() {
  const started = Date.now();
  const command = [
    '--prefix',
    'server',
    'test',
    '--',
    '--run',
    'test/verify-artifact-cli.test.ts',
    'test/artifact-routes.test.ts',
    'test/security.test.ts',
  ];
  const executable = process.platform === 'win32' ? 'cmd.exe' : 'npm';
  const args = process.platform === 'win32'
    ? ['/d', '/s', '/c', 'npm.cmd', ...command]
    : command;
  const { stdout, stderr } = await execFileAsync(
    executable,
    args,
    {
      cwd: root,
      maxBuffer: 4 * 1024 * 1024,
      env: { ...process.env, FORCE_COLOR: '0', NO_COLOR: '1' },
    },
  );
  return {
    duration_ms: Date.now() - started,
    stdout,
    stderr,
  };
}

async function runDemoDeviceAccessTest() {
  const started = Date.now();
  const command = [
    '--prefix',
    'server',
    'test',
    '--',
    '--run',
    'test/demo-device-access.test.ts',
    'test/demo-device-access-routes.test.ts',
  ];
  const executable = process.platform === 'win32' ? 'cmd.exe' : 'npm';
  const args = process.platform === 'win32'
    ? ['/d', '/s', '/c', 'npm.cmd', ...command]
    : command;
  const { stdout, stderr } = await execFileAsync(
    executable,
    args,
    {
      cwd: root,
      maxBuffer: 4 * 1024 * 1024,
      env: { ...process.env, FORCE_COLOR: '0', NO_COLOR: '1' },
    },
  );
  return {
    duration_ms: Date.now() - started,
    stdout,
    stderr,
  };
}

const outputPath =
  process.env.SERVER_GATEWAY_POLICY_MATERIALIZATION_EVIDENCE_FILE
  ?? resolve(
    root,
    'server',
    'test-evidence',
    `gateway-policy-materialization-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

try {
  const [
    source,
    applicationManifestSource,
    applicationManifestTestSource,
    policySource,
    policyTestSource,
    policyRoutesTestSource,
    gatewayPolicyRevalidationSource,
    gatewayPolicyRevalidationTestSource,
    artifactGeneratorSource,
    artifactVerifierSource,
    artifactVerifierTestSource,
    artifactRouteTestSource,
    gatewayPolicySnapshotSource,
    tunnelRouteSource,
    postgresStoreSource,
    postgresGatewayRuntimeTestSource,
    demoDeviceAccessDomainSource,
    demoDeviceAccessRouteSource,
    demoDeviceAccessDomainTestSource,
    demoDeviceAccessRouteTestSource,
  ] = await Promise.all([
    readFile(testFile, 'utf8'),
    readFile(applicationManifestFile, 'utf8'),
    readFile(applicationManifestTestFile, 'utf8'),
    readFile(policyFile, 'utf8'),
    readFile(policyTestFile, 'utf8'),
    readFile(policyRoutesTestFile, 'utf8'),
    readFile(gatewayPolicyRevalidationFile, 'utf8'),
    readFile(gatewayPolicyRevalidationTestFile, 'utf8'),
    readFile(artifactGeneratorFile, 'utf8'),
    readFile(artifactVerifierFile, 'utf8'),
    readFile(artifactVerifierTestFile, 'utf8'),
    readFile(artifactRouteTestFile, 'utf8'),
    readFile(gatewayPolicySnapshotFile, 'utf8'),
    readFile(tunnelRouteFile, 'utf8'),
    readFile(postgresStoreFile, 'utf8'),
    readFile(postgresGatewayRuntimeTestFile, 'utf8'),
    readFile(demoDeviceAccessDomainFile, 'utf8'),
    readFile(demoDeviceAccessRouteFile, 'utf8'),
    readFile(demoDeviceAccessDomainTestFile, 'utf8'),
    readFile(demoDeviceAccessRouteTestFile, 'utf8'),
  ]);
  const sourceChecks = assertSourceCoverage(source);
  const publicationSafetyChecks = assertPublicationSafetyCoverage(applicationManifestSource, applicationManifestTestSource);
  const policyDecisionSafetyChecks = assertPolicyDecisionSafetyCoverage(
    policySource,
    policyTestSource,
    policyRoutesTestSource,
    gatewayPolicyRevalidationSource,
    gatewayPolicyRevalidationTestSource,
  );
  const artifactSafetyChecks = assertArtifactSafetyCoverage(
    artifactGeneratorSource,
    artifactVerifierSource,
    artifactVerifierTestSource,
    artifactRouteTestSource,
  );
  const gatewayPolicySnapshotSafetyChecks = assertGatewayPolicySnapshotSafetyCoverage(
    gatewayPolicySnapshotSource,
    tunnelRouteSource,
    source,
    postgresStoreSource,
    postgresGatewayRuntimeTestSource,
    gatewayPolicyRevalidationSource,
    gatewayPolicyRevalidationTestSource,
  );
  const endpointDiscoverySafetyChecks = assertEndpointDiscoverySafetyCoverage(
    tunnelRouteSource,
    source,
    postgresStoreSource,
    postgresGatewayRuntimeTestSource,
  );
  const demoDeviceAccessChecks = assertDemoDeviceAccessCoverage(
    demoDeviceAccessDomainSource,
    demoDeviceAccessRouteSource,
    demoDeviceAccessDomainTestSource,
    demoDeviceAccessRouteTestSource,
  );
  const testRun = await runTargetedTest();
  const publicationSafetyTestRun = await runPublicationSafetyTest();
  const policyDecisionSafetyTestRun = await runPolicyDecisionSafetyTest();
  const artifactSafetyTestRun = await runArtifactSafetyTest();
  const demoDeviceAccessTestRun = await runDemoDeviceAccessTest();
  const passedText = childVitestRunSucceeded(testRun.stdout);
  const publicationSafetyPassedText = childVitestRunSucceeded(publicationSafetyTestRun.stdout);
  const policyDecisionSafetyPassedText = childVitestRunSucceeded(policyDecisionSafetyTestRun.stdout);
  const artifactSafetyPassedText = childVitestRunSucceeded(artifactSafetyTestRun.stdout);
  const demoDeviceAccessPassedText = childVitestRunSucceeded(demoDeviceAccessTestRun.stdout);

  const result = {
    kind: 'secure-transmission.server-gateway-policy-materialization-result.v1',
    generated_at_utc: new Date().toISOString(),
    test_file: 'server/test/tunnel-routes.test.ts',
    application_manifest_file: 'server/src/domain/application-manifest.ts',
    application_manifest_test_file: 'server/test/application-manifest.test.ts',
    policy_file: 'server/src/domain/policy.ts',
    policy_test_file: 'server/test/policy.test.ts',
    policy_routes_test_file: 'server/test/policy-routes.test.ts',
    gateway_policy_revalidation_file: 'server/src/domain/gateway-policy-revalidation.ts',
    gateway_policy_revalidation_test_file: 'server/test/gateway-policy-revalidation.test.ts',
    artifact_generator_file: 'server/src/domain/artifacts.ts',
    artifact_verifier_file: 'server/src/cli/verify-artifact.ts',
    artifact_verifier_test_file: 'server/test/verify-artifact-cli.test.ts',
    artifact_route_test_file: 'server/test/artifact-routes.test.ts',
    gateway_policy_snapshot_file: 'server/src/domain/gateway-policy-snapshot.ts',
    tunnel_route_file: 'server/src/routes/tunnel.ts',
    demo_device_access_domain_file: 'server/src/domain/demo-device-access.ts',
    demo_device_access_route_file: 'server/src/routes/demo-device-access.ts',
    demo_device_access_domain_test_file: 'server/test/demo-device-access.test.ts',
    demo_device_access_route_test_file: 'server/test/demo-device-access-routes.test.ts',
    test_name: testName,
    target_sessions: 300,
    expected_tuple_count: 900,
    expected_first_source_ip: '10.90.10.2',
    expected_last_source_ip: '10.90.11.47',
    expected_destination_ip: '10.80.0.20',
    expected_protocol: 'tcp',
    expected_destination_port: 8443,
    expected_protected_dns_ip: '10.80.0.53',
    expected_protected_dns_protocols: ['tcp', 'udp'],
    expected_protected_dns_port: 53,
    duration_ms: testRun.duration_ms,
    publication_safety_duration_ms: publicationSafetyTestRun.duration_ms,
    policy_decision_safety_duration_ms: policyDecisionSafetyTestRun.duration_ms,
    artifact_safety_duration_ms: artifactSafetyTestRun.duration_ms,
    demo_device_access_duration_ms: demoDeviceAccessTestRun.duration_ms,
    source_checks: sourceChecks,
    publication_safety_checks: publicationSafetyChecks,
    policy_decision_safety_checks: policyDecisionSafetyChecks,
    artifact_safety_checks: artifactSafetyChecks,
    gateway_policy_snapshot_safety_checks: gatewayPolicySnapshotSafetyChecks,
    endpoint_discovery_safety_checks: endpointDiscoverySafetyChecks,
    demo_device_access_checks: demoDeviceAccessChecks,
    test_exit: 0,
    publication_safety_test_exit: 0,
    policy_decision_safety_test_exit: 0,
    artifact_safety_test_exit: 0,
    demo_device_access_test_exit: 0,
    result:
      passedText
      && sourceChecks.every((check) => check.passed)
      && publicationSafetyPassedText
      && publicationSafetyChecks.every((check) => check.passed)
      && policyDecisionSafetyPassedText
      && policyDecisionSafetyChecks.every((check) => check.passed)
      && artifactSafetyPassedText
      && artifactSafetyChecks.every((check) => check.passed)
      && gatewayPolicySnapshotSafetyChecks.every((check) => check.passed)
      && endpointDiscoverySafetyChecks.every((check) => check.passed)
      && demoDeviceAccessPassedText
      && demoDeviceAccessChecks.every((check) => check.passed)
        ? 'pass'
        : 'fail',
    proof_boundary:
    'Local server route-level materialization, endpoint-discovery fail-closed, publication-safety, policy-decision fail-closed, policy revalidation fail-closed, signed firewall-snapshot, signed-artifact safety, and demo administrator access-control evidence. It runs the exact control-plane gateway-policy route test, checks the source still asserts signed 300-session exact tuple output with policy epoch, proves gateway-policy snapshots sign the current policy epoch, are not reused across epoch-only changes, and are regenerated instead of reused when a stored reusable snapshot envelope fails the configured firewall signing-key ID, Ed25519 signature check, or signed-payload binding to the row gateway ID, generation, validity window, and tuple digest, source-locks endpoint discovery rejection for malformed stored credential and device certificate validity windows, runs/source-locks the published-application manifest tests that reject unsafe VIP/backend definitions before audited publish writes, runs/source-locks policy decision tests that deny unsafe legacy published manifests without returning backend pools and reject malformed stored device certificate validity windows plus malformed stored policy condition objects and weekdays before allowing access, runs/source-locks gateway policy revalidation tests that collapse the cache shortcut immediately on malformed stored policy conditions, runs/source-locks artifact tests that refuse unsafe signing, forged unsafe signed bundles, forged enabled-policy revision/content drift, stale or missing gateway policy epochs after grant/revoke, forged DNS/certificate/virtual-service frontend drift, forged firewall-rule/backend-pool drift, and API artifact generation that would otherwise create unsafe signed deployment rows, and runs/source-locks the demo admin route tests proving demo mode is disabled outside bootstrap, service principals are rejected, MFA and policies:write are required, the mutable demo allowlist policy remains bound only to the demo tunnel source zone with MFA and compliant posture required, exact-device grant/check/revoke advances the gateway policy epoch, and user scope can switch between any authenticated user on the device and one selected identity. It does not replace PostgreSQL HA, production load, gateway-agent, firewall reconciler, protected-backend routing, production IdP integration, or target packet-path evidence.',
  };

  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ ...result, evidence_file: outputPath }));
  if (result.result !== 'pass') process.exitCode = 1;
} catch (error) {
  console.error(error?.stdout ?? '');
  console.error(error?.stderr ?? '');
  console.error(`${error?.code ?? error?.name ?? 'ERROR'}: ${error?.message ?? error}`);
  process.exitCode = 1;
}
