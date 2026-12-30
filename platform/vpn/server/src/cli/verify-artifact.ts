import {
  spawnSync,
} from 'node:child_process';
import {
  closeSync,
  existsSync,
  lstatSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { isIP } from 'node:net';
import { canonicalJson, sha256 } from '../audit/canonical.js';
import {
  ARTIFACT_APPLY_WINDOW_SECONDS,
  verifyApplicationBundle,
  verifyApplicationBundleV2,
} from '../domain/artifacts.js';
import { validatePublishedApplicationManifest } from '../domain/application-manifest.js';
import { validatePolicyForWrite } from '../domain/policy.js';
import type { MlDsa65Provider } from '../domain/signed-envelope-v2.js';
import type { JsonObject, JsonValue, PolicyConditions } from '../types.js';

function optionalArgument(name: string): string | null {
  const index = process.argv.indexOf(`--${name}`);
  if (index < 0) return null;
  const value = process.argv[index + 1];
  if (!value || value.startsWith('--')) throw new Error(`--${name} requires a value`);
  return value;
}

function argument(name: string): string {
  const value = optionalArgument(name);
  if (!value) throw new Error(`--${name} is required`);
  return value;
}

function argumentsAll(name: string): string[] {
  const values: string[] = [];
  for (let index = 0; index < process.argv.length; index += 1) {
    if (process.argv[index] !== `--${name}`) continue;
    const value = process.argv[index + 1];
    if (!value || value.startsWith('--')) throw new Error(`--${name} requires a value`);
    values.push(value);
  }
  return values;
}

function object(value: JsonValue | undefined, label: string): JsonObject {
  if (!value || Array.isArray(value) || typeof value !== 'object') throw new Error(`${label} is invalid`);
  return value;
}

function stringArray(value: JsonValue | undefined, label: string): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || item.length === 0)) {
    throw new Error(`${label} is invalid`);
  }
  const strings = value as string[];
  if (new Set(strings).size !== strings.length) throw new Error(`${label} contains duplicates`);
  return strings;
}

function policyConditions(value: JsonValue | undefined): PolicyConditions {
  const source = object(value, 'Signed policy conditions');
  const conditions: PolicyConditions = {};
  if (source.not_before !== undefined) {
    if (typeof source.not_before !== 'string') throw new Error('Signed policy not_before condition is invalid');
    conditions.not_before = source.not_before;
  }
  if (source.not_after !== undefined) {
    if (typeof source.not_after !== 'string') throw new Error('Signed policy not_after condition is invalid');
    conditions.not_after = source.not_after;
  }
  if (source.days_of_week_utc !== undefined) {
    if (!Array.isArray(source.days_of_week_utc) || source.days_of_week_utc.some((day) => !Number.isInteger(day))) {
      throw new Error('Signed policy days_of_week_utc condition is invalid');
    }
    conditions.days_of_week_utc = source.days_of_week_utc as number[];
  }
  return conditions;
}

interface VerificationState {
  format: 1;
  applications: Record<string, { generation: number; sha256: string; verified_at: string }>;
}

interface ArtifactWrapper {
  id?: string;
  application_id?: string;
  generation?: number;
  content?: JsonObject;
  sha256?: string;
  signature?: string;
  signature_algorithm?: string;
  signing_key_id?: string;
  envelope?: unknown;
}

interface VerifiedArtifact {
  id: string;
  application_id: string;
  generation: number;
  content: JsonObject;
  sha256: string;
  signing_key_id: string;
  signature_algorithm: 'Ed25519' | 'SignedEnvelopeV2';
}

function acceptanceMode(): 'migration' | 'ga' {
  const mode = optionalArgument('acceptance-mode') ?? 'migration';
  if (mode !== 'migration' && mode !== 'ga') {
    throw new Error('--acceptance-mode must be migration or ga');
  }
  return mode;
}

function verifyArtifactEnvelope(
  raw: ArtifactWrapper,
  input: {
    publicKeyPath: string;
    expectedKeyId: string;
    minimumGeneration: number;
    mode: 'migration' | 'ga';
  },
): VerifiedArtifact {
  if (raw.signature_algorithm === 'SignedEnvelopeV2') {
    const envelope = raw.envelope ?? (
      typeof raw.signature === 'string' && raw.signature.length > 0
        ? JSON.parse(raw.signature) as unknown
        : null
    );
    if (!envelope) throw new Error('SignedEnvelopeV2 artifact is missing its release envelope');
    const acceptedMlDsa65KeyIds = argumentsAll('accepted-ml-dsa65-key-id');
    if (acceptedMlDsa65KeyIds.length === 0) {
      throw new Error('--accepted-ml-dsa65-key-id is required for SignedEnvelopeV2 artifacts');
    }
    const verified = verifyApplicationBundleV2(envelope, {
      ed25519Keys: [{
        keyId: input.expectedKeyId,
        publicKeyPem: readFileSync(input.publicKeyPath, 'utf8'),
      }],
      mlDsa65Provider: commandMlDsa65Provider(argument('ml-dsa65-provider-command')),
      acceptedMlDsa65KeyIds,
      minimumGenerationExclusive: input.minimumGeneration,
    });
    if (
      raw.id !== verified.envelope.payload.artifactId
      || raw.application_id !== verified.application_id
      || raw.generation !== verified.generation
      || raw.sha256 !== verified.sha256
      || raw.signing_key_id !== verified.signing_key_id
      || raw.content === undefined
      || canonicalJson(raw.content) !== canonicalJson(verified.content)
    ) {
      throw new Error('Unsigned artifact wrapper does not match the SignedEnvelopeV2 release payload');
    }
    return {
      id: verified.envelope.payload.artifactId,
      application_id: verified.application_id,
      generation: verified.generation,
      content: verified.content,
      sha256: verified.sha256,
      signing_key_id: verified.signing_key_id,
      signature_algorithm: 'SignedEnvelopeV2',
    };
  }

  if (input.mode === 'ga') {
    throw new Error('Production GA requires SignedEnvelopeV2 release artifacts');
  }
  if (!raw.id || !raw.application_id || !Number.isSafeInteger(raw.generation)
    || !raw.content || !raw.sha256 || !raw.signature || raw.signature_algorithm !== 'Ed25519' || !raw.signing_key_id) {
    throw new Error('Artifact is missing signed-bundle fields');
  }
  const digestValid = sha256(canonicalJson(raw.content)) === raw.sha256;
  const signatureValid = verifyApplicationBundle(raw.content, raw.signature, readFileSync(input.publicKeyPath, 'utf8'));
  if (!digestValid || !signatureValid) throw new Error('Artifact digest or Ed25519 signature verification failed');
  const generation = raw.generation;
  if (typeof generation !== 'number') throw new Error('Artifact generation is invalid');
  return {
    id: raw.id,
    application_id: raw.application_id,
    generation,
    content: raw.content,
    sha256: raw.sha256,
    signing_key_id: raw.signing_key_id,
    signature_algorithm: 'Ed25519',
  };
}

function commandMlDsa65Provider(commandSpec: string): MlDsa65Provider {
  const { command, args } = parseProviderCommandSpec(commandSpec);
  return {
    sign: () => {
      throw new Error('Release artifact verifier never signs ML-DSA-65 material');
    },
    verify: (input) => {
      const output = runProvider(command, args, 'verify', input);
      if (!output || typeof output !== 'object' || Array.isArray(output) || Object.keys(output).sort().join('|') !== 'valid') {
        throw new Error('ML-DSA-65 provider verify output is invalid');
      }
      return (output as { valid: unknown }).valid === true;
    },
  };
}

function parseProviderCommandSpec(value: string): { command: string; args: string[] } {
  if (value.length === 0 || value.length > 4096) throw new Error('ML-DSA-65 provider command is invalid');
  let parts: unknown;
  if (value.trimStart().startsWith('[')) {
    parts = JSON.parse(value) as unknown;
  } else {
    parts = [value];
  }
  if (!Array.isArray(parts) || parts.length < 1 || parts.length > 16
    || parts.some((item) => typeof item !== 'string' || item.length === 0 || item.includes('\0'))) {
    throw new Error('ML-DSA-65 provider command must be a command string or JSON string array');
  }
  return { command: parts[0] as string, args: parts.slice(1) as string[] };
}

function runProvider(command: string, args: string[], operation: 'verify', input: {
  context: string;
  keyId: string;
  signingMaterial: Buffer;
  payloadDigestSha256: string;
  generation: number;
  signature: string;
}): unknown {
  const providerInput = {
    protocol: 'secure-transmission.ml-dsa65-provider.v1',
    operation,
    context: input.context,
    keyId: input.keyId,
    generation: input.generation,
    payloadDigestSha256: input.payloadDigestSha256,
    signingMaterialBase64Url: input.signingMaterial.toString('base64url'),
    signature: input.signature,
  };
  const result = spawnSync(command, [...args, operation], {
    input: `${canonicalJson(providerInput)}\n`,
    encoding: 'utf8',
    maxBuffer: 4096,
    windowsHide: true,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    const stderr = String(result.stderr ?? '').slice(0, 512).replace(/[^\t\n\r -~]/gu, '');
    throw new Error(`ML-DSA-65 provider ${operation} failed${stderr ? `: ${stderr}` : ''}`);
  }
  try {
    return JSON.parse(String(result.stdout));
  } catch {
    throw new Error('ML-DSA-65 provider output is not JSON');
  }
}

let ownedLockFile: string | null = null;
try {
  const artifactPath = argument('artifact');
  const publicKeyPath = argument('public-key');
  const expectedKeyId = argument('expected-key-id');
  const mode = acceptanceMode();
  const checkOnly = process.argv.includes('--check-only');
  const statePath = optionalArgument('state-file');
  if (!checkOnly && !statePath) throw new Error('--state-file is required unless --check-only is used');

  const minimumText = optionalArgument('minimum-generation') ?? '0';
  const minimumGeneration = Number(minimumText);
  if (!Number.isSafeInteger(minimumGeneration) || minimumGeneration < 0) throw new Error('--minimum-generation must be a non-negative safe integer');
  const minimumGatewayPolicyEpochText = optionalArgument('minimum-gateway-policy-epoch') ?? '0';
  const minimumGatewayPolicyEpoch = Number(minimumGatewayPolicyEpochText);
  if (!Number.isSafeInteger(minimumGatewayPolicyEpoch) || minimumGatewayPolicyEpoch < 0) {
    throw new Error('--minimum-gateway-policy-epoch must be a non-negative safe integer');
  }
  const verificationTimeText = optionalArgument('verification-time');
  if (verificationTimeText && !checkOnly) {
    throw new Error('--verification-time is permitted only with --check-only');
  }
  const verificationTime = new Date(verificationTimeText ?? Date.now());
  if (Number.isNaN(verificationTime.getTime())) throw new Error('--verification-time is invalid');

  const artifact = verifyArtifactEnvelope(JSON.parse(readFileSync(artifactPath, 'utf8')) as ArtifactWrapper, {
    publicKeyPath,
    expectedKeyId,
    minimumGeneration,
    mode,
  });
  const manifestVersion = artifact.content.manifest_version;
  if (manifestVersion !== 3 && manifestVersion !== 4) {
    throw new Error('Legacy or unsupported artifact manifest version');
  }
  const metadata = object(artifact.content.artifact, 'Signed artifact metadata');
  const signedGeneration = metadata.generation;
  const signedId = metadata.id;
  const signedApplicationId = metadata.application_id;
  const signedKeyId = metadata.signing_key_id;
  const deploymentState = metadata.deployment_state;
  if (signedId !== artifact.id || signedApplicationId !== artifact.application_id
    || signedGeneration !== artifact.generation || signedKeyId !== artifact.signing_key_id) {
    throw new Error('Unsigned artifact wrapper does not match the signed metadata');
  }
  if (signedKeyId !== expectedKeyId) throw new Error('Artifact signing key ID is not the pinned expected key');
  if (!['review', 'active', 'disabled'].includes(String(deploymentState))) throw new Error('Signed deployment state is invalid');
  if (artifact.generation < 1 || artifact.generation <= minimumGeneration) {
    throw new Error('Artifact generation does not exceed the required high-water mark');
  }
  const signedGatewayPolicyEpoch = metadata.gateway_policy_epoch;
  if (manifestVersion === 4 && (
    !Number.isSafeInteger(signedGatewayPolicyEpoch)
    || Number(signedGatewayPolicyEpoch) < 1
    || Number(signedGatewayPolicyEpoch) < minimumGatewayPolicyEpoch
  )) {
    throw new Error('Signed gateway policy epoch is stale or invalid');
  }

  const application = object(artifact.content.application, 'Signed application');
  const applicationVersion = metadata.application_version;
  if (application.id !== signedApplicationId || application.version !== applicationVersion
    || !Number.isSafeInteger(applicationVersion) || Number(applicationVersion) < 1) {
    throw new Error('Signed application revision metadata is inconsistent');
  }
  if (manifestVersion === 4 && (
    application.listener_protocol !== 'tcp'
    || !Number.isSafeInteger(application.listener_port)
    || Number(application.listener_port) < 1
    || Number(application.listener_port) > 65_535
  )) {
    throw new Error('Signed application frontend listener is invalid');
  }
  const expectedState = application.status === 'published'
    ? 'active'
    : application.status === 'approved' ? 'review' : ['suspended', 'retired'].includes(String(application.status)) ? 'disabled' : null;
  if (deploymentState !== expectedState) throw new Error('Signed application lifecycle and deployment state are inconsistent');
  if (manifestVersion === 4 && deploymentState !== 'disabled') {
    const dns = object(artifact.content.dns, 'Signed DNS record');
    const certificateRequest = object(artifact.content.certificate_request, 'Signed certificate request');
    const virtualService = object(artifact.content.virtual_service, 'Signed virtual service');
    const backendPool = object(artifact.content.backend_pool, 'Signed backend pool');
    const firewall = object(artifact.content.firewall, 'Signed firewall');
    const canonicalApplicationSuffix = String(application.id).replaceAll('-', '_');
    const expectedBackendPoolName = `pool_${canonicalApplicationSuffix}`;
    const expectedVirtualServiceName = `vs_${canonicalApplicationSuffix}_https`;
    if (
      typeof application.vip_address !== 'string'
      || typeof application.fqdn !== 'string'
      || typeof application.certificate_profile !== 'string'
      || typeof application.tls_mode !== 'string'
      || isIP(application.vip_address) !== 4
      || dns.record_type !== 'A'
      || dns.name !== application.fqdn
      || dns.value !== application.vip_address
      || dns.ttl_seconds !== 300
      || certificateRequest.common_name !== application.fqdn
      || !Array.isArray(certificateRequest.subject_alt_names)
      || certificateRequest.subject_alt_names.length !== 1
      || certificateRequest.subject_alt_names[0] !== application.fqdn
      || certificateRequest.profile !== application.certificate_profile
      || certificateRequest.validity_days !== 180
      || certificateRequest.approval_required !== true
      || virtualService.name !== expectedVirtualServiceName
      || virtualService.vip !== application.vip_address
      || virtualService.protocol !== application.listener_protocol
      || virtualService.port !== application.listener_port
      || virtualService.fqdn !== application.fqdn
      || virtualService.tls_mode !== application.tls_mode
      || backendPool.name !== expectedBackendPoolName
      || virtualService.backend_pool !== expectedBackendPoolName
      || !Array.isArray(backendPool.members)
      || backendPool.members.length === 0
    ) {
      throw new Error('Signed deployable configuration does not match a complete application frontend manifest');
    }
    const listenerProtocol = application.listener_protocol;
    if (listenerProtocol !== 'tcp') throw new Error('Signed application frontend listener is invalid');
    const tlsMode = application.tls_mode;
    if (tlsMode !== 'edge_tls' && tlsMode !== 'reencrypt' && tlsMode !== 'mtls') {
      throw new Error('Signed application backend TLS mode is invalid');
    }
    const backendMembers = backendPool.members.map((value) => {
      const member = object(value, 'Signed backend pool member');
      if (typeof member.name !== 'string' || typeof member.host !== 'string'
        || !Number.isSafeInteger(member.port) || (member.protocol !== 'http' && member.protocol !== 'https')) {
        throw new Error('Signed backend pool member is invalid');
      }
      const protocol: 'http' | 'https' = member.protocol === 'http' ? 'http' : 'https';
      return {
        name: member.name,
        host: member.host,
        port: Number(member.port),
        protocol,
      };
    });
    validatePublishedApplicationManifest({
      status: 'published',
      vip_address: String(application.vip_address),
      listener_protocol: listenerProtocol,
      listener_port: Number(application.listener_port),
      backends: backendMembers,
      tls_mode: tlsMode,
    });
    if (!Array.isArray(firewall.rules) || firewall.rules.length !== backendMembers.length) {
      throw new Error('Signed firewall rules do not match the signed backend pool');
    }
    firewall.rules.forEach((value, index) => {
      const rule = object(value, 'Signed firewall rule');
      const backend = backendMembers[index];
      if (!backend) throw new Error('Signed firewall rules do not match the signed backend pool');
      if (
        rule.id !== `FW-APP-${application.id}-${String(index + 1).padStart(3, '0')}`
        || rule.source_object !== 'GRP-STC-PROXY-NODES'
        || rule.destination !== backend.host
        || rule.protocol !== 'tcp'
        || rule.destination_port !== backend.port
        || rule.action !== 'allow'
        || rule.log !== true
      ) {
        throw new Error('Signed firewall rules do not match the signed backend pool');
      }
    });
  }
  if (!Array.isArray(metadata.policy_revision_set) || !Array.isArray(artifact.content.policies)) {
    throw new Error('Signed policy revision metadata is invalid');
  }
  const revisions = new Map<string, { version: number; enabled: boolean }>();
  let enabledRevisionCount = 0;
  for (const value of metadata.policy_revision_set) {
    const revision = object(value, 'Signed policy revision');
    if (typeof revision.id !== 'string' || !Number.isSafeInteger(revision.version) || Number(revision.version) < 1
      || typeof revision.enabled !== 'boolean' || revisions.has(revision.id)) throw new Error('Signed policy revision metadata is invalid');
    if (revision.enabled) enabledRevisionCount += 1;
    revisions.set(revision.id, { version: Number(revision.version), enabled: revision.enabled });
  }
  if (deploymentState !== 'disabled' && artifact.content.policies.length !== enabledRevisionCount) {
    throw new Error('Signed policy content does not match enabled revision set');
  }
  const signedPolicyIds = new Set<string>();
  for (const value of artifact.content.policies) {
    const policy = object(value, 'Signed policy');
    const revision = typeof policy.id === 'string' ? revisions.get(policy.id) : undefined;
    if (typeof policy.id !== 'string' || signedPolicyIds.has(policy.id)
      || !revision || revision.version !== policy.version || (deploymentState !== 'disabled' && !revision.enabled)) {
      throw new Error('Signed policy content does not match enabled revision set');
    }
    signedPolicyIds.add(policy.id);
    const identities = stringArray(policy.allowed_identity_ids, 'Signed policy identity selectors');
    const userGroups = stringArray(policy.allowed_user_groups, 'Signed policy user-group selectors');
    const deviceIds = stringArray(policy.allowed_device_ids, 'Signed policy device selectors');
    const deviceGroups = stringArray(policy.allowed_device_groups, 'Signed policy device-group selectors');
    const principalMode = policy.principal_mode;
    if (policy.effect !== 'allow' && policy.effect !== 'deny') throw new Error('Signed policy effect is invalid');
    if (principalMode !== 'ANY_AUTHENTICATED_ON_DEVICE' && principalMode !== 'SELECTED_IDENTITIES'
      && principalMode !== 'SELECTED_GROUPS' && principalMode !== 'SELECTED_IDENTITIES_OR_GROUPS') {
      throw new Error('Signed policy principal mode is invalid');
    }
    const validatedPrincipalMode = principalMode;
    const allowedSourceZones = stringArray(policy.allowed_source_zones, 'Signed policy source-zone selectors');
    const requiredPosture = policy.required_posture;
    if (requiredPosture !== null && requiredPosture !== 'compliant' && requiredPosture !== 'noncompliant' && requiredPosture !== 'unknown') {
      throw new Error('Signed policy required posture is invalid');
    }
    const coherentPrincipal = (
      (validatedPrincipalMode === 'ANY_AUTHENTICATED_ON_DEVICE' && identities.length === 0 && userGroups.length === 0)
      || (validatedPrincipalMode === 'SELECTED_IDENTITIES' && identities.length > 0 && userGroups.length === 0)
      || (validatedPrincipalMode === 'SELECTED_GROUPS' && identities.length === 0 && userGroups.length > 0)
      || (validatedPrincipalMode === 'SELECTED_IDENTITIES_OR_GROUPS' && identities.length > 0 && userGroups.length > 0)
    );
    if (!coherentPrincipal) throw new Error('Signed policy principal selectors are incoherent');
    if (policy.effect === 'allow' && deviceIds.length === 0 && deviceGroups.length === 0) {
      throw new Error('Signed allow policy has no device target');
    }
    validatePolicyForWrite({
      effect: policy.effect,
      principal_mode: validatedPrincipalMode,
      allowed_identity_ids: identities,
      allowed_user_groups: userGroups,
      allowed_device_ids: deviceIds,
      allowed_device_groups: deviceGroups,
      allowed_source_zones: allowedSourceZones,
      required_posture: requiredPosture,
      conditions: policyConditions(policy.conditions),
    });
  }
  if (deploymentState === 'disabled') {
    const backendPool = object(artifact.content.backend_pool, 'Disable tombstone backend pool');
    const firewall = object(artifact.content.firewall, 'Disable tombstone firewall');
    if (artifact.content.dns !== null || artifact.content.virtual_service !== null || artifact.content.certificate_request !== null
      || artifact.content.policies.length !== 0 || !Array.isArray(backendPool.members) || backendPool.members.length !== 0
      || !Array.isArray(firewall.rules) || firewall.rules.length !== 0) {
      throw new Error('Disable tombstone contains active configuration');
    }
  }

  const issuedAt = new Date(String(metadata.issued_at));
  const validUntil = new Date(String(metadata.valid_until));
  if (Number.isNaN(issuedAt.getTime()) || Number.isNaN(validUntil.getTime()) || validUntil <= issuedAt
    || validUntil.getTime() - issuedAt.getTime() > ARTIFACT_APPLY_WINDOW_SECONDS * 1000
    || verificationTime < issuedAt || verificationTime >= validUntil) {
    throw new Error('Artifact is not within its signed application window');
  }

  if (!checkOnly && statePath) {
    if (existsSync(statePath)) {
      const stateStat = lstatSync(statePath);
      if (stateStat.isSymbolicLink() || !stateStat.isFile()) throw new Error('Verification state must be a regular non-symlink file');
      if (process.platform !== 'win32' && (stateStat.mode & 0o077) !== 0) {
        throw new Error('Verification state file must not grant group or other permissions');
      }
    }
    const candidateLockFile = `${statePath}.lock`;
    closeSync(openSync(candidateLockFile, 'wx', 0o600));
    ownedLockFile = candidateLockFile;
    const state: VerificationState = existsSync(statePath)
      ? JSON.parse(readFileSync(statePath, 'utf8')) as VerificationState
      : { format: 1, applications: {} };
    if (state.format !== 1 || !state.applications || typeof state.applications !== 'object' || Array.isArray(state.applications)) {
      throw new Error('Verification state file is invalid');
    }
    const previous = state.applications[artifact.application_id];
    if (previous && (!Number.isSafeInteger(previous.generation) || previous.generation < 1 || !/^[a-f0-9]{64}$/u.test(previous.sha256))) {
      throw new Error('Verification state entry is invalid');
    }
    if (previous && artifact.generation <= previous.generation) throw new Error('Artifact replay or downgrade detected');
    state.applications[artifact.application_id] = {
      generation: artifact.generation, sha256: artifact.sha256, verified_at: new Date().toISOString(),
    };
    const temporary = `${statePath}.tmp.${process.pid}`;
    writeFileSync(temporary, `${JSON.stringify(state, null, 2)}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    renameSync(temporary, statePath);
  }

  process.stdout.write(`${JSON.stringify({
    valid: true,
    digest_valid: true,
    signature_valid: true,
    signature_algorithm: artifact.signature_algorithm,
    key_id: artifact.signing_key_id,
    application_id: artifact.application_id,
    generation: artifact.generation,
    gateway_policy_epoch: signedGatewayPolicyEpoch,
    deployment_state: deploymentState,
    state_updated: !checkOnly,
  })}\n`);
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
} finally {
  if (ownedLockFile && existsSync(ownedLockFile)) {
    try { unlinkSync(ownedLockFile); } catch { /* preserve the original verification result */ }
  }
}
