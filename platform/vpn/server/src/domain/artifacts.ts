import { createPrivateKey, sign, verify } from 'node:crypto';
import { canonicalJson, sha256 } from '../audit/canonical.js';
import { DomainError } from '../errors.js';
import type { Application, JsonObject, Policy } from '../types.js';
import { validatePublishedApplicationManifest } from './application-manifest.js';
import { validatePolicyForWrite } from './policy.js';
import {
  createSignedEnvelopeV2,
  type Ed25519SigningKey,
  type MlDsa65Provider,
  type SignedEnvelopeV2,
  type VerifySignedEnvelopeV2Input,
  verifySignedEnvelopeV2,
} from './signed-envelope-v2.js';

export interface GeneratedBundle {
  content: JsonObject;
  sha256: string;
  signature: string;
  signature_algorithm: 'Ed25519';
  signing_key_id: string;
}

export type ApplicationBundleDeploymentState = 'review' | 'active' | 'disabled';

export interface ApplicationBundleReleasePayload extends JsonObject {
  schemaVersion: 1;
  artifactKind: 'application_bundle';
  artifactId: string;
  applicationId: string;
  applicationVersion: number;
  deploymentState: ApplicationBundleDeploymentState;
  gatewayPolicyEpoch: number;
  contentSha256: string;
  content: JsonObject;
  validFrom: string;
  validUntil: string;
}

export interface GeneratedBundleV2 {
  content: JsonObject;
  sha256: string;
  envelope: SignedEnvelopeV2<ApplicationBundleReleasePayload>;
  signature_algorithm: 'SignedEnvelopeV2';
  signing_key_id: string;
}

export interface BundleSigningOptions {
  privateKeyPem: string;
  keyId: string;
  artifactId: string;
  generation: number;
  gatewayPolicyEpoch: number;
  issuedAt: string;
  validUntil: string;
}

export interface BundleSigningV2Options {
  ed25519: Ed25519SigningKey;
  mlDsa65: {
    keyId: string;
    provider: MlDsa65Provider;
  };
  artifactId: string;
  generation: number;
  previousGeneration?: number | null;
  gatewayPolicyEpoch: number;
  issuedAt: string;
  validUntil: string;
}

export interface VerifiedApplicationBundleV2 {
  envelope: SignedEnvelopeV2<ApplicationBundleReleasePayload>;
  content: JsonObject;
  sha256: string;
  signing_key_id: string;
  generation: number;
  application_id: string;
  gateway_policy_epoch: number;
  deployment_state: ApplicationBundleDeploymentState;
}

export const ARTIFACT_APPLY_WINDOW_SECONDS = 3600;
const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/u;

export function generateApplicationBundle(application: Application, policies: Policy[], signing: BundleSigningOptions): GeneratedBundle {
  const content = buildApplicationBundleContent(application, policies, signing.keyId, signing);
  const canonical = canonicalJson(content);
  const digest = sha256(canonical);
  const signature = sign(null, Buffer.from(canonical), createPrivateKey(signing.privateKeyPem)).toString('base64url');
  return {
    content,
    sha256: digest,
    signature,
    signature_algorithm: 'Ed25519',
    signing_key_id: signing.keyId,
  };
}

export function generateApplicationBundleV2(
  application: Application,
  policies: Policy[],
  signing: BundleSigningV2Options,
): GeneratedBundleV2 {
  const content = buildApplicationBundleContent(application, policies, signing.ed25519.keyId, signing);
  const digest = sha256(canonicalJson(content));
  const artifactMetadata = content.artifact as JsonObject;
  const deploymentState = applicationBundleDeploymentState(artifactMetadata.deployment_state);
  const payload: ApplicationBundleReleasePayload = {
    schemaVersion: 1,
    artifactKind: 'application_bundle',
    artifactId: signing.artifactId,
    applicationId: application.id,
    applicationVersion: application.version,
    deploymentState,
    gatewayPolicyEpoch: signing.gatewayPolicyEpoch,
    contentSha256: digest,
    content,
    validFrom: new Date(signing.issuedAt).toISOString(),
    validUntil: new Date(signing.validUntil).toISOString(),
  };
  const envelope = createSignedEnvelopeV2({
    context: 'release',
    generation: signing.generation,
    previousGeneration: signing.previousGeneration ?? null,
    issuedAt: payload.validFrom,
    payload,
    ed25519: signing.ed25519,
    mlDsa65: signing.mlDsa65,
  });
  return {
    content,
    sha256: digest,
    envelope,
    signature_algorithm: 'SignedEnvelopeV2',
    signing_key_id: signing.ed25519.keyId,
  };
}

export function verifyApplicationBundleV2(
  value: unknown,
  input: Omit<VerifySignedEnvelopeV2Input, 'expectedContext'>,
): VerifiedApplicationBundleV2 {
  const verified = verifySignedEnvelopeV2<ApplicationBundleReleasePayload>(value, {
    ...input,
    expectedContext: 'release',
  });
  const payload = parseApplicationBundleReleasePayload(verified.envelope.payload);
  const artifactMetadata = object(payload.content.artifact, 'Signed release artifact metadata');
  const application = object(payload.content.application, 'Signed release application');
  if (
    artifactMetadata.id !== payload.artifactId
    || artifactMetadata.application_id !== payload.applicationId
    || artifactMetadata.generation !== verified.envelope.generation
    || artifactMetadata.application_version !== payload.applicationVersion
    || artifactMetadata.gateway_policy_epoch !== payload.gatewayPolicyEpoch
    || artifactMetadata.deployment_state !== payload.deploymentState
    || application.id !== payload.applicationId
    || application.version !== payload.applicationVersion
  ) {
    throw new Error('SignedEnvelopeV2 release payload does not match its application bundle metadata');
  }
  if (sha256(canonicalJson(payload.content)) !== payload.contentSha256) {
    throw new Error('SignedEnvelopeV2 release content digest mismatch');
  }
  const issuedAt = new Date(payload.validFrom);
  const validUntil = new Date(payload.validUntil);
  if (
    Number.isNaN(issuedAt.getTime())
    || Number.isNaN(validUntil.getTime())
    || validUntil <= issuedAt
    || validUntil.getTime() - issuedAt.getTime() > ARTIFACT_APPLY_WINDOW_SECONDS * 1000
  ) {
    throw new Error('SignedEnvelopeV2 release validity window is invalid');
  }
  return {
    envelope: verified.envelope,
    content: payload.content,
    sha256: payload.contentSha256,
    signing_key_id: verified.ed25519KeyId,
    generation: verified.envelope.generation,
    application_id: payload.applicationId,
    gateway_policy_epoch: payload.gatewayPolicyEpoch,
    deployment_state: payload.deploymentState,
  };
}

function buildApplicationBundleContent(
  application: Application,
  policies: Policy[],
  signingKeyId: string,
  signing: Pick<BundleSigningOptions, 'artifactId' | 'generation' | 'gatewayPolicyEpoch' | 'issuedAt' | 'validUntil'>,
): JsonObject {
  if (!['approved', 'published', 'suspended', 'retired'].includes(application.status)) {
    throw new DomainError('APPLICATION_NOT_APPROVED', 'Artifacts require an approved, published, suspended, or retired application', 409);
  }
  const deploymentState = application.status === 'published'
    ? 'active'
    : application.status === 'approved' ? 'review' : 'disabled';
  if (deploymentState !== 'disabled') {
    try {
      validatePublishedApplicationManifest({ ...application, status: 'published' });
    } catch (error) {
      if (error instanceof DomainError) {
        throw new DomainError(
          'APPLICATION_FRONTEND_MANIFEST_INVALID',
          `Active and review artifacts require ${error.message.replace(/^Published applications require\s+/u, '')}`,
          422,
        );
      }
      throw error;
    }
  }
  const issuedAt = new Date(signing.issuedAt);
  const validUntil = new Date(signing.validUntil);
  if (!Number.isSafeInteger(signing.generation) || signing.generation < 1
    || !Number.isSafeInteger(signing.gatewayPolicyEpoch) || signing.gatewayPolicyEpoch < 1
    || Number.isNaN(issuedAt.getTime()) || Number.isNaN(validUntil.getTime())
    || validUntil <= issuedAt || validUntil.getTime() - issuedAt.getTime() > ARTIFACT_APPLY_WINDOW_SECONDS * 1000) {
    throw new Error('Artifact generation metadata is invalid');
  }

  const applicationPolicies = policies
    .filter((policy) => policy.application_id === application.id)
    .sort((left, right) => right.priority - left.priority || (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));
  const enabledPolicies = deploymentState === 'disabled' ? [] : applicationPolicies.filter((policy) => policy.enabled);
  for (const policy of enabledPolicies) {
    validatePolicyForWrite(policy);
  }
  const content = {
    manifest_version: 4,
    artifact: {
      id: signing.artifactId,
      generation: signing.generation,
      issued_at: issuedAt.toISOString(),
      valid_until: validUntil.toISOString(),
      signing_key_id: signingKeyId,
      application_id: application.id,
      application_version: application.version,
      gateway_policy_epoch: signing.gatewayPolicyEpoch,
      deployment_state: deploymentState,
      policy_revision_set: applicationPolicies.map((policy) => ({ id: policy.id, version: policy.version, enabled: policy.enabled })),
    },
    application: {
      id: application.id,
      version: application.version,
      status: application.status,
      name: application.name,
      fqdn: application.fqdn,
      vip_address: application.vip_address,
      listener_protocol: application.listener_protocol,
      listener_port: application.listener_port,
      tls_mode: application.tls_mode,
      certificate_profile: application.certificate_profile,
      criticality: application.criticality,
      logging_profile: application.logging_profile,
    },
    dns: deploymentState === 'disabled' ? null : {
      record_type: 'A',
      name: application.fqdn,
      value: application.vip_address,
      ttl_seconds: 300,
    },
    certificate_request: deploymentState === 'disabled' ? null : {
      common_name: application.fqdn,
      subject_alt_names: [application.fqdn],
      profile: application.certificate_profile,
      validity_days: 180,
      approval_required: true,
    },
    virtual_service: deploymentState === 'disabled' ? null : {
      name: `vs_${application.id.replaceAll('-', '_')}_https`,
      vip: application.vip_address,
      protocol: application.listener_protocol,
      port: application.listener_port,
      fqdn: application.fqdn,
      tls_mode: application.tls_mode,
      backend_pool: `pool_${application.id.replaceAll('-', '_')}`,
    },
    backend_pool: {
      name: `pool_${application.id.replaceAll('-', '_')}`,
      members: (deploymentState === 'disabled' ? [] : application.backends).map((backend) => ({
        name: backend.name,
        host: backend.host,
        port: backend.port,
        protocol: backend.protocol,
        health_check_path: backend.health_check_path ?? '/',
      })),
    },
    firewall: {
      default_action: 'deny',
      rules: (deploymentState === 'disabled' ? [] : application.backends).map((backend, index) => ({
        id: `FW-APP-${application.id}-${String(index + 1).padStart(3, '0')}`,
        source_object: 'GRP-STC-PROXY-NODES',
        destination: backend.host,
        protocol: 'tcp',
        destination_port: backend.port,
        action: 'allow',
        log: true,
      })),
    },
    policies: enabledPolicies.map((policy) => ({
      id: policy.id,
      version: policy.version,
      name: policy.name,
      effect: policy.effect,
      priority: policy.priority,
      principal_mode: policy.principal_mode,
      allowed_identity_ids: policy.allowed_identity_ids,
      allowed_user_groups: policy.allowed_user_groups,
      allowed_device_ids: policy.allowed_device_ids,
      allowed_device_groups: policy.allowed_device_groups,
      allowed_source_zones: policy.allowed_source_zones,
      required_posture: policy.required_posture,
      require_mfa: policy.require_mfa,
      session_ttl_seconds: policy.session_ttl_seconds,
      conditions: policy.conditions,
    })),
  };
  return content as unknown as JsonObject;
}

export function verifyApplicationBundle(content: JsonObject, signature: string, publicKeyPem: string): boolean {
  try {
    return verify(null, Buffer.from(canonicalJson(content)), publicKeyPem, Buffer.from(signature, 'base64url'));
  } catch {
    return false;
  }
}

function parseApplicationBundleReleasePayload(value: JsonObject): ApplicationBundleReleasePayload {
  exactKeys(value, [
    'applicationId',
    'applicationVersion',
    'artifactId',
    'artifactKind',
    'content',
    'contentSha256',
    'deploymentState',
    'gatewayPolicyEpoch',
    'schemaVersion',
    'validFrom',
    'validUntil',
  ], 'SignedEnvelopeV2 release payload');
  if (value.schemaVersion !== 1 || value.artifactKind !== 'application_bundle') {
    throw new Error('SignedEnvelopeV2 release payload format is invalid');
  }
  if (typeof value.artifactId !== 'string' || typeof value.applicationId !== 'string') {
    throw new Error('SignedEnvelopeV2 release payload identity is invalid');
  }
  const applicationVersion = value.applicationVersion;
  if (typeof applicationVersion !== 'number' || !Number.isSafeInteger(applicationVersion) || applicationVersion < 1) {
    throw new Error('SignedEnvelopeV2 release application version is invalid');
  }
  applicationBundleDeploymentState(value.deploymentState);
  const gatewayPolicyEpoch = value.gatewayPolicyEpoch;
  if (typeof gatewayPolicyEpoch !== 'number' || !Number.isSafeInteger(gatewayPolicyEpoch) || gatewayPolicyEpoch < 1) {
    throw new Error('SignedEnvelopeV2 release gateway policy epoch is invalid');
  }
  if (typeof value.contentSha256 !== 'string' || !SHA256_HEX_PATTERN.test(value.contentSha256)) {
    throw new Error('SignedEnvelopeV2 release content digest is invalid');
  }
  object(value.content, 'SignedEnvelopeV2 release content');
  isoInstant(value.validFrom, 'SignedEnvelopeV2 release validFrom');
  isoInstant(value.validUntil, 'SignedEnvelopeV2 release validUntil');
  return value as ApplicationBundleReleasePayload;
}

function applicationBundleDeploymentState(value: unknown): ApplicationBundleDeploymentState {
  if (value !== 'review' && value !== 'active' && value !== 'disabled') {
    throw new Error('SignedEnvelopeV2 release deployment state is invalid');
  }
  return value;
}

function object(value: unknown, label: string): JsonObject {
  if (!value || Array.isArray(value) || typeof value !== 'object') throw new Error(`${label} is invalid`);
  return value as JsonObject;
}

function isoInstant(value: unknown, label: string): string {
  if (typeof value !== 'string') throw new Error(`${label} is invalid`);
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) throw new Error(`${label} is invalid`);
  return value;
}

function exactKeys(value: object, keys: readonly string[], label: string): void {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new Error(`${label} contains unexpected members`);
  }
}
