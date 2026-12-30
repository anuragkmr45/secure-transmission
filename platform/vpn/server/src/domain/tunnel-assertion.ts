import { createHash, randomUUID } from 'node:crypto';
import {
  importPKCS8,
  importSPKI,
  jwtVerify,
  SignJWT,
  errors as joseErrors,
  type JWTPayload,
} from 'jose';
import { canonicalJson } from '../audit/canonical.js';
import { DomainError } from '../errors.js';
import type { JsonObject } from '../types.js';
import {
  isUsableIpv4HostInCidr,
  parseIpv4Cidr,
} from './ipv4-cidr.js';
import {
  createSignedEnvelopeV2,
  verifySignedEnvelopeV2,
  type MlDsa65Provider,
  type SignedEnvelopeV2,
} from './signed-envelope-v2.js';

const ASSERTION_ISSUER = 'secure-transmission-session-broker';
const ASSERTION_TYPE = 'st+tunnel-assertion';
const ASSERTION_ALGORITHM = 'EdDSA';
const ASSERTION_V2_TOKEN_PREFIX = 'stv2';
const ASSERTION_V2_CONTEXT = 'tunnel_assertion';
const ASSERTION_V2_SCHEMA_VERSION = 1;
const DEFAULT_LIFETIME_SECONDS = 120;
const MAX_LIFETIME_SECONDS = 120;
const CLOCK_TOLERANCE_SECONDS = 5;

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]{43,171}$/u;
const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/u;
// ML-DSA-65 signatures are 3309 bytes before base64url and the outer envelope.
// Keep the complete ASCII token bounded while allowing actual dual signatures.
const V2_TOKEN_PATTERN = /^stv2\.[A-Za-z0-9_-]{128,32763}$/u;
const MAX_ASSERTION_TOKEN_BYTES = 32 * 1024;

export interface TunnelAssertionSigningProfile {
  privateKeyPem: string;
  publicKeyPem: string;
  keyId: string;
}

export interface TunnelAssertionSignedEnvelopeV2IssueProfile {
  mlDsa65KeyId: string;
  mlDsa65Provider: MlDsa65Provider;
  previousGeneration?: number | null;
}

export interface TunnelAssertionSignedEnvelopeV2VerificationProfile {
  mlDsa65Provider: MlDsa65Provider;
  acceptedMlDsa65KeyIds: readonly string[];
  minimumGenerationExclusive?: number;
}

export type TunnelAssertionVerificationProfile =
  Pick<TunnelAssertionSigningProfile, 'publicKeyPem' | 'keyId'> & {
    acceptanceMode?: 'migration' | 'ga';
    signedEnvelopeV2?: TunnelAssertionSignedEnvelopeV2VerificationProfile | null;
  };

export interface TunnelAssertionIssueInput {
  userId: string;
  userAuthEpoch: number;
  deviceId: string;
  applicationId: string;
  certificateThumbprintSha256: string;
  tunnelInstanceId: string;
  clientNonce: string;
  gatewayId: string;
  mfaAuthTime: Date;
  authenticationMethods: string[];
  policyGeneration: number;
  sourceZone: string;
  protectedNetworks: string[];
  protectedDnsServers: string[];
  lifetimeSeconds?: number;
}

export interface TunnelAssertionVerificationBinding {
  gatewayId: string;
  deviceId: string;
  applicationId: string;
  certificateThumbprintSha256: string;
  tunnelInstanceId: string;
  clientNonce: string;
  protectedNetworks: string[];
  protectedDnsServers: string[];
}

export interface VerifiedTunnelAssertion {
  assertionId: string;
  userId: string;
  userAuthEpoch: number;
  deviceId: string;
  applicationId: string;
  certificateThumbprintSha256: string;
  tunnelInstanceId: string;
  gatewayId: string;
  mfaAuthTime: string;
  authenticationMethods: string[];
  policyGeneration: number;
  sourceZone: string;
  protectedNetworks: string[];
  protectedDnsServers: string[];
  issuedAt: string;
  expiresAt: string;
}

interface TunnelAssertionV2Payload extends JsonObject {
  schemaVersion: number;
  issuer: string;
  assertionId: string;
  userId: string;
  userAuthEpoch: number;
  deviceId: string;
  applicationId: string;
  certificateThumbprintSha256: string;
  tunnelInstanceId: string;
  clientNonceSha256: string;
  gatewayId: string;
  mfaAuthTime: string;
  authenticationMethods: string[];
  policyGeneration: number;
  sourceZone: string;
  protectedNetworks: string[];
  protectedDnsServers: string[];
  issuedAt: string;
  notBefore: string;
  expiresAt: string;
}

interface PrivateTunnelClaims extends JWTPayload {
  user_auth_epoch: number;
  device_id: string;
  application_id: string;
  certificate_thumbprint_sha256: string;
  tunnel_instance_id: string;
  client_nonce_sha256: string;
  mfa_auth_time: number;
  amr: string[];
  policy_generation: number;
  source_zone: string;
  protected_networks: string[];
  protected_dns_servers: string[];
}

function requireUuid(value: string, name: string): void {
  if (!UUID_PATTERN.test(value)) throw new DomainError('INVALID_TUNNEL_ASSERTION_INPUT', `${name} must be a UUID`, 422);
}

function requireSafePositiveInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION_INPUT', `${name} must be a positive safe integer`, 422);
  }
}

export function normalizeCertificateThumbprintSha256(value: string): string {
  const normalized = value.replaceAll(':', '').toLowerCase();
  if (!SHA256_HEX_PATTERN.test(normalized)) {
    throw new DomainError(
      'INVALID_TUNNEL_ASSERTION_INPUT',
      'certificateThumbprintSha256 must contain exactly one SHA-256 thumbprint',
      422,
    );
  }
  return normalized;
}

function requireNonce(value: string): void {
  if (!BASE64URL_PATTERN.test(value)) {
    throw new DomainError(
      'INVALID_TUNNEL_ASSERTION_INPUT',
      'clientNonce must be 32 to 128 bytes encoded as unpadded base64url',
      422,
    );
  }
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.byteLength < 32 || decoded.byteLength > 128 || decoded.toString('base64url') !== value) {
    throw new DomainError(
      'INVALID_TUNNEL_ASSERTION_INPUT',
      'clientNonce must be 32 to 128 bytes encoded as unpadded base64url',
      422,
    );
  }
}

export function tunnelClientNonceDigest(value: string): string {
  requireNonce(value);
  return createHash('sha256').update(Buffer.from(value, 'base64url')).digest('base64url');
}

function requireGatewayId(value: string): void {
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/u.test(value)) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION_INPUT', 'gatewayId is invalid', 422);
  }
}

function requireSourceZone(value: string, verifyMode = false): void {
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/u.test(value)) {
    throw verifyMode
      ? new DomainError('INVALID_TUNNEL_ASSERTION', 'Tunnel assertion source zone is invalid', 401)
      : new DomainError('INVALID_TUNNEL_ASSERTION_INPUT', 'sourceZone is invalid', 422);
  }
}

function authenticationMethodError(message: string, verifyMode: boolean): DomainError {
  return verifyMode
    ? new DomainError('INVALID_TUNNEL_ASSERTION', message, 401)
    : new DomainError('INVALID_TUNNEL_ASSERTION_INPUT', message, 422);
}

function normalizeAuthenticationMethods(value: string[], verifyMode = false): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > 8) {
    throw new DomainError('MFA_REQUIRED', 'Verified authentication methods are required', 403);
  }
  if (value.some((method) => !/^[a-z0-9][a-z0-9_-]{1,31}$/u.test(method))) {
    throw authenticationMethodError('authenticationMethods contains an invalid value', verifyMode);
  }
  const unique = [...new Set(value)];
  if (unique.length !== value.length) {
    throw authenticationMethodError('authenticationMethods must not contain duplicates', verifyMode);
  }
  if (!value.includes('otp') && !value.includes('totp')) {
    throw new DomainError('MFA_REQUIRED', 'A verified TOTP authentication method is required', 403);
  }
  return unique.sort();
}

function normalizeProtectedInfrastructure(
  protectedNetworks: unknown,
  protectedDnsServers: unknown,
  verifyMode = false,
): { protectedNetworks: string[]; protectedDnsServers: string[] } {
  const invalid = (): never => {
    throw new DomainError(
      verifyMode ? 'INVALID_TUNNEL_ASSERTION' : 'INVALID_TUNNEL_ASSERTION_INPUT',
      'Tunnel assertion protected DNS infrastructure must contain one canonical IPv4 network and one in-network resolver',
      verifyMode ? 401 : 422,
    );
  };
  if (
    !Array.isArray(protectedNetworks)
    || protectedNetworks.length !== 1
    || typeof protectedNetworks[0] !== 'string'
    || !Array.isArray(protectedDnsServers)
    || protectedDnsServers.length !== 1
    || typeof protectedDnsServers[0] !== 'string'
  ) {
    return invalid();
  }
  try {
    const network = parseIpv4Cidr(protectedNetworks[0]);
    if (
      network.canonical !== protectedNetworks[0]
      || network.prefix < 16
      || network.prefix > 30
      || !isUsableIpv4HostInCidr(protectedDnsServers[0], network)
      || protectedDnsServers[0].split('.').map((part) => String(Number(part))).join('.')
        !== protectedDnsServers[0]
    ) {
      return invalid();
    }
    return {
      protectedNetworks: [network.canonical],
      protectedDnsServers: [protectedDnsServers[0]],
    };
  } catch (error) {
    if (error instanceof DomainError) throw error;
    return invalid();
  }
}

function validateIssueInput(input: TunnelAssertionIssueInput, now: Date): {
  thumbprint: string;
  nonceSha256: string;
  lifetimeSeconds: number;
  mfaAuthTimeSeconds: number;
  protectedNetworks: string[];
  protectedDnsServers: string[];
} {
  requireUuid(input.userId, 'userId');
  requireUuid(input.deviceId, 'deviceId');
  requireUuid(input.applicationId, 'applicationId');
  requireUuid(input.tunnelInstanceId, 'tunnelInstanceId');
  requireSafePositiveInteger(input.userAuthEpoch, 'userAuthEpoch');
  requireSafePositiveInteger(input.policyGeneration, 'policyGeneration');
  requireGatewayId(input.gatewayId);
  requireSourceZone(input.sourceZone);
  normalizeAuthenticationMethods(input.authenticationMethods);
  const protectedInfrastructure = normalizeProtectedInfrastructure(
    input.protectedNetworks,
    input.protectedDnsServers,
  );

  const lifetimeSeconds = input.lifetimeSeconds ?? DEFAULT_LIFETIME_SECONDS;
  if (!Number.isInteger(lifetimeSeconds) || lifetimeSeconds < 30 || lifetimeSeconds > MAX_LIFETIME_SECONDS) {
    throw new DomainError(
      'INVALID_TUNNEL_ASSERTION_INPUT',
      `lifetimeSeconds must be between 30 and ${MAX_LIFETIME_SECONDS}`,
      422,
    );
  }

  const mfaAuthTimeSeconds = Math.floor(input.mfaAuthTime.getTime() / 1000);
  const nowSeconds = Math.floor(now.getTime() / 1000);
  if (!Number.isSafeInteger(mfaAuthTimeSeconds) || mfaAuthTimeSeconds > nowSeconds + CLOCK_TOLERANCE_SECONDS) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION_INPUT', 'mfaAuthTime is invalid or in the future', 422);
  }

  return {
    thumbprint: normalizeCertificateThumbprintSha256(input.certificateThumbprintSha256),
    nonceSha256: tunnelClientNonceDigest(input.clientNonce),
    lifetimeSeconds,
    mfaAuthTimeSeconds,
    ...protectedInfrastructure,
  };
}

export async function issueTunnelAssertion(
  input: TunnelAssertionIssueInput,
  profile: TunnelAssertionSigningProfile,
  now = new Date(),
): Promise<{ token: string; assertionId: string; issuedAt: string; expiresAt: string }> {
  const validated = validateIssueInput(input, now);
  const assertionId = randomUUID();
  const issuedAtSeconds = Math.floor(now.getTime() / 1000);
  const expiresAtSeconds = issuedAtSeconds + validated.lifetimeSeconds;
  const privateKey = await importPKCS8(profile.privateKeyPem, ASSERTION_ALGORITHM);

  const token = await new SignJWT({
    user_auth_epoch: input.userAuthEpoch,
    device_id: input.deviceId,
    application_id: input.applicationId,
    certificate_thumbprint_sha256: validated.thumbprint,
    tunnel_instance_id: input.tunnelInstanceId,
    client_nonce_sha256: validated.nonceSha256,
    mfa_auth_time: validated.mfaAuthTimeSeconds,
    amr: normalizeAuthenticationMethods(input.authenticationMethods),
    policy_generation: input.policyGeneration,
    source_zone: input.sourceZone,
    protected_networks: validated.protectedNetworks,
    protected_dns_servers: validated.protectedDnsServers,
  } satisfies PrivateTunnelClaims)
    .setProtectedHeader({ alg: ASSERTION_ALGORITHM, kid: profile.keyId, typ: ASSERTION_TYPE })
    .setIssuer(ASSERTION_ISSUER)
    .setAudience(input.gatewayId)
    .setSubject(input.userId)
    .setJti(assertionId)
    .setIssuedAt(issuedAtSeconds)
    .setNotBefore(issuedAtSeconds)
    .setExpirationTime(expiresAtSeconds)
    .sign(privateKey);

  return {
    token,
    assertionId,
    issuedAt: new Date(issuedAtSeconds * 1000).toISOString(),
    expiresAt: new Date(expiresAtSeconds * 1000).toISOString(),
  };
}

export async function issueTunnelAssertionV2(
  input: TunnelAssertionIssueInput,
  profile: TunnelAssertionSigningProfile & {
    signedEnvelopeV2: TunnelAssertionSignedEnvelopeV2IssueProfile;
  },
  now = new Date(),
): Promise<{ token: string; assertionId: string; issuedAt: string; expiresAt: string }> {
  const validated = validateIssueInput(input, now);
  const assertionId = randomUUID();
  const issuedAtSeconds = Math.floor(now.getTime() / 1000);
  const expiresAtSeconds = issuedAtSeconds + validated.lifetimeSeconds;
  const issuedAt = new Date(issuedAtSeconds * 1000).toISOString();
  const expiresAt = new Date(expiresAtSeconds * 1000).toISOString();
  const payload: TunnelAssertionV2Payload = {
    schemaVersion: ASSERTION_V2_SCHEMA_VERSION,
    issuer: ASSERTION_ISSUER,
    assertionId,
    userId: input.userId,
    userAuthEpoch: input.userAuthEpoch,
    deviceId: input.deviceId,
    applicationId: input.applicationId,
    certificateThumbprintSha256: validated.thumbprint,
    tunnelInstanceId: input.tunnelInstanceId,
    clientNonceSha256: validated.nonceSha256,
    gatewayId: input.gatewayId,
    mfaAuthTime: new Date(validated.mfaAuthTimeSeconds * 1000).toISOString(),
    authenticationMethods: normalizeAuthenticationMethods(input.authenticationMethods),
    policyGeneration: input.policyGeneration,
    sourceZone: input.sourceZone,
    protectedNetworks: validated.protectedNetworks,
    protectedDnsServers: validated.protectedDnsServers,
    issuedAt,
    notBefore: issuedAt,
    expiresAt,
  };
  const envelope = createSignedEnvelopeV2({
    context: ASSERTION_V2_CONTEXT,
    generation: input.policyGeneration,
    previousGeneration: profile.signedEnvelopeV2.previousGeneration ?? null,
    issuedAt,
    payload,
    ed25519: {
      keyId: profile.keyId,
      privateKeyPem: profile.privateKeyPem,
    },
    mlDsa65: {
      keyId: profile.signedEnvelopeV2.mlDsa65KeyId,
      provider: profile.signedEnvelopeV2.mlDsa65Provider,
    },
  });
  const token = encodeTunnelAssertionV2Envelope(envelope);
  if (Buffer.byteLength(token, 'utf8') > MAX_ASSERTION_TOKEN_BYTES) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION_INPUT', 'SignedEnvelopeV2 tunnel assertion is too large', 422);
  }
  return {
    token,
    assertionId,
    issuedAt,
    expiresAt,
  };
}

export function isTunnelAssertionV2Token(token: string): boolean {
  return V2_TOKEN_PATTERN.test(token);
}

export function encodeTunnelAssertionV2Envelope(envelope: SignedEnvelopeV2): string {
  return `${ASSERTION_V2_TOKEN_PREFIX}.${Buffer.from(canonicalJson(envelope), 'utf8').toString('base64url')}`;
}

export function decodeTunnelAssertionV2Envelope(token: string): SignedEnvelopeV2 {
  if (!isTunnelAssertionV2Token(token)) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion has an invalid token shape', 401);
  }
  const encoded = token.slice(`${ASSERTION_V2_TOKEN_PREFIX}.`.length);
  let text: string;
  try {
    const bytes = Buffer.from(encoded, 'base64url');
    if (
      bytes.byteLength === 0
      || bytes.byteLength > MAX_ASSERTION_TOKEN_BYTES
      || bytes.toString('base64url') !== encoded
    ) {
      throw new Error('invalid encoded assertion');
    }
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion is not canonical base64url UTF-8', 401);
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion is not valid JSON', 401);
  }
  if (canonicalJson(value) !== text) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion is not canonical JSON', 401);
  }
  return value as SignedEnvelopeV2;
}

function requiredString(payload: JWTPayload, claim: keyof PrivateTunnelClaims): string {
  const value = payload[claim];
  if (typeof value !== 'string' || value.length === 0) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', `Tunnel assertion claim ${String(claim)} is invalid`, 401);
  }
  return value;
}

function requiredInteger(payload: JWTPayload, claim: keyof PrivateTunnelClaims): number {
  const value = payload[claim];
  if (!Number.isSafeInteger(value) || Number(value) <= 0) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', `Tunnel assertion claim ${String(claim)} is invalid`, 401);
  }
  return Number(value);
}

export async function verifyTunnelAssertion(
  token: string,
  profile: TunnelAssertionVerificationProfile,
  binding: TunnelAssertionVerificationBinding,
  now = new Date(),
): Promise<VerifiedTunnelAssertion> {
  if (typeof token === 'string' && token.startsWith(`${ASSERTION_V2_TOKEN_PREFIX}.`)) {
    return verifyTunnelAssertionV2(token, profile, binding, now);
  }
  if (profile.acceptanceMode === 'ga') {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'Production GA requires SignedEnvelopeV2 tunnel assertions', 401);
  }
  requireGatewayId(binding.gatewayId);
  requireUuid(binding.deviceId, 'deviceId');
  requireUuid(binding.applicationId, 'applicationId');
  requireUuid(binding.tunnelInstanceId, 'tunnelInstanceId');
  const expectedThumbprint = normalizeCertificateThumbprintSha256(binding.certificateThumbprintSha256);
  const expectedNonceDigest = tunnelClientNonceDigest(binding.clientNonce);
  const expectedInfrastructure = normalizeProtectedInfrastructure(
    binding.protectedNetworks,
    binding.protectedDnsServers,
  );
  const publicKey = await importSPKI(profile.publicKeyPem, ASSERTION_ALGORITHM);

  let payload: JWTPayload;
  try {
    const verified = await jwtVerify(token, publicKey, {
      algorithms: [ASSERTION_ALGORITHM],
      issuer: ASSERTION_ISSUER,
      audience: binding.gatewayId,
      typ: ASSERTION_TYPE,
      clockTolerance: CLOCK_TOLERANCE_SECONDS,
      currentDate: now,
      requiredClaims: [
        'sub',
        'jti',
        'iat',
        'nbf',
        'exp',
        'user_auth_epoch',
        'device_id',
        'application_id',
        'certificate_thumbprint_sha256',
        'tunnel_instance_id',
        'client_nonce_sha256',
        'mfa_auth_time',
        'amr',
        'policy_generation',
        'source_zone',
        'protected_networks',
        'protected_dns_servers',
      ],
    });
    if (verified.protectedHeader.kid !== profile.keyId) {
      throw new DomainError('INVALID_TUNNEL_ASSERTION', 'Tunnel assertion signing key is not trusted', 401);
    }
    payload = verified.payload;
  } catch (error) {
    if (error instanceof DomainError) throw error;
    if (error instanceof joseErrors.JOSEError) {
      throw new DomainError('INVALID_TUNNEL_ASSERTION', 'Tunnel assertion is invalid or expired', 401);
    }
    throw error;
  }

  const assertionId = requiredString(payload, 'jti');
  const userId = requiredString(payload, 'sub');
  const deviceId = requiredString(payload, 'device_id');
  const applicationId = requiredString(payload, 'application_id');
  const thumbprint = requiredString(payload, 'certificate_thumbprint_sha256');
  const tunnelInstanceId = requiredString(payload, 'tunnel_instance_id');
  const nonceSha256 = requiredString(payload, 'client_nonce_sha256');
  const sourceZone = requiredString(payload, 'source_zone');
  const mfaAuthTime = requiredInteger(payload, 'mfa_auth_time');
  const userAuthEpoch = requiredInteger(payload, 'user_auth_epoch');
  const policyGeneration = requiredInteger(payload, 'policy_generation');
  const authenticationMethods = payload.amr;
  const protectedInfrastructure = normalizeProtectedInfrastructure(
    payload.protected_networks,
    payload.protected_dns_servers,
    true,
  );

  requireUuid(assertionId, 'assertionId');
  requireUuid(userId, 'userId');
  if (
    deviceId !== binding.deviceId
    || applicationId !== binding.applicationId
    || thumbprint !== expectedThumbprint
    || tunnelInstanceId !== binding.tunnelInstanceId
    || nonceSha256 !== expectedNonceDigest
    || protectedInfrastructure.protectedNetworks[0]
      !== expectedInfrastructure.protectedNetworks[0]
    || protectedInfrastructure.protectedDnsServers[0]
      !== expectedInfrastructure.protectedDnsServers[0]
  ) {
    throw new DomainError('TUNNEL_ASSERTION_BINDING_MISMATCH', 'Tunnel assertion is not bound to this application and device request', 401);
  }
  if (!Array.isArray(authenticationMethods) || authenticationMethods.some((method) => typeof method !== 'string')) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'Tunnel assertion authentication methods are invalid', 401);
  }
  const normalizedAuthenticationMethods = normalizeAuthenticationMethods(authenticationMethods, true);
  requireSourceZone(sourceZone, true);
  if (payload.iat === undefined || payload.exp === undefined) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'Tunnel assertion timestamps are invalid', 401);
  }
  const nowSeconds = Math.floor(now.getTime() / 1000);
  if (mfaAuthTime > nowSeconds + CLOCK_TOLERANCE_SECONDS) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'Tunnel assertion MFA authentication time is invalid', 401);
  }
  if (payload.exp - payload.iat > MAX_LIFETIME_SECONDS) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'Tunnel assertion lifetime exceeds the allowed maximum', 401);
  }

  return {
    assertionId,
    userId,
    userAuthEpoch,
    deviceId,
    applicationId,
    certificateThumbprintSha256: thumbprint,
    tunnelInstanceId,
    gatewayId: binding.gatewayId,
    mfaAuthTime: new Date(mfaAuthTime * 1000).toISOString(),
    authenticationMethods: normalizedAuthenticationMethods,
    policyGeneration,
    sourceZone,
    ...protectedInfrastructure,
    issuedAt: new Date(payload.iat * 1000).toISOString(),
    expiresAt: new Date(payload.exp * 1000).toISOString(),
  };
}

async function verifyTunnelAssertionV2(
  token: string,
  profile: TunnelAssertionVerificationProfile,
  binding: TunnelAssertionVerificationBinding,
  now: Date,
): Promise<VerifiedTunnelAssertion> {
  requireGatewayId(binding.gatewayId);
  requireUuid(binding.deviceId, 'deviceId');
  requireUuid(binding.applicationId, 'applicationId');
  requireUuid(binding.tunnelInstanceId, 'tunnelInstanceId');
  const expectedThumbprint = normalizeCertificateThumbprintSha256(binding.certificateThumbprintSha256);
  const expectedNonceDigest = tunnelClientNonceDigest(binding.clientNonce);
  const expectedInfrastructure = normalizeProtectedInfrastructure(
    binding.protectedNetworks,
    binding.protectedDnsServers,
  );
  const v2Profile = profile.signedEnvelopeV2;
  if (!v2Profile) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion verifier is not configured', 401);
  }
  let verifiedEnvelope;
  try {
    verifiedEnvelope = verifySignedEnvelopeV2<TunnelAssertionV2Payload>(
      decodeTunnelAssertionV2Envelope(token),
      {
        expectedContext: ASSERTION_V2_CONTEXT,
        ed25519Keys: [{
          keyId: profile.keyId,
          publicKeyPem: profile.publicKeyPem,
        }],
        mlDsa65Provider: v2Profile.mlDsa65Provider,
        acceptedMlDsa65KeyIds: v2Profile.acceptedMlDsa65KeyIds,
        minimumGenerationExclusive: v2Profile.minimumGenerationExclusive ?? 0,
      },
    );
  } catch (error) {
    if (error instanceof DomainError) throw error;
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion verification failed', 401);
  }
  const payload = validateTunnelAssertionV2Payload(verifiedEnvelope.envelope.payload);
  if (
    payload.issuer !== ASSERTION_ISSUER
    || payload.gatewayId !== binding.gatewayId
    || payload.deviceId !== binding.deviceId
    || payload.applicationId !== binding.applicationId
    || payload.certificateThumbprintSha256 !== expectedThumbprint
    || payload.tunnelInstanceId !== binding.tunnelInstanceId
    || payload.clientNonceSha256 !== expectedNonceDigest
    || payload.protectedNetworks[0] !== expectedInfrastructure.protectedNetworks[0]
    || payload.protectedDnsServers[0] !== expectedInfrastructure.protectedDnsServers[0]
    || payload.policyGeneration !== verifiedEnvelope.envelope.generation
    || payload.issuedAt !== verifiedEnvelope.envelope.issuedAt
  ) {
    throw new DomainError('TUNNEL_ASSERTION_BINDING_MISMATCH', 'SignedEnvelopeV2 tunnel assertion is not bound to this application and device request', 401);
  }
  const issuedAtSeconds = requireIsoInstantSeconds(payload.issuedAt, 'issuedAt');
  const notBeforeSeconds = requireIsoInstantSeconds(payload.notBefore, 'notBefore');
  const expiresAtSeconds = requireIsoInstantSeconds(payload.expiresAt, 'expiresAt');
  const mfaAuthTimeSeconds = requireIsoInstantSeconds(payload.mfaAuthTime, 'mfaAuthTime');
  const nowSeconds = Math.floor(now.getTime() / 1000);
  if (
    notBeforeSeconds < issuedAtSeconds
    || expiresAtSeconds <= issuedAtSeconds
    || expiresAtSeconds - issuedAtSeconds > MAX_LIFETIME_SECONDS
    || nowSeconds + CLOCK_TOLERANCE_SECONDS < notBeforeSeconds
    || nowSeconds - CLOCK_TOLERANCE_SECONDS >= expiresAtSeconds
  ) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion is invalid or expired', 401);
  }
  if (mfaAuthTimeSeconds > nowSeconds + CLOCK_TOLERANCE_SECONDS) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion MFA authentication time is invalid', 401);
  }
  return {
    assertionId: payload.assertionId,
    userId: payload.userId,
    userAuthEpoch: payload.userAuthEpoch,
    deviceId: payload.deviceId,
    applicationId: payload.applicationId,
    certificateThumbprintSha256: payload.certificateThumbprintSha256,
    tunnelInstanceId: payload.tunnelInstanceId,
    gatewayId: payload.gatewayId,
    mfaAuthTime: payload.mfaAuthTime,
    authenticationMethods: normalizeAuthenticationMethods(payload.authenticationMethods, true),
    policyGeneration: payload.policyGeneration,
    sourceZone: payload.sourceZone,
    protectedNetworks: payload.protectedNetworks,
    protectedDnsServers: payload.protectedDnsServers,
    issuedAt: payload.issuedAt,
    expiresAt: payload.expiresAt,
  };
}

function validateTunnelAssertionV2Payload(value: JsonObject): TunnelAssertionV2Payload {
  const expectedKeys = [
    'applicationId',
    'assertionId',
    'authenticationMethods',
    'certificateThumbprintSha256',
    'clientNonceSha256',
    'deviceId',
    'expiresAt',
    'gatewayId',
    'issuedAt',
    'issuer',
    'mfaAuthTime',
    'notBefore',
    'policyGeneration',
    'protectedDnsServers',
    'protectedNetworks',
    'schemaVersion',
    'sourceZone',
    'tunnelInstanceId',
    'userAuthEpoch',
    'userId',
  ];
  const actualKeys = Object.keys(value).sort();
  if (
    actualKeys.length !== expectedKeys.length
    || actualKeys.some((key, index) => key !== expectedKeys[index])
  ) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion payload has unsupported fields', 401);
  }
  const payload = value as unknown as Record<string, unknown>;
  if (payload.schemaVersion !== ASSERTION_V2_SCHEMA_VERSION) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion payload schema is invalid', 401);
  }
  const assertionId = requiredV2String(payload, 'assertionId');
  const userId = requiredV2String(payload, 'userId');
  const deviceId = requiredV2String(payload, 'deviceId');
  const applicationId = requiredV2String(payload, 'applicationId');
  const certificateThumbprintSha256 = requiredV2String(payload, 'certificateThumbprintSha256');
  const tunnelInstanceId = requiredV2String(payload, 'tunnelInstanceId');
  const clientNonceSha256 = requiredV2String(payload, 'clientNonceSha256');
  const gatewayId = requiredV2String(payload, 'gatewayId');
  const mfaAuthTime = requiredV2String(payload, 'mfaAuthTime');
  const sourceZone = requiredV2String(payload, 'sourceZone');
  const issuedAt = requiredV2String(payload, 'issuedAt');
  const notBefore = requiredV2String(payload, 'notBefore');
  const expiresAt = requiredV2String(payload, 'expiresAt');
  const issuer = requiredV2String(payload, 'issuer');
  const userAuthEpoch = requiredV2Integer(payload, 'userAuthEpoch');
  const policyGeneration = requiredV2Integer(payload, 'policyGeneration');
  const authenticationMethods = payload.authenticationMethods;
  const protectedInfrastructure = normalizeProtectedInfrastructure(
    payload.protectedNetworks,
    payload.protectedDnsServers,
    true,
  );
  requireUuid(assertionId, 'assertionId');
  requireUuid(userId, 'userId');
  requireUuid(deviceId, 'deviceId');
  requireUuid(applicationId, 'applicationId');
  requireUuid(tunnelInstanceId, 'tunnelInstanceId');
  requireGatewayId(gatewayId);
  requireSourceZone(sourceZone, true);
  if (!SHA256_HEX_PATTERN.test(certificateThumbprintSha256) || !/^[A-Za-z0-9_-]{43}$/u.test(clientNonceSha256)) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion binding digests are invalid', 401);
  }
  if (!Array.isArray(authenticationMethods) || authenticationMethods.some((method) => typeof method !== 'string')) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', 'SignedEnvelopeV2 tunnel assertion authentication methods are invalid', 401);
  }
  return {
    schemaVersion: ASSERTION_V2_SCHEMA_VERSION,
    issuer,
    assertionId,
    userId,
    userAuthEpoch,
    deviceId,
    applicationId,
    certificateThumbprintSha256,
    tunnelInstanceId,
    clientNonceSha256,
    gatewayId,
    mfaAuthTime,
    authenticationMethods: normalizeAuthenticationMethods(authenticationMethods, true),
    policyGeneration,
    sourceZone,
    ...protectedInfrastructure,
    issuedAt,
    notBefore,
    expiresAt,
  };
}

function requiredV2String(payload: Record<string, unknown>, claim: string): string {
  const value = payload[claim];
  if (typeof value !== 'string' || value.length === 0) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', `SignedEnvelopeV2 tunnel assertion claim ${claim} is invalid`, 401);
  }
  return value;
}

function requiredV2Integer(payload: Record<string, unknown>, claim: string): number {
  const value = payload[claim];
  if (!Number.isSafeInteger(value) || Number(value) <= 0) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', `SignedEnvelopeV2 tunnel assertion claim ${claim} is invalid`, 401);
  }
  return Number(value);
}

function requireIsoInstantSeconds(value: string, name: string): number {
  const parsed = Date.parse(value);
  if (
    !Number.isFinite(parsed)
    || new Date(parsed).toISOString() !== value
    || parsed % 1000 !== 0
  ) {
    throw new DomainError('INVALID_TUNNEL_ASSERTION', `SignedEnvelopeV2 tunnel assertion ${name} is invalid`, 401);
  }
  return Math.floor(parsed / 1000);
}
