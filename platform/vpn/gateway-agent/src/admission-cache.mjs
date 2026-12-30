import { createHash } from 'node:crypto';
import { GatewayAgentError } from './errors.mjs';
import {
  normalizeCertificateThumbprint,
  parseClientUsername,
  requirePlainObject,
  requireUuid,
} from './validation.mjs';
import { deviceIdFromUntrustedAssertion } from './untrusted-jwt.mjs';

const MAX_ASSERTION_BYTES = 32 * 1024;
const MAX_ADMISSIONS = 2000;
const MAX_IKE_IDENTITIES_PER_CERTIFICATE = 16;
const DEFAULT_ADMISSION_TTL_MS = 30_000;

function sha256HexBytes(value) {
  return createHash('sha256').update(value).digest('hex');
}

function nowMs(clock) {
  const value = clock();
  const milliseconds = value instanceof Date ? value.getTime() : Number(value);
  if (!Number.isFinite(milliseconds)) {
    throw new GatewayAgentError('INVALID_CLOCK', 'Clock returned an invalid value');
  }
  return milliseconds;
}

export class AdmissionCache {
  #entries = new Map();
  #certificateByIkeIdentity = new Map();
  #evidenceByAdmissionIdentity = new Map();
  #clock;
  #ttlMs;

  constructor({
    clock = () => new Date(),
    ttlMs = DEFAULT_ADMISSION_TTL_MS,
  } = {}) {
    if (
      typeof clock !== 'function'
      || !Number.isSafeInteger(ttlMs)
      || ttlMs < 1000
      || ttlMs > 120_000
    ) {
      throw new GatewayAgentError('INVALID_ADMISSION_CACHE', 'Admission cache configuration is invalid');
    }
    this.#clock = clock;
    this.#ttlMs = ttlMs;
  }

  submit(input) {
    requirePlainObject(input, 'admission');
    const binding = parseClientUsername(input.remoteIdentity);
    const certificateThumbprint = normalizeCertificateThumbprint(input.certificateThumbprint);
    if (
      !Array.isArray(input.allowedIkeIdentities)
      || input.allowedIkeIdentities.length === 0
      || input.allowedIkeIdentities.length > MAX_IKE_IDENTITIES_PER_CERTIFICATE
    ) {
      throw new GatewayAgentError(
        'INVALID_ADMISSION_IKE_IDENTITIES',
        'Admission requires bounded certificate-derived IKE identities',
      );
    }
    const allowedIkeIdentities = [...new Set(input.allowedIkeIdentities.map((identity) => {
      if (
        typeof identity !== 'string'
        || identity.length === 0
        || identity.length > 512
        || identity.trim() !== identity
        || /[\0\r\n]/u.test(identity)
      ) {
        throw new GatewayAgentError(
          'INVALID_ADMISSION_IKE_IDENTITIES',
          'Certificate-derived IKE identity is invalid',
        );
      }
      return identity;
    }))];
    const assertion = input.assertion;
    if (
      typeof assertion !== 'string'
      || Buffer.byteLength(assertion, 'utf8') < 128
      || Buffer.byteLength(assertion, 'utf8') > MAX_ASSERTION_BYTES
      || /[\0\r\n]/u.test(assertion)
    ) {
      throw new GatewayAgentError('INVALID_ADMISSION_ASSERTION', 'Admission assertion is invalid');
    }
    const deviceId = requireUuid(
      input.deviceId ?? deviceIdFromUntrustedAssertion(assertion),
      'admission.deviceId',
    );
    const expiresAt = nowMs(this.#clock) + this.#ttlMs;
    this.prune();
    if (this.#entries.size >= MAX_ADMISSIONS) {
      throw new GatewayAgentError('ADMISSION_CACHE_FULL', 'Admission cache is full');
    }
    if (this.#evidenceByAdmissionIdentity.has(input.remoteIdentity)) {
      throw new GatewayAgentError(
        'DUPLICATE_ADMISSION',
        'This tunnel admission identity was already consumed recently',
      );
    }
    // Windows machine-certificate IKEv2 does not expose a supported way to set
    // the IKE remote ID to the assertion's tunnel-instance/nonce binding.  The
    // certificate is authoritative on both transports, so permit exactly one
    // pending assertion per exact certificate thumbprint. VICI exposes the
    // authenticated IKE remote ID (not a certificate digest), so consume only
    // through the unique identities derived here from that mTLS certificate.
    if (this.#entries.has(certificateThumbprint)) {
      throw new GatewayAgentError(
        'DUPLICATE_ADMISSION',
        'A pending admission already exists for this client certificate',
      );
    }
    for (const identity of allowedIkeIdentities) {
      if (this.#certificateByIkeIdentity.has(identity)) {
        throw new GatewayAgentError(
          'AMBIGUOUS_ADMISSION_IKE_IDENTITY',
          'A certificate-derived IKE identity is already pending',
        );
      }
    }
    this.#entries.set(certificateThumbprint, Object.freeze({
      assertion,
      assertionSha256: sha256HexBytes(Buffer.from(assertion, 'utf8')),
      deviceId,
      certificateThumbprint,
      tunnelInstanceId: binding.tunnelInstanceId,
      clientNonce: binding.clientNonce,
      admissionIdentity: input.remoteIdentity,
      allowedIkeIdentities: Object.freeze(allowedIkeIdentities),
      expiresAt,
    }));
    for (const identity of allowedIkeIdentities) {
      this.#certificateByIkeIdentity.set(identity, certificateThumbprint);
    }
  }

  consume(input) {
    requirePlainObject(input, 'admission consumption');
    const remoteIdentity = input.remoteIdentity;
    if (
      typeof remoteIdentity !== 'string'
      || remoteIdentity.length === 0
      || remoteIdentity.length > 512
      || remoteIdentity.trim() !== remoteIdentity
      || /[\0\r\n]/u.test(remoteIdentity)
    ) {
      throw new GatewayAgentError(
        'INVALID_STRONGSWAN_REMOTE_IDENTITY',
        'strongSwan did not report a safe authenticated IKE remote identity',
      );
    }
    const certificateThumbprint = this.#certificateByIkeIdentity.get(remoteIdentity);
    if (certificateThumbprint === undefined) {
      throw new GatewayAgentError('ADMISSION_NOT_FOUND', 'No fresh one-use admission matches the IKE session');
    }
    const entry = this.#entries.get(certificateThumbprint);
    if (entry === undefined || entry.expiresAt <= nowMs(this.#clock)) {
      this.#deleteEntry(certificateThumbprint, entry);
      throw new GatewayAgentError('ADMISSION_NOT_FOUND', 'No fresh one-use admission matches the IKE session');
    }
    if (
      input.certificateThumbprint !== undefined
      && normalizeCertificateThumbprint(input.certificateThumbprint) !== certificateThumbprint
    ) {
      // Preserve the legitimate one-use admission when an enriched VICI event
      // proves that a different certificate established the IKE SA.
      throw new GatewayAgentError(
        'ADMISSION_CERTIFICATE_MISMATCH',
        'The IKE peer certificate does not match the pending mTLS admission',
      );
    }
    if (this.#evidenceByAdmissionIdentity.size >= MAX_ADMISSIONS) {
      this.prune();
      if (this.#evidenceByAdmissionIdentity.size >= MAX_ADMISSIONS) {
        throw new GatewayAgentError(
          'ADMISSION_EVIDENCE_CACHE_FULL',
          'Authenticated IKE evidence cache is full',
        );
      }
    }
    this.#deleteEntry(certificateThumbprint, entry);
    // Consumption proves IKE identity only. A unique, in-process capability
    // must survive redemption, exact kernel ACK and ESTABLISHED persistence.
    const key = entry.admissionIdentity;
    const pending = {
      deviceId: entry.deviceId,
      tunnelInstanceId: entry.tunnelInstanceId,
      certificateThumbprint: entry.certificateThumbprint,
      authenticatedIkeIdentity: remoteIdentity,
      expiresAt: entry.expiresAt,
      isCurrent: null,
    };
    this.#evidenceByAdmissionIdentity.set(key, pending);
    const evidence = Object.freeze({
      complete: (isCurrent) => {
        if (this.#evidenceByAdmissionIdentity.get(key) !== pending || pending.isCurrent !== null
          || pending.expiresAt <= nowMs(this.#clock) || typeof isCurrent !== 'function' || !isCurrent()) {
          throw new GatewayAgentError('ADMISSION_NOT_CURRENT', 'Admission installation is no longer current');
        }
        pending.isCurrent = isCurrent;
      },
      cancel: () => {
        pending.isCurrent = null;
        if (this.#evidenceByAdmissionIdentity.get(key) === pending) this.#evidenceByAdmissionIdentity.delete(key);
      },
    });
    return Object.freeze({ ...entry, evidence });
  }

  claimEvidence(input) {
    requirePlainObject(input, 'admission evidence claim');
    parseClientUsername(input.admissionIdentity);
    const deviceId = requireUuid(input.deviceId, 'admission evidence device ID');
    const certificateThumbprint = normalizeCertificateThumbprint(
      input.certificateThumbprint,
    );
    this.prune();
    const evidence = this.#evidenceByAdmissionIdentity.get(
      input.admissionIdentity,
    );
    if (
      evidence === undefined
      || evidence.expiresAt <= nowMs(this.#clock)
      || evidence.deviceId !== deviceId
      || evidence.certificateThumbprint !== certificateThumbprint
      || !evidence.isCurrent?.()
    ) {
      throw new GatewayAgentError(
        'ADMISSION_EVIDENCE_NOT_FOUND',
        'No fresh authenticated IKE evidence matches this admission',
      );
    }
    this.#evidenceByAdmissionIdentity.delete(input.admissionIdentity);
    const { isCurrent, ...proof } = evidence;
    evidence.isCurrent = null;
    return Object.freeze(proof);
  }

  prune() {
    const at = nowMs(this.#clock);
    for (const [key, entry] of this.#entries) {
      if (entry.expiresAt <= at) this.#deleteEntry(key, entry);
    }
    for (const [key, evidence] of this.#evidenceByAdmissionIdentity) {
      if (evidence.expiresAt <= at) {
        evidence.isCurrent = null;
        this.#evidenceByAdmissionIdentity.delete(key);
      }
    }
  }

  #deleteEntry(certificateThumbprint, entry) {
    this.#entries.delete(certificateThumbprint);
    if (entry === undefined) return;
    for (const identity of entry.allowedIkeIdentities) {
      if (this.#certificateByIkeIdentity.get(identity) === certificateThumbprint) {
        this.#certificateByIkeIdentity.delete(identity);
      }
    }
  }

  snapshotForTest() {
    return {
      count: this.#entries.size,
      assertionDigests: [...this.#entries.values()].map((entry) => entry.assertionSha256),
      ikeIdentities: [...this.#entries.values()].flatMap((entry) => entry.allowedIkeIdentities),
      evidenceCount: this.#evidenceByAdmissionIdentity.size,
    };
  }
}

export function validateStrongSwanTransportEvidence(value, {
  defaultXfrmInterfaceName = 'stxfrm0',
  defaultXfrmInterfaceId = null,
  defaultSecurityProfileId = 'ikev2-classical-p384-aes256gcm-sha384-v1',
} = {}) {
  requirePlainObject(value, 'strongSwan transport evidence');
  const optional = (item) => item === undefined ? null : item;
  const ikeSaId = optional(value.ikeSaId);
  const childSaId = optional(value.childSaId);
  const ikeSpiI = optional(value.ikeSpiI);
  const ikeSpiR = optional(value.ikeSpiR);
  const xfrmInterfaceId = optional(value.xfrmInterfaceId) ?? defaultXfrmInterfaceId;
  const xfrmInterfaceName = optional(value.xfrmInterfaceName) ?? defaultXfrmInterfaceName;
  const negotiatedProposal = optional(value.negotiatedProposal);
  const securityProfileId = optional(value.securityProfileId) ?? defaultSecurityProfileId;
  const pqc = value.pqc ?? {
    profile: 'classical',
    additionalKeyExchange: null,
    downgradeRejected: false,
  };
  if (
    (ikeSaId !== null && (typeof ikeSaId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u.test(ikeSaId)))
    || (childSaId !== null && (typeof childSaId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u.test(childSaId)))
    || (ikeSpiI !== null && (typeof ikeSpiI !== 'string' || !/^[A-Fa-f0-9]{16}$/u.test(ikeSpiI)))
    || (ikeSpiR !== null && (typeof ikeSpiR !== 'string' || !/^[A-Fa-f0-9]{16}$/u.test(ikeSpiR)))
    || (xfrmInterfaceId !== null && (!Number.isSafeInteger(xfrmInterfaceId) || xfrmInterfaceId < 0 || xfrmInterfaceId > 4_294_967_295))
    || (xfrmInterfaceName !== null && (typeof xfrmInterfaceName !== 'string' || !/^[A-Za-z0-9_.:-]{1,15}$/u.test(xfrmInterfaceName)))
    || (negotiatedProposal !== null && (typeof negotiatedProposal !== 'string' || !/^[A-Za-z0-9+_,.-]{3,256}$/u.test(negotiatedProposal)))
    || typeof securityProfileId !== 'string'
    || !/^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/u.test(securityProfileId)
    || pqc === null
    || typeof pqc !== 'object'
    || Array.isArray(pqc)
    || !['classical', 'hybrid-pqc'].includes(pqc.profile)
    || typeof pqc.downgradeRejected !== 'boolean'
    || (pqc.additionalKeyExchange !== null && (typeof pqc.additionalKeyExchange !== 'string' || !/^[A-Za-z0-9._:-]{3,64}$/u.test(pqc.additionalKeyExchange)))
    || (pqc.profile === 'hybrid-pqc' && pqc.additionalKeyExchange === null)
  ) {
    throw new GatewayAgentError('INVALID_STRONGSWAN_TRANSPORT_EVIDENCE', 'strongSwan transport evidence is invalid');
  }
  if (pqc.profile === 'classical' && pqc.additionalKeyExchange !== null) {
    throw new GatewayAgentError('INVALID_STRONGSWAN_TRANSPORT_EVIDENCE', 'Classical profile must not claim additional PQ key exchange');
  }
  const hybrid = pqc.profile === 'hybrid-pqc';
  const proposal = negotiatedProposal?.toUpperCase() ?? '';
  if (hybrid && (
    pqc.additionalKeyExchange !== 'ML-KEM-768'
    || pqc.downgradeRejected !== true
    || securityProfileId !== 'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1'
    || !proposal.includes('AES_GCM_16_256')
    || !proposal.includes('CURVE_25519')
  )) {
    throw new GatewayAgentError('INVALID_STRONGSWAN_TRANSPORT_EVIDENCE', 'Hybrid transport evidence does not match the approved exact ML-KEM-768 profile');
  }
  if (!hybrid && (
    pqc.downgradeRejected !== false
    || securityProfileId !== 'ikev2-classical-p384-aes256gcm-sha384-v1'
  )) {
    throw new GatewayAgentError('INVALID_STRONGSWAN_TRANSPORT_EVIDENCE', 'Classical transport evidence is inconsistent');
  }
  return Object.freeze({
    protocol: 'strongswan-ikev2',
    ikeSaId,
    childSaId,
    ikeSpiI: ikeSpiI?.toLowerCase() ?? null,
    ikeSpiR: ikeSpiR?.toLowerCase() ?? null,
    xfrmInterfaceId,
    xfrmInterfaceName,
    negotiatedProposal,
    securityProfileId,
    pqc: Object.freeze({
      profile: pqc.profile,
      additionalKeyExchange: pqc.additionalKeyExchange,
      downgradeRejected: pqc.downgradeRejected,
    }),
  });
}
