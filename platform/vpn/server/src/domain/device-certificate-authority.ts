import 'reflect-metadata';
import {
  X509Certificate as NodeX509Certificate,
  createHash,
  createPrivateKey,
  createPublicKey,
  webcrypto,
} from 'node:crypto';
import {
  AuthorityKeyIdentifierExtension,
  BasicConstraintsExtension,
  DNS,
  ExtendedKeyUsage,
  ExtendedKeyUsageExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  Pkcs10CertificateRequest,
  SubjectAlternativeNameExtension,
  SubjectKeyIdentifierExtension,
  URL as X509URL,
  X509Certificate,
  X509CertificateGenerator,
  X509CrlGenerator,
  X509CrlReason,
} from '@peculiar/x509';
import { createRandomCertificateSerialNumber, normalizeCertificateSerialNumber } from './certificate-serial.js';
import { deviceCertificateIkeIdentity } from './device-ike-identity.js';
import { verifyDeviceEnrollmentAttestation } from './device-attestation.js';
import { DomainError } from '../errors.js';
import type { AppConfig } from '../config.js';
import type { DeviceCertificateEnrollmentBody } from '../schemas.js';
import type { Device } from '../types.js';

type CertificateAuthorityConfig = NonNullable<AppConfig['deviceCertificateAuthority']>;

export interface DeviceCertificateAuthority {
  issueDeviceCertificate(input: DeviceCertificateIssueInput): Promise<IssuedDeviceCertificate>;
  issueRevocationList(input: DeviceCertificateRevocationListInput): Promise<IssuedDeviceCertificateRevocationList>;
}

export interface DeviceCertificateIssueInput {
  device: Device;
  csrDer: Buffer;
  attestation: DeviceCertificateEnrollmentBody['attestation'];
  operation: 'enrollment' | 'renewal';
  currentPublicKeySpkiSha256?: string | null;
}

export interface IssuedDeviceCertificate {
  serialNumber: string;
  ikeIdentity: string;
  certificateThumbprintSha256: string;
  publicKeySpkiSha256: string;
  notBefore: string;
  notAfter: string;
  leafCertificateDer: string;
  issuerCertificatesDer: string[];
  attestationVerification?: DeviceEnrollmentAttestationVerification;
}

export interface DeviceEnrollmentAttestationVerification {
  kind: 'secure-transmission.device-enrollment-attestation-verification.v1';
  verified: true;
  verifier: 'ra-signed-verdict-v1';
  key_id: string;
  device_id: string;
  csr_sha256: string;
  public_key_spki_sha256: string;
}

export interface DeviceCertificateRevocationListInput {
  entries: DeviceCertificateRevocationListEntry[];
}

export interface DeviceCertificateRevocationListEntry {
  serialNumber: string;
  revokedAt: string;
}

export interface IssuedDeviceCertificateRevocationList {
  crlDer: Buffer;
  thisUpdate: string;
  nextUpdate: string;
  revokedCertificateCount: number;
}

type SigningAlgorithm =
  | { name: 'ECDSA'; namedCurve: 'P-256' | 'P-384' | 'P-521'; hash: 'SHA-256' }
  | { name: 'RSASSA-PKCS1-v1_5'; hash: 'SHA-256' };

export function createLocalDeviceCertificateAuthority(
  config: CertificateAuthorityConfig,
): DeviceCertificateAuthority {
  return new LocalDeviceCertificateAuthority(config);
}

class LocalDeviceCertificateAuthority implements DeviceCertificateAuthority {
  private readonly issuerCertificate: X509Certificate;
  private readonly nodeIssuerCertificate: NodeX509Certificate;
  private readonly issuerCertificatesDer: string[];
  private readonly signingAlgorithm: SigningAlgorithm;
  private readonly signingKey: ReturnType<typeof importSigningKey>;

  constructor(private readonly config: CertificateAuthorityConfig) {
    this.issuerCertificate = new X509Certificate(config.certificatePem);
    this.nodeIssuerCertificate = new NodeX509Certificate(config.certificatePem);
    this.issuerCertificatesDer = [
      this.issuerCertificate.toString('base64url'),
      ...config.issuerCertificatesPem.map((certificate) =>
        new X509Certificate(certificate).toString('base64url')),
    ];
    this.signingAlgorithm = signingAlgorithmForPrivateKey(config.privateKeyPem);
    this.signingKey = importSigningKey(config.privateKeyPem, this.signingAlgorithm);
  }

  async issueDeviceCertificate(input: DeviceCertificateIssueInput): Promise<IssuedDeviceCertificate> {
    let csr: Pkcs10CertificateRequest;
    try {
      csr = new Pkcs10CertificateRequest(input.csrDer);
      if (!await csr.verify()) throw new Error('invalid CSR signature');
    } catch {
      throw new DomainError(
        'INVALID_CERTIFICATE_SIGNING_REQUEST',
        'The CSR must contain a supported DER certificate request with a valid signature.',
        400,
      );
    }
    validateDeviceCertificateSubject(input.device);
    const csrSha256 = sha256Hex(input.csrDer);
    const publicKeySpkiSha256 = sha256Hex(Buffer.from(csr.publicKey.rawData));
    if (
      input.operation === 'renewal'
      && input.currentPublicKeySpkiSha256
      && input.currentPublicKeySpkiSha256 === publicKeySpkiSha256
    ) {
      throw new DomainError(
        'DEVICE_CERTIFICATE_KEY_REUSE_REJECTED',
        'Device certificate renewal requires a fresh TPM-attested CSR key instead of reusing the active credential key.',
        409,
      );
    }
    if (this.config.attestationVerifier) {
      verifyDeviceEnrollmentAttestation({
        config: this.config.attestationVerifier,
        attestation: input.attestation,
        deviceId: input.device.id,
        csrSha256,
        publicKeySpkiSha256,
      });
    } else if (!this.config.allowUnattestedDemoIssuance) {
      throw new DomainError(
        'TPM_ATTESTATION_VERIFIER_NOT_COMMISSIONED',
        'Device certificate issuance requires a commissioned TPM/RA attestation verifier before CA issuance.',
        503,
      );
    }

    const now = Date.now();
    this.requireActiveIssuer(now);
    const notBefore = new Date(Math.max(now - 60_000, this.nodeIssuerCertificate.validFromDate.getTime()));
    const notAfter = new Date(now + this.config.leafValidityDays * 86_400_000);
    if (notAfter >= this.nodeIssuerCertificate.validToDate) {
      throw new DomainError(
        'DEVICE_CERTIFICATE_CA_VALIDITY_TOO_SHORT',
        'The commissioned CA certificate expires before the requested device certificate lifetime.',
        503,
      );
    }

    const serialNumber = createRandomCertificateSerialNumber();
    const ike = deviceCertificateIkeIdentity(input.device.id, serialNumber);
    const certificate = await X509CertificateGenerator.create({
      serialNumber,
      subject: `CN=${escapeDistinguishedNameValue(ike.subjectCommonName)}`,
      issuer: this.issuerCertificate.subjectName,
      publicKey: csr.publicKey,
      signingKey: await this.signingKey,
      signingAlgorithm: this.signingAlgorithm,
      notBefore,
      notAfter,
      extensions: [
        new BasicConstraintsExtension(false, undefined, true),
        new KeyUsagesExtension(KeyUsageFlags.digitalSignature, true),
        new ExtendedKeyUsageExtension([ExtendedKeyUsage.clientAuth], true),
        new SubjectAlternativeNameExtension([
          // The first SAN is the certificate-generation-unique IKE identity.
          // Several clients select the first SAN automatically for IDi.
          { type: DNS, value: ike.ikeIdentity },
          { type: DNS, value: input.device.hostname },
          { type: X509URL, value: ike.deviceUri },
          { type: X509URL, value: ike.credentialUri },
        ], true),
        await SubjectKeyIdentifierExtension.create(csr.publicKey),
        await AuthorityKeyIdentifierExtension.create(this.issuerCertificate),
      ],
    });

    return {
      serialNumber,
      ikeIdentity: ike.ikeIdentity,
      certificateThumbprintSha256: sha256Hex(Buffer.from(certificate.rawData)),
      publicKeySpkiSha256,
      notBefore: certificate.notBefore.toISOString(),
      notAfter: certificate.notAfter.toISOString(),
      leafCertificateDer: certificate.toString('base64url'),
      issuerCertificatesDer: this.issuerCertificatesDer,
      ...(this.config.attestationVerifier
        ? {
            attestationVerification: {
              kind: 'secure-transmission.device-enrollment-attestation-verification.v1' as const,
              verified: true as const,
              verifier: 'ra-signed-verdict-v1' as const,
              key_id: this.config.attestationVerifier.keyId,
              device_id: input.device.id,
              csr_sha256: csrSha256,
              public_key_spki_sha256: publicKeySpkiSha256,
            },
          }
        : {}),
    };
  }

  async issueRevocationList(
    input: DeviceCertificateRevocationListInput,
  ): Promise<IssuedDeviceCertificateRevocationList> {
    const thisUpdate = new Date();
    this.requireActiveIssuer(thisUpdate.getTime());
    const nextUpdate = new Date(thisUpdate.getTime() + this.config.crlValidityHours * 3_600_000);
    if (nextUpdate >= this.nodeIssuerCertificate.validToDate) {
      throw new DomainError(
        'DEVICE_CERTIFICATE_CA_VALIDITY_TOO_SHORT',
        'The commissioned CA certificate expires before the requested CRL nextUpdate.',
        503,
      );
    }
    const entries = input.entries.map((entry) => ({
      serialNumber: normalizeSerialNumber(entry.serialNumber),
      revocationDate: new Date(entry.revokedAt),
      reason: X509CrlReason.privilegeWithdrawn,
    }));
    const crl = await X509CrlGenerator.create({
      issuer: this.issuerCertificate.subjectName,
      signingKey: await this.signingKey,
      signingAlgorithm: this.signingAlgorithm,
      thisUpdate,
      nextUpdate,
      entries,
      extensions: [
        await AuthorityKeyIdentifierExtension.create(this.issuerCertificate),
      ],
    });
    return {
      crlDer: Buffer.from(crl.rawData),
      thisUpdate: thisUpdate.toISOString(),
      nextUpdate: nextUpdate.toISOString(),
      revokedCertificateCount: entries.length,
    };
  }

  private requireActiveIssuer(nowMs: number): void {
    if (
      this.nodeIssuerCertificate.validFromDate.getTime() > nowMs
      || this.nodeIssuerCertificate.validToDate.getTime() <= nowMs
    ) {
      throw new DomainError(
        'DEVICE_CERTIFICATE_CA_NOT_ACTIVE',
        'The commissioned CA certificate is expired or not yet valid.',
        503,
      );
    }
  }
}

function signingAlgorithmForPrivateKey(privateKeyPem: string): SigningAlgorithm {
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType === 'rsa') {
    const details = key.asymmetricKeyDetails;
    if (!details?.modulusLength || details.modulusLength < 3072) {
      throw new Error('DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE RSA keys must be at least 3072 bits');
    }
    return { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
  }
  if (key.asymmetricKeyType === 'ec') {
    const namedCurve = key.asymmetricKeyDetails?.namedCurve;
    if (namedCurve !== 'prime256v1' && namedCurve !== 'secp384r1' && namedCurve !== 'secp521r1') {
      throw new Error('DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE EC keys must use P-256, P-384, or P-521');
    }
    return {
      name: 'ECDSA',
      namedCurve: namedCurve === 'prime256v1' ? 'P-256' : namedCurve === 'secp384r1' ? 'P-384' : 'P-521',
      hash: 'SHA-256',
    };
  }
  throw new Error('DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE must be an RSA or ECDSA private key');
}

async function importSigningKey(
  privateKeyPem: string,
  algorithm: SigningAlgorithm,
) {
  const privateKey = createPrivateKey(privateKeyPem);
  const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' });
  return webcrypto.subtle.importKey(
    'pkcs8',
    pkcs8,
    algorithm.name === 'ECDSA'
      ? { name: algorithm.name, namedCurve: algorithm.namedCurve }
      : { name: algorithm.name, hash: algorithm.hash },
    false,
    ['sign'],
  );
}

function validateDeviceCertificateSubject(device: Device): void {
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])$/u.test(device.hostname)) {
    throw new DomainError(
      'DEVICE_HOSTNAME_INVALID_FOR_CERTIFICATE',
      'The registered device hostname cannot be encoded in a device certificate SAN.',
      422,
    );
  }
}

function escapeDistinguishedNameValue(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll(',', '\\,').replaceAll('+', '\\+');
}

function normalizeSerialNumber(value: string): string {
  const normalized = normalizeCertificateSerialNumber(value);
  if (normalized === null) {
    throw new DomainError(
      'DEVICE_CERTIFICATE_REVOKED_SERIAL_INVALID',
      'A revoked device certificate serial cannot be encoded into the CRL.',
      422,
    );
  }
  return normalized.length % 2 === 0 ? normalized : `0${normalized}`;
}

function sha256Hex(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}
