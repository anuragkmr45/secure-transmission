import { normalizeCertificateSerialNumber } from './certificate-serial.js';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

export interface DeviceCertificateIkeIdentity {
  ikeIdentity: string;
  subjectCommonName: string;
  deviceUri: string;
  credentialUri: string;
}

/**
 * Create the only IKE identity accepted for a newly issued device
 * certificate.  It binds the canonical device UUID and the full random
 * 128-bit certificate serial while remaining one DNS label (62 characters),
 * so clients that select the first dNSName SAN and clients that use the
 * subject DN converge on the same generation-unique value.
 */
export function deviceCertificateIkeIdentity(
  deviceId: string,
  serialNumber: string,
): DeviceCertificateIkeIdentity {
  if (!UUID_PATTERN.test(deviceId)) {
    throw new Error('Device IKE identity requires a canonical UUID');
  }
  const normalizedSerial = normalizeCertificateSerialNumber(serialNumber);
  if (normalizedSerial === null || normalizedSerial.length > 32) {
    throw new Error('Device IKE identity requires a canonical 128-bit certificate serial');
  }
  // ASN.1/TLS renderers legitimately omit leading zero nibbles. Restore the
  // fixed 16-byte issuance width before deriving the identity.
  const serial = normalizedSerial.padStart(32, '0');
  const encodedSerial = base32(Buffer.from(serial, 'hex'));
  const ikeIdentity = `st-${deviceId.replaceAll('-', '')}-${encodedSerial}`;
  if (ikeIdentity.length !== 62) {
    throw new Error('Device IKE identity length invariant failed');
  }
  return Object.freeze({
    ikeIdentity,
    subjectCommonName: ikeIdentity,
    deviceUri: `urn:secure-transmission:device:${deviceId}`,
    credentialUri: `urn:secure-transmission:device:${deviceId}:certificate:${serial}`,
  });
}

function base32(bytes: Buffer): string {
  let output = '';
  let value = 0;
  let bits = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= bits === 0 ? 0 : (1 << bits) - 1;
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}
