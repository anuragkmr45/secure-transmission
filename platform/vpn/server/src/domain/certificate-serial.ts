import { randomBytes } from 'node:crypto';

const CERTIFICATE_SERIAL_PATTERN = /^[a-f0-9]{1,128}$/u;

/**
 * Convert the textual forms exposed by TLS libraries, certificate tools, and
 * the registry API into one comparison-safe representation. ASN.1 encoders
 * may add a leading 00 octet to keep a positive INTEGER, while TLS libraries
 * may render separators and upper-case hexadecimal digits.
 */
export function normalizeCertificateSerialNumber(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const normalized = value.trim().replaceAll(':', '').replaceAll('-', '').toLowerCase();
  if (!CERTIFICATE_SERIAL_PATTERN.test(normalized)) return null;
  return normalized.replace(/^0+(?=[a-f0-9])/u, '');
}

export function createRandomCertificateSerialNumber(): string {
  const bytes = randomBytes(16);
  bytes[0] = (bytes[0] ?? 0) & 0x7f;
  if (bytes[0] === 0) bytes[0] = 1;
  return bytes.toString('hex');
}
