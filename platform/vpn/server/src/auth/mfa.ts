import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TOTP_PERIOD_SECONDS = 30;
const TOTP_DIGITS = 6;

export function deriveSubkey(masterKey: string, purpose: string): Buffer {
  return Buffer.from(hkdfSync('sha256', Buffer.from(masterKey, 'utf8'), Buffer.from('secure-transmission-v1'), Buffer.from(purpose), 32));
}

export function generateTotpSecret(): string {
  return encodeBase32(randomBytes(20));
}

export function encodeBase32(input: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of input) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

export function decodeBase32(input: string): Buffer {
  const normalized = input.toUpperCase().replace(/=+$/u, '').replace(/\s+/gu, '');
  if (!/^[A-Z2-7]+$/u.test(normalized)) throw new Error('Invalid base32 secret');
  let bits = 0;
  let value = 0;
  const output: number[] = [];
  for (const character of normalized) {
    const index = BASE32_ALPHABET.indexOf(character);
    if (index < 0) throw new Error('Invalid base32 secret');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(output);
}

function hotp(secret: string, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', decodeBase32(secret)).update(counter).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary = (digest.readUInt32BE(offset) & 0x7fff_ffff) % 10 ** TOTP_DIGITS;
  return binary.toString().padStart(TOTP_DIGITS, '0');
}

export function totpCode(secret: string, now = new Date()): string {
  return hotp(secret, Math.floor(now.getTime() / 1000 / TOTP_PERIOD_SECONDS));
}

export function verifyTotpCode(secret: string, code: string, now = new Date(), window = 1): number | null {
  if (!/^\d{6}$/u.test(code)) return null;
  const currentStep = Math.floor(now.getTime() / 1000 / TOTP_PERIOD_SECONDS);
  const provided = Buffer.from(code);
  for (let offset = -window; offset <= window; offset += 1) {
    const step = currentStep + offset;
    if (step < 0) continue;
    const expected = Buffer.from(hotp(secret, step));
    if (provided.length === expected.length && timingSafeEqual(provided, expected)) return step;
  }
  return null;
}

export function encryptMfaSecret(secret: string, masterKey: string): string {
  decodeBase32(secret);
  const key = deriveSubkey(masterKey, 'totp-secret-encryption');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from('identity_mfa:v1'));
  const encrypted = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1.${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

export function decryptMfaSecret(envelope: string, masterKey: string): string {
  const [version, ivText, tagText, encryptedText] = envelope.split('.');
  if (version !== 'v1' || !ivText || !tagText || !encryptedText) throw new Error('Unsupported MFA secret envelope');
  const decipher = createDecipheriv('aes-256-gcm', deriveSubkey(masterKey, 'totp-secret-encryption'), Buffer.from(ivText, 'base64url'));
  decipher.setAAD(Buffer.from('identity_mfa:v1'));
  decipher.setAuthTag(Buffer.from(tagText, 'base64url'));
  const plaintext = Buffer.concat([decipher.update(Buffer.from(encryptedText, 'base64url')), decipher.final()]).toString('utf8');
  decodeBase32(plaintext);
  return plaintext;
}

export function totpUri(secret: string, username: string, issuer = 'Secure Transmission'): string {
  const label = `${issuer}:${username}`;
  const params = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: String(TOTP_DIGITS), period: String(TOTP_PERIOD_SECONDS) });
  return `otpauth://totp/${encodeURIComponent(label)}?${params.toString()}`;
}

export function roleRequiresMfa(roles: readonly string[]): boolean {
  return roles.some((role) => ['admin', 'security_admin', 'network_admin', 'app_admin', 'operator', 'auditor'].includes(role));
}
