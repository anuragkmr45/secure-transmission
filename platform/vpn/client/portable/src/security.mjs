import { createHash, X509Certificate } from 'node:crypto';
import { lstat, mkdir, open, readFile, rename, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, resolve } from 'node:path';

export class ClientError extends Error {
  constructor(code, message) { super(message); this.name = 'ClientError'; this.code = code; }
}
export function requireCondition(condition, code, message) {
  if (!condition) throw new ClientError(code, message);
}
export const sha256 = (value) => createHash('sha256').update(value).digest('hex');
export const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
export const SHA256 = /^[a-f0-9]{64}$/u;
export const DNS = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;

// Reject duplicate keys before JSON.parse can erase evidence of ambiguity.
export function parseJson(text, maximumBytes = 1024 * 1024) {
  requireCondition(typeof text === 'string' && Buffer.byteLength(text) <= maximumBytes, 'JSON_TOO_LARGE', 'JSON exceeds its size limit.');
  let cursor = 0;
  const whitespace = () => { while (/[ \t\r\n]/u.test(text[cursor] ?? '') && cursor < text.length) cursor++; };
  const string = () => {
    const start = cursor++;
    while (cursor < text.length) {
      if (text[cursor] === '\\') { cursor += 2; continue; }
      if (text[cursor++] === '"') return JSON.parse(text.slice(start, cursor));
    }
    throw new ClientError('JSON_INVALID', 'JSON contains an unterminated string.');
  };
  const value = (depth) => {
    requireCondition(depth <= 32, 'JSON_INVALID', 'JSON nesting exceeds its limit.');
    whitespace();
    if (text[cursor] === '"') return string();
    if (text[cursor] === '{') {
      cursor++; whitespace(); const output = {}; const keys = new Set();
      if (text[cursor] === '}') { cursor++; return output; }
      while (cursor < text.length) {
        requireCondition(text[cursor] === '"', 'JSON_INVALID', 'JSON object key is invalid.');
        const key = string(); whitespace();
        requireCondition(!keys.has(key) && key !== '__proto__', 'JSON_DUPLICATE_KEY', 'JSON contains duplicate or reserved keys.');
        keys.add(key);
        requireCondition(text[cursor++] === ':', 'JSON_INVALID', 'JSON object separator is invalid.');
        Object.defineProperty(output, key, { value: value(depth + 1), enumerable: true, writable: true, configurable: true });
        whitespace(); const delimiter = text[cursor++];
        if (delimiter === '}') return output;
        requireCondition(delimiter === ',', 'JSON_INVALID', 'JSON object is incomplete.'); whitespace();
      }
    } else if (text[cursor] === '[') {
      cursor++; whitespace(); const output = [];
      if (text[cursor] === ']') { cursor++; return output; }
      while (cursor < text.length) {
        output.push(value(depth + 1)); whitespace(); const delimiter = text[cursor++];
        if (delimiter === ']') return output;
        requireCondition(delimiter === ',', 'JSON_INVALID', 'JSON array is incomplete.'); whitespace();
      }
    } else {
      const match = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/u.exec(text.slice(cursor));
      requireCondition(match, 'JSON_INVALID', 'JSON value is invalid.'); cursor += match[0].length;
      const parsed = JSON.parse(match[0]);
      requireCondition(typeof parsed !== 'number' || Number.isFinite(parsed), 'JSON_INVALID', 'JSON number is not finite.');
      return parsed;
    }
    throw new ClientError('JSON_INVALID', 'JSON is incomplete.');
  };
  try { const parsed = value(0); whitespace(); requireCondition(cursor === text.length, 'JSON_INVALID', 'JSON has trailing content.'); return parsed; }
  catch (error) { if (error instanceof ClientError) throw error; throw new ClientError('JSON_INVALID', 'JSON is malformed.'); }
}

export function exactKeys(value, allowed, required = allowed) {
  requireCondition(value && typeof value === 'object' && !Array.isArray(value), 'CONTRACT_INVALID', 'Expected an object.');
  requireCondition(Object.keys(value).every((key) => allowed.includes(key)) && required.every((key) => Object.hasOwn(value, key)), 'CONTRACT_INVALID', 'Object has missing or unsupported fields.');
}
export function base64url(value, minimum = 1, maximum = 65536) {
  requireCondition(typeof value === 'string' && /^[A-Za-z0-9_-]+$/u.test(value), 'ENCODING_INVALID', 'Expected canonical base64url.');
  const decoded = Buffer.from(value, 'base64url');
  requireCondition(decoded.length >= minimum && decoded.length <= maximum && decoded.toString('base64url') === value, 'ENCODING_INVALID', 'Expected canonical base64url within size limits.');
  return decoded;
}
export function httpsUrl(value, { originOnly = false } = {}) {
  let url; try { url = new URL(value); } catch { throw new ClientError('URL_INVALID', 'A commissioned HTTPS URL is required.'); }
  requireCondition(url.protocol === 'https:' && !url.username && !url.password && !url.hash && (!originOnly || url.pathname === '/' && !url.search), 'URL_INVALID', 'A commissioned HTTPS URL is required.');
  return url;
}
export async function protectedPath(path, { secret = false, directory = false } = {}) {
  requireCondition(typeof path === 'string' && isAbsolute(path) && !path.includes('\0'), 'PATH_INVALID', 'An absolute protected path is required.');
  const canonical = resolve(path); let current = canonical;
  while (true) {
    const info = await lstat(current);
    requireCondition(!info.isSymbolicLink(), 'PATH_UNSAFE', 'Symbolic links are forbidden in protected paths.');
    if (process.platform !== 'win32') {
      const trustedStickyAncestor = current !== canonical && info.isDirectory() && info.uid === 0 && (info.mode & 0o1000) !== 0;
      requireCondition((info.uid === 0 || info.uid === process.getuid()) && ((info.mode & 0o022) === 0 || trustedStickyAncestor), 'PATH_UNSAFE', 'Protected paths must have trusted ownership and no group/other write access.');
      if (current === canonical && secret) requireCondition((info.mode & 0o077) === 0, 'PATH_UNSAFE', 'Secret files must be private to their owner.');
    }
    if (current === canonical) requireCondition(directory ? info.isDirectory() : info.isFile(), 'PATH_UNSAFE', 'Protected path has an unexpected type.');
    const parent = dirname(current); if (parent === current) break; current = parent;
  }
  return canonical;
}
export async function readProtected(path, options = {}) {
  await protectedPath(path, options); const file = await open(path, 'r');
  try { const stat = await file.stat(); requireCondition(stat.isFile() && stat.size <= (options.maximumBytes ?? 1024 * 1024), 'FILE_INVALID', 'Protected file is invalid or oversized.'); return await file.readFile('utf8'); }
  finally { await file.close(); }
}
export async function privateDirectory(path) {
  try { await mkdir(path, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  await protectedPath(path, { directory: true, secret: true });
}
export async function writePrivateJson(path, value) {
  await protectedPath(dirname(path), { directory: true, secret: true });
  const temporary = `${path}.${process.pid}.${Date.now()}.tmp`;
  const file = await open(temporary, 'wx', 0o600);
  try { await file.writeFile(`${JSON.stringify(value, null, 2)}\n`, 'utf8'); await file.sync(); }
  finally { await file.close(); }
  try { await rename(temporary, path); } catch (error) { await unlink(temporary).catch(() => {}); throw error; }
}
export function issuedCertificate(issued, deviceId) {
  const leaf = new X509Certificate(base64url(issued.leaf_certificate_der, 128));
  const issuers = (issued.issuer_certificates_der ?? []).map((der) => new X509Certificate(base64url(der, 128)));
  requireCondition(issuers.length >= 1 && issuers.length <= 8 && UUID.test(deviceId), 'CERTIFICATE_INVALID', 'An issued certificate chain is required.');
  const serial = leaf.serialNumber.toLowerCase().padStart(32, '0');
  requireCondition(/^[a-f0-9]{32}$/u.test(serial), 'CERTIFICATE_INVALID', 'Certificate serial is outside the supported identity format.');
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567'; let bits = 0; let accumulator = 0; let encoded = '';
  for (const byte of Buffer.from(serial, 'hex')) { accumulator = (accumulator << 8) | byte; bits += 8; while (bits >= 5) { bits -= 5; encoded += alphabet[(accumulator >> bits) & 31]; } accumulator &= (1 << bits) - 1; }
  if (bits) encoded += alphabet[(accumulator << (5 - bits)) & 31];
  const identity = `st-${deviceId.replaceAll('-', '')}-${encoded}`;
  const sans = leaf.subjectAltName?.split(', ') ?? [];
  requireCondition(issued.ike_identity === identity && leaf.subject === `CN=${identity}`
    && sans[0] === `DNS:${identity}`
    && sans.includes(`URI:urn:secure-transmission:device:${deviceId}`)
    && sans.includes(`URI:urn:secure-transmission:device:${deviceId}:certificate:${serial}`), 'CERTIFICATE_IDENTITY_MISMATCH', 'Issued certificate is not bound to this device and credential generation.');
  const now = Date.now();
  for (let index = 0; index <= issuers.length; index++) {
    const certificate = index === 0 ? leaf : issuers[index - 1];
    requireCondition(Date.parse(certificate.validFrom) <= now && Date.parse(certificate.validTo) > now, 'CERTIFICATE_EXPIRED', 'Issued certificate chain is not currently valid.');
    if (index < issuers.length) requireCondition(certificate.verify(issuers[index].publicKey) && issuers[index].ca, 'CERTIFICATE_CHAIN_INVALID', 'Issued certificate chain signature is invalid.');
  }
  requireCondition(leaf.keyUsage?.includes('1.3.6.1.5.5.7.3.2') && !leaf.ca, 'CERTIFICATE_INVALID', 'Issued leaf must have client authentication usage.');
  return { certificate_pem: leaf.toString(), chain_pem: issuers.map((cert) => cert.toString()), ikeIdentity: identity,
    certificateThumbprintSha256: sha256(leaf.raw), notAfter: new Date(leaf.validTo).toISOString() };
}
