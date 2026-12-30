const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const VERSION = /^[A-Za-z0-9._+-]{1,64}$/u;
const SAFE_CODE = /^[A-Z0-9_]{3,64}$/u;
const ISO_INSTANT = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/u;

const SNAPSHOT_KEYS = [
  'certificateExpiryBucket',
  'clientVersion',
  'connectionState',
  'correlationId',
  'dnsState',
  'lastErrorCode',
  'osFamily',
  'osVersionBucket',
  'policyExpiryBucket',
  'policyState',
  'productVersion',
  'schemaVersion',
  'serviceHealth',
  'timestampUtc',
  'tunnelState',
  'wfpState',
];

const ENUMS = {
  osFamily: new Set(['windows']),
  osVersionBucket: new Set(['windows_10', 'windows_11', 'windows_server', 'unsupported', 'unknown']),
  connectionState: new Set(['protected', 'disconnected', 'sign_in_required', 'action_required', 'revoked', 'quarantined']),
  serviceHealth: new Set(['healthy', 'degraded', 'unavailable', 'unknown']),
  wfpState: new Set(['enforced', 'fail_closed', 'unavailable', 'unknown']),
  tunnelState: new Set(['disconnected', 'connecting', 'connected', 'reconnecting', 'blocked', 'unknown']),
  dnsState: new Set(['protected', 'transitioning', 'unavailable', 'unknown']),
  policyState: new Set(['current', 'expiring', 'expired', 'unavailable', 'unknown']),
  certificateExpiryBucket: new Set(['expired', 'lt_1d', 'lt_7d', 'lt_30d', 'gte_30d', 'unknown']),
  policyExpiryBucket: new Set(['expired', 'lt_1d', 'lt_7d', 'lt_30d', 'gte_30d', 'unknown']),
};

const REDACTIONS = [
  { name: 'private_key', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/giu, replacement: '[REDACTED_PRIVATE_KEY]' },
  { name: 'authorization', pattern: /\bAuthorization\s*:\s*(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/giu, replacement: 'Authorization: [REDACTED_SECRET]' },
  { name: 'secret_assignment', pattern: /\b(?:password|passwd|pwd|token|secret|seed|otp|totp|pfx|pkcs12|private[_-]?key)\s*[:=]\s*[^,\s;]+/giu, replacement: '[REDACTED_SECRET]' },
  { name: 'url', pattern: /\b(?:https?|file|ftp):\/\/[^\s<>"']+/giu, replacement: '[REDACTED_URL]' },
  { name: 'windows_path', pattern: /\b[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*/gu, replacement: '[REDACTED_PATH]' },
  { name: 'ipv4', pattern: /\b(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3}\b/gu, replacement: '[REDACTED_IP]' },
  { name: 'email', pattern: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/giu, replacement: '[REDACTED_EMAIL]' },
  { name: 'fingerprint', pattern: /\bSHA256:[A-Fa-f0-9+/=_:-]{16,}\b/gu, replacement: 'SHA256:[REDACTED_FINGERPRINT]' },
];

export function validateSupportSnapshotV1(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('SupportSnapshotV1 must be an object');
  }
  const actual = Object.keys(value).sort();
  const expected = [...SNAPSHOT_KEYS].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new Error('SupportSnapshotV1 contains unsafe or unsupported members');
  }
  if (value.schemaVersion !== 1) throw new Error('SupportSnapshotV1 schemaVersion must be 1');
  for (const key of ['productVersion', 'clientVersion']) {
    if (typeof value[key] !== 'string' || !VERSION.test(value[key])) throw new Error(`SupportSnapshotV1 ${key} is invalid`);
  }
  for (const [key, allowed] of Object.entries(ENUMS)) {
    if (typeof value[key] !== 'string' || !allowed.has(value[key])) throw new Error(`SupportSnapshotV1 ${key} is invalid`);
  }
  if (value.lastErrorCode !== null && (typeof value.lastErrorCode !== 'string' || !SAFE_CODE.test(value.lastErrorCode))) {
    throw new Error('SupportSnapshotV1 lastErrorCode is invalid');
  }
  if (typeof value.timestampUtc !== 'string' || !ISO_INSTANT.test(value.timestampUtc) || new Date(value.timestampUtc).toISOString() !== value.timestampUtc) {
    throw new Error('SupportSnapshotV1 timestampUtc is invalid');
  }
  if (typeof value.correlationId !== 'string' || !UUID.test(value.correlationId)) {
    throw new Error('SupportSnapshotV1 correlationId is invalid');
  }
  return Object.fromEntries(SNAPSHOT_KEYS.map((key) => [key, value[key]]));
}

export function redactSupportText(input) {
  if (typeof input !== 'string') throw new Error('support prompt must be a string');
  if (Buffer.byteLength(input, 'utf8') > 4096) throw new Error('support prompt exceeds 4 KiB');
  let text = input;
  const redactions = [];
  for (const rule of REDACTIONS) {
    const before = text;
    text = text.replace(rule.pattern, rule.replacement);
    if (text !== before) redactions.push(rule.name);
  }
  text = text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/gu, ' ').trim();
  if (text === '') text = 'The user did not provide a support question.';
  return {
    text,
    redactions: [...new Set(redactions)].sort(),
  };
}

export function sanitizeAssistantText(value) {
  const text = String(value)
    .replace(/\b(?:https?|file|ftp):\/\/[^\s<>"']+/giu, '[removed link]')
    .replace(/\b(?:powershell|cmd\.exe|regedit|netsh|sc|wmic|certutil|ssh)\b/giu, '[removed unsafe command]')
    .replace(/[<>&]/gu, (char) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' })[char])
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/gu, ' ')
    .trim();
  const words = text.split(/\s+/u).filter(Boolean);
  return words.slice(0, 512).join(' ');
}
