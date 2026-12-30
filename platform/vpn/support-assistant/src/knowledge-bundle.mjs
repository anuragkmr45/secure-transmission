import { createPublicKey, verify } from 'node:crypto';
import { canonicalJson, sha256Hex } from './canonical-json.mjs';

export const SUPPORT_KNOWLEDGE_KIND = 'secure-transmission.support-knowledge.v1';
const SIGNING_CONTEXT = Buffer.from('SecureTransmission Support Knowledge Bundle v1\0', 'utf8');
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const BASE64URL = /^[A-Za-z0-9_-]+$/u;
const CATEGORIES = new Set(['user_guide', 'error_code', 'troubleshooting', 'support_policy']);
const FORBIDDEN_OUTPUT = /\b(?:https?|file|ftp):\/\/|\b(?:powershell|cmd\.exe|regedit|netsh|sc|wmic|certutil|ssh)\b|-----BEGIN [A-Z ]*PRIVATE KEY-----/iu;

export function verifyKnowledgeBundle(value, keyring, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const envelope = parseKnowledgeBundleEnvelope(value);
  const key = keyring.keys.find((candidate) => candidate.keyId === envelope.signature.keyId);
  if (!key) throw new Error('support knowledge signing key is not trusted');
  const publicKey = createPublicKey(key.publicKeyPem);
  if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('support knowledge signing key must be Ed25519');
  const body = knowledgeBundleBody(envelope);
  const signingMaterial = knowledgeBundleSigningMaterial(body);
  const signature = Buffer.from(envelope.signature.signature, 'base64url');
  if (!verify(null, signingMaterial, publicKey, signature)) {
    throw new Error('support knowledge signature verification failed');
  }
  if (nowMs < Date.parse(body.issuedAt) || nowMs >= Date.parse(body.validUntil)) {
    throw new Error('support knowledge bundle is not currently valid');
  }
  return {
    bundle: body,
    digestSha256: sha256Hex(signingMaterial),
    keyId: envelope.signature.keyId,
  };
}

export function knowledgeBundleSigningMaterial(body) {
  return Buffer.concat([SIGNING_CONTEXT, Buffer.from(canonicalJson(body), 'utf8')]);
}

function parseKnowledgeBundleEnvelope(value) {
  assertPlainObject(value, 'support knowledge bundle');
  assertExactKeys(value, [
    'articles',
    'issuedAt',
    'kind',
    'knowledgeVersion',
    'schemaVersion',
    'signature',
    'validUntil',
  ], 'support knowledge bundle');
  if (value.kind !== SUPPORT_KNOWLEDGE_KIND || value.schemaVersion !== 1) {
    throw new Error('support knowledge bundle kind or schemaVersion is invalid');
  }
  validateIdentifier(value.knowledgeVersion, 'support knowledge version');
  validateIsoInstant(value.issuedAt, 'support knowledge issuedAt');
  validateIsoInstant(value.validUntil, 'support knowledge validUntil');
  if (Date.parse(value.validUntil) <= Date.parse(value.issuedAt)) {
    throw new Error('support knowledge validity window is invalid');
  }
  if (!Array.isArray(value.articles) || value.articles.length === 0 || value.articles.length > 500) {
    throw new Error('support knowledge articles must be a non-empty bounded array');
  }
  const seen = new Set();
  const articles = value.articles.map((article) => normalizeArticle(article, seen));
  assertPlainObject(value.signature, 'support knowledge signature');
  assertExactKeys(value.signature, ['algorithm', 'keyId', 'signature'], 'support knowledge signature');
  if (value.signature.algorithm !== 'Ed25519') throw new Error('support knowledge signature algorithm must be Ed25519');
  validateIdentifier(value.signature.keyId, 'support knowledge signing key ID');
  if (typeof value.signature.signature !== 'string' || !BASE64URL.test(value.signature.signature)) {
    throw new Error('support knowledge signature is invalid');
  }
  return {
    ...value,
    articles,
    signature: value.signature,
  };
}

function normalizeArticle(value, seen) {
  assertPlainObject(value, 'support knowledge article');
  assertExactKeys(value, [
    'answer',
    'category',
    'id',
    'keywords',
    'safeNextSteps',
    'source',
    'supportCodes',
    'title',
  ], 'support knowledge article');
  validateIdentifier(value.id, 'support knowledge article ID');
  if (seen.has(value.id)) throw new Error(`duplicate support knowledge article ${value.id}`);
  seen.add(value.id);
  validateSafeText(value.title, 'support knowledge article title', 160);
  validateSafeText(value.source, 'support knowledge article source', 160);
  validateSafeText(value.answer, 'support knowledge article answer', 4000);
  if (FORBIDDEN_OUTPUT.test(value.answer)) throw new Error('support knowledge article answer contains unsafe output');
  if (!CATEGORIES.has(value.category)) throw new Error('support knowledge article category is invalid');
  const keywords = stringList(value.keywords, 'support knowledge article keywords', 50);
  const safeNextSteps = stringList(value.safeNextSteps, 'support knowledge article safe next steps', 10);
  const supportCodes = stringList(value.supportCodes, 'support knowledge article support codes', 50)
    .map((code) => code.toUpperCase());
  for (const step of safeNextSteps) {
    if (FORBIDDEN_OUTPUT.test(step)) throw new Error('support knowledge safe next step contains unsafe output');
  }
  for (const code of supportCodes) {
    if (!/^[A-Z0-9_]{3,64}$/u.test(code)) throw new Error('support knowledge support code is invalid');
  }
  return {
    id: value.id,
    title: value.title,
    category: value.category,
    keywords,
    answer: value.answer,
    safeNextSteps,
    source: value.source,
    supportCodes,
  };
}

function knowledgeBundleBody(envelope) {
  return {
    kind: envelope.kind,
    schemaVersion: envelope.schemaVersion,
    knowledgeVersion: envelope.knowledgeVersion,
    issuedAt: envelope.issuedAt,
    validUntil: envelope.validUntil,
    articles: envelope.articles,
  };
}

function stringList(value, label, maxItems) {
  if (!Array.isArray(value) || value.length > maxItems) throw new Error(`${label} must be a bounded string array`);
  return value.map((item) => {
    validateSafeText(item, label, 200);
    return item;
  });
}

function validateIdentifier(value, label) {
  if (typeof value !== 'string' || !IDENTIFIER.test(value)) throw new Error(`${label} is invalid`);
}

function validateSafeText(value, label, maxLength) {
  if (typeof value !== 'string' || value.trim() === '' || value.length > maxLength || /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/u.test(value)) {
    throw new Error(`${label} is invalid`);
  }
}

function validateIsoInstant(value, label) {
  if (typeof value !== 'string') throw new Error(`${label} is invalid`);
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) throw new Error(`${label} is invalid`);
}

function assertPlainObject(value, label) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${label} must be an object`);
}

function assertExactKeys(value, keys, label) {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new Error(`${label} contains unexpected members`);
  }
}
