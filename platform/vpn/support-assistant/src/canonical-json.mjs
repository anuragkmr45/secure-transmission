import { createHash } from 'node:crypto';

export function canonicalJson(value) {
  return JSON.stringify(normalize(value, 0));
}

export function sha256Hex(value) {
  return createHash('sha256')
    .update(Buffer.isBuffer(value) ? value : Buffer.from(typeof value === 'string' ? value : canonicalJson(value), 'utf8'))
    .digest('hex');
}

function normalize(value, depth) {
  if (depth > 64) throw new Error('canonical JSON value is too deeply nested');
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('canonical JSON number must be finite');
    return value;
  }
  if (Array.isArray(value)) return value.map((child) => normalize(child, depth + 1));
  if (typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)
        .map(([key, child]) => {
          if (key === '' || key === '__proto__' || key === 'prototype' || key === 'constructor') {
            throw new Error('canonical JSON object contains an unsafe key');
          }
          return [key, normalize(child, depth + 1)];
        }),
    );
  }
  throw new Error(`canonical JSON does not support ${typeof value}`);
}
