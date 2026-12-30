import test from 'node:test';
import assert from 'node:assert/strict';
import { redactForLog, SecureLogger } from '../src/secure-logger.mjs';
import { fakeAssertion } from './helpers.mjs';

test('redacts named secrets, compact JWTs, bearer values, and service tokens', () => {
  const assertion = fakeAssertion();
  const redacted = redactForLog({
    password: 'user-password',
    assertion,
    nested: {
      authorization: 'Bearer abcdefghijklmnop',
      message: `failed ${assertion} with st_service_${'A'.repeat(43)}`,
    },
  });
  const serialized = JSON.stringify(redacted);
  assert.doesNotMatch(serialized, /user-password/u);
  assert.doesNotMatch(serialized, /st_service_/u);
  assert.doesNotMatch(serialized, new RegExp(assertion.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&'), 'u'));
  assert.match(serialized, /REDACTED/u);
});

test('structured logger does not serialize Error messages that may carry secret material', () => {
  const lines = [];
  const logger = new SecureLogger({
    sink: (line) => lines.push(line),
    clock: () => new Date('2026-07-23T00:00:00Z'),
  });
  logger.error('test_error', {
    error: Object.assign(new Error(`request failed ${fakeAssertion()}`), { code: 'BROKER_UNAVAILABLE' }),
  });
  assert.equal(lines.length, 1);
  assert.doesNotMatch(lines[0], /request failed/u);
  assert.match(lines[0], /BROKER_UNAVAILABLE/u);
});
