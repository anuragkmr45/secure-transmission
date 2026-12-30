import test from 'node:test';
import assert from 'node:assert/strict';
import { select } from './ci-scope.mjs';

test('cross-product regression stays mandatory and changed components combine', () => {
  assert.deepEqual(select(['docs/DEMO.md']), ['contracts']);
  assert.deepEqual(select(['platform/hexdns/a', 'platform/vpn/b', 'platform/hexdns/c']), ['contracts', 'dns', 'vpn']);
  assert.deepEqual(select(['platform/hexshield/internal/config/loader.js']), ['contracts', 'shield', 'observer']);
  assert.deepEqual(select(['tools/observer/main.go']), ['contracts', 'observer']);
  assert.deepEqual(select(['Makefile']), ['contracts', 'vpn', 'shield', 'dns', 'observer']);
  assert.deepEqual(select(['platform/vpn/name\nwith newline']), ['contracts', 'vpn']);
});
