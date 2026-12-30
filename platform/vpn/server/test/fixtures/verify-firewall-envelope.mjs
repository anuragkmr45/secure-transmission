import { readFileSync } from 'node:fs';
import {
  validateKeyring,
  verifySignedSnapshot,
} from '../../../firewall-reconciler/src/index.mjs';

const raw = readFileSync(0, 'utf8');
if (Buffer.byteLength(raw, 'utf8') > 1024 * 1024) throw new Error('fixture input is too large');
const input = JSON.parse(raw);
const keyring = validateKeyring(input.keyring, input.nowMs);
const snapshot = verifySignedSnapshot(input.envelope, keyring, {
  expectedGatewayId: input.gatewayId,
  nowMs: input.nowMs,
  maximumTuples: 100_000,
  maximumLifetimeMs: 300_000,
  futureClockSkewMs: 30_000,
  minimumPolicyEpoch: input.minimumPolicyEpoch ?? 0,
});
process.stdout.write(`${JSON.stringify(snapshot)}\n`);
