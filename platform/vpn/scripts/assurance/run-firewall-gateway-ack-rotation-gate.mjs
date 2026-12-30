#!/usr/bin/env node
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path, { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ApplyAcknowledgementPublisher,
} from '../../firewall-reconciler/src/apply-acknowledgement.mjs';
import {
  PolicyAcknowledgementReader,
  validateApplyAcknowledgementKeyring,
} from '../../gateway-agent/src/policy-acknowledgement.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const nowMs = Date.parse('2026-07-23T06:00:00.000Z');
const policyEpoch = 42;
const policyPayloadSha256 = 'ab'.repeat(32);

function publicPem(key) {
  return key.export({ format: 'pem', type: 'spki' });
}

function privatePem(key) {
  return key.export({ format: 'pem', type: 'pkcs8' });
}

function keyring(entries) {
  return validateApplyAcknowledgementKeyring({
    schemaVersion: 1,
    keys: entries,
  });
}

function reader(acknowledgementFile, trustedKeys) {
  return new PolicyAcknowledgementReader({
    acknowledgementFile,
    gatewayId: 'gateway-a',
    keyring: trustedKeys,
    maximumStalenessMs: 5000,
    futureClockSkewMs: 1000,
    platform: 'win32',
  });
}

function publisher(acknowledgementFile, keyId, privateKeyPem) {
  return new ApplyAcknowledgementPublisher({
    gatewayId: 'gateway-a',
    keyId,
    privateKeyPem,
    acknowledgementFile,
    platform: 'win32',
  });
}

function appliedState() {
  return {
    schemaVersion: 3,
    gatewayId: 'gateway-a',
    highWaterGeneration: 7,
    phase: 'applied',
    appliedGeneration: 7,
    appliedExpiresAt: '2026-07-23T06:09:00.000Z',
    appliedPolicyEpoch: policyEpoch,
    appliedPolicyPayloadSha256: policyPayloadSha256,
    appliedTuples: [],
    pendingConntrackDeletes: [],
  };
}

async function readAck(ackReader, atMs) {
  return ackReader.read({
    generation: 7,
    policyEpoch,
    policyPayloadSha256,
    nowMs: atMs,
  });
}

async function expectReject(operation) {
  try {
    await operation();
    return { status: 'accepted', code: null, message: null };
  } catch (error) {
    return {
      status: 'rejected',
      code: error?.code ?? error?.name ?? 'UNKNOWN_ERROR',
      message: error?.message ?? String(error),
    };
  }
}

const outputPath =
  process.env.FIREWALL_GATEWAY_ACK_ROTATION_EVIDENCE_FILE
  ?? resolve(
    root,
    'firewall-reconciler',
    'test-evidence',
    `firewall-gateway-ack-rotation-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

const temporaryDirectories = [];

try {
  const oldKeys = generateKeyPairSync('ed25519');
  const newKeys = generateKeyPairSync('ed25519');
  const oldKeyId = 'firewall-ack-a';
  const newKeyId = 'firewall-ack-b';
  const oldPublicPem = publicPem(oldKeys.publicKey);
  const newPublicPem = publicPem(newKeys.publicKey);
  const overlapKeyring = keyring([
    {
      keyId: oldKeyId,
      algorithm: 'Ed25519',
      notBefore: '2026-01-01T00:00:00.000Z',
      notAfter: '2026-07-23T06:05:00.000Z',
      publicKeyPem: oldPublicPem,
    },
    {
      keyId: newKeyId,
      algorithm: 'Ed25519',
      notBefore: '2026-07-23T05:55:00.000Z',
      notAfter: '2027-01-01T00:00:00.000Z',
      publicKeyPem: newPublicPem,
    },
  ]);
  const retiredOldKeyring = keyring([
    {
      keyId: newKeyId,
      algorithm: 'Ed25519',
      notBefore: '2026-07-23T05:55:00.000Z',
      notAfter: '2027-01-01T00:00:00.000Z',
      publicKeyPem: newPublicPem,
    },
  ]);

  const directory = await mkdtemp(path.join(tmpdir(), 'st-fw-gw-ack-rotation-'));
  temporaryDirectories.push(directory);
  const acknowledgementFile = path.join(directory, 'apply-ack.json');
  await writeFile(path.join(directory, '.keep'), '', 'utf8');

  const oldPublisher = publisher(acknowledgementFile, oldKeyId, privatePem(oldKeys.privateKey));
  const newPublisher = publisher(acknowledgementFile, newKeyId, privatePem(newKeys.privateKey));

  await oldPublisher.publish(appliedState(), nowMs);
  const oldDuringOverlap = await readAck(
    reader(acknowledgementFile, overlapKeyring),
    nowMs,
  );

  await newPublisher.publish(appliedState(), nowMs + 1000);
  const newDuringOverlap = await readAck(
    reader(acknowledgementFile, overlapKeyring),
    nowMs + 1000,
  );

  await oldPublisher.publish(appliedState(), nowMs + 2000);
  const retiredOld = await expectReject(() =>
    readAck(reader(acknowledgementFile, retiredOldKeyring), nowMs + 2000));

  const result = {
    kind: 'secure-transmission.firewall-gateway-ack-rotation-result.v1',
    generated_at_utc: new Date().toISOString(),
    old_key_id: oldKeyId,
    new_key_id: newKeyId,
    policy_epoch: policyEpoch,
    overlap_not_before_utc: '2026-07-23T05:55:00.000Z',
    overlap_not_after_utc: '2026-07-23T06:05:00.000Z',
    old_key_overlap_status: oldDuringOverlap.status,
    new_key_overlap_status: newDuringOverlap.status,
    retired_old_key_status: retiredOld.status,
    retired_old_key_code: retiredOld.code,
    retired_old_key_message: retiredOld.message,
    result:
      oldDuringOverlap.status === 'applied'
      && newDuringOverlap.status === 'applied'
      && retiredOld.status === 'rejected'
      && retiredOld.code === 'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT'
      && /not currently trusted/u.test(retiredOld.message)
        ? 'pass'
        : 'fail',
    proof_boundary:
      'Local cross-component firewall/gateway ACK-key rotation evidence. It uses the firewall reconciler publisher and gateway agent reader to prove old and new Ed25519 acknowledgement keys verify during an overlap window while retired old-key acknowledgements fail closed. It does not replace target-host key distribution, service reload, DAC, systemd, or live kernel acknowledgement evidence.',
  };

  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ ...result, evidence_file: outputPath }));
  if (result.result !== 'pass') process.exitCode = 1;
} catch (error) {
  console.error(`${error?.code ?? error?.name ?? 'ERROR'}: ${error?.message ?? error}`);
  process.exitCode = 1;
} finally {
  await Promise.all(
    temporaryDirectories.map((directory) => rm(directory, { recursive: true, force: true })),
  );
}
