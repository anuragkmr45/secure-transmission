#!/usr/bin/env node

import { createHash, createPrivateKey, sign } from 'node:crypto';
import { lstat, readFile, writeFile } from 'node:fs/promises';
import { basename, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('Canonical JSON does not permit non-finite numbers');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (!value || typeof value !== 'object') throw new Error('Unsupported canonical JSON value');
  return `{${Object.keys(value).sort().map((key) => (
    `${JSON.stringify(key)}:${canonicalJson(value[key])}`
  )).join(',')}}`;
}

function exact(value, expected, label) {
  if (value !== expected) throw new Error(`${label} must be exactly ${JSON.stringify(expected)}`);
}

function positiveRekeyCount(before, after, label) {
  if (!Number.isSafeInteger(before) || !Number.isSafeInteger(after) || before < 1 || after <= before) {
    throw new Error(`${label} must prove a later hybrid negotiation`);
  }
}

export function capabilityEnvelope(result, artifactSha256, input) {
  if (!result || Array.isArray(result) || typeof result !== 'object') throw new Error('Packet-path result must be an object');
  if (!['pass', 'pass_with_dco_unavailable'].includes(result.status)) throw new Error('Packet-path result did not pass');
  exact(result.packet_path?.real_tun_device_exercised, true, 'real TUN packet path');
  exact(result.cryptography?.tls_version, 'TLSv1.3', 'TLS version');
  exact(result.cryptography?.key_agreement, 'X25519MLKEM768', 'hybrid key agreement');
  exact(result.cryptography?.control_cipher_suite, 'TLS_AES_256_GCM_SHA384', 'control cipher');
  exact(result.cryptography?.data_cipher, 'AES-256-GCM', 'traffic cipher');
  exact(result.cryptography?.forced_rekey, 'pass', 'forced rekey');
  exact(result.cryptography?.classical_only_peer_rejected, 'pass', 'downgrade rejection');
  exact(result.rekey?.trigger, 'timer', 'rekey trigger');
  exact(result.rekey?.traffic_after_rekey, 'pass', 'traffic after rekey');
  positiveRekeyCount(
    result.rekey?.client_hybrid_negotiations_before,
    result.rekey?.client_hybrid_negotiations_after,
    'client rekey counters',
  );
  positiveRekeyCount(
    result.rekey?.server_hybrid_negotiations_before,
    result.rekey?.server_hybrid_negotiations_after,
    'server rekey counters',
  );
  for (const [field, value] of Object.entries({
    protected_backend_only_through_tunnel: result.network_acceptance?.protected_backend_only_through_tunnel,
    explicit_direct_route_bypass_denied: result.network_acceptance?.explicit_direct_route_bypass_denied,
    exact_tuple_nftables_counters_advanced: result.network_acceptance?.exact_tuple_nftables_counters_advanced,
    traffic_after_disconnect_denied: result.network_acceptance?.traffic_after_disconnect_denied,
  })) exact(value, 'pass', field);
  if (!/^[a-f0-9]{64}$/u.test(artifactSha256)) throw new Error('Artifact SHA-256 is invalid');
  const verifiedAtMs = Date.parse(input.verifiedAt);
  const validUntilMs = Date.parse(input.validUntil);
  if (!Number.isFinite(verifiedAtMs) || !Number.isFinite(validUntilMs) || validUntilMs <= verifiedAtMs) {
    throw new Error('Evidence validity window is invalid');
  }
  if (validUntilMs - verifiedAtMs > 24 * 60 * 60 * 1_000) {
    throw new Error('Evidence validity cannot exceed 24 hours');
  }
  if (typeof input.verifierName !== 'string' || input.verifierName.length < 1 || input.verifierName.length > 200) {
    throw new Error('Verifier name is invalid');
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u.test(input.verifierKeyId)) {
    throw new Error('Verifier key ID is invalid');
  }
  return {
    kind: 'secure-transmission.hybrid-pqc-capability-proof.v1',
    artifactSha256,
    baseKeyExchange: 'X25519',
    additionalKeyExchange: 'ML-KEM-768',
    trafficCipher: 'AES-256-GCM',
    rekeyVerified: true,
    classicalOnlyDowngradeRejected: true,
    verifiedAt: input.verifiedAt,
    validUntil: input.validUntil,
    verifierName: input.verifierName,
    verifierKeyId: input.verifierKeyId,
    packetPath: {
      selected: result.packet_path.selected,
      realTunDeviceExercised: true,
      exactTupleNftablesCountersAdvanced: true,
      directBypassDenied: true,
      disconnectDenied: true,
    },
    sourceResult: {
      schemaVersion: result.schema_version,
      generatedAtUtc: result.generated_at_utc,
      baseRuntimeImageId: result.base_runtime_image_id,
      acceptanceImageId: result.acceptance_image_id,
    },
  };
}

async function regularFile(path, label) {
  const metadata = await lstat(path);
  if (!metadata.isFile() || metadata.isSymbolicLink()) throw new Error(`${label} must be a regular non-symlink file`);
  return readFile(path);
}

function argument(name) {
  const index = process.argv.indexOf(`--${name}`);
  const value = index < 0 ? null : process.argv[index + 1];
  if (!value || value.startsWith('--')) throw new Error(`--${name} is required`);
  return value;
}

async function main() {
  const artifactPath = resolve(argument('artifact'));
  const privateKeyPath = resolve(argument('private-key'));
  const outputPath = resolve(argument('output'));
  const verifierName = argument('verifier-name');
  const verifierKeyId = argument('verifier-key-id');
  const artifactBytes = await regularFile(artifactPath, 'Packet-path artifact');
  const privateKey = createPrivateKey(await regularFile(privateKeyPath, 'Verifier private key'));
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Verifier private key must be Ed25519');
  const result = JSON.parse(artifactBytes.toString('utf8'));
  const verifiedAt = new Date().toISOString();
  const validUntil = new Date(Date.parse(verifiedAt) + 24 * 60 * 60 * 1_000).toISOString();
  const artifactSha256 = createHash('sha256').update(artifactBytes).digest('hex');
  const unsigned = capabilityEnvelope(result, artifactSha256, {
    verifiedAt,
    validUntil,
    verifierName,
    verifierKeyId,
  });
  const signature = sign(null, Buffer.from(canonicalJson(unsigned)), privateKey).toString('base64url');
  await writeFile(outputPath, `${JSON.stringify({ ...unsigned, signature }, null, 2)}\n`, {
    flag: 'wx',
    mode: 0o644,
  });
  process.stdout.write(`${JSON.stringify({
    signed: true,
    artifact: basename(artifactPath),
    artifact_sha256: artifactSha256,
    verification: outputPath,
    verified_at: verifiedAt,
    valid_until: validUntil,
  })}\n`);
}

const invokedPath = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : '';
if (invokedPath === import.meta.url) {
  await main();
}
