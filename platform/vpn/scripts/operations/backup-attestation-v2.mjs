#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync,
  existsSync,
  lstatSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { basename, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalJson,
  createSignedEnvelopeV2,
  verifySignedEnvelopeV2,
} from '../../shared/signed-envelope-v2.mjs';

const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/u;
const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const SAFE_TOKEN_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const PROVIDER_STDOUT_LIMIT = 4096;

let ownedLockFile = null;

export function createBackupAttestationV2(input) {
  const backupPath = regularFile(input.backup, 'backup archive');
  const createdAt = isoInstant(input.createdAt ?? new Date().toISOString(), 'createdAt');
  const payload = {
    schemaVersion: 1,
    attestationKind: 'encrypted_backup',
    archiveFile: basename(backupPath),
    archiveSha256: sha256File(backupPath),
    releaseVersion: safeToken(input.releaseVersion, 'releaseVersion'),
    database: databaseName(input.database),
    schemaMigration: schemaMigration(input.schemaMigration),
    reason: safeToken(input.reason, 'reason'),
    createdAt,
    encryption: 'age',
    custody: {
      ciphertextOnly: true,
      rawAuthenticationMaterialIncluded: false,
      rawKeyMaterialIncluded: false,
      rawSeedMaterialIncluded: false,
    },
  };
  return createSignedEnvelopeV2({
    context: 'backup_attestation',
    generation: positiveInteger(input.generation, 'generation'),
    previousGeneration: optionalPositiveInteger(input.previousGeneration, 'previousGeneration'),
    issuedAt: createdAt,
    payload,
    ed25519: {
      keyId: safeIdentifier(input.ed25519KeyId, 'ed25519KeyId'),
      privateKeyPem: readTextFile(input.ed25519PrivateKey, 'Ed25519 signing key'),
    },
    mlDsa65: {
      keyId: safeIdentifier(input.mlDsa65KeyId, 'mlDsa65KeyId'),
      provider: commandMlDsa65Provider(input.mlDsa65ProviderCommand),
    },
  });
}

export function verifyBackupAttestationV2(input) {
  const backupPath = regularFile(input.backup, 'backup archive');
  const attestation = JSON.parse(readTextFile(input.attestation, 'backup attestation'));
  const verified = verifySignedEnvelopeV2(attestation, {
    expectedContext: 'backup_attestation',
    ed25519Keys: input.ed25519PublicKeys.map((item) => ({
      keyId: safeIdentifier(item.keyId, 'accepted Ed25519 key ID'),
      publicKeyPem: readTextFile(item.publicKey, 'Ed25519 verification key'),
    })),
    mlDsa65Provider: commandMlDsa65Provider(input.mlDsa65ProviderCommand),
    acceptedMlDsa65KeyIds: input.acceptedMlDsa65KeyIds.map((item) => safeIdentifier(item, 'accepted ML-DSA-65 key ID')),
    minimumGenerationExclusive: optionalNonNegativeInteger(input.minimumGenerationExclusive, 'minimumGenerationExclusive') ?? 0,
  });
  const payload = parseBackupAttestationPayload(verified.envelope.payload);
  const archiveSha256 = sha256File(backupPath);
  if (payload.archiveFile !== basename(backupPath)) {
    throw new Error('SignedEnvelopeV2 backup attestation names a different archive');
  }
  if (payload.archiveSha256 !== archiveSha256) {
    throw new Error('SignedEnvelopeV2 backup attestation archive digest mismatch');
  }
  if (input.expectedReleaseVersion && payload.releaseVersion !== input.expectedReleaseVersion) {
    throw new Error('SignedEnvelopeV2 backup attestation release does not match the expected release');
  }
  if (input.expectedDatabase && payload.database !== input.expectedDatabase) {
    throw new Error('SignedEnvelopeV2 backup attestation database does not match the expected database');
  }
  if (!input.acceptedEd25519KeyIds.includes(verified.ed25519KeyId)) {
    throw new Error('SignedEnvelopeV2 backup attestation Ed25519 key ID is not accepted');
  }
  if (input.stateFile) {
    updateHighWaterState(input.stateFile, {
      database: payload.database,
      releaseVersion: payload.releaseVersion,
      generation: verified.envelope.generation,
      archiveSha256,
    });
  }
  return {
    valid: true,
    context: verified.envelope.context,
    generation: verified.envelope.generation,
    previousGeneration: verified.envelope.previousGeneration,
    ed25519KeyId: verified.ed25519KeyId,
    mlDsa65KeyId: verified.mlDsa65KeyId,
    signingMaterialSha256: verified.signingMaterialSha256,
    archiveFile: payload.archiveFile,
    archiveSha256,
    releaseVersion: payload.releaseVersion,
    database: payload.database,
    schemaMigration: payload.schemaMigration,
    stateUpdated: Boolean(input.stateFile),
  };
}

function parseBackupAttestationPayload(value) {
  exactKeys(value, [
    'archiveFile',
    'archiveSha256',
    'attestationKind',
    'createdAt',
    'custody',
    'database',
    'encryption',
    'reason',
    'releaseVersion',
    'schemaMigration',
    'schemaVersion',
  ], 'SignedEnvelopeV2 backup attestation payload');
  if (value.schemaVersion !== 1 || value.attestationKind !== 'encrypted_backup') {
    throw new Error('SignedEnvelopeV2 backup attestation payload format is invalid');
  }
  const payload = {
    schemaVersion: 1,
    attestationKind: 'encrypted_backup',
    archiveFile: archiveFilename(value.archiveFile),
    archiveSha256: sha256Hex(value.archiveSha256, 'archiveSha256'),
    releaseVersion: safeToken(value.releaseVersion, 'releaseVersion'),
    database: databaseName(value.database),
    schemaMigration: schemaMigration(value.schemaMigration),
    reason: safeToken(value.reason, 'reason'),
    createdAt: isoInstant(value.createdAt, 'createdAt'),
    encryption: value.encryption,
    custody: custody(value.custody),
  };
  if (payload.encryption !== 'age') {
    throw new Error('SignedEnvelopeV2 backup attestation encryption is invalid');
  }
  return payload;
}

function custody(value) {
  exactKeys(object(value, 'custody'), [
    'ciphertextOnly',
    'rawAuthenticationMaterialIncluded',
    'rawKeyMaterialIncluded',
    'rawSeedMaterialIncluded',
  ], 'SignedEnvelopeV2 backup attestation custody');
  if (
    value.ciphertextOnly !== true
    || value.rawAuthenticationMaterialIncluded !== false
    || value.rawKeyMaterialIncluded !== false
    || value.rawSeedMaterialIncluded !== false
  ) {
    throw new Error('SignedEnvelopeV2 backup attestation custody flags are invalid');
  }
  return value;
}

function commandMlDsa65Provider(commandSpec) {
  const { command, args } = parseProviderCommandSpec(commandSpec);
  return {
    sign: (input) => {
      const output = runProvider(command, args, 'sign', input);
      exactKeys(output, ['signature'], 'ML-DSA-65 provider sign output');
      return canonicalBase64Url(output.signature, 'ML-DSA-65 provider signature');
    },
    verify: (input) => {
      const output = runProvider(command, args, 'verify', input);
      exactKeys(output, ['valid'], 'ML-DSA-65 provider verify output');
      return output.valid === true;
    },
  };
}

function runProvider(command, args, operation, input) {
  const providerInput = {
    protocol: 'secure-transmission.ml-dsa65-provider.v1',
    operation,
    context: input.context,
    keyId: input.keyId,
    generation: input.generation,
    payloadDigestSha256: input.payloadDigestSha256,
    signingMaterialBase64Url: input.signingMaterial.toString('base64url'),
    ...(operation === 'verify' ? { signature: input.signature } : {}),
  };
  const result = spawnSync(command, [...args, operation], {
    input: `${canonicalJson(providerInput)}\n`,
    encoding: 'utf8',
    maxBuffer: PROVIDER_STDOUT_LIMIT,
    windowsHide: true,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    const stderr = String(result.stderr ?? '').slice(0, 512).replace(/[^\t\n\r -~]/gu, '');
    throw new Error(`ML-DSA-65 provider ${operation} failed${stderr ? `: ${stderr}` : ''}`);
  }
  if (Buffer.byteLength(String(result.stdout ?? ''), 'utf8') > PROVIDER_STDOUT_LIMIT) {
    throw new Error('ML-DSA-65 provider output is too large');
  }
  try {
    return JSON.parse(String(result.stdout));
  } catch {
    throw new Error('ML-DSA-65 provider output is not JSON');
  }
}

function parseProviderCommandSpec(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4096) {
    throw new Error('ML-DSA-65 provider command is required');
  }
  let parts;
  if (value.trimStart().startsWith('[')) {
    parts = JSON.parse(value);
  } else {
    parts = [value];
  }
  if (
    !Array.isArray(parts)
    || parts.length < 1
    || parts.length > 16
    || parts.some((item) => typeof item !== 'string' || item.length === 0 || item.includes('\0'))
  ) {
    throw new Error('ML-DSA-65 provider command must be a command string or JSON string array');
  }
  return { command: parts[0], args: parts.slice(1) };
}

function updateHighWaterState(statePath, entry) {
  const resolved = resolve(statePath);
  if (existsSync(resolved)) {
    const stateStat = lstatSync(resolved);
    if (stateStat.isSymbolicLink() || !stateStat.isFile()) {
      throw new Error('Backup attestation high-water state must be a regular non-symlink file');
    }
    if (process.platform !== 'win32' && (stateStat.mode & 0o077) !== 0) {
      throw new Error('Backup attestation high-water state file must not grant group or other permissions');
    }
  }
  const lockFile = `${resolved}.lock`;
  closeSync(openSync(lockFile, 'wx', 0o600));
  ownedLockFile = lockFile;
  try {
    const state = existsSync(resolved)
      ? JSON.parse(readFileSync(resolved, 'utf8'))
      : { format: 1, backups: {} };
    exactKeys(state, ['backups', 'format'], 'Backup attestation high-water state');
    if (state.format !== 1 || state.backups === null || typeof state.backups !== 'object' || Array.isArray(state.backups)) {
      throw new Error('Backup attestation high-water state is invalid');
    }
    const stateKey = `${entry.database}|${entry.releaseVersion}`;
    const previous = state.backups[stateKey];
    if (previous !== undefined) {
      exactKeys(object(previous, 'Backup attestation high-water entry'), [
        'archiveSha256',
        'generation',
        'verifiedAt',
      ], 'Backup attestation high-water entry');
      if (!Number.isSafeInteger(previous.generation) || previous.generation < 1) {
        throw new Error('Backup attestation high-water generation is invalid');
      }
      if (entry.generation <= previous.generation) {
        throw new Error('SignedEnvelopeV2 backup attestation replay or downgrade detected');
      }
    }
    state.backups[stateKey] = {
      generation: entry.generation,
      archiveSha256: entry.archiveSha256,
      verifiedAt: new Date().toISOString(),
    };
    const temporary = `${resolved}.tmp.${process.pid}`;
    writeFileSync(temporary, `${JSON.stringify(state, null, 2)}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    renameSync(temporary, resolved);
  } finally {
    if (ownedLockFile && existsSync(ownedLockFile)) {
      try { unlinkSync(ownedLockFile); } catch { /* preserve original verification result */ }
      ownedLockFile = null;
    }
  }
}

function parseArgs(argv) {
  const [command, ...rest] = argv;
  if (command !== 'create' && command !== 'verify') {
    throw new Error('Usage: backup-attestation-v2.mjs create|verify [options]');
  }
  const values = new Map();
  for (let index = 0; index < rest.length; index += 1) {
    const name = rest[index];
    if (!name?.startsWith('--')) throw new Error(`Unexpected argument: ${name}`);
    const value = rest[index + 1];
    if (!value || value.startsWith('--')) throw new Error(`${name} requires a value`);
    index += 1;
    const key = name.slice(2);
    const current = values.get(key) ?? [];
    current.push(value);
    values.set(key, current);
  }
  const one = (name, required = true) => {
    const current = values.get(name) ?? [];
    if (current.length === 0) {
      if (required) throw new Error(`--${name} is required`);
      return null;
    }
    if (current.length !== 1) throw new Error(`--${name} may be supplied only once`);
    return current[0];
  };
  const many = (name) => values.get(name) ?? [];
  return { command, one, many };
}

function runCli(argv) {
  const args = parseArgs(argv);
  if (args.command === 'create') {
    const envelope = createBackupAttestationV2({
      backup: args.one('backup'),
      ed25519PrivateKey: args.one('ed25519-private-key'),
      ed25519KeyId: args.one('ed25519-key-id'),
      mlDsa65KeyId: args.one('ml-dsa65-key-id'),
      mlDsa65ProviderCommand: args.one('ml-dsa65-provider-command'),
      generation: Number(args.one('generation')),
      previousGeneration: optionalNumberArgument(args.one('previous-generation', false)),
      releaseVersion: args.one('release-version'),
      database: args.one('database'),
      schemaMigration: args.one('schema-migration'),
      reason: args.one('reason'),
      createdAt: args.one('created-at', false) ?? new Date().toISOString(),
    });
    const output = args.one('attestation');
    writeFileSync(output, `${canonicalJson(envelope)}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    process.stdout.write(`${JSON.stringify({
      valid: true,
      attestation: output,
      context: envelope.context,
      generation: envelope.generation,
      payloadDigestSha256: envelope.payloadDigestSha256,
    })}\n`);
    return;
  }

  const publicKeys = args.many('ed25519-public-key');
  const acceptedEd25519KeyIds = args.many('accepted-ed25519-key-id');
  if (publicKeys.length === 0 || publicKeys.length !== acceptedEd25519KeyIds.length) {
    throw new Error('--ed25519-public-key and --accepted-ed25519-key-id must be supplied the same number of times');
  }
  const result = verifyBackupAttestationV2({
    backup: args.one('backup'),
    attestation: args.one('attestation'),
    ed25519PublicKeys: publicKeys.map((publicKey, index) => ({
      publicKey,
      keyId: acceptedEd25519KeyIds[index],
    })),
    acceptedEd25519KeyIds,
    acceptedMlDsa65KeyIds: args.many('accepted-ml-dsa65-key-id'),
    mlDsa65ProviderCommand: args.one('ml-dsa65-provider-command'),
    minimumGenerationExclusive: optionalNumberArgument(args.one('minimum-generation-exclusive', false)),
    expectedReleaseVersion: args.one('expected-release-version', false),
    expectedDatabase: args.one('expected-database', false),
    stateFile: args.one('state-file', false),
  });
  process.stdout.write(`${JSON.stringify(result)}\n`);
}

function optionalNumberArgument(value) {
  return value === null ? null : Number(value);
}

function regularFile(pathValue, label) {
  if (typeof pathValue !== 'string' || pathValue.length === 0) throw new Error(`${label} path is required`);
  const resolved = resolve(pathValue);
  const stat = lstatSync(resolved);
  if (!stat.isFile() || stat.isSymbolicLink?.()) throw new Error(`${label} must be a regular non-symlink file`);
  return resolved;
}

function readTextFile(pathValue, label) {
  return readFileSync(regularFile(pathValue, label), 'utf8');
}

function sha256File(pathValue) {
  const stat = statSync(pathValue);
  if (!stat.isFile()) throw new Error('Cannot hash a non-file backup archive');
  return createHash('sha256').update(readFileSync(pathValue)).digest('hex');
}

function positiveInteger(value, label) {
  if (!Number.isSafeInteger(value) || value < 1) throw new Error(`${label} must be a positive safe integer`);
  return value;
}

function optionalPositiveInteger(value, label) {
  if (value === undefined || value === null) return null;
  return positiveInteger(value, label);
}

function optionalNonNegativeInteger(value, label) {
  if (value === undefined || value === null) return null;
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(`${label} must be a non-negative safe integer`);
  return value;
}

function safeIdentifier(value, label) {
  if (typeof value !== 'string' || !IDENTIFIER_PATTERN.test(value)) throw new Error(`${label} is invalid`);
  return value;
}

function safeToken(value, label) {
  if (typeof value !== 'string' || !SAFE_TOKEN_PATTERN.test(value)) throw new Error(`${label} is invalid`);
  return value;
}

function databaseName(value) {
  if (typeof value !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/u.test(value)) {
    throw new Error('database is invalid');
  }
  return value;
}

function schemaMigration(value) {
  if (value === 'none') return value;
  if (typeof value !== 'string' || !/^[0-9]{3,}_[A-Za-z0-9._-]+\.sql$/u.test(value)) {
    throw new Error('schemaMigration is invalid');
  }
  return value;
}

function isoInstant(value, label) {
  if (typeof value !== 'string') throw new Error(`${label} is invalid`);
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) throw new Error(`${label} is invalid`);
  return value;
}

function archiveFilename(value) {
  if (typeof value !== 'string' || value !== basename(value) || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$/u.test(value)) {
    throw new Error('archiveFile is invalid');
  }
  return value;
}

function sha256Hex(value, label) {
  if (typeof value !== 'string' || !SHA256_HEX_PATTERN.test(value)) throw new Error(`${label} is invalid`);
  return value;
}

function canonicalBase64Url(value, label) {
  if (typeof value !== 'string' || value.length === 0 || !/^[A-Za-z0-9_-]+$/u.test(value)) {
    throw new Error(`${label} is invalid`);
  }
  if (Buffer.from(value, 'base64url').toString('base64url') !== value) throw new Error(`${label} is invalid`);
  return value;
}

function object(value, label) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${label} is invalid`);
  return value;
}

function exactKeys(value, keys, label) {
  object(value, label);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new Error(`${label} contains unexpected members`);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  try {
    runCli(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  } finally {
    if (ownedLockFile && existsSync(ownedLockFile)) {
      try { unlinkSync(ownedLockFile); } catch { /* best effort cleanup */ }
    }
  }
}
