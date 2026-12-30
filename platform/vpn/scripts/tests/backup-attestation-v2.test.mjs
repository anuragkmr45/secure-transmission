import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { test } from 'node:test';

const execFileAsync = promisify(execFile);
const scriptPath = fileURLToPath(new URL('../operations/backup-attestation-v2.mjs', import.meta.url));

test('backup attestation V2 CLI creates, verifies, and preserves generation high-water', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-backup-attestation-v2-'));
  try {
    const inputs = await fixture(directory);
    const { stdout: createStdout } = await execFileAsync(process.execPath, [
      scriptPath,
      'create',
      '--backup', inputs.backupPath,
      '--attestation', inputs.attestationPath,
      '--ed25519-private-key', inputs.privateKeyPath,
      '--ed25519-key-id', 'backup-ed25519-a',
      '--ml-dsa65-key-id', 'backup-ml-dsa-a',
      '--ml-dsa65-provider-command', inputs.providerSpec,
      '--generation', '17',
      '--previous-generation', '16',
      '--release-version', '2026.07.27',
      '--database', 'secure_transmission',
      '--schema-migration', '017_integration_adapter_inbox_outbox.sql',
      '--reason', 'scheduled',
      '--created-at', '2026-07-27T10:00:00.000Z',
    ]);
    const createResult = JSON.parse(createStdout);
    const envelope = JSON.parse(await readFile(inputs.attestationPath, 'utf8'));

    assert.equal(createResult.context, 'backup_attestation');
    assert.equal(createResult.generation, 17);
    assert.equal(envelope.context, 'backup_attestation');
    assert.equal(envelope.previousGeneration, 16);
    assert.equal(envelope.payload.archiveFile, 'backup.tar.gz.age');
    assert.equal(envelope.payload.custody.ciphertextOnly, true);
    assert.equal(envelope.payload.custody.rawAuthenticationMaterialIncluded, false);
    assert.equal(envelope.payload.custody.rawKeyMaterialIncluded, false);
    assert.equal(envelope.payload.custody.rawSeedMaterialIncluded, false);

    const { stdout: verifyStdout } = await execFileAsync(process.execPath, verifyArgs(inputs));
    const verifyResult = JSON.parse(verifyStdout);
    assert.equal(verifyResult.valid, true);
    assert.equal(verifyResult.generation, 17);
    assert.equal(verifyResult.stateUpdated, true);

    await assert.rejects(
      execFileAsync(process.execPath, verifyArgs(inputs)),
      /replay or downgrade/u,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('backup attestation V2 verifier rejects wrong ciphertext and wrong context', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-backup-attestation-v2-reject-'));
  try {
    const inputs = await fixture(directory);
    await execFileAsync(process.execPath, [
      scriptPath,
      'create',
      '--backup', inputs.backupPath,
      '--attestation', inputs.attestationPath,
      '--ed25519-private-key', inputs.privateKeyPath,
      '--ed25519-key-id', 'backup-ed25519-a',
      '--ml-dsa65-key-id', 'backup-ml-dsa-a',
      '--ml-dsa65-provider-command', inputs.providerSpec,
      '--generation', '18',
      '--release-version', '2026.07.27',
      '--database', 'secure_transmission',
      '--schema-migration', 'none',
      '--reason', 'pre-restore',
      '--created-at', '2026-07-27T10:01:00.000Z',
    ]);

    await writeFile(inputs.backupPath, 'different encrypted bytes', 'utf8');
    await assert.rejects(
      execFileAsync(process.execPath, verifyArgs(inputs, { state: false })),
      /archive digest mismatch/u,
    );

    await writeFile(inputs.backupPath, 'deterministic encrypted backup bytes', 'utf8');
    const envelope = JSON.parse(await readFile(inputs.attestationPath, 'utf8'));
    envelope.context = 'release';
    const wrongContextPath = join(directory, 'wrong-context.attestation.v2.json');
    await writeFile(wrongContextPath, JSON.stringify(envelope), 'utf8');
    await assert.rejects(
      execFileAsync(process.execPath, verifyArgs({ ...inputs, attestationPath: wrongContextPath }, { state: false })),
      /context mismatch/u,
    );
  } finally {
    await rm(directory, { force: true, recursive: true });
  }
});

test('backup attestation V2 source locks the provider and custody contract', async () => {
  const source = await readFile(scriptPath, 'utf8');
  const backupSource = await readFile(fileURLToPath(new URL('../operations/backup.sh', import.meta.url)), 'utf8');
  const restoreSource = await readFile(fileURLToPath(new URL('../operations/restore.sh', import.meta.url)), 'utf8');
  const preflightSource = await readFile(fileURLToPath(new URL('../operations/preflight.sh', import.meta.url)), 'utf8');
  const envExample = await readFile(fileURLToPath(new URL('../../.env.example', import.meta.url)), 'utf8');
  assert.match(source, /secure-transmission\.ml-dsa65-provider\.v1/u);
  assert.match(source, /backup_attestation/u);
  assert.match(source, /SignedEnvelopeV2 backup attestation replay or downgrade detected/u);
  assert.match(source, /rawAuthenticationMaterialIncluded/u);
  assert.match(source, /rawKeyMaterialIncluded/u);
  assert.match(source, /rawSeedMaterialIncluded/u);
  assert.match(source, /ciphertextOnly/u);
  assert.doesNotMatch(source, /ML_DSA65_PRIVATE/u);
  assert.match(backupSource, /BACKUP_ATTESTATION_V2_ENABLED/u);
  assert.match(backupSource, /backup-attestation-v2\.mjs[\s\S]*create/u);
  assert.match(restoreSource, /verify[\s\S]*backup-attestation-v2\.mjs/u);
  assert.match(restoreSource, /BACKUP_ATTESTATION_STATE_FILE/u);
  assert.match(preflightSource, /BACKUP_ML_DSA65_PROVIDER_COMMAND_JSON/u);
  assert.match(envExample, /BACKUP_ATTESTATION_V2_ENABLED=false/u);
  assert.match(envExample, /BACKUP_ML_DSA65_KEY_ID=CHANGE_ME_BACKUP_ML_DSA65_KEY_ID/u);
});

async function fixture(directory) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privateKeyPath = join(directory, 'backup-ed25519-private.pem');
  const publicKeyPath = join(directory, 'backup-ed25519-public.pem');
  const providerPath = join(directory, 'ml-dsa65-provider.mjs');
  const backupPath = join(directory, 'backup.tar.gz.age');
  const attestationPath = join(directory, 'backup.tar.gz.age.attestation.v2.json');
  const statePath = join(directory, 'backup-attestation-state.json');
  await writeFile(privateKeyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), 'utf8');
  await writeFile(publicKeyPath, publicKey.export({ type: 'spki', format: 'pem' }).toString(), 'utf8');
  await writeFile(backupPath, 'deterministic encrypted backup bytes', 'utf8');
  await writeFile(providerPath, providerSource(), 'utf8');
  return {
    privateKeyPath,
    publicKeyPath,
    providerSpec: JSON.stringify([process.execPath, providerPath]),
    backupPath,
    attestationPath,
    statePath,
  };
}

function verifyArgs(inputs, options = {}) {
  const args = [
    scriptPath,
    'verify',
    '--backup', inputs.backupPath,
    '--attestation', inputs.attestationPath,
    '--ed25519-public-key', inputs.publicKeyPath,
    '--accepted-ed25519-key-id', 'backup-ed25519-a',
    '--accepted-ml-dsa65-key-id', 'backup-ml-dsa-a',
    '--ml-dsa65-provider-command', inputs.providerSpec,
    '--expected-release-version', '2026.07.27',
    '--expected-database', 'secure_transmission',
  ];
  if (options.state !== false) {
    args.push('--state-file', inputs.statePath);
  }
  return args;
}

function providerSource() {
  return `
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
const operation = process.argv[2];
const input = JSON.parse(readFileSync(0, 'utf8'));
if (input.protocol !== 'secure-transmission.ml-dsa65-provider.v1' || input.operation !== operation) process.exit(12);
const signature = createHash('sha256')
  .update('test-backup-attestation-v2-ml-dsa65\\\\0')
  .update(input.context)
  .update('\\\\0')
  .update(input.keyId)
  .update('\\\\0')
  .update(String(input.generation))
  .update('\\\\0')
  .update(input.payloadDigestSha256)
  .update('\\\\0')
  .update(input.signingMaterialBase64Url)
  .digest('base64url');
if (operation === 'sign') {
  process.stdout.write(JSON.stringify({ signature }));
} else if (operation === 'verify') {
  process.stdout.write(JSON.stringify({ valid: input.signature === signature }));
} else {
  process.exit(13);
}
`;
}
