import { generateKeyPairSync, createHash } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

function option(name) {
  const index = process.argv.indexOf(`--${name}`);
  const value = index >= 0 ? process.argv[index + 1] : undefined;
  if (!value || value.startsWith('--')) throw new Error(`--${name} is required`);
  return resolve(value);
}

function assertNewRegularPath(path, label) {
  try {
    lstatSync(path);
    throw new Error(`${label} already exists; refusing to overwrite ${path}`);
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
}

const privateKeyPath = option('private-key');
const publicKeyPath = option('public-key');
if (privateKeyPath === publicKeyPath) throw new Error('Private and public key paths must differ.');

assertNewRegularPath(privateKeyPath, 'Private key path');
assertNewRegularPath(publicKeyPath, 'Public key path');
mkdirSync(dirname(privateKeyPath), { recursive: true });
mkdirSync(dirname(publicKeyPath), { recursive: true });

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
const publicPem = publicKey.export({ type: 'spki', format: 'pem' });

let privateWritten = false;
try {
  writeFileSync(privateKeyPath, privatePem, { flag: 'wx', mode: 0o600 });
  privateWritten = true;
  writeFileSync(publicKeyPath, publicPem, { flag: 'wx', mode: 0o644 });
} catch (error) {
  if (privateWritten) rmSync(privateKeyPath, { force: true });
  throw error;
}

const publicSha256 = createHash('sha256').update(readFileSync(publicKeyPath)).digest('hex');
process.stdout.write(`${JSON.stringify({
  kind: 'secure-transmission.demo-pqc-evidence-verifier-keypair.v1',
  algorithm: 'Ed25519',
  private_key_path: privateKeyPath,
  public_key_path: publicKeyPath,
  public_key_sha256: publicSha256,
  private_key_exported_to_stdout: false,
})}\n`);
