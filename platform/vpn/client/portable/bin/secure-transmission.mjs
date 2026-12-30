#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { createPublicKey, verify } from 'node:crypto';
import { loadConfig } from '../src/config.mjs';
import { PortableClient, platformFor } from '../src/client.mjs';
import { ClientError, readProtected, requireCondition } from '../src/security.mjs';

const commands = ['doctor', 'prepare-enrollment', 'enroll', 'renew', 'revoke', 'catalog', 'connect', 'status', 'disconnect', 'recover', 'watch'];
export function parseArgs(arguments_) {
  const options = {}; let command;
  const names = { '--config': 'config', '--application-id': 'applicationId', '--bootstrap-file': 'bootstrapFile', '--attestation-file': 'attestationFile', '--reason': 'reason' };
  for (let index = 0; index < arguments_.length; index++) {
    const argument = arguments_[index];
    if (argument === '--help') return { help: true };
    if (argument.startsWith('--')) {
      const key = names[argument]; const value = arguments_[++index];
      requireCondition(key && value && !value.startsWith('--') && options[key] === undefined, 'ARGUMENT_INVALID', 'Unknown, duplicate or incomplete option.'); options[key] = value;
    } else { requireCondition(!command && commands.includes(argument), 'ARGUMENT_INVALID', 'Choose one supported command.'); command = argument; }
  }
  requireCondition(command && options.config, 'ARGUMENT_INVALID', 'A command and --config PATH are required.');
  const allowed = command === 'connect' ? ['config', 'applicationId'] : command === 'enroll' ? ['config', 'bootstrapFile', 'attestationFile']
    : command === 'renew' ? ['config', 'attestationFile'] : command === 'revoke' ? ['config', 'reason'] : ['config'];
  requireCondition(Object.keys(options).every((key) => allowed.includes(key)) && (command !== 'connect' || options.applicationId)
    && (command !== 'enroll' || options.bootstrapFile), 'ARGUMENT_INVALID', 'Options do not match the selected command.');
  return { command, ...options };
}
export async function main(arguments_) {
  const options = parseArgs(arguments_);
  if (options.help) {
    process.stdout.write('Secure Transmission macOS/Linux acceptance client\nUsage: node secure-transmission.mjs --config ABSOLUTE_PATH COMMAND [options]\nCommands: doctor, prepare-enrollment, enroll --bootstrap-file PATH [--attestation-file PATH], renew [--attestation-file PATH], revoke [--reason CODE], catalog, connect --application-id UUID, status, disconnect, recover, watch\n'); return;
  }
  const config = await loadConfig(options.config); const platform = await platformFor(config);
  const client = new PortableClient(config, platform, { event: (event) => process.stdout.write(`${JSON.stringify(event)}\n`) });
  await client.initialize();
  const controller = new AbortController(); const stop = () => controller.abort();
  process.once('SIGINT', stop); process.once('SIGTERM', stop);
  const loginOptions = { signal: controller.signal, displayUrl: (url) => process.stdout.write(`Open this URL in the normal user's browser on this same endpoint:\n${url}\n`) };
  let result;
  try {
    if (options.command === 'doctor') {
      if (config.assertionTrust.mode === 'ga') {
        try {
          const key = createPublicKey(await readProtected(config.assertionTrust.mlDsa65PublicKeyPath));
          requireCondition(key.asymmetricKeyType === 'ml-dsa-65', 'ASSERTION_VERIFIER_UNAVAILABLE', 'GA requires a supported ML-DSA-65 verifier and the commissioned public key.');
          verify(null, Buffer.alloc(0), key, Buffer.alloc(3309));
        } catch { throw new ClientError('ASSERTION_VERIFIER_UNAVAILABLE', 'GA requires a supported ML-DSA-65 verifier and the commissioned public key.'); }
      }
      result = { configurationValid: true, acceptanceMode: config.acceptanceMode, assertionVerification: config.assertionTrust.mode, productionAccepted: false, native: await platform.inspect() };
    }
    else if (options.command === 'status') result = await client.status();
    else if (options.command === 'disconnect') result = await client.disconnect();
    else if (options.command === 'recover') result = await client.recover();
    else if (options.command === 'watch') { await client.watch({ signal: controller.signal }); result = await client.disconnect(); }
    else result = await client.exclusive(async () => {
      if (options.command === 'prepare-enrollment') { await platform.protect(client.plan()); return client.prepareEnrollment(); }
      if (options.command === 'enroll') return client.enroll({ bootstrapFile: options.bootstrapFile, attestationFile: options.attestationFile });
      if (options.command === 'renew') return client.enroll({ renewal: true, attestationFile: options.attestationFile });
      if (options.command === 'revoke') return client.revoke(options.reason);
      if (options.command === 'catalog') { try { return await client.catalog(loginOptions); } finally { await client.logout(); } }
      return client.connect(options.applicationId, loginOptions);
    });
    if (result !== undefined) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } finally { process.removeListener('SIGINT', stop); process.removeListener('SIGTERM', stop); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((error) => {
    // Native stderr, HTTP response bodies and stack traces can contain secrets.
    const code = /^[A-Z][A-Z0-9_]{1,79}$/u.test(error.code ?? '') ? error.code : 'CLIENT_OPERATION_FAILED';
    process.stderr.write(`${JSON.stringify({ error: code, message: error instanceof ClientError ? error.message : 'The client operation failed; inspect approved local diagnostics.' })}\n`);
    process.exitCode = 1;
  });
}
