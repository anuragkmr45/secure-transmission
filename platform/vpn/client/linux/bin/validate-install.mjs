#!/usr/bin/env node
import { loadConfig } from '../../portable/src/config.mjs';
import { parseJson, readProtected } from '../../portable/src/security.mjs';
import { bootstrapFromLinuxConfig, validateLinuxInstallInputs } from '../src/install-validation.mjs';

try {
  const [configurationPath, bootstrapPath, ...extra] = process.argv.slice(2);
  if (!configurationPath || extra.length) throw new Error('Expected a portable configuration and optional native baseline path.');
  const config = await loadConfig(configurationPath);
  const baseline = bootstrapPath ? parseJson(await readProtected(bootstrapPath, { secret: true, maximumBytes: 65536 })) : bootstrapFromLinuxConfig(config);
  const result = validateLinuxInstallInputs(config, baseline);
  process.stdout.write(`${JSON.stringify(bootstrapPath ? result : baseline, null, 2)}\n`);
} catch (error) {
  const code = /^[A-Z][A-Z0-9_]{1,79}$/u.test(error.code ?? '') ? error.code : 'LINUX_INSTALL_CONFIG_INVALID';
  process.stderr.write(`${JSON.stringify({ error: code, message: 'Linux install input validation failed; correct the commissioned configuration before changing the target.' })}\n`);
  process.exitCode = 1;
}
