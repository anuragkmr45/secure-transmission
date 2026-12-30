#!/usr/bin/env node
import { loadConfig } from '../../portable/src/config.mjs';
import { parseJson, readProtected } from '../../portable/src/security.mjs';
import { validateLinuxInstallInputs } from '../src/install-validation.mjs';
import { collectLinuxPreflight, validateInstallDestinations } from '../src/preflight.mjs';

try {
  const [configurationPath, bootstrapPath, mode, ...extra] = process.argv.slice(2);
  if (!configurationPath || !bootstrapPath || extra.length || mode && mode !== '--ordering-units') throw new Error('Expected the commissioned portable config and Linux baseline.');
  const config = await loadConfig(configurationPath);
  const baseline = parseJson(await readProtected(bootstrapPath, { secret: true, maximumBytes: 65536 }));
  validateLinuxInstallInputs(config, baseline);
  const result = await collectLinuxPreflight(baseline);
  if (result.ready) await validateInstallDestinations(result.requiredOrderingUnits);
  if (mode === '--ordering-units' && result.ready) {
    for (const warning of result.warnings) process.stderr.write(`Preflight: ${warning}\n`);
    process.stdout.write(`${result.requiredOrderingUnits.join('\n')}\n`);
  } else (mode ? process.stderr : process.stdout).write(`${JSON.stringify(result, null, 2)}\n`);
  if (!result.ready) process.exitCode = 1;
} catch (error) {
  const code = /^[A-Z][A-Z0-9_]{1,79}$/u.test(error.code ?? '') ? error.code : 'LINUX_PREFLIGHT_FAILED';
  process.stderr.write(`${JSON.stringify({ error: code, message: code.startsWith('LINUX_') ? error.message : 'Correct the commissioned target configuration before installation.' })}\n`);
  process.exitCode = 1;
}
