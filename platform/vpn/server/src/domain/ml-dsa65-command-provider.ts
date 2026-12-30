import { spawnSync } from 'node:child_process';
import { canonicalJson } from '../audit/canonical.js';
import type {
  MlDsa65Provider,
  MlDsa65SignInput,
  MlDsa65VerifyInput,
} from './signed-envelope-v2.js';

const PROVIDER_STDOUT_LIMIT = 4096;

export function commandMlDsa65Provider(commandSpec: string): MlDsa65Provider {
  const { command, args } = parseProviderCommandSpec(commandSpec);
  return {
    sign: (input) => {
      const output = runProvider(command, args, 'sign', input);
      if (!isExactObject(output, ['signature']) || typeof output.signature !== 'string') {
        throw new Error('ML-DSA-65 provider sign output is invalid');
      }
      return output.signature;
    },
    verify: (input) => {
      const output = runProvider(command, args, 'verify', input);
      if (!isExactObject(output, ['valid'])) {
        throw new Error('ML-DSA-65 provider verify output is invalid');
      }
      return output.valid === true;
    },
  };
}

function parseProviderCommandSpec(value: string): { command: string; args: string[] } {
  if (value.length === 0 || value.length > 4096) throw new Error('ML-DSA-65 provider command is invalid');
  let parts: unknown;
  try {
    parts = JSON.parse(value) as unknown;
  } catch {
    throw new Error('ML-DSA-65 provider command must be a JSON string array');
  }
  if (!Array.isArray(parts) || parts.length < 1 || parts.length > 16
    || parts.some((item) => typeof item !== 'string' || item.length === 0 || item.includes('\0'))) {
    throw new Error('ML-DSA-65 provider command must be a JSON string array');
  }
  return { command: parts[0] as string, args: parts.slice(1) as string[] };
}

function runProvider(
  command: string,
  args: string[],
  operation: 'sign',
  input: MlDsa65SignInput,
): unknown;
function runProvider(
  command: string,
  args: string[],
  operation: 'verify',
  input: MlDsa65VerifyInput,
): unknown;
function runProvider(
  command: string,
  args: string[],
  operation: 'sign' | 'verify',
  input: MlDsa65SignInput | MlDsa65VerifyInput,
): unknown {
  const providerInput = {
    protocol: 'secure-transmission.ml-dsa65-provider.v1',
    operation,
    context: input.context,
    keyId: input.keyId,
    generation: input.generation,
    payloadDigestSha256: input.payloadDigestSha256,
    signingMaterialBase64Url: input.signingMaterial.toString('base64url'),
    ...(operation === 'verify' ? { signature: (input as MlDsa65VerifyInput).signature } : {}),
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
  try {
    return JSON.parse(String(result.stdout));
  } catch {
    throw new Error('ML-DSA-65 provider output is not JSON');
  }
}

function isExactObject(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}
