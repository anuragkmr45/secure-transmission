import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';

const exec = promisify(execFile);
const bash = process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/bash';
const build = fileURLToPath(new URL('../scripts/build-native.sh', import.meta.url)).replaceAll('\\', '/');

test('native build rejects old or malformed SDK before compiling, signing or staging an app', async () => {
  const output = await mkdtemp(join(tmpdir(), 'st-macos-sdk-'));
  const script = `
    uname() { printf 'Darwin\\n'; }
    xcrun() {
      case "$*" in
        '--sdk macosx --show-sdk-version') printf '%s\\n' "$ST_TEST_SDK_VERSION" ;;
        *) printf 'unexpected_native_tool_execution\\n' >&2; return 99 ;;
      esac
    }
    export -f uname xcrun
    bash "$1" "$2"
  `;
  try {
    for (const sdk of ['13.3', 'not-a-version']) {
      await assert.rejects(exec(bash, ['-c', script, 'sdk-guard', build, output.replaceAll('\\', '/')], {
        env: { ...process.env, CODE_SIGN_IDENTITY: 'fixture-no-real-signing', ST_TEST_SDK_VERSION: sdk },
        timeout: 15000,
      }), (error) => error.code === 69 && /SDK version|SDK 14/u.test(error.stderr)
        && !error.stderr.includes('unexpected_native_tool_execution'));
    }
    await assert.rejects(access(join(output, 'SecureTransmission.app')), { code: 'ENOENT' });
  } finally { await rm(output, { recursive: true, force: true }); }
});
