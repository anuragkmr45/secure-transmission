import { constants as fsConstants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { GatewayAgentError } from './errors.mjs';

export function isUnsafeProtectedFileMetadata(metadata, {
  platform,
  effectiveUid,
} = {}) {
  return (
    !metadata.isFile()
    || metadata.isSymbolicLink()
    || (platform !== 'win32'
      && (
        (metadata.mode & 0o027) !== 0
        || (
          effectiveUid !== null
          && metadata.uid !== 0
          && metadata.uid !== effectiveUid
        )
      ))
  );
}

export async function readProtectedFile(path, {
  name,
  maxBytes,
  allowTrailingNewline = false,
  platform = process.platform,
  effectiveUid = typeof process.geteuid === 'function' ? process.geteuid() : null,
} = {}) {
  let before;
  try {
    before = await lstat(path);
  } catch (error) {
    throw new GatewayAgentError('PROTECTED_FILE_UNAVAILABLE', `${name} is unavailable`, { cause: error });
  }
  if (isUnsafeProtectedFileMetadata(before, { platform, effectiveUid })) {
    throw new GatewayAgentError(
      'UNSAFE_PROTECTED_FILE',
      `${name} must be a regular, non-symlink file owned by root or the service account and inaccessible to other users`,
    );
  }

  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  let handle;
  try {
    handle = await open(path, fsConstants.O_RDONLY | noFollow);
    const after = await handle.stat();
    if (
      isUnsafeProtectedFileMetadata(after, { platform, effectiveUid })
      || after.dev !== before.dev
      || after.ino !== before.ino
      || after.size < 1
      || after.size > maxBytes
    ) {
      throw new GatewayAgentError('UNSAFE_PROTECTED_FILE', `${name} changed or has an invalid size`);
    }
    let content = await handle.readFile({ encoding: 'utf8' });
    if (Buffer.byteLength(content, 'utf8') > maxBytes || content.includes('\0')) {
      throw new GatewayAgentError('UNSAFE_PROTECTED_FILE', `${name} has invalid content`);
    }
    if (allowTrailingNewline) content = content.replace(/[\r\n]+$/u, '');
    return content;
  } catch (error) {
    if (error instanceof GatewayAgentError) throw error;
    throw new GatewayAgentError('PROTECTED_FILE_UNAVAILABLE', `Unable to read ${name}`, { cause: error });
  } finally {
    await handle?.close();
  }
}
