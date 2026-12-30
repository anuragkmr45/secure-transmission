import { closeSync, constants as fsConstants, fstatSync, openSync, readFileSync } from "node:fs";

const MAX_CERTIFICATE_BYTES = 256 * 1024;
const MAX_PRIVATE_KEY_BYTES = 64 * 1024;

function readTlsFile(path, label, maximumBytes, privateKey) {
  let descriptor;
  try {
    descriptor = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    const metadata = fstatSync(descriptor);
    if (!metadata.isFile() || metadata.size <= 0 || metadata.size > maximumBytes) {
      throw new Error(`${label} file must be a bounded regular non-symlink file`);
    }
    if (privateKey && (metadata.mode & 0o077) !== 0) {
      throw new Error("TLS private key file must not be accessible to group or other users");
    }
    const value = readFileSync(descriptor);
    if (value.byteLength !== metadata.size || value.byteLength > maximumBytes) {
      throw new Error(`${label} file must be a bounded regular non-symlink file`);
    }
    return value;
  } catch (error) {
    if (error instanceof Error && error.message.startsWith(`${label} file must be`)) {
      throw error;
    }
    throw new Error(`${label} file must be a bounded regular non-symlink file`);
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

export function readTlsKeyPair(certFile, keyFile) {
  return {
    cert: readTlsFile(certFile, "TLS certificate", MAX_CERTIFICATE_BYTES, false),
    key: readTlsFile(keyFile, "TLS private key", MAX_PRIVATE_KEY_BYTES, true),
  };
}

export function installTlsCertificateReload(server, certFile, keyFile) {
  const reload = () => {
    const pair = readTlsKeyPair(certFile, keyFile);
    server.setSecureContext(pair);
  };
  reload();
  return reload;
}
