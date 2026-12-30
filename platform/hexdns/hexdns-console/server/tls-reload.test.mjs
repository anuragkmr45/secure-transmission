import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { installTlsCertificateReload, readTlsKeyPair } from "./tls-reload.mjs";

function fixture() {
  const directory = mkdtempSync(join(tmpdir(), "hexdns-tls-reload-"));
  const certFile = join(directory, "server.crt");
  const keyFile = join(directory, "server.key");
  writeFileSync(certFile, "certificate", { mode: 0o644 });
  writeFileSync(keyFile, "private-key", { mode: 0o600 });
  return { directory, certFile, keyFile };
}

test("TLS key-pair loader enforces bounded regular files and private-key custody", () => {
  const { directory, certFile, keyFile } = fixture();
  try {
    const pair = readTlsKeyPair(certFile, keyFile);
    assert.equal(pair.cert.toString(), "certificate");
    assert.equal(pair.key.toString(), "private-key");

    chmodSync(keyFile, 0o640);
    assert.throws(() => readTlsKeyPair(certFile, keyFile), /private key file/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("TLS reload swaps the server context only after a replacement pair is readable", () => {
  const { directory, certFile, keyFile } = fixture();
  try {
    const contexts = [];
    const reload = installTlsCertificateReload(
      { setSecureContext: (context) => contexts.push(context) },
      certFile,
      keyFile,
    );
    assert.equal(contexts.length, 1);
    writeFileSync(certFile, "replacement-certificate", { mode: 0o644 });
    reload();
    assert.equal(contexts.length, 2);
    assert.equal(contexts.at(-1).cert.toString(), "replacement-certificate");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("TLS key-pair loader rejects a final symbolic link", () => {
  const { directory, certFile, keyFile } = fixture();
  try {
    const linkedKey = join(directory, "linked.key");
    symlinkSync(keyFile, linkedKey);
    assert.throws(() => readTlsKeyPair(certFile, linkedKey), /regular non-symlink/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
