import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildHardenedSpawnOptions,
  createHardenedProcessEnvironment,
  ProcessRunner,
} from "../src/index.mjs";

test("process runner builds a deterministic low-influence spawn environment", () => {
  const environment = createHardenedProcessEnvironment();
  assert.deepEqual(environment, {
    LANG: "C",
    LC_ALL: "C",
    PATH: "/usr/sbin:/usr/bin:/sbin:/bin",
    TZ: "UTC",
  });
  for (const forbidden of [
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "OPENSSL_CONF",
    "SSL_CERT_FILE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
  ]) {
    assert.equal(Object.hasOwn(environment, forbidden), false);
  }

  assert.deepEqual(buildHardenedSpawnOptions(), {
    cwd: "/",
    env: environment,
    shell: false,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
  });
});

test("process runner rejects relative paths, command strings, control bytes, and non-string input", () => {
  const runner = new ProcessRunner();
  for (const [executable, args, options] of [
    ["nft", [], {}],
    ["/usr/sbin/nft --file -", [], {}],
    ["/usr/sbin/nft", ["ok\nbad"], {}],
    ["/usr/sbin/nft", [Buffer.from("bad")], {}],
    ["/usr/sbin/nft", [], { input: Buffer.from("bad") }],
  ]) {
    assert.throws(
      () => runner.run(executable, args, options),
      /invalid process invocation/u,
    );
  }
});
