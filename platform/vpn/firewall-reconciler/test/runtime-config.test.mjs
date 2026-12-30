import test from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  readJsonFile,
  validateRuntimeConfig,
} from "../src/runtime-config.mjs";

test("shipped firewall example uses the one-second revocation watchdog", async () => {
  const exampleUrl = new URL("../examples/firewall.example.json", import.meta.url);
  const example = JSON.parse(await readFile(exampleUrl, "utf8"));
  const config = validateRuntimeConfig(
    example,
    new URL("../examples/", import.meta.url).pathname,
  );
  assert.equal(config.allowIpv6Tuples, false);
  assert.equal(config.minimumPolicyEpoch, 1);
  assert.equal(config.watchdogIntervalMs, 1000);
  assert.equal(config.keyringFile, "/etc/secure-transmission/policy-keys.json");
  assert.equal(config.stateDirectory, "/var/lib/secure-transmission/firewall");
  assert.equal(config.nftBinary, "/usr/sbin/nft");
  assert.equal(config.conntrackBinary, "/usr/sbin/conntrack");
  assert.match(
    config.acknowledgement.file,
    /^\/run\/secure-transmission\/firewall-apply-ack\.json$/u,
  );
  assert.equal(
    config.acknowledgement.keyId,
    "vpn-gw-01-firewall-ack-2026-a",
  );
  assert.equal(
    config.acknowledgement.signedEnvelopeV2.mlDsa65KeyId,
    "vpn-gw-01-firewall-ack-ml-dsa65-2026-a",
  );
  assert.equal(
    config.acknowledgement.signedEnvelopeV2.mlDsa65ProviderCommand,
    "[\"/usr/local/bin/st-ml-dsa65-provider\"]",
  );
  assert.equal(
    config.acknowledgement.signedEnvelopeV2.previousGeneration,
    null,
  );
});

test("runtime configuration rejects relative, traversal, and non-normalized local paths before runtime creation", async () => {
  const exampleUrl = new URL("../examples/firewall.example.json", import.meta.url);
  const example = JSON.parse(await readFile(exampleUrl, "utf8"));
  for (const mutate of [
    (raw) => { raw.keyringFile = "policy-keys.json"; },
    (raw) => { raw.stateDirectory = "/var/lib/../firewall"; },
    (raw) => { raw.acknowledgement.file = "/run/secure-transmission//firewall-apply-ack.json"; },
    (raw) => { raw.acknowledgement.privateKeyFile = "/run/credentials/key.pem\n"; },
    (raw) => { raw.acknowledgement.signedEnvelopeV2.mlDsa65ProviderCommand = "st-ml-dsa65-provider"; },
    (raw) => { raw.acknowledgement.signedEnvelopeV2.previousGeneration = 0; },
    (raw) => { raw.nftBinary = "/usr/sbin/nft --file -"; },
    (raw) => { raw.conntrackBinary = "conntrack"; },
  ]) {
    const invalid = structuredClone(example);
    mutate(invalid);
    assert.throws(
      () => validateRuntimeConfig(invalid),
      /(?:normalized absolute POSIX path|JSON string array|previousGeneration|Binary is invalid|nftBinary is invalid|conntrackBinary is invalid)/u,
    );
  }
});

test("runtime configuration validates nftables identifiers and interface names before adapters are built", async () => {
  const exampleUrl = new URL("../examples/firewall.example.json", import.meta.url);
  const example = JSON.parse(await readFile(exampleUrl, "utf8"));
  for (const mutate of [
    (raw) => { raw.tableName = 'st_gateway; flush ruleset'; },
    (raw) => { raw.tunnelInterface = 'st-vpn0" accept'; },
    (raw) => { raw.protectedInterface = raw.tunnelInterface; },
  ]) {
    const invalid = structuredClone(example);
    mutate(invalid);
    assert.throws(
      () => validateRuntimeConfig(invalid),
      /(?:safe nftables identifier|Linux interface name|must be different)/u,
    );
  }
});

test("legacy configuration remains valid for staged firewall-first rollout", async () => {
  const exampleUrl = new URL("../examples/firewall.example.json", import.meta.url);
  const example = JSON.parse(await readFile(exampleUrl, "utf8"));
  delete example.acknowledgement;
  const config = validateRuntimeConfig(example);
  assert.equal(config.acknowledgement, null);
  assert.equal(config.allowIpv6Tuples, false);
  assert.equal(config.minimumPolicyEpoch, 1);
});

test("IPv6 tuple support must be explicitly configured as a boolean", async () => {
  const exampleUrl = new URL("../examples/firewall.example.json", import.meta.url);
  const example = JSON.parse(await readFile(exampleUrl, "utf8"));
  const enabled = validateRuntimeConfig({
    ...example,
    allowIpv6Tuples: true,
  });
  assert.equal(enabled.allowIpv6Tuples, true);

  assert.throws(
    () =>
      validateRuntimeConfig({
        ...example,
        allowIpv6Tuples: "true",
      }),
    /allowIpv6Tuples must be boolean/u,
  );
});

test("minimum policy epoch must be a non-negative safe integer", async () => {
  const exampleUrl = new URL("../examples/firewall.example.json", import.meta.url);
  const example = JSON.parse(await readFile(exampleUrl, "utf8"));
  const zero = validateRuntimeConfig({
    ...example,
    minimumPolicyEpoch: 0,
  });
  assert.equal(zero.minimumPolicyEpoch, 0);

  assert.throws(
    () =>
      validateRuntimeConfig({
        ...example,
        minimumPolicyEpoch: -1,
      }),
    /minimumPolicyEpoch must be an integer from 0/u,
  );
});

test("readJsonFile rejects empty, oversized, or symlink JSON inputs before parsing", async (context) => {
  const directory = await mkdtemp(join(tmpdir(), "st-fw-json-input-"));
  try {
    const empty = join(directory, "empty.json");
    await writeFile(empty, "", "utf8");
    await assert.rejects(
      () => readJsonFile(empty),
      /non-symlink regular file from 1/u,
    );

    const oversized = join(directory, "oversized.json");
    await writeFile(oversized, "{\"ok\":true}", "utf8");
    await assert.rejects(
      () => readJsonFile(oversized, 4),
      /non-symlink regular file from 1 through 4 bytes/u,
    );

    const real = join(directory, "real.json");
    const linked = join(directory, "linked.json");
    await writeFile(real, "{\"ok\":true}", "utf8");
    try {
      await symlink(real, linked, "file");
    } catch (error) {
      if (error?.code === "EPERM") {
        context.diagnostic("symlink creation is unavailable on this Windows host");
        return;
      }
      throw error;
    }
    await assert.rejects(
      () => readJsonFile(linked),
      /non-symlink regular file/u,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
