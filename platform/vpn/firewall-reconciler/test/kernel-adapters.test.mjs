import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ConntrackAdapter,
  NftablesAdapter,
  validateKernelExecutable,
} from "../src/index.mjs";
import { TCP_TUPLE } from "./helpers.mjs";

test("conntrack deletion uses an argv vector with the exact original tuple", async () => {
  const calls = [];
  const processRunner = {
    async run(executable, args) {
      calls.push({ executable, args });
      return { code: 0, stdout: "", stderr: "" };
    },
  };
  const adapter = new ConntrackAdapter({
    processRunner,
    conntrackBinary: "/usr/sbin/conntrack",
  });
  await adapter.deleteTuple(TCP_TUPLE);
  assert.deepEqual(calls, [
    {
      executable: "/usr/sbin/conntrack",
      args: [
        "--delete",
        "--family",
        "ipv4",
        "--proto",
        "tcp",
        "--orig-src",
        "10.64.0.10",
        "--orig-dst",
        "10.80.0.20",
        "--dport",
        "443",
      ],
    },
  ]);
});

test("conntrack exit 1 is treated as an already-absent tuple", async () => {
  const adapter = new ConntrackAdapter({
    processRunner: {
      async run() {
        return {
          code: 1,
          stdout: "",
          stderr:
            "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.\n",
        };
      },
    },
  });
  assert.deepEqual(await adapter.deleteTuple(TCP_TUPLE), { deleted: false });
});

test("kernel command binaries must be normalized absolute Linux executable paths", () => {
  assert.equal(
    validateKernelExecutable("/usr/sbin/nft", "nftBinary"),
    "/usr/sbin/nft",
  );
  for (const value of [
    "nft",
    "/usr/sbin/nft --file -",
    "/usr/sbin/../bin/nft",
    "/usr//sbin/nft",
    "/usr/sbin/nft\n",
    "/tmp/nft*",
    "/usr/sbin/",
  ]) {
    assert.throws(
      () => validateKernelExecutable(value, "nftBinary"),
      /nftBinary is invalid/u,
    );
  }
  assert.throws(
    () =>
      new NftablesAdapter({
        processRunner: { async run() {} },
        nftBinary: "nft",
        firewallConfig: {
          tableName: "st_gateway",
          tunnelInterface: "tun0",
          protectedInterface: "eth0",
        },
      }),
    /nftBinary is invalid/u,
  );
  assert.throws(
    () =>
      new ConntrackAdapter({
        processRunner: { async run() {} },
        conntrackBinary: "conntrack",
      }),
    /conntrackBinary is invalid/u,
  );
});
