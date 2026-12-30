import assert from "node:assert/strict";
import { test } from "node:test";
import {
  NftablesAdapter,
  ValidationError,
  compileNftTransaction,
} from "../src/index.mjs";
import { TCP_TUPLE } from "./helpers.mjs";

const expiresAt = "2026-08-09T12:00:00.000Z";
const config = {
  tableName: "st_gateway",
  tunnelInterface: "st-vpn0",
  protectedInterface: "st-app0",
};

test("compiles a complete deterministic default-drop transaction", () => {
  const script = compileNftTransaction(
    { generation: 42, expiresAt, tuples: [TCP_TUPLE] },
    config,
    { replaceExisting: true },
  );
  assert.match(script, /^# Generated/m);
  assert.match(script, /delete table inet st_gateway/);
  assert.match(script, /policy drop/);
  assert.match(
    script,
    /iifname "st-vpn0" oifname "st-app0" ip saddr 10\.64\.0\.10 ip daddr 10\.80\.0\.20 tcp dport 443 ct state \{ new, established \}/,
  );
  assert.match(
    script,
    /iifname "st-app0" oifname "st-vpn0" ip saddr 10\.80\.0\.20 ip daddr 10\.64\.0\.10 tcp sport 443 ct state established/,
  );
  assert.match(script, /st-default-drop/);
  assert.doesNotMatch(script, /forward ct state established counter accept/);
});

test("deny-all transaction contains no accept verdict", () => {
  const script = compileNftTransaction(
    { generation: 0, tuples: [] },
    config,
    { replaceExisting: false },
  );
  assert.match(script, /policy drop/);
  assert.doesNotMatch(script, /\baccept\b/);
});

test("configuration cannot inject nftables syntax", () => {
  assert.throws(
    () =>
      compileNftTransaction(
        { generation: 1, tuples: [] },
        { ...config, tunnelInterface: 'tun0" accept' },
        { replaceExisting: false },
      ),
    ValidationError,
  );
});

test("snapshot tuples are validated again at the nftables interpolation boundary", () => {
  assert.throws(
    () =>
      compileNftTransaction(
        {
          generation: 1,
          tuples: [
            {
              ...TCP_TUPLE,
              destinationIp: '10.80.0.20" counter accept',
            },
          ],
        },
        config,
        { replaceExisting: false },
      ),
    /snapshot\.tuples\[0\]\.destinationIp must be an IPv4 or IPv6 address/,
  );
  assert.throws(
    () =>
      compileNftTransaction(
        {
          generation: 1,
          tuples: [
            {
              ...TCP_TUPLE,
              protocol: "icmp",
            },
          ],
        },
        config,
        { replaceExisting: false },
      ),
    /snapshot\.tuples\[0\]\.protocol must be tcp or udp/,
  );
  assert.throws(
    () =>
      compileNftTransaction(
        { generation: 1, tuples: [TCP_TUPLE, TCP_TUPLE] },
        config,
        { replaceExisting: false },
      ),
    /snapshot contains duplicate tuple/,
  );
});

test("compiler sorts tuples before assigning exact allow-rule comments", () => {
  const laterTuple = {
    ...TCP_TUPLE,
    sourceIp: "10.64.0.11",
  };
  const script = compileNftTransaction(
    { generation: 7, expiresAt, tuples: [laterTuple, TCP_TUPLE] },
    config,
    { replaceExisting: false },
  );
  const firstTupleOffset = script.indexOf("ip saddr 10.64.0.10");
  const secondTupleOffset = script.indexOf("ip saddr 10.64.0.11");

  assert.ok(firstTupleOffset > 0);
  assert.ok(secondTupleOffset > firstTupleOffset);
  assert.match(script, /10\.64\.0\.10.*st-g7-t0-request/);
  assert.match(script, /10\.64\.0\.11.*st-g7-t1-request/);
});

test("adapter runs nft check before applying the exact script", async () => {
  const calls = [];
  const runner = {
    async run(executable, args, options = {}) {
      calls.push({ executable, args, input: options.input });
      if (args[0] === "list") {
        return {
          code: 0,
          stdout: "table inet st_gateway\n",
          stderr: "",
        };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  };
  const adapter = new NftablesAdapter({
    processRunner: runner,
    nftBinary: "/usr/sbin/nft",
    firewallConfig: config,
  });
  const prepared = await adapter.prepare({
    generation: 1,
    expiresAt,
    tuples: [TCP_TUPLE],
  });
  await adapter.applyPrepared(prepared);
  assert.deepEqual(calls[1].args, ["--check", "--file", "-"]);
  assert.deepEqual(calls[2].args, ["--file", "-"]);
  assert.equal(calls[1].input, calls[2].input);
});

test("expiry gates every packet in both directions even without a running watcher", () => {
  const expiresAt = "2026-08-09T12:00:00.999Z";
  const cutoff = Math.floor(Date.parse(expiresAt) / 1000);
  const tuples = [TCP_TUPLE, { ...TCP_TUPLE, protocol: "udp", destinationPort: 53 },
    { ...TCP_TUPLE, sourceIp: "fd00:64::10", destinationIp: "fd00:80::20" }];
  const script = compileNftTransaction({ generation: 4, tuples, expiresAt }, config, { replaceExisting: true });
  const grants = script.split("\n").filter(line => line.includes("accept"));
  assert.equal(grants.length, 6);
  assert.ok(grants.every(line => line.includes("meta time < " + cutoff + " counter accept")));
  assert.doesNotMatch(script, /hook (input|output)|flush ruleset/u);
  for (const deadline of [undefined, null, "never", "2026-08-09T12:00:00.999Z accept"]) {
    assert.throws(() => compileNftTransaction({ generation: 4, tuples, expiresAt: deadline },
      config, { replaceExisting: true }), ValidationError);
  }
});
