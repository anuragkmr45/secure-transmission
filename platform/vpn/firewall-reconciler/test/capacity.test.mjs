import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { test } from "node:test";
import { compileNftTransaction } from "../src/index.mjs";

test("compiles an exact 300-session policy without broad allow rules", () => {
  const tuples = Array.from({ length: 300 }, (_, index) => ({
    sourceIp: `10.92.${20 + Math.floor(index / 254)}.${(index % 254) + 1}`,
    destinationIp: "10.250.0.10",
    protocol: "tcp",
    destinationPort: 443,
  }));
  const started = performance.now();
  const script = compileNftTransaction(
    { generation: 300, expiresAt: "2026-08-09T12:00:00.000Z", tuples },
    {
      tableName: "st_gateway",
      tunnelInterface: "st-vpn0",
      protectedInterface: "st-app0",
    },
    { replaceExisting: true },
  );
  const elapsedMs = performance.now() - started;

  assert.equal(
    script.match(/counter accept/g)?.length,
    600,
    "each tuple must produce only its exact request and response allow rules",
  );
  assert.equal(script.match(/st-default-drop/g)?.length, 1);
  assert.doesNotMatch(script, /forward ct state established counter accept/);
  assert.ok(Buffer.byteLength(script, "utf8") < 256_000);
  assert.ok(elapsedMs < 5_000, `policy compilation took ${elapsedMs} ms`);
});
