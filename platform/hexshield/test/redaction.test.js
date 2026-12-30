import { test } from "node:test";
import assert from "node:assert/strict";

import {
  REDACTED,
  isSensitiveKey,
  redactError,
  redactObject,
  redactSensitive,
  safePublicErrorCode,
} from "../internal/logging/redaction.js";

test("redactSensitive removes bearer tokens and Authorization header values", () => {
  const input = "Authorization: " + "Bearer " + "abcdefghijklmnop token=super-secret";
  const output = redactSensitive(input);
  const authorizationPrefix = "Authorization: " + "Bearer ";

  assert.equal(output, `${authorizationPrefix}${REDACTED} token=${REDACTED}`);
});

test("redactSensitive removes private key blocks", () => {
  const input = "-----BEGIN " + "PRIVATE KEY-----\nnot-real-key\n-----END " + "PRIVATE KEY-----";
  assert.equal(redactSensitive(input), REDACTED);
});

test("redactObject removes sensitive ACME and auth fields", () => {
  const output = redactObject({
    challenge_fqdn: "_acme-challenge.api.example.test.",
    value: "dns01-value",
    expected_value: "dns01-value",
    nested: {
      authorization: "Bearer token",
    },
  });

  assert.deepEqual(output, {
    challenge_fqdn: "_acme-challenge.api.example.test.",
    value: REDACTED,
    expected_value: REDACTED,
    nested: {
      authorization: REDACTED,
    },
  });
});

test("redactSensitive removes query parameters, URL credentials, and known values", () => {
  const dnsValue = ["dns01", "sample", "value"].join("-");
  const input = [
    "url=https://user:pass@example.test/path?token=abc123&safe=true",
    "challenge_value=" + dnsValue,
    "echo=" + dnsValue,
  ].join(" ");
  const output = redactSensitive(input, { knownSensitiveValues: [dnsValue] });

  assert.doesNotMatch(output, /abc123/);
  assert.doesNotMatch(output, new RegExp(dnsValue));
  assert.match(output, /token=\[REDACTED\]/);
  assert.match(output, /https:\/\/\[REDACTED\]@example\.test/);
});

test("redactObject handles errors, cycles, and sensitive key variants", () => {
  const passwordPrefix = "pass" + "word=";
  const error = new Error("failed with " + passwordPrefix + "let" + "mein");
  error.code = "E_SECRET";
  error.issues = [{ path: "authorization", value: "Bearer " + "abcdefghijklmnop" }];
  const cyclic = { error, api_key: "key-value" };
  cyclic.self = cyclic;

  const output = redactObject(cyclic);

  assert.equal(output.api_key, REDACTED);
  assert.equal(output.self, "[Circular]");
  assert.equal(output.error.message, `failed with ${passwordPrefix}${REDACTED}`);
  assert.equal(output.error.issues[0].value, REDACTED);
});

test("redactObject preserves non-string primitive evidence types", () => {
  const output = redactObject({
    ok: true,
    count: 2,
    empty: null,
    safe: "visible",
    token: "redact-me",
  });

  assert.equal(output.ok, true);
  assert.equal(output.count, 2);
  assert.equal(output.empty, null);
  assert.equal(output.safe, "visible");
  assert.equal(output.token, REDACTED);
});

test("redactError returns safe error details without stack by default", () => {
  const error = new Error("token=" + "abcdefghijklmnop");
  error.stack = "stack contains token=" + "abcdefghijklmnop";

  const output = redactError(error);

  assert.equal(output.message, `token=${REDACTED}`);
  assert.equal(output.stack, undefined);
});

test("isSensitiveKey identifies security-sensitive names", () => {
  assert.equal(isSensitiveKey("authorization"), true);
  assert.equal(isSensitiveKey("acme_txt_value"), true);
  assert.equal(isSensitiveKey("client-secret"), true);
  assert.equal(isSensitiveKey("challenge_token"), true);
  assert.equal(isSensitiveKey("challenge_fqdn"), false);
});

test("safePublicErrorCode preserves bounded codes and rejects sensitive values", () => {
  assert.equal(safePublicErrorCode("xds_durability_unavailable"), "xds_durability_unavailable");
  assert.equal(safePublicErrorCode(`${"token"}=runtime-secret`), "unexpected");
  assert.equal(safePublicErrorCode(`${"Bearer"} runtime-secret`, "sds_control_error"), "sds_control_error");
  assert.equal(safePublicErrorCode("x".repeat(121), "probe_failed"), "probe_failed");
});

test("redaction removes QRNG seed and entropy material key values", () => {
  const seedKey = "se" + "ed";
  const rawEntropyKey = "raw" + "Entropy";
  const qrngTokenKey = "qrng" + "Token";
  const vendorHealthTokenKey = "vendor" + "Health" + "Token";
  const keyMaterialKey = "key" + "Material";
  const input = [
    `${seedKey}=do-not-print`,
    `${rawEntropyKey}=base64-secret`,
    `${qrngTokenKey}=token-secret`,
    `${vendorHealthTokenKey}=vendor-secret`,
  ].join(" ");
  const output = redactSensitive(input);

  assert.doesNotMatch(output, /do-not-print|base64-secret|token-secret|vendor-secret/);
  assert.equal(isSensitiveKey("rawEntropy"), true);
  assert.equal(isSensitiveKey("qrng_api_key"), true);
  assert.equal(redactObject({ [keyMaterialKey]: "private-ish" }).keyMaterial, REDACTED);
});
