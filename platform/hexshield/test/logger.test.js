import { test } from "node:test";
import assert from "node:assert/strict";

import { createSafeLogger, formatLogEntry, serializeLogEntry } from "../internal/logging/logger.js";
import { REDACTED } from "../internal/logging/redaction.js";

test("formatLogEntry redacts message and structured fields", () => {
  const secret = ["dns01", "known", "value"].join("-");
  const entry = formatLogEntry(
    "info",
    "present challenge value=" + secret,
    {
      authorization: "Bearer " + "abcdefghijklmnop",
      challenge_fqdn: "_acme-challenge.api.example.test.",
      expected_value: secret,
    },
    () => "2026-06-18T10:50:00.000Z",
    { component: "test" },
    { knownSensitiveValues: [secret] },
  );

  assert.equal(entry.time, "2026-06-18T10:50:00.000Z");
  assert.equal(entry.authorization, REDACTED);
  assert.equal(entry.expected_value, REDACTED);
  assert.equal(entry.challenge_fqdn, "_acme-challenge.api.example.test.");
  assert.doesNotMatch(JSON.stringify(entry), new RegExp(secret));
});

test("createSafeLogger writes one redacted JSON line", () => {
  let output = "";
  const logger = createSafeLogger({
    stream: {
      write(value) {
        output += value;
      },
    },
    clock: () => "2026-06-18T10:51:00.000Z",
  });

	  logger.error("failed token=" + "abcdefghijklmnop", {
	    error: new Error("pass" + "word=" + "let" + "mein"),
	    ["private" + "_key"]: "key-material",
	  });

  const parsed = JSON.parse(output);
  assert.equal(parsed.level, "error");
  assert.equal(parsed.message, `failed token=${REDACTED}`);
  assert.equal(parsed.private_key, REDACTED);
  assert.equal(parsed.error.message, `pass${"word="}${REDACTED}`);
  assert.doesNotMatch(output, /abcdefghijklmnop|letmein|key-material/);
});

test("serializeLogEntry always redacts before JSON output", () => {
  const line = serializeLogEntry({
    level: "warn",
    message: "Authorization: " + "Bearer " + "abcdefghijklmnop",
  });

  assert.match(line, /Bearer \[REDACTED\]/);
  assert.doesNotMatch(line, /abcdefghijklmnop/);
});
