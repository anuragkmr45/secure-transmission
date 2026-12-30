import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const packagePath = new URL("../package.json", import.meta.url);
const scriptPath = new URL("../scripts/qa/api-qa-sequence.mjs", import.meta.url);

test("API QA sequence redacts subprocess output before reporting", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const script = await readFile(scriptPath, "utf8");

  assert.equal(packageJson.scripts["api:qa:sequence"], "node scripts/qa/api-qa-sequence.mjs");
  assert.match(script, /JSON\.stringify\(sanitizeReport\(output\), null, 2\)/);
  assert.match(script, /stdout: redactAndLimit/);
  assert.match(script, /stderr: redactAndLimit/);
  assert.match(script, /error: redactAndLimit\(error\.message\)/);
  assert.match(script, /client_secret\|password\|token\|secret\|private_key\|access_token/);
  assert.ok(script.includes('\\"$1\\":\\"[REDACTED]\\"'));
  assert.match(script, /Bearer \[REDACTED\]/);
  assert.match(script, /_acme-challenge\.\[REDACTED\] TXT \[REDACTED\]/);
});
