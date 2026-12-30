import test from "node:test";
import assert from "node:assert/strict";

import { parseTrackerMarkdown, toCsv, parseCsv } from "../scripts/tracker/sync.mjs";
import { hasPendingCommitPlaceholder, validateTracker } from "../scripts/tracker/validate.mjs";

test("tracker markdown parser reads the canonical table", () => {
  const markdown = [
    "# Tracker",
    "",
    "| Row ID | Slice ID | Feature |",
    "| --- | --- | --- |",
    "| CP-TEST | CP0 | Parser test |",
    "",
  ].join("\n");

  const parsed = parseTrackerMarkdown(markdown);
  assert.deepEqual(parsed.headers, ["Row ID", "Slice ID", "Feature"]);
  assert.deepEqual(parsed.rows, [{ "Row ID": "CP-TEST", "Slice ID": "CP0", Feature: "Parser test" }]);
});

test("tracker CSV round trip preserves values with punctuation", () => {
  const headers = ["Row ID", "Notes"];
  const rows = [{ "Row ID": "CP-TEST", Notes: "quoted \"value\", semicolon; and `code`" }];
  const csv = toCsv(headers, rows);
  const parsed = parseCsv(csv);
  assert.deepEqual(parsed.headers, headers);
  assert.deepEqual(parsed.rows, rows);
});

test("repository tracker validates", () => {
  const result = validateTracker();
  assert.equal(result.ok, true, result.issues.join("\n"));
  assert.ok(result.rows >= 1);
});

test("tracker validation rejects unresolved commit placeholders", () => {
  assert.equal(hasPendingCommitPlaceholder("PENDING_COMMIT"), true);
  assert.equal(hasPendingCommitPlaceholder("prefix PENDING_COMMIT suffix"), true);
  assert.equal(hasPendingCommitPlaceholder("caebcd6d18e33f4a63af551876048fa9047b8800"), false);
});
