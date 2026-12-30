import test from "node:test";
import assert from "node:assert/strict";

import { validateCurrentArchitecture } from "../scripts/docs/validate-current-architecture.mjs";

test("active documentation does not regress to CLI-only architecture framing", () => {
  const result = validateCurrentArchitecture();
  assert.equal(result.ok, true, result.issues.join("\n"));
});
