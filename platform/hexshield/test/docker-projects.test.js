import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { requireHexshieldComposeProject } from "../scripts/qa/docker-projects.mjs";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));

test("Docker Compose project guard accepts only HexShield-scoped names", () => {
  assert.equal(requireHexshieldComposeProject("hexshield-cp3"), "hexshield-cp3");
  assert.equal(requireHexshieldComposeProject("hexshield-m2-network-runtime"), "hexshield-m2-network-runtime");

  for (const value of ["", "prod", "other-stack", "hexshield_", "hexshield-Prod", "hexshield-../prod"]) {
    assert.throws(
      () => requireHexshieldComposeProject(value),
      /must start with hexshield- and contain only lowercase letters, numbers, and hyphens/,
    );
  }
});

test("CP3 Docker smoke scripts reject non-HexShield Compose project names before Docker access", async () => {
  await assert.rejects(
    execFileAsync(process.execPath, ["scripts/cp3/admin-smoke.mjs"], {
      cwd: repoRoot,
      env: {
        ...process.env,
        HEXSHIELD_COMPOSE_PROJECT: "prod",
      },
    }),
    (error) => {
      assert.equal(error.code, 1);
      assert.match(error.stderr, /Docker Compose project must start with hexshield-/);
      return true;
    },
  );
});
