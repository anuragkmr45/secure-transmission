import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { repoRelativePath, repoRoot, resolveRepoInputPath, resolveRepoInputPaths } from "../scripts/qa/repo-paths.mjs";

test("QA repo input paths accept relative and absolute paths inside the repository", () => {
  assert.equal(resolveRepoInputPath("evidence/approvals/qa-signoff.json"), join(repoRoot, "evidence/approvals/qa-signoff.json"));
  assert.equal(
    resolveRepoInputPath(join(repoRoot, ".tmp-hexshield-fixture", "qa-signoff.json")),
    join(repoRoot, ".tmp-hexshield-fixture", "qa-signoff.json"),
  );
  assert.equal(
    repoRelativePath(join(repoRoot, "deploy/compose/docker-compose.yml")),
    "deploy/compose/docker-compose.yml",
  );
});

test("QA repo input paths reject external absolute paths", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hexshield-qa-paths-"));
  try {
    assert.throws(
      () => resolveRepoInputPath(join(dir, "approval.json"), "QA override input"),
      /QA override input must stay inside repository/,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("QA repo input path lists reject traversal entries", () => {
  assert.throws(
    () => resolveRepoInputPaths(["evidence/approvals/qa-signoff.json", "../outside.json"], "QA override input"),
    /QA override input must stay inside repository/,
  );
});
