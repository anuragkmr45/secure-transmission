import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const diagnosticPath = "scripts/s17d-dns01-diagnostic.js";

test("S17D diagnostic rejects handoff paths outside approved evidence locations", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "hexshield-s17d-path-test-"));
  try {
    const handoffPath = join(tempDir, "handoff.json");
    const result = await runDiagnosticExpectingFailure(handoffPath, "/tmp/hexshield-s17d/out.json");

    assert.equal(result.status, 1);
    assert.match(result.stderr, /S17D handoff path must be under \/tmp\/hexshield-s17d or evidence\/execution\./);
    assert.doesNotMatch(result.stderr, new RegExp(escapeRegExp(tempDir)));
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("S17D diagnostic rejects output paths outside approved evidence locations", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "hexshield-s17d-path-test-"));
  try {
    const outputPath = join(tempDir, "result.json");
    const result = await runDiagnosticExpectingFailure("/tmp/hexshield-s17d/missing-handoff.json", outputPath);

    assert.equal(result.status, 1);
    assert.match(result.stderr, /S17D output path must be under \/tmp\/hexshield-s17d or evidence\/execution\./);
    assert.doesNotMatch(result.stderr, new RegExp(escapeRegExp(tempDir)));
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

async function runDiagnosticExpectingFailure(handoffPath, outputPath) {
  try {
    await execFileAsync("node", [diagnosticPath, handoffPath, outputPath], {
      cwd: repoRoot,
    });
    throw new Error("S17D diagnostic unexpectedly passed");
  } catch (error) {
    return {
      status: error.code,
      stderr: error.stderr,
    };
  }
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
