import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_PROJECTS,
  assertSafeTempFilePath,
  createCleanupEnvironment,
  createCleanupPlan,
  isSafeComposeProject,
} from "../scripts/dev/cleanup.mjs";

const cleanupScript = new URL("../scripts/dev/cleanup.mjs", import.meta.url).pathname;
const packageJson = new URL("../package.json", import.meta.url).pathname;

test("dev cleanup defaults to known HexShield Compose projects", () => {
  const plan = createCleanupPlan({ dryRun: true });

  assert.deepEqual(plan.compose.map((step) => step.project), DEFAULT_PROJECTS);
  for (const step of plan.compose) {
    assert.equal(step.command, "docker");
    assert.match(step.args.join(" "), /compose -f deploy\/compose\/docker-compose\.yml -p hexshield-/);
    assert.match(step.args.join(" "), /down --remove-orphans -v/);
  }
});

test("dev cleanup rejects non-HexShield Compose project names", () => {
  assert.equal(isSafeComposeProject("hexshield-cp3"), true);
  assert.equal(isSafeComposeProject("other-project"), false);
  assert.equal(isSafeComposeProject("hexshield_unsafe"), false);
  assert.throws(
    () => createCleanupPlan({ projects: ["other-project"] }),
    /refusing non-HexShield Docker Compose project/,
  );
});

test("dev cleanup refuses temporary paths outside HexShield scope", () => {
  assert.equal(assertSafeTempFilePath("/tmp/hexshield-cp3-root-ca.crt"), "/tmp/hexshield-cp3-root-ca.crt");
  assert.throws(
    () => assertSafeTempFilePath("/tmp/not-hexshield-token"),
    /refusing cleanup path outside HexShield temporary scope/,
  );
  assert.throws(
    () => assertSafeTempFilePath("/Users/anuragkumar/Desktop/HexShield/package.json"),
    /refusing cleanup path outside HexShield temporary scope/,
  );
});

test("dev cleanup dry-run emits JSON plan without invoking Docker", () => {
  const output = execFileSync(process.execPath, [cleanupScript, "--dry-run", "--project", "hexshield-cp3"], {
    encoding: "utf8",
  });
  const body = JSON.parse(output);

  assert.equal(body.ok, true);
  assert.equal(body.dry_run, true);
  assert.equal(body.scope, "hexshield-project-only");
  assert.deepEqual(body.compose_projects.map((step) => step.project), ["hexshield-cp3"]);
  assert.equal(body.compose_projects[0].action, "dry-run");
});

test("dev cleanup supplies a non-secret Compose interpolation fallback", () => {
  const env = createCleanupEnvironment({});

  assert.equal(env.HEXSHIELD_DB_SECRET, "hexshield-cleanup-placeholder");
});

test("dev cleanup CLI rejects unsafe project names", () => {
  const result = spawnSync(process.execPath, [cleanupScript, "--dry-run", "--project", "default"], {
    encoding: "utf8",
  });

  assert.equal(result.status, 2);
  assert.match(result.stderr, /refusing non-HexShield Docker Compose project/);
});

test("package exposes dev:clean and implementation avoids global Docker prune", () => {
  const scripts = JSON.parse(readFileSync(packageJson, "utf8")).scripts;
  const implementation = readFileSync(cleanupScript, "utf8");

  assert.equal(scripts["dev:clean"], "node scripts/dev/cleanup.mjs");
  assert.doesNotMatch(implementation, /docker\s+system\s+prune/);
  assert.doesNotMatch(implementation, /docker\s+volume\s+prune/);
});
