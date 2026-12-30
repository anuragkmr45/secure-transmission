import { readFile } from "node:fs/promises";
import test from "node:test";
import assert from "node:assert/strict";

const packagePath = new URL("../package.json", import.meta.url);
const composePath = new URL("../deploy/compose/docker-compose.yml", import.meta.url);
const backupRestoreSmokePath = new URL("../scripts/cp6/backup-restore-smoke.mjs", import.meta.url);
const haSmokePath = new URL("../scripts/cp6/ha-runtime-smoke.mjs", import.meta.url);

test("CP6 backup restore smoke uses project-scoped logical PostgreSQL backup safely", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const smoke = await readFile(backupRestoreSmokePath, "utf8");

  assert.equal(packageJson.scripts["cp6:backup-restore-smoke"], "node scripts/cp6/backup-restore-smoke.mjs");
  assert.match(smoke, /pg_dump/);
  assert.match(smoke, /HEXSHIELD_CP6_DB_PORT/);
  assert.match(smoke, /HEXSHIELD_COMPOSE_DB_PORT:\s*String\(dbPort\)/);
  assert.match(smoke, /127\.0\.0\.1:\$\{dbPort\}/);
  assert.match(smoke, /--data-only/);
  assert.match(smoke, /--column-inserts/);
  assert.match(smoke, /--exclude-table-data=schema_migrations/);
  assert.match(smoke, /psql/);
  assert.match(smoke, /down", "--remove-orphans", "-v"/);
  assert.match(smoke, /retained_dump_file:\s*false/);
  assert.match(smoke, /app\.hexshield\.test/);
  assert.doesNotMatch(smoke, /Authorization|Bearer|client_secret|password\s*[:=]|private_key|raw_dns01/i);
});

test("CP6 HA runtime smoke starts internal secondary API and worker safely", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  const compose = await readFile(composePath, "utf8");
  const smoke = await readFile(haSmokePath, "utf8");
  const apiBlock = compose.match(/\n  hexshield-api-secondary:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";
  const workerBlock = compose.match(/\n  hexshield-worker-secondary:\n([\s\S]*?)(?:\n  [a-z0-9][^:\n]*:|\nnetworks:)/)?.[1] ?? "";

  assert.equal(packageJson.scripts["cp6:ha-runtime-smoke"], "node scripts/cp6/ha-runtime-smoke.mjs");
  assert.match(apiBlock, /profiles:\s*\["ha"\]/);
  assert.match(apiBlock, /user:\s*"1000:1000"/);
  assert.match(apiBlock, /command:\s*\["node", "services\/api\/server\.js"\]/);
  assert.match(apiBlock, /healthcheck:/);
  assert.match(apiBlock, /cap_drop:\s*\n\s*- ALL/);
  assert.match(apiBlock, /no-new-privileges:true/);
  assert.doesNotMatch(apiBlock, /ports:/);
  assert.match(workerBlock, /profiles:\s*\["ha"\]/);
  assert.match(workerBlock, /user:\s*"101:101"/);
  assert.match(workerBlock, /HEXSHIELD_PKI_RUNTIME_OWNER_UID:\s*"101"/);
  assert.match(workerBlock, /command:\s*\["node", "services\/worker\/worker\.js"\]/);
  assert.match(workerBlock, /cap_drop:\s*\n\s*- ALL/);
  assert.match(workerBlock, /no-new-privileges:true/);
  assert.match(smoke, /hexshield-api-secondary/);
  assert.match(smoke, /hexshield-worker-secondary/);
  assert.match(smoke, /secondaryHttpJson/);
  assert.match(smoke, /outbox_processed/);
  assert.match(smoke, /down", "--remove-orphans", "-v"/);
  assert.doesNotMatch(`${apiBlock}\n${workerBlock}\n${smoke}`, /Authorization|Bearer|client_secret|password\s*[:=]|private_key|raw_dns01/i);
});
