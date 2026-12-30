import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const packagePath = new URL("../package.json", import.meta.url);
const scriptPath = new URL("../scripts/qa/compose-network-runtime-reachability.mjs", import.meta.url);

test("runtime network reachability QA command is exposed", async () => {
  const packageJson = JSON.parse(await readFile(packagePath, "utf8"));
  assert.equal(
    packageJson.scripts["qa:compose-networks:runtime"],
    "node scripts/qa/compose-network-runtime-reachability.mjs",
  );
});

test("runtime network reachability script uses safe project-scoped no-pull execution", async () => {
  const script = await readFile(scriptPath, "utf8");

  assert.match(script, /hexshield-m2-network-runtime/);
  assert.match(script, /requireHexshieldComposeProject/);
  assert.match(script, /"--pull",\s*"never"/);
  assert.match(script, /"down",\s*"--remove-orphans",\s*"-v"/);
  assert.match(script, /implicit_image_pulls_allowed:\s*false/);
  assert.match(script, /contacted_external_services:\s*false/);
  assert.match(script, /raw_private_key_material_recorded:\s*false/);
  assert.match(script, /raw_dns01_value_recorded:\s*false/);
});

test("runtime network reachability script defines every explicit readiness helper", async () => {
  const script = await readFile(scriptPath, "utf8");

  assert.match(script, /await step\("wait_for_api_ready", waitForApiReady\)/);
  assert.match(script, /await step\("wait_for_gateway_ready", waitForGatewayReady\)/);
  assert.match(script, /await step\("wait_for_probe_ready", waitForProbeReady\)/);
  assert.match(script, /async function waitForApiReady\(\)/);
  assert.match(script, /async function waitForGatewayReady\(\)/);
  assert.match(script, /async function waitForProbeReady\(\)/);
});

test("runtime network reachability matrix checks allowed and denied service paths", async () => {
  const script = await readFile(scriptPath, "utf8");

  for (const id of [
    "api_to_db",
    "worker_to_step_ca",
    "worker_to_hexdns_fixture",
    "xds_to_db",
    "sds_to_db",
    "probe_to_api",
    "probe_to_gateway",
  ]) {
    assert.match(script, new RegExp(`id: "${id}"[\\s\\S]*?expect: "ALLOW"`));
  }

  for (const id of [
    "api_to_backend",
    "api_to_backend_ip",
    "worker_to_backend",
    "worker_to_backend_ip",
    "probe_to_backend",
    "probe_to_backend_ip",
    "xds_to_backend",
    "xds_to_backend_ip",
    "sds_to_backend",
    "sds_to_backend_ip",
    "backend_to_db",
    "backend_to_api",
    "backend_to_hexdns_fixture",
    "backend_to_step_ca",
    "probe_to_db",
  ]) {
    assert.match(script, new RegExp(`id: "${id}"[\\s\\S]*?expect: "DENY"`));
  }
});

test("runtime network reachability evidence remains scoped to local developer proof", async () => {
  const script = await readFile(scriptPath, "utf8");

  assert.match(script, /access_policy_authorized:\s*body\.policy_authorized === true/);
  assert.match(script, /contains_live_hexdns_evidence:\s*false/);
  assert.match(script, /contains_human_qa_signoff:\s*false/);
  assert.match(script, /contains_production_approval:\s*false/);
  assert.match(script, /This is local Docker runtime developer evidence/);
  assert.match(script, /observability profile is not started/);
});
