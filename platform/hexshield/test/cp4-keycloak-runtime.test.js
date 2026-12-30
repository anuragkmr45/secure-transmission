import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

test("CP4 Keycloak runtime smoke is project-scoped and lab-evidence only", () => {
  const script = readFileSync(new URL("../scripts/cp4/keycloak-runtime-smoke.mjs", import.meta.url), "utf8");
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(pkg.scripts["cp4:keycloak-runtime-smoke"], "node scripts/cp4/keycloak-runtime-smoke.mjs");
  assert.match(script, /hexshield-cp4-keycloak-smoke/);
  assert.match(script, /quay\.io\/keycloak\/keycloak:26\.4\.7@sha256:[0-9a-f]{64}/);
  assert.doesNotMatch(script, /keycloak:latest/);
  assert.match(script, /start-dev/);
  assert.match(script, /--import-realm/);
  assert.match(script, /realmRoles:\s*\["operator"\]/);
  assert.match(script, /name:\s*"operator"/);
  assert.match(script, /oidc-usermodel-realm-role-mapper/);
  assert.match(script, /"id\.token\.claim":\s*"true"/);
  assert.match(script, /authorization_code_flow_completed/);
  assert.match(script, /contains_local_keycloak_runtime_evidence: true/);
  assert.match(script, /contains_production_keycloak_evidence: false/);
  assert.doesNotMatch(script, /docker system prune|docker volume prune|docker network prune/);
});
