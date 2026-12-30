import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const deployment = readFileSync("deploy/kubernetes/secure-transmission-provider/deployment.yaml", "utf8");
const networkPolicy = readFileSync("deploy/kubernetes/secure-transmission-provider/networkpolicy.yaml", "utf8");
const pdb = readFileSync("deploy/kubernetes/secure-transmission-provider/poddisruptionbudget.yaml", "utf8");
const provider = readFileSync("services/secure-transmission-provider/server.js", "utf8");
const roles = readFileSync("deploy/postgres/production-roles.sql", "utf8");

test("dedicated snapshot provider is native mTLS only and exposes no browser/admin route", () => {
  assert.match(provider, /https\.createServer/u);
  assert.match(provider, /requestCert: true/u);
  assert.match(provider, /rejectUnauthorized: true/u);
  assert.match(provider, /\/api\/v1\/integrations\/secure-transmission\/snapshot/u);
  assert.doesNotMatch(provider, /\/dashboard|\/login|xDS admin|SDS secret/u);
});

test("snapshot provider deployment has source-restricted networking and HA scheduling", () => {
  assert.match(deployment, /replicas: 3/u);
  assert.match(deployment, /podAntiAffinity/u);
  assert.match(deployment, /topologySpreadConstraints/u);
  assert.match(deployment, /HEXSHIELD_SECURE_TRANSMISSION_V2_SECURITY_APPROVED, value: "false"/u);
  assert.match(deployment, /readOnlyRootFilesystem: true/u);
  assert.match(networkPolicy, /app\.kubernetes\.io\/component: integration-worker/u);
  assert.match(networkPolicy, /kubernetes\.io\/metadata\.name: hexshield-database/u);
  assert.doesNotMatch(networkPolicy, /0\.0\.0\.0\/0/u);
  assert.match(pdb, /minAvailable: 2/u);
});

test("snapshot database role is purpose-specific and cannot mutate provider truth", () => {
  assert.match(roles, /CREATE ROLE hexshield_snapshot NOLOGIN/u);
  assert.match(roles, /GRANT SELECT ON[\s\S]*applications[\s\S]*TO hexshield_snapshot/u);
  assert.match(roles, /REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM hexshield_snapshot/u);
  assert.doesNotMatch(roles, /GRANT ALL[\s\S]*hexshield_snapshot/u);
});
