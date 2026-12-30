#!/usr/bin/env node
import { readFile } from "node:fs/promises";

const apiPath = "services/api/server.js";
const openapiPath = "schemas/hexshield-control-plane.openapi.json";
const docsPath = "docs/api/CONTROL_PLANE_API_CONTRACTS.md";
const manifestPath = "schemas/hexshield-api-surface.manifest.json";

const operations = [
  ["GET", "/healthz"],
  ["GET", "/readyz"],
  ["GET", "/api/v1/auth/config"],
  ["GET", "/api/v1/auth/oidc/login"],
  ["GET", "/api/v1/auth/callback"],
  ["POST", "/api/v1/auth/oidc/backchannel-logout"],
  ["POST", "/api/v1/auth/fixture-login"],
  ["POST", "/api/v1/auth/local-login"],
  ["GET", "/api/v1/auth/session"],
  ["POST", "/api/v1/auth/logout"],
  ["GET", "/api/v1/probe-target"],
  ["POST", "/api/v1/applications/{id}/probe-results"],
  ["GET", "/metrics"],
  ["GET", "/api/v1/policies/runtime"],
  ["GET", "/api/v1/policies/audit"],
  ["GET", "/api/v1/audit/events/export"],
  ["GET", "/api/v1/identity/summary"],
  ["POST", "/api/v1/identity/sessions/revoke"],
  ["GET", "/api/v1/applications"],
  ["GET", "/api/v1/operations/summary"],
  ["GET", "/api/v1/gateways"],
  ["GET", "/api/v1/certificates"],
  ["GET", "/api/v1/activations"],
  ["POST", "/api/v1/applications"],
  ["PATCH", "/api/v1/applications/{id}"],
  ["DELETE", "/api/v1/applications/{id}"],
  ["POST", "/api/v1/applications/{id}/enable"],
  ["POST", "/api/v1/applications/{id}/disable"],
  ["POST", "/api/v1/applications/{id}/reconcile"],
  ["POST", "/api/v1/applications/{id}/certificates"],
  ["POST", "/api/v1/applications/{id}/dns/manual-request"],
  ["POST", "/api/v1/applications/{id}/dns/manual-observations"],
  ["GET", "/api/v1/applications/{id}/activation"],
  ["GET", "/api/v1/applications/{id}"],
  ["GET", "/dashboard"],
];

const routeFragments = new Map([
  ["GET /healthz", 'request.url === "/healthz"'],
  ["GET /readyz", 'request.url === "/readyz"'],
  ["GET /api/v1/auth/config", 'request.url === "/api/v1/auth/config"'],
  ["GET /api/v1/auth/oidc/login", 'request.url === "/api/v1/auth/oidc/login"'],
  ["GET /api/v1/auth/callback", "/api/v1/auth/callback"],
  ["POST /api/v1/auth/oidc/backchannel-logout", 'request.url === "/api/v1/auth/oidc/backchannel-logout"'],
  ["POST /api/v1/auth/fixture-login", 'request.url === "/api/v1/auth/fixture-login"'],
  ["POST /api/v1/auth/local-login", 'request.url === "/api/v1/auth/local-login"'],
  ["GET /api/v1/auth/session", 'request.url === "/api/v1/auth/session"'],
  ["POST /api/v1/auth/logout", 'request.url === "/api/v1/auth/logout"'],
  ["GET /api/v1/probe-target", "/api/v1/probe-target"],
  ["POST /api/v1/applications/{id}/probe-results", "/probe-results"],
  ["GET /metrics", 'request.url === "/metrics"'],
  ["GET /api/v1/policies/runtime", 'requestUrl.pathname === "/api/v1/policies/runtime"'],
  ["GET /api/v1/policies/audit", 'requestUrl.pathname === "/api/v1/policies/audit"'],
  ["GET /api/v1/audit/events/export", 'requestUrl.pathname === "/api/v1/audit/events/export"'],
  ["GET /api/v1/identity/summary", 'requestUrl.pathname === "/api/v1/identity/summary"'],
  ["POST /api/v1/identity/sessions/revoke", 'requestUrl.pathname === "/api/v1/identity/sessions/revoke"'],
  ["GET /api/v1/applications", 'requestUrl.pathname === "/api/v1/applications"'],
  ["GET /api/v1/operations/summary", 'requestUrl.pathname === "/api/v1/operations/summary"'],
  ["GET /api/v1/gateways", 'requestUrl.pathname === "/api/v1/gateways"'],
  ["GET /api/v1/certificates", 'requestUrl.pathname === "/api/v1/certificates"'],
  ["GET /api/v1/activations", 'requestUrl.pathname === "/api/v1/activations"'],
  ["POST /api/v1/applications", 'request.url === "/api/v1/applications"'],
  ["PATCH /api/v1/applications/{id}", 'request.method === "PATCH" && applicationRootMatch'],
  ["DELETE /api/v1/applications/{id}", 'request.method === "DELETE" && applicationRootMatch'],
  ["POST /api/v1/applications/{id}/enable", "enable|disable|reconcile"],
  ["POST /api/v1/applications/{id}/disable", "enable|disable|reconcile"],
  ["POST /api/v1/applications/{id}/reconcile", "enable|disable|reconcile"],
  ["POST /api/v1/applications/{id}/certificates", "/certificates"],
  ["POST /api/v1/applications/{id}/dns/manual-request", "/manual-request"],
  ["POST /api/v1/applications/{id}/dns/manual-observations", "/manual-observations"],
  ["GET /api/v1/applications/{id}/activation", "/activation"],
  ["GET /api/v1/applications/{id}", "/api/v1/applications/"],
  ["GET /dashboard", 'requestUrl.pathname === "/dashboard"'],
]);

const [api, openapiText, docs, manifestText] = await Promise.all([
  readFile(apiPath, "utf8"),
  readFile(openapiPath, "utf8"),
  readFile(docsPath, "utf8"),
  readFile(manifestPath, "utf8"),
]);
const openapi = JSON.parse(openapiText);
const manifest = JSON.parse(manifestText);
const failures = [];

function operationKey(method, path) {
  return `${method} ${path}`;
}

function normalizeDocPath(path) {
  return path.split("?", 1)[0];
}

const sourceMissing = operations
  .map(([method, path]) => operationKey(method, path))
  .filter((key) => !api.includes(routeFragments.get(key)));
if (sourceMissing.length) {
  failures.push(`source routes missing: ${sourceMissing.join(", ")}`);
}

const openapiOperations = new Set();
for (const [path, item] of Object.entries(openapi.paths ?? {})) {
  for (const method of ["get", "post", "put", "patch", "delete"]) {
    if (item[method]) {
      openapiOperations.add(operationKey(method.toUpperCase(), path));
    }
  }
}
const expectedOperations = new Set(operations.map(([method, path]) => operationKey(method, path)));
const openapiMissing = [...expectedOperations].filter((key) => !openapiOperations.has(key));
const openapiExtra = [...openapiOperations].filter((key) => !expectedOperations.has(key));
if (openapiMissing.length) {
  failures.push(`OpenAPI operations missing: ${openapiMissing.join(", ")}`);
}
if (openapiExtra.length) {
  failures.push(`OpenAPI operations not implemented: ${openapiExtra.join(", ")}`);
}

const documentedOperations = new Set(
  [...docs.matchAll(/^### `(?:GET|POST|PATCH|DELETE) ([^`]+)`/gm)].map((match) => {
    const heading = match[0].match(/^### `(GET|POST|PATCH|DELETE) /)?.[1];
    return operationKey(heading, normalizeDocPath(match[1]));
  }),
);
const docsMissing = [...expectedOperations].filter((key) => !documentedOperations.has(key));
if (docsMissing.length) {
  failures.push(`human-QA documentation missing: ${docsMissing.join(", ")}`);
}

const referenced = [];
function collectRefs(value) {
  if (!value || typeof value !== "object") {
    return;
  }
  if (typeof value.$ref === "string") {
    referenced.push(value.$ref);
  }
  for (const child of Object.values(value)) {
    collectRefs(child);
  }
}
collectRefs(openapi);
for (const ref of referenced) {
  const [, section, name] = ref.match(/^#\/components\/([^/]+)\/(.+)$/) ?? [];
  if (!section || !name || !openapi.components?.[section]?.[name]) {
    failures.push(`dangling OpenAPI reference: ${ref}`);
  }
}

if (Object.keys(openapi.paths ?? {}).length !== 32) {
  failures.push(`expected 32 public path templates, found ${Object.keys(openapi.paths ?? {}).length}`);
}
if (manifest.surfaces?.find((surface) => surface.id === "PUBLIC-REST-CONTROL-PLANE")?.route_templates !== 32) {
  failures.push("surface manifest public REST route count is not 32");
}
const retiredDnsProductName = ["Aegis", "DNS"].join("");
if (new RegExp(retiredDnsProductName, "i").test(`${docs}\n${openapiText}\n${manifestText}`)) {
  failures.push("active API contract artifacts contain the retired DNS product name");
}

const result = {
  ok: failures.length === 0,
  public_path_templates: Object.keys(openapi.paths ?? {}).length,
  public_operations: expectedOperations.size,
  documented_operations: documentedOperations.size,
  source_missing: sourceMissing,
  openapi_missing: openapiMissing,
  openapi_extra: openapiExtra,
  documentation_missing: docsMissing,
  failure_count: failures.length,
};
console.log(JSON.stringify(result, null, 2));
if (failures.length) {
  console.error(failures.map((failure) => `ERROR: ${failure}`).join("\n"));
  process.exitCode = 1;
}
