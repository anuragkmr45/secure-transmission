#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import {
  authorizeProtectedRoute,
  protectedPolicyActions,
  protectedPolicyResources,
  protectedRouteContext,
} from "../../services/api/server.js";

const openapiPath = "schemas/hexshield-control-plane.openapi.json";
const manifestPath = "schemas/hexshield-api-authorization.manifest.json";
const sampleApplicationId = "app-authz-fixture";
const readRoles = ["operator", "viewer", "security_reviewer"];

export async function validateAuthorizationSurface() {
  const [openapiText, manifestText] = await Promise.all([
    readFile(openapiPath, "utf8"),
    readFile(manifestPath, "utf8"),
  ]);
  const openapi = JSON.parse(openapiText);
  const manifest = JSON.parse(manifestText);
  const failures = [];
  const openapiOperations = collectOpenApiOperations(openapi);
  const manifestOperations = new Map((manifest.operations ?? []).map((operation) => [operationKey(operation), operation]));

  for (const operation of openapiOperations) {
    const key = operationKey(operation);
    const manifestOperation = manifestOperations.get(key);
    if (!manifestOperation) {
      failures.push(`authorization manifest missing operation ${key}`);
      continue;
    }
    const expectedSecurity = securityBoundary(operation.security);
    if (!securityBoundaryCompatible(manifestOperation.security, expectedSecurity)) {
      failures.push(`${key} security boundary ${manifestOperation.security} does not match OpenAPI ${expectedSecurity}`);
    }
    validatePolicyOperation({ operation, manifestOperation, failures });
    validateMutationContract({ operation, manifestOperation, failures });
  }

  const openapiKeys = new Set(openapiOperations.map(operationKey));
  for (const key of manifestOperations.keys()) {
    if (!openapiKeys.has(key)) {
      failures.push(`authorization manifest contains non-OpenAPI operation ${key}`);
    }
  }

  validateSummary(manifest, failures);

  return {
    ok: failures.length === 0,
    public_operations: openapiOperations.length,
    manifest_operations: manifest.operations?.length ?? 0,
    policy_enforced_operations: (manifest.operations ?? []).filter((operation) => operation.policy_enforced === true).length,
    control_plane_mutations_requiring_idempotency: (manifest.operations ?? []).filter((operation) => operation.idempotency_required === true).length,
    bff_self_service_exceptions: (manifest.operations ?? []).filter((operation) => operation.security === "bff_session_self_service").length,
    probe_signature_operations: (manifest.operations ?? []).filter((operation) => operation.security === "probe_signature").length,
    failures,
  };
}

function collectOpenApiOperations(openapi) {
  const operations = [];
  for (const [path, item] of Object.entries(openapi.paths ?? {})) {
    for (const method of ["get", "post", "put", "patch", "delete"]) {
      if (item[method]) {
        operations.push({
          method: method.toUpperCase(),
          path,
          security: item[method].security ?? null,
          parameters: item[method].parameters ?? [],
        });
      }
    }
  }
  return operations.sort((left, right) => operationKey(left).localeCompare(operationKey(right)));
}

function securityBoundary(security) {
  const entries = Array.isArray(security) ? security : [];
  if (entries.length === 0) {
    return "public";
  }
  if (entries.some((entry) => Object.hasOwn(entry, "probeId"))) {
    return "probe_signature";
  }
  if (entries.some((entry) => Object.hasOwn(entry, "csrfToken"))) {
    return "bff_session_policy";
  }
  if (entries.some((entry) => Object.hasOwn(entry, "bffSessionCookie"))) {
    return "bff_session_policy";
  }
  return "unknown";
}

function securityBoundaryCompatible(manifestSecurity, openapiSecurity) {
  if (manifestSecurity === openapiSecurity) {
    return true;
  }
  if (openapiSecurity === "public" && manifestSecurity === "public_lab_fixture") {
    return true;
  }
  if (openapiSecurity === "bff_session_policy" && manifestSecurity === "bff_session_self_service") {
    return true;
  }
  return false;
}

function validatePolicyOperation({ operation, manifestOperation, failures }) {
  const key = operationKey(operation);
  if (manifestOperation.policy_enforced !== true) {
    if (manifestOperation.security.startsWith("bff_session") && !manifestOperation.exception_reason) {
      failures.push(`${key} BFF exception lacks exception_reason`);
    }
    return;
  }

  const runtimePath = runtimePathFor(operation.path);
  const context = protectedRouteContext(operation.method, runtimePath);
  if (!context) {
    failures.push(`${key} lacks runtime protectedRouteContext`);
    return;
  }
  if (context.action !== manifestOperation.action) {
    failures.push(`${key} action ${context.action} does not match manifest ${manifestOperation.action}`);
  }
  if (context.resource !== manifestOperation.resource) {
    failures.push(`${key} resource ${context.resource} does not match manifest ${manifestOperation.resource}`);
  }
  if (!sameList(context.required_roles, manifestOperation.required_roles)) {
    failures.push(`${key} required_roles ${context.required_roles.join(",")} do not match manifest ${(manifestOperation.required_roles ?? []).join(",")}`);
  }
  if (!protectedPolicyActions().includes(context.action)) {
    failures.push(`${key} action ${context.action} is missing from protected policy action allowlist`);
  }
  if (!protectedPolicyResources().some((pattern) => resourcePatternMatches(pattern, context.resource))) {
    failures.push(`${key} resource ${context.resource} is missing from protected policy resource allowlist`);
  }
  if (manifestOperation.mutation === true) {
    const viewerResult = authorizeProtectedRoute(scopedSession(["viewer"]), context);
    if (viewerResult.ok) {
      failures.push(`${key} mutation permits viewer role`);
    }
    if (!sameList(context.required_roles, ["operator"])) {
      failures.push(`${key} mutation must require operator only`);
    }
  } else {
    for (const role of manifestOperation.required_roles ?? readRoles) {
      const result = authorizeProtectedRoute(scopedSession([role]), context);
      if (!result.ok) {
        failures.push(`${key} read operation denies ${role}`);
      }
    }
    for (const role of readRoles.filter((role) => !(manifestOperation.required_roles ?? readRoles).includes(role))) {
      const result = authorizeProtectedRoute(scopedSession([role]), context);
      if (result.ok) {
        failures.push(`${key} read operation permits unlisted role ${role}`);
      }
    }
  }
}

function validateMutationContract({ operation, manifestOperation, failures }) {
  const key = operationKey(operation);
  const csrfInOpenApi = hasSecurityScheme(operation.security, "csrfToken");
  const idempotencyInOpenApi = operation.parameters.some((parameter) => parameter.$ref === "#/components/parameters/IdempotencyKey");
  if (manifestOperation.csrf_required === true && !csrfInOpenApi) {
    failures.push(`${key} manifest requires CSRF but OpenAPI does not`);
  }
  if (manifestOperation.idempotency_required === true && !idempotencyInOpenApi) {
    failures.push(`${key} manifest requires idempotency but OpenAPI does not`);
  }
  if (manifestOperation.policy_enforced === true && manifestOperation.mutation === true && manifestOperation.idempotency_required !== true) {
    failures.push(`${key} policy-enforced control-plane mutation must require idempotency`);
  }
}

function validateSummary(manifest, failures) {
  const operations = manifest.operations ?? [];
  const expected = {
    public_operations: operations.length,
    policy_enforced_operations: operations.filter((operation) => operation.policy_enforced === true).length,
    bff_self_service_exceptions: operations.filter((operation) => operation.security === "bff_session_self_service").length,
    probe_signature_operations: operations.filter((operation) => operation.security === "probe_signature").length,
    control_plane_mutations_requiring_idempotency: operations.filter((operation) => operation.idempotency_required === true).length,
  };
  for (const [field, value] of Object.entries(expected)) {
    if (manifest.summary?.[field] !== value) {
      failures.push(`manifest summary ${field}=${manifest.summary?.[field]} does not match computed ${value}`);
    }
  }
}

function hasSecurityScheme(security, scheme) {
  return (Array.isArray(security) ? security : []).some((entry) => Object.hasOwn(entry, scheme));
}

function scopedSession(roles) {
  return {
    roles,
    authorization_context: {
      applications: ["*"],
      application_domains: ["*"],
      environments: ["*"],
      sites: ["*"],
      approval_subjects: ["*"],
    },
  };
}

function runtimePathFor(path) {
  return path.replace("{id}", sampleApplicationId);
}

function resourcePatternMatches(pattern, resource) {
  if (pattern === resource) {
    return true;
  }
  if (pattern.endsWith(":*")) {
    return resource.startsWith(pattern.slice(0, -1));
  }
  return false;
}

function sameList(left = [], right = []) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function operationKey(operation) {
  return `${operation.method} ${operation.path}`;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const result = await validateAuthorizationSurface();
  console.log(JSON.stringify(result, null, 2));
  if (!result.ok) {
    process.exitCode = 1;
  }
}
