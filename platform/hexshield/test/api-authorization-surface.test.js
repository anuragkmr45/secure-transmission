import test from "node:test";
import assert from "node:assert/strict";

import { validateAuthorizationSurface } from "../scripts/qa/api-authorization-surface.mjs";
import {
  authorizeProtectedRoute,
  protectedOperationCatalog,
  protectedPolicyActions,
  protectedPolicyResources,
  protectedRouteContext,
} from "../services/api/server.js";

test("API authorization surface reconciles OpenAPI with runtime route policy", async () => {
  const result = await validateAuthorizationSurface();

  assert.equal(result.ok, true, result.failures.join("\n"));
  assert.equal(result.public_operations, 35);
  assert.equal(result.policy_enforced_operations, 23);
  assert.equal(result.control_plane_mutations_requiring_idempotency, 10);
  assert.equal(result.bff_self_service_exceptions, 2);
  assert.equal(result.probe_signature_operations, 2);
});

test("published control-plane mutations deny viewer role and bind resource context", () => {
  const mutationRoutes = [
    ["POST", "/api/v1/applications", "applications.register", "application_collection:*"],
    ["PATCH", "/api/v1/applications/app-authz-fixture", "application.update", "application:app-authz-fixture"],
    ["DELETE", "/api/v1/applications/app-authz-fixture", "application.delete", "application:app-authz-fixture"],
    ["POST", "/api/v1/applications/app-authz-fixture/enable", "application.enable", "application:app-authz-fixture"],
    ["POST", "/api/v1/applications/app-authz-fixture/disable", "application.disable", "application:app-authz-fixture"],
    ["POST", "/api/v1/applications/app-authz-fixture/reconcile", "application.reconcile", "application:app-authz-fixture"],
    ["POST", "/api/v1/applications/app-authz-fixture/certificates", "certificate.request", "application:app-authz-fixture"],
    ["POST", "/api/v1/applications/app-authz-fixture/dns/manual-request", "manual_dns.request", "application:app-authz-fixture"],
    ["POST", "/api/v1/applications/app-authz-fixture/dns/manual-observations", "manual_dns.observe", "application:app-authz-fixture"],
	    ["POST", "/api/v1/applications/app-authz-fixture/dns/hexdns-application-records", "hexdns_application_record.request", "application:app-authz-fixture"],
	    ["POST", "/api/v1/identity/sessions/revoke", "identity.sessions.revoke", "identity:*"],
	    ["POST", "/dashboard/identity/sessions/revoke", "identity.sessions.revoke", "identity:*"],
	    ["POST", "/dashboard/identity/local-users", "identity.local_users.manage", "identity:*"],
	    ["POST", "/dashboard/applications", "applications.register", "application_collection:*"],
    ["POST", "/dashboard/applications/app-authz-fixture/update", "application.update", "application:app-authz-fixture"],
    ["POST", "/dashboard/applications/app-authz-fixture/enable", "application.enable", "application:app-authz-fixture"],
    ["POST", "/dashboard/applications/app-authz-fixture/disable", "application.disable", "application:app-authz-fixture"],
    ["POST", "/dashboard/applications/app-authz-fixture/delete", "application.delete", "application:app-authz-fixture"],
    ["POST", "/dashboard/applications/app-authz-fixture/reconcile", "application.reconcile", "application:app-authz-fixture"],
    ["POST", "/dashboard/applications/app-authz-fixture/certificates", "certificate.request", "application:app-authz-fixture"],
	  ];

  for (const [method, path, action, resource] of mutationRoutes) {
    const context = protectedRouteContext(method, path);
    assert.equal(context.action, action);
    assert.equal(context.resource, resource);
    assert.deepEqual(context.required_roles, action === "identity.local_users.manage" ? ["admin"] : ["operator"]);
    assert.equal(authorizeProtectedRoute(scopedSession(["viewer"]), context).ok, false);
    if (action === "identity.sessions.revoke" || action === "identity.local_users.manage") {
      assert.equal(context.required_mfa, true);
      assert.equal(context.required_step_up, true);
      const privilegedRole = action === "identity.local_users.manage" ? "admin" : "operator";
      const noMfa = authorizeProtectedRoute(scopedSession([privilegedRole], { mfa_level: "none" }), context);
      assert.equal(noMfa.ok, false);
      assert.equal(noMfa.reason, "MFA_REQUIRED_FOR_ACTION");
      const noStepUp = authorizeProtectedRoute(scopedSession([privilegedRole], { mfa_level: "mfa" }), context);
      assert.equal(noStepUp.ok, false);
      assert.equal(noStepUp.reason, "STEP_UP_REQUIRED_FOR_ACTION");
      assert.equal(authorizeProtectedRoute(scopedSession([privilegedRole], {
        mfa_level: "step_up",
        step_up_expires_at: "2099-01-01T00:00:00.000Z",
      }), context).ok, true);
      if (action === "identity.local_users.manage") {
        assert.equal(authorizeProtectedRoute(scopedSession(["operator"], {
          mfa_level: "step_up",
          step_up_expires_at: "2099-01-01T00:00:00.000Z",
        }), context).reason, "ROLE_NOT_ALLOWED_FOR_ACTION");
      }
    } else {
      assert.equal(authorizeProtectedRoute(scopedSession(["operator"]), context).ok, true);
    }
  }
});

test("protected operation catalog covers the runtime route matrix", () => {
	  const catalog = protectedOperationCatalog();
	  assert.equal(catalog.length, 41);
  for (const operation of catalog) {
    const context = protectedRouteContext(operation.method, operation.path.replace(":id", "app-authz-fixture"));
    assert.equal(context.action, operation.action);
    assert.equal(context.resource_type, operation.resource_type);
  }
});

test("application-bound routes deny sessions outside application scope", () => {
  const context = protectedRouteContext("GET", "/api/v1/applications/app-authz-fixture");
  const denied = authorizeProtectedRoute({
    roles: ["operator"],
    authorization_context: {
      applications: ["other-app"],
      application_domains: ["*"],
      environments: ["*"],
      sites: ["*"],
      approval_subjects: ["*"],
    },
  }, context);

  assert.equal(denied.ok, false);
  assert.equal(denied.reason, "APPLICATION_SCOPE_DENIED");
});

test("protected policy allowlists contain every runtime route action and resource family", () => {
  const actions = protectedPolicyActions();
  const resources = protectedPolicyResources();
  const routes = [
    ["GET", "/metrics"],
    ["GET", "/dashboard"],
    ["GET", "/dashboard/applications"],
    ["GET", "/dashboard/applications/new"],
    ["GET", "/dashboard/applications/app-authz-fixture"],
    ["GET", "/dashboard/gateways"],
    ["GET", "/dashboard/certificates"],
    ["GET", "/dashboard/dns"],
    ["GET", "/dashboard/audit"],
    ["GET", "/dashboard/access"],
    ["GET", "/api/v1/policies/runtime"],
    ["GET", "/api/v1/policies/audit"],
    ["GET", "/api/v1/audit/events/export"],
    ["GET", "/api/v1/identity/summary"],
	    ["POST", "/api/v1/identity/sessions/revoke"],
	    ["POST", "/dashboard/identity/sessions/revoke"],
	    ["POST", "/dashboard/identity/local-users"],
	    ["POST", "/dashboard/applications"],
    ["POST", "/dashboard/applications/app-authz-fixture/update"],
    ["POST", "/dashboard/applications/app-authz-fixture/enable"],
    ["POST", "/dashboard/applications/app-authz-fixture/disable"],
    ["POST", "/dashboard/applications/app-authz-fixture/delete"],
    ["POST", "/dashboard/applications/app-authz-fixture/reconcile"],
    ["POST", "/dashboard/applications/app-authz-fixture/certificates"],
	    ["GET", "/api/v1/applications"],
    ["POST", "/api/v1/applications"],
    ["PATCH", "/api/v1/applications/app-authz-fixture"],
    ["DELETE", "/api/v1/applications/app-authz-fixture"],
    ["POST", "/api/v1/applications/app-authz-fixture/enable"],
    ["POST", "/api/v1/applications/app-authz-fixture/disable"],
    ["POST", "/api/v1/applications/app-authz-fixture/reconcile"],
    ["GET", "/api/v1/operations/summary"],
    ["GET", "/api/v1/gateways"],
    ["GET", "/api/v1/certificates"],
    ["GET", "/api/v1/activations"],
    ["GET", "/api/v1/applications/app-authz-fixture"],
    ["GET", "/api/v1/applications/app-authz-fixture/activation"],
    ["POST", "/api/v1/applications/app-authz-fixture/certificates"],
    ["POST", "/api/v1/applications/app-authz-fixture/dns/manual-request"],
    ["POST", "/api/v1/applications/app-authz-fixture/dns/manual-observations"],
    ["POST", "/api/v1/applications/app-authz-fixture/dns/hexdns-application-records"],
  ];

  for (const [method, path] of routes) {
    const context = protectedRouteContext(method, path);
    assert.ok(actions.includes(context.action), context.action);
    assert.equal(resources.some((pattern) => resourcePatternMatches(pattern, context.resource)), true, context.resource);
  }
});

function resourcePatternMatches(pattern, resource) {
  if (pattern === resource) {
    return true;
  }
  if (pattern.endsWith(":*")) {
    return resource.startsWith(pattern.slice(0, -1));
  }
  return false;
}

function scopedSession(roles, overrides = {}) {
  return {
    roles,
    mfa_level: "mfa",
    authorization_context: {
      applications: ["*"],
      application_domains: ["*"],
      environments: ["*"],
      sites: ["*"],
      approval_subjects: ["*"],
    },
    ...overrides,
  };
}
