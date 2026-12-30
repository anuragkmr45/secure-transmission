package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/rbac"
	"hexdns.local/manager-api/internal/store"
)

func TestDeploymentEndpointsRequireAuth(t *testing.T) {
	srv := newTestServerWithStore(store.NewSeedStore(), false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/validate", bytes.NewBufferString(`{}`))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDeploymentOperatorCannotCreatePlan(t *testing.T) {
	srv, token := newAuthenticatedTestServerWithRoles(t, false, []string{rbac.RoleDNSOperator})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/plan", bytes.NewBufferString(deploymentPayloadJSON()))
	req.Header.Set("Idempotency-Key", "deploy-operator-denied")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDeploymentMutationsRejectMachinePrincipalBeforeStateChange(t *testing.T) {
	tests := []struct {
		name     string
		path     func(string) string
		body     string
		setup    func(*testing.T, *Server, string) string
		snapshot func(*testing.T, *store.SeedStore, string) any
	}{
		{
			name: "profile create",
			path: func(string) string { return "/api/v1/deployments/profiles" },
			body: deploymentPayloadJSON(),
			snapshot: func(t *testing.T, st *store.SeedStore, _ string) any {
				t.Helper()
				profiles, err := st.ListDeploymentProfiles(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentProfiles: %v", err)
				}
				return profiles
			},
		},
		{
			name: "plan create",
			path: func(string) string { return "/api/v1/deployments/plan" },
			body: deploymentPayloadJSON(),
			snapshot: func(t *testing.T, st *store.SeedStore, _ string) any {
				t.Helper()
				plans, err := st.ListDeploymentPlans(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentPlans: %v", err)
				}
				return plans
			},
		},
		{
			name:  "simulate",
			path:  func(planID string) string { return "/api/v1/deployments/plans/" + planID + "/simulate" },
			setup: deploymentPlanForMachineDenial,
		},
		{
			name:  "acceptance",
			path:  func(planID string) string { return "/api/v1/deployments/plans/" + planID + "/acceptance" },
			setup: deploymentPlanForMachineDenial,
		},
		{
			name:  "cancel",
			path:  func(planID string) string { return "/api/v1/deployments/plans/" + planID + "/cancel" },
			setup: deploymentPlanForMachineDenial,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			st := store.NewSeedStore()
			humanToken := addAuthenticatedUser(t, st, "deployment-machine-human-"+strings.ReplaceAll(test.name, " ", "-"), []string{rbac.RoleDNSAdmin})
			owner, err := st.GetUserByUsername(context.Background(), "deployment-machine-human-"+strings.ReplaceAll(test.name, " ", "-"))
			if err != nil {
				t.Fatalf("GetUserByUsername: %v", err)
			}
			machineRaw, machineHash, machinePrefix, err := auth.NewAPIToken()
			if err != nil {
				t.Fatalf("NewAPIToken: %v", err)
			}
			machine, err := st.CreateAPIToken(context.Background(), store.APITokenCreate{
				TokenHash:   machineHash,
				TokenPrefix: machinePrefix,
				DisplayName: "deployment automation administrator",
				OwnerUserID: owner.ID,
				Scopes: []string{
					string(rbac.PermissionDeploymentsRead),
					string(rbac.PermissionDeploymentsWrite),
					string(rbac.PermissionDeploymentsPlan),
					string(rbac.PermissionDeploymentsSimulate),
					string(rbac.PermissionDeploymentsAcceptance),
					string(rbac.PermissionDeploymentsCancel),
				},
			}, audit.Event{EventType: "test", Action: "test.api_token", ObjectType: "api_token", Result: "success"})
			if err != nil {
				t.Fatalf("CreateAPIToken: %v", err)
			}
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
			planID := ""
			if test.setup != nil {
				planID = test.setup(t, srv, humanToken)
			}
			if test.snapshot == nil {
				test.snapshot = func(t *testing.T, st *store.SeedStore, planID string) any {
					t.Helper()
					plan, err := st.GetDeploymentPlan(context.Background(), planID)
					if err != nil {
						t.Fatalf("GetDeploymentPlan: %v", err)
					}
					return plan
				}
			}
			before := test.snapshot(t, st, planID)
			auditsBefore := len(st.AuditEvents())
			req := httptest.NewRequest(http.MethodPost, test.path(planID), strings.NewReader(test.body))
			req.Header.Set("Idempotency-Key", "deployment-machine-denial-"+strings.ReplaceAll(test.name, " ", "-"))
			authorize(req, machineRaw)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden || responseErrorCode(t, rec) != "FORBIDDEN" {
				t.Fatalf("machine deployment %s status/code=%d/%s body=%s, want generic forbidden", test.name, rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
				t.Fatalf("denial cache headers = Cache-Control %q Pragma %q, want no-store and no-cache",
					rec.Header().Get("Cache-Control"), rec.Header().Get("Pragma"))
			}
			for _, forbidden := range []string{machineRaw, machineHash, "machine deployment"} {
				if strings.Contains(rec.Body.String(), forbidden) {
					t.Fatalf("machine deployment denial exposed forbidden marker %q: %s", forbidden, rec.Body.String())
				}
			}
			after := test.snapshot(t, st, planID)
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("machine deployment %s mutated state before=%#v after=%#v", test.name, before, after)
			}
			newEvents := st.AuditEvents()[auditsBefore:]
			if len(newEvents) != 1 || newEvents[0].Action != "authz.human_principal_required" ||
				newEvents[0].Result != "denied" || newEvents[0].ActorType != auth.ActorTypeAPIToken ||
				newEvents[0].ActorID != machine.ID {
				t.Fatalf("denial audit = %#v, want one machine-principal denial", newEvents)
			}
		})
	}
}

func deploymentPlanForMachineDenial(t *testing.T, srv *Server, token string) string {
	t.Helper()
	return createDeploymentPlanForQueryTest(t, srv, token)
}

func TestDeploymentPostEndpointsRejectUnsupportedQueryBeforeMutation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   func(planID string) string
		body   string
		key    string
		before func(t *testing.T, st *store.SeedStore) any
		assert func(t *testing.T, st *store.SeedStore, before any, planID string)
	}{
		{
			name: "validate",
			path: func(string) string {
				return "/api/v1/deployments/validate?inventory=query-deployment-secret"
			},
			body: `{"inventory":`,
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				plans, err := st.ListDeploymentPlans(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentPlans before validate query: %v", err)
				}
				return len(plans)
			},
			assert: func(t *testing.T, st *store.SeedStore, before any, _ string) {
				t.Helper()
				plans, err := st.ListDeploymentPlans(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentPlans after validate query: %v", err)
				}
				if len(plans) != before.(int) {
					t.Fatalf("query-bearing validate changed plan count from %d to %d", before.(int), len(plans))
				}
			},
		},
		{
			name: "profile create without idempotency key",
			path: func(string) string {
				return "/api/v1/deployments/profiles?name=query-deployment-secret"
			},
			body: `{"inventory":`,
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				profiles, err := st.ListDeploymentProfiles(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentProfiles before query: %v", err)
				}
				return len(profiles)
			},
			assert: func(t *testing.T, st *store.SeedStore, before any, _ string) {
				t.Helper()
				profiles, err := st.ListDeploymentProfiles(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentProfiles after query: %v", err)
				}
				if len(profiles) != before.(int) {
					t.Fatalf("query-bearing profile create changed profile count from %d to %d", before.(int), len(profiles))
				}
			},
		},
		{
			name: "profile create with idempotency key",
			path: func(string) string {
				return "/api/v1/deployments/profiles?name=query-deployment-secret"
			},
			body: `{"inventory":`,
			key:  "deploy-query-profile-create",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				profiles, err := st.ListDeploymentProfiles(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentProfiles before query: %v", err)
				}
				return len(profiles)
			},
			assert: func(t *testing.T, st *store.SeedStore, before any, _ string) {
				t.Helper()
				profiles, err := st.ListDeploymentProfiles(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentProfiles after query: %v", err)
				}
				if len(profiles) != before.(int) {
					t.Fatalf("query-bearing profile create changed profile count from %d to %d", before.(int), len(profiles))
				}
			},
		},
		{
			name: "plan create without idempotency key",
			path: func(string) string {
				return "/api/v1/deployments/plan?inventory=query-deployment-secret"
			},
			body: `{"inventory":`,
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				plans, err := st.ListDeploymentPlans(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentPlans before query: %v", err)
				}
				return len(plans)
			},
			assert: func(t *testing.T, st *store.SeedStore, before any, _ string) {
				t.Helper()
				plans, err := st.ListDeploymentPlans(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentPlans after query: %v", err)
				}
				if len(plans) != before.(int) {
					t.Fatalf("query-bearing plan create changed plan count from %d to %d", before.(int), len(plans))
				}
			},
		},
		{
			name: "plan create with idempotency key",
			path: func(string) string {
				return "/api/v1/deployments/plan?inventory=query-deployment-secret"
			},
			body: `{"inventory":`,
			key:  "deploy-query-plan-create",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				plans, err := st.ListDeploymentPlans(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentPlans before query: %v", err)
				}
				return len(plans)
			},
			assert: func(t *testing.T, st *store.SeedStore, before any, _ string) {
				t.Helper()
				plans, err := st.ListDeploymentPlans(context.Background())
				if err != nil {
					t.Fatalf("ListDeploymentPlans after query: %v", err)
				}
				if len(plans) != before.(int) {
					t.Fatalf("query-bearing plan create changed plan count from %d to %d", before.(int), len(plans))
				}
			},
		},
		{
			name: "simulate without idempotency key",
			path: func(planID string) string {
				return "/api/v1/deployments/plans/" + planID + "/simulate?mode=query-deployment-secret"
			},
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				return models.DeploymentStatusPlanned
			},
			assert: assertDeploymentPlanStatusUnchanged,
		},
		{
			name: "simulate with idempotency key",
			path: func(planID string) string {
				return "/api/v1/deployments/plans/" + planID + "/simulate?mode=query-deployment-secret"
			},
			key: "deploy-query-plan-simulate",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				return models.DeploymentStatusPlanned
			},
			assert: assertDeploymentPlanStatusUnchanged,
		},
		{
			name: "acceptance without idempotency key",
			path: func(planID string) string {
				return "/api/v1/deployments/plans/" + planID + "/acceptance?gate=query-deployment-secret"
			},
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				return models.DeploymentStatusPlanned
			},
			assert: assertDeploymentPlanStatusUnchanged,
		},
		{
			name: "acceptance with idempotency key",
			path: func(planID string) string {
				return "/api/v1/deployments/plans/" + planID + "/acceptance?gate=query-deployment-secret"
			},
			key: "deploy-query-plan-acceptance",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				return models.DeploymentStatusPlanned
			},
			assert: assertDeploymentPlanStatusUnchanged,
		},
		{
			name: "cancel without idempotency key",
			path: func(planID string) string {
				return "/api/v1/deployments/plans/" + planID + "/cancel?reason=query-deployment-secret"
			},
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				return models.DeploymentStatusPlanned
			},
			assert: assertDeploymentPlanStatusUnchanged,
		},
		{
			name: "cancel with idempotency key",
			path: func(planID string) string {
				return "/api/v1/deployments/plans/" + planID + "/cancel?reason=query-deployment-secret"
			},
			key: "deploy-query-plan-cancel",
			before: func(t *testing.T, st *store.SeedStore) any {
				t.Helper()
				return models.DeploymentStatusPlanned
			},
			assert: assertDeploymentPlanStatusUnchanged,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewSeedStore()
			token := addAuthenticatedUser(t, st, "deploy-query-admin-"+strings.ReplaceAll(tc.name, " ", "-"), []string{rbac.RoleDNSAdmin})
			srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})
			planID := createDeploymentPlanForQueryTest(t, srv, token)
			before := tc.before(t, st)
			auditsBefore := len(st.AuditEvents())

			req := httptest.NewRequest(http.MethodPost, tc.path(planID), bytes.NewBufferString(tc.body))
			if tc.key != "" {
				req.Header.Set("Idempotency-Key", tc.key)
			}
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "INVALID_QUERY_PARAMETER" {
				t.Fatalf("query-bearing deployment POST status/code=%d/%s body=%s, want invalid query",
					rec.Code, responseErrorCode(t, rec), rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "query-deployment-secret") || strings.Contains(rec.Body.String(), planID) {
				t.Fatalf("query-bearing deployment POST leaked query or plan material: %s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
				t.Fatalf("query-bearing deployment POST returned idempotency-key error before query rejection: %s", rec.Body.String())
			}
			tc.assert(t, st, before, planID)
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("query-bearing deployment POST appended audits: before=%d after=%d events=%#v",
					auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})
	}
}

func createDeploymentPlanForQueryTest(t *testing.T, srv *Server, token string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/plan", bytes.NewBufferString(deploymentPayloadJSON()))
	req.Header.Set("Idempotency-Key", "deploy-query-setup-plan")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup deployment plan failed: %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data models.DeploymentPlan `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode setup deployment plan: %v", err)
	}
	if envelope.Data.ID == "" || envelope.Data.Status != models.DeploymentStatusPlanned {
		t.Fatalf("setup deployment plan = %#v, want planned ID", envelope.Data)
	}
	return envelope.Data.ID
}

func assertDeploymentPlanStatusUnchanged(t *testing.T, st *store.SeedStore, before any, planID string) {
	t.Helper()
	plan, err := st.GetDeploymentPlan(context.Background(), planID)
	if err != nil {
		t.Fatalf("GetDeploymentPlan after query: %v", err)
	}
	if plan.Status != before.(models.DeploymentStatus) || plan.SimulationResult != nil {
		t.Fatalf("query-bearing deployment mutation changed plan: %#v", plan)
	}
	for _, gate := range plan.AcceptanceGates {
		if gate.Status != "" && gate.Status != "pending" {
			t.Fatalf("query-bearing deployment mutation changed acceptance gate: %#v", plan.AcceptanceGates)
		}
	}
}

func TestDeploymentValidatePlanSimulateAndRollback(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "deploy-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})

	validate := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/validate", bytes.NewBufferString(deploymentPayloadJSON()))
	authorize(validate, token)
	validateRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(validateRec, validate)
	if validateRec.Code != http.StatusOK {
		t.Fatalf("validate failed: %d body=%s", validateRec.Code, validateRec.Body.String())
	}
	var validationEnvelope struct {
		Data models.DeploymentValidationResult `json:"data"`
	}
	if err := json.Unmarshal(validateRec.Body.Bytes(), &validationEnvelope); err != nil {
		t.Fatal(err)
	}
	if validationEnvelope.Data.Status != models.TopologyValidationPass {
		t.Fatalf("expected pass, got %#v", validationEnvelope.Data)
	}

	create := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/plan", bytes.NewBufferString(deploymentPayloadJSON()))
	create.Header.Set("Idempotency-Key", "deploy-plan-create")
	authorize(create, token)
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, create)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("plan create failed: %d body=%s", createRec.Code, createRec.Body.String())
	}
	var planEnvelope struct {
		Data models.DeploymentPlan `json:"data"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &planEnvelope); err != nil {
		t.Fatal(err)
	}
	if len(planEnvelope.Data.Waves) == 0 || len(planEnvelope.Data.RollbackPlan.Steps) == 0 {
		t.Fatalf("expected waves and rollback plan, got %#v", planEnvelope.Data)
	}
	if strings.Contains(strings.ToLower(createRec.Body.String()), "tsig-secret") {
		t.Fatalf("plan response leaked forbidden marker: %s", createRec.Body.String())
	}

	simulate := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/plans/"+planEnvelope.Data.ID+"/simulate", nil)
	simulate.Header.Set("Idempotency-Key", "deploy-plan-simulate")
	authorize(simulate, token)
	simRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(simRec, simulate)
	if simRec.Code != http.StatusOK {
		t.Fatalf("simulate failed: %d body=%s", simRec.Code, simRec.Body.String())
	}
	if !strings.Contains(simRec.Body.String(), "simulated only") {
		t.Fatalf("expected explicit dry-run simulation output, got %s", simRec.Body.String())
	}

	rollback := httptest.NewRequest(http.MethodGet, "/api/v1/deployments/plans/"+planEnvelope.Data.ID+"/rollback-plan", nil)
	authorize(rollback, token)
	rollbackRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rollbackRec, rollback)
	if rollbackRec.Code != http.StatusOK || !strings.Contains(rollbackRec.Body.String(), "reverse-waves-last-known-good") {
		t.Fatalf("rollback plan failed: %d body=%s", rollbackRec.Code, rollbackRec.Body.String())
	}
}

func TestDeploymentReadEndpointsRejectRequestBodies(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "deploy-read-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{})

	createProfile := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/profiles", bytes.NewBufferString(deploymentPayloadJSON()))
	createProfile.Header.Set("Idempotency-Key", "deploy-read-profile-create")
	authorize(createProfile, token)
	createProfileRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createProfileRec, createProfile)
	if createProfileRec.Code != http.StatusCreated {
		t.Fatalf("profile create failed: %d body=%s", createProfileRec.Code, createProfileRec.Body.String())
	}
	var profileEnvelope struct {
		Data models.DeploymentProfile `json:"data"`
	}
	if err := json.Unmarshal(createProfileRec.Body.Bytes(), &profileEnvelope); err != nil {
		t.Fatal(err)
	}
	if profileEnvelope.Data.ID == "" {
		t.Fatalf("expected profile id, got %#v", profileEnvelope.Data)
	}

	createPlan := httptest.NewRequest(http.MethodPost, "/api/v1/deployments/plan", bytes.NewBufferString(deploymentPayloadJSON()))
	createPlan.Header.Set("Idempotency-Key", "deploy-read-plan-create")
	authorize(createPlan, token)
	createPlanRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createPlanRec, createPlan)
	if createPlanRec.Code != http.StatusCreated {
		t.Fatalf("plan create failed: %d body=%s", createPlanRec.Code, createPlanRec.Body.String())
	}
	var planEnvelope struct {
		Data models.DeploymentPlan `json:"data"`
	}
	if err := json.Unmarshal(createPlanRec.Body.Bytes(), &planEnvelope); err != nil {
		t.Fatal(err)
	}
	if planEnvelope.Data.ID == "" {
		t.Fatalf("expected plan id, got %#v", planEnvelope.Data)
	}

	cases := []struct {
		name      string
		path      string
		forbidden []string
	}{
		{
			name:      "profiles list",
			path:      "/api/v1/deployments/profiles",
			forbidden: []string{profileEnvelope.Data.ID, "prod-two-site"},
		},
		{
			name:      "profile detail",
			path:      "/api/v1/deployments/profiles/" + profileEnvelope.Data.ID,
			forbidden: []string{profileEnvelope.Data.ID, "prod-two-site"},
		},
		{
			name:      "plans list",
			path:      "/api/v1/deployments/plans",
			forbidden: []string{planEnvelope.Data.ID, "prod-two-site", "reverse-waves-last-known-good"},
		},
		{
			name:      "plan detail",
			path:      "/api/v1/deployments/plans/" + planEnvelope.Data.ID,
			forbidden: []string{planEnvelope.Data.ID, "prod-two-site", "reverse-waves-last-known-good"},
		},
		{
			name:      "rollback plan",
			path:      "/api/v1/deployments/plans/" + planEnvelope.Data.ID + "/rollback-plan",
			forbidden: []string{planEnvelope.Data.ID, "prod-two-site", "reverse-waves-last-known-good"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, bytes.NewBufferString(`{"unexpected":true}`))
			authorize(req, token)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || responseErrorCode(t, rec) != "REQUEST_BODY_NOT_ALLOWED" {
				t.Fatalf("expected request body rejection, got %d body=%s", rec.Code, rec.Body.String())
			}
			for _, marker := range tc.forbidden {
				if strings.Contains(rec.Body.String(), marker) {
					t.Fatalf("response leaked deployment state marker %q: %s", marker, rec.Body.String())
				}
			}
		})
	}
}

func TestProductionTopologyApplyBlockedByDefault(t *testing.T) {
	st := store.NewSeedStore()
	token := addAuthenticatedUser(t, st, "prod-topology-admin", []string{rbac.RoleDNSAdmin})
	srv := newTestServerWithSlice7Config(st, dns.NewMockProvider(nil), ServerConfig{EnableTopologyApply: true})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/topology/apply", bytes.NewBufferString(`{"mode":"production"}`))
	req.Header.Set("Idempotency-Key", "prod-topology-apply-blocked")
	authorize(req, token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "PRODUCTION_TOPOLOGY_APPLY_DISABLED") {
		t.Fatalf("expected production topology apply blocked, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func deploymentPayloadJSON() string {
	return `{"inventory":{
		"name":"prod-two-site",
		"environment":"production",
		"trustedCidrs":["10.20.0.0/16","10.30.0.0/16"],
		"strictAirgap":true,
		"bundleVersion":"dev",
		"installMode":"compose",
		"sites":[{"code":"DC1","production":true},{"code":"DC2","production":true}],
		"nodes":[
			{"hostname":"manager-dc1","site":"DC1","roles":["manager"]},
			{"hostname":"pdns-primary-dc1","site":"DC1","roles":["auth-primary"],"hiddenPrimary":true},
			{"hostname":"pdns-secondary-dc1","site":"DC1","roles":["auth-secondary"],"clientFacing":true},
			{"hostname":"pdns-secondary-dc2","site":"DC2","roles":["auth-secondary"],"clientFacing":true},
			{"hostname":"resolver-dc1-a","site":"DC1","roles":["resolver"]},
			{"hostname":"resolver-dc1-b","site":"DC1","roles":["resolver"]},
			{"hostname":"resolver-dc2-a","site":"DC2","roles":["resolver"]},
			{"hostname":"resolver-dc2-b","site":"DC2","roles":["resolver"]},
			{"hostname":"edge-dc1-a","site":"DC1","roles":["edge"]},
			{"hostname":"edge-dc2-a","site":"DC2","roles":["edge"]}
		],
		"tsigPolicy":{"required":true,"algorithm":"hmac-sha256","custodyMode":"file-key","encryptionEnabled":true,"rotationDays":90},
		"backupRequirement":{"required":true,"mode":"pre-deployment"},
		"supportBundleRequirement":{"required":true,"mode":"pre-and-post"},
		"acceptanceRequirements":{"required":true,"checks":["manager-ready","dns-probes","replication-slo","external-recursion-blocked"]},
		"rollbackPolicy":{"required":true,"mode":"last-known-good","lastKnownGood":true,"operatorApproval":true},
		"replicationSlo":{"enabled":true,"warningSeconds":300,"criticalSeconds":900},
		"maintenanceWindow":"2026-06-10T22:00:00Z/PT2H",
		"desiredStateSigningEnabled":true,
		"agentPkiMode":"external-ca",
		"imageMirrorRequired":true,
		"packageMirrorRequired":true,
		"observabilityAssetsAvailable":true,
		"ports":{"siteAEdge":1153,"siteBEdge":1253}
	}}`
}
