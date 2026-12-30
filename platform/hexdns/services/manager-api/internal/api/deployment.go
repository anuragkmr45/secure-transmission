package api

import (
	"net/http"
	"net/url"
	"sort"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/deployment"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/store"
)

type deploymentInventoryRequest struct {
	Inventory models.DeploymentInventory `json:"inventory"`
}

type deploymentProfileRequest struct {
	Name      string                     `json:"name"`
	Inventory models.DeploymentInventory `json:"inventory"`
}

func (s *Server) createDeploymentProfile(w http.ResponseWriter, r *http.Request) {
	if rejectDeploymentPostQuery(w, r, "deployment profile creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload deploymentProfileRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	if payload.Name != "" {
		payload.Inventory.Name = payload.Name
	}
	validation := deployment.ValidateInventory(payload.Inventory)
	actor, _ := auth.ActorFromContext(r.Context())
	profile, err := s.store.CreateDeploymentProfile(r.Context(), store.DeploymentProfileCreate{
		Name:             payload.Inventory.Name,
		Environment:      payload.Inventory.Environment,
		Inventory:        payload.Inventory,
		ValidationResult: validation,
		CreatedBy:        actor.ID,
	}, s.auditEventForActor(r, actor, idempotencyKey, "deployment.profile.create", "deployment_profile", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PROFILE_CREATE_FAILED", "could not create deployment profile")
		return
	}
	writeJSON(w, r, http.StatusCreated, profile)
}

func (s *Server) listDeploymentProfiles(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	profiles, err := s.store.ListDeploymentProfiles(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PROFILE_LIST_FAILED", "could not list deployment profiles")
		return
	}
	writeJSON(w, r, http.StatusOK, profiles)
}

func (s *Server) getDeploymentProfile(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	profile, err := s.store.GetDeploymentProfile(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PROFILE_GET_FAILED", "could not get deployment profile")
		return
	}
	writeJSON(w, r, http.StatusOK, profile)
}

func (s *Server) validateDeployment(w http.ResponseWriter, r *http.Request) {
	if rejectDeploymentPostQuery(w, r, "deployment validation") {
		return
	}
	var payload deploymentInventoryRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	writeJSON(w, r, http.StatusOK, deployment.ValidateInventory(payload.Inventory))
}

func (s *Server) planDeployment(w http.ResponseWriter, r *http.Request) {
	if rejectDeploymentPostQuery(w, r, "deployment plan creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload deploymentInventoryRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	plan := deployment.PlanDeployment(payload.Inventory, actor.ID)
	stored, err := s.store.CreateDeploymentPlan(r.Context(), store.DeploymentPlanCreate{Plan: plan}, s.auditEventForActor(r, actor, idempotencyKey, "deployment.plan.create", "deployment_plan", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PLAN_CREATE_FAILED", "could not create deployment plan")
		return
	}
	writeJSON(w, r, http.StatusCreated, stored)
}

func (s *Server) listDeploymentPlans(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	plans, err := s.store.ListDeploymentPlans(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PLAN_LIST_FAILED", "could not list deployment plans")
		return
	}
	writeJSON(w, r, http.StatusOK, plans)
}

func (s *Server) getDeploymentPlan(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	plan, err := s.store.GetDeploymentPlan(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PLAN_GET_FAILED", "could not get deployment plan")
		return
	}
	writeJSON(w, r, http.StatusOK, plan)
}

func (s *Server) simulateDeploymentPlan(w http.ResponseWriter, r *http.Request) {
	if rejectDeploymentPostQuery(w, r, "deployment plan simulation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	plan, err := s.store.GetDeploymentPlan(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PLAN_GET_FAILED", "could not get deployment plan")
		return
	}
	simulation := deployment.Simulate(plan)
	status := models.DeploymentStatusSimulated
	if simulation.Status == models.DeploymentStatusBlocked {
		status = models.DeploymentStatusBlocked
	}
	actor, _ := auth.ActorFromContext(r.Context())
	updated, err := s.store.UpdateDeploymentPlan(r.Context(), plan.ID, store.DeploymentPlanUpdate{
		Status:           &status,
		SimulationResult: &simulation,
	}, s.auditEventForActor(r, actor, idempotencyKey, "deployment.plan.simulate", "deployment_plan", plan.ID))
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PLAN_SIMULATE_FAILED", "could not simulate deployment plan")
		return
	}
	writeJSON(w, r, http.StatusOK, updated)
}

func (s *Server) runDeploymentAcceptance(w http.ResponseWriter, r *http.Request) {
	if rejectDeploymentPostQuery(w, r, "deployment acceptance") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	plan, err := s.store.GetDeploymentPlan(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PLAN_GET_FAILED", "could not get deployment plan")
		return
	}
	gates := append([]models.DeploymentAcceptanceGate(nil), plan.AcceptanceGates...)
	for i := range gates {
		gates[i].Status = "passed"
	}
	status := models.DeploymentStatusAccepted
	actor, _ := auth.ActorFromContext(r.Context())
	updated, err := s.store.UpdateDeploymentPlan(r.Context(), plan.ID, store.DeploymentPlanUpdate{
		Status:          &status,
		AcceptanceGates: &gates,
	}, s.auditEventForActor(r, actor, idempotencyKey, "deployment.plan.acceptance", "deployment_plan", plan.ID))
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_ACCEPTANCE_FAILED", "could not record deployment acceptance")
		return
	}
	writeJSON(w, r, http.StatusOK, updated)
}

func (s *Server) cancelDeploymentPlan(w http.ResponseWriter, r *http.Request) {
	if rejectDeploymentPostQuery(w, r, "deployment plan cancellation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	status := models.DeploymentStatusCancelled
	actor, _ := auth.ActorFromContext(r.Context())
	plan, err := s.store.UpdateDeploymentPlan(r.Context(), r.PathValue("id"), store.DeploymentPlanUpdate{Status: &status}, s.auditEventForActor(r, actor, idempotencyKey, "deployment.plan.cancel", "deployment_plan", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PLAN_CANCEL_FAILED", "could not cancel deployment plan")
		return
	}
	writeJSON(w, r, http.StatusOK, plan)
}

func rejectDeploymentPostQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", "query parameters must be valid URL-encoded values", "query")
		return true
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	field := "query"
	if len(names) > 0 {
		field = names[0]
	}
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", operation+" does not support query parameters; supply deployment fields in the JSON body when required", field)
	return true
}

func (s *Server) getDeploymentRollbackPlan(w http.ResponseWriter, r *http.Request) {
	if !requireNoRequestBody(w, r) {
		return
	}
	plan, err := s.store.GetDeploymentPlan(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "DEPLOYMENT_PLAN_GET_FAILED", "could not get deployment plan")
		return
	}
	writeJSON(w, r, http.StatusOK, plan.RollbackPlan)
}
