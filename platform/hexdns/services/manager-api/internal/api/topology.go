package api

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/auth"
	"hexdns.local/manager-api/internal/dns"
	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/replication"
	"hexdns.local/manager-api/internal/secrets"
	"hexdns.local/manager-api/internal/store"
	topologydomain "hexdns.local/manager-api/internal/topology"
)

type topologyValidationRequest struct {
	Mode             string `json:"mode"`
	DeploymentPlanID string `json:"deploymentPlanId"`
}

type topologySiteRequest struct {
	Name         string            `json:"name"`
	Code         string            `json:"code"`
	Location     string            `json:"location"`
	NetworkCIDRs []string          `json:"networkCidrs"`
	Status       models.SiteStatus `json:"status"`
	Production   bool              `json:"production"`
}

type topologySitePatchRequest struct {
	Name         *string            `json:"name"`
	Code         *string            `json:"code"`
	Location     *string            `json:"location"`
	NetworkCIDRs *[]string          `json:"networkCidrs"`
	Status       *models.SiteStatus `json:"status"`
	Production   *bool              `json:"production"`
}

type tsigKeyRequest struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
}

type failoverRequest struct {
	SiteID    string         `json:"siteId"`
	Scenario  string         `json:"scenario"`
	EventType string         `json:"eventType"`
	Result    string         `json:"result"`
	Detail    string         `json:"detail"`
	Metadata  map[string]any `json:"metadata"`
}

type replicationCheckRequest struct {
	ZoneName      string `json:"zoneName"`
	SourceAddress string `json:"sourceAddress"`
	TargetAddress string `json:"targetAddress"`
	SourceNodeID  string `json:"sourceNodeId"`
	TargetNodeID  string `json:"targetNodeId"`
	PolicyID      string `json:"policyId"`
	TransferMode  string `json:"transferMode"`
	TSIGKeyID     string `json:"tsigKeyId"`
	TSIGRequired  bool   `json:"tsigRequired"`
	TSIGValidated bool   `json:"tsigValidated"`
}

const maxTopologyApplyBodyBytes int64 = 16 * 1024
const maxTSIGKeyCreateBodyBytes int64 = 16 * 1024
const maxFailoverEventBodyBytes int64 = 16 * 1024
const maxReplicationCheckBodyBytes int64 = 16 * 1024
const maxObservedStateBodyBytes int64 = 256 * 1024

func (s *Server) createTopologySite(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "topology site creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload topologySiteRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	if strings.TrimSpace(payload.Name) == "" || strings.TrimSpace(payload.Code) == "" {
		writeError(w, r, http.StatusBadRequest, "SITE_REQUIRED", "site name and code are required")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	site, err := s.store.CreateTopologySite(r.Context(), store.TopologySiteCreate{
		Name:         payload.Name,
		Code:         payload.Code,
		Location:     payload.Location,
		NetworkCIDRs: payload.NetworkCIDRs,
		Status:       payload.Status,
		Production:   payload.Production,
	}, s.auditEventForActor(r, actor, idempotencyKey, "topology.site.create", "site", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "SITE_CREATE_FAILED", "could not create topology site")
		return
	}
	writeJSON(w, r, http.StatusCreated, site)
}

func (s *Server) listTopologySites(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "topology site inventory read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	sites, err := s.store.ListTopologySites(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "SITE_LIST_FAILED", "could not list topology sites")
		return
	}
	writeJSON(w, r, http.StatusOK, sites)
}

func (s *Server) getTopologySite(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "topology site read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	site, err := s.store.GetTopologySite(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "SITE_GET_FAILED", "could not get topology site")
		return
	}
	writeJSON(w, r, http.StatusOK, site)
}

func (s *Server) updateTopologySite(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "topology site update") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload topologySitePatchRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	site, err := s.store.UpdateTopologySite(r.Context(), r.PathValue("id"), store.TopologySiteUpdate{
		Name:         payload.Name,
		Code:         payload.Code,
		Location:     payload.Location,
		NetworkCIDRs: payload.NetworkCIDRs,
		Status:       payload.Status,
		Production:   payload.Production,
	}, s.auditEventForActor(r, actor, idempotencyKey, "topology.site.update", "site", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "SITE_UPDATE_FAILED", "could not update topology site")
		return
	}
	writeJSON(w, r, http.StatusOK, site)
}

func (s *Server) disableTopologySite(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "topology site disable") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	site, err := s.store.DisableTopologySite(r.Context(), r.PathValue("id"), s.auditEventForActor(r, actor, idempotencyKey, "topology.site.disable", "site", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "SITE_DISABLE_FAILED", "could not disable topology site")
		return
	}
	writeJSON(w, r, http.StatusOK, site)
}

func (s *Server) getTopology(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "topology snapshot read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	snapshot, err := s.store.GetTopology(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TOPOLOGY_GET_FAILED", "could not get topology")
		return
	}
	writeJSON(w, r, http.StatusOK, snapshot)
}

func (s *Server) validateTopology(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyPlanningQuery(w, r, "topology validation") {
		return
	}
	mode := topologydomain.ModeLab
	if r.Body != nil && r.ContentLength != 0 {
		var payload topologyValidationRequest
		if !decodeJSON(w, r, &payload) {
			return
		}
		if payload.Mode == string(topologydomain.ModeProduction) {
			mode = topologydomain.ModeProduction
		}
	}
	snapshot, err := s.store.GetTopology(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TOPOLOGY_VALIDATE_FAILED", "could not load topology")
		return
	}
	writeJSON(w, r, http.StatusOK, topologydomain.Validate(snapshot, mode))
}

func (s *Server) planTopology(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyPlanningQuery(w, r, "topology plan") {
		return
	}
	mode := topologydomain.ModeLab
	if r.Body != nil && r.ContentLength != 0 {
		var payload topologyValidationRequest
		if !decodeJSON(w, r, &payload) {
			return
		}
		if payload.Mode == string(topologydomain.ModeProduction) {
			mode = topologydomain.ModeProduction
		}
	}
	snapshot, err := s.store.GetTopology(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TOPOLOGY_PLAN_FAILED", "could not load topology")
		return
	}
	writeJSON(w, r, http.StatusOK, topologydomain.Plan(snapshot, mode))
}

func (s *Server) applyTopology(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "topology apply") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if !s.enableTopologyApply {
		event := s.auditEventForActor(r, actor, idempotencyKey, "topology.apply.denied", "topology", "")
		event.Result = "denied"
		event.ErrorCode = "TOPOLOGY_APPLY_DISABLED"
		event.ErrorMessage = "topology apply is disabled"
		_, _ = s.store.AppendAudit(r.Context(), event)
		writeError(w, r, http.StatusConflict, "TOPOLOGY_APPLY_DISABLED", "topology apply is disabled by default; set HEXDNS_ENABLE_TOPOLOGY_APPLY=true for lab/dev")
		return
	}
	mode := topologydomain.ModeLab
	deploymentPlanID := ""
	if r.Body != nil && r.ContentLength != 0 {
		var payload topologyValidationRequest
		if !decodeRequiredJSON(w, r, &payload, maxTopologyApplyBodyBytes) {
			return
		}
		if payload.Mode == string(topologydomain.ModeProduction) {
			mode = topologydomain.ModeProduction
		}
		deploymentPlanID = strings.TrimSpace(payload.DeploymentPlanID)
	}
	if mode == topologydomain.ModeProduction {
		if !s.enableProductionTopologyApply {
			event := s.auditEventForActor(r, actor, idempotencyKey, "topology.apply.denied", "topology", "")
			event.Result = "denied"
			event.ErrorCode = "PRODUCTION_TOPOLOGY_APPLY_DISABLED"
			event.ErrorMessage = "production topology apply is disabled"
			_, _ = s.store.AppendAudit(r.Context(), event)
			writeError(w, r, http.StatusConflict, "PRODUCTION_TOPOLOGY_APPLY_DISABLED", "production topology apply is disabled; keep using deployment validation and dry-run plans")
			return
		}
		if s.requireDeploymentPlanForTopologyApply && deploymentPlanID == "" {
			writeError(w, r, http.StatusConflict, "DEPLOYMENT_PLAN_REQUIRED", "production topology apply requires a validated deployment plan")
			return
		}
		if deploymentPlanID != "" {
			plan, err := s.store.GetDeploymentPlan(r.Context(), deploymentPlanID)
			if err != nil {
				s.writeStoreError(w, r, err, "DEPLOYMENT_PLAN_GET_FAILED", "could not get deployment plan")
				return
			}
			if plan.Environment == models.DeploymentEnvironmentProduction && plan.ValidationResult.Status == models.TopologyValidationFail {
				writeError(w, r, http.StatusConflict, "DEPLOYMENT_PLAN_BLOCKED", "deployment plan validation is not passing")
				return
			}
			if s.requireAcceptanceForDeployment && plan.Status != models.DeploymentStatusAccepted {
				writeError(w, r, http.StatusConflict, "DEPLOYMENT_ACCEPTANCE_REQUIRED", "deployment plan acceptance gate must pass before production topology apply")
				return
			}
		}
	}
	snapshot, err := s.store.GetTopology(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TOPOLOGY_APPLY_FAILED", "could not load topology")
		return
	}
	plan := topologydomain.Plan(snapshot, mode)
	if plan.Validation.Status == models.TopologyValidationFail {
		writeError(w, r, http.StatusConflict, "TOPOLOGY_VALIDATION_FAILED", "topology validation must pass before apply")
		return
	}
	if _, err := s.store.CreateTopologyVersion(r.Context(), store.TopologyVersionCreate{Plan: plan, AppliedBy: actor.ID}, s.auditEventForActor(r, actor, idempotencyKey, "topology.apply", "topology", plan.Version)); err != nil {
		s.writeStoreError(w, r, err, "TOPOLOGY_APPLY_FAILED", "could not create topology version")
		return
	}
	desired := []models.NodeDesiredState{}
	for _, impact := range plan.Impacts {
		if impact.DesiredState == nil {
			continue
		}
		input := store.NodeDesiredStateSet{
			ConfigVersion: impact.DesiredState.ConfigVersion,
			Roles:         impact.DesiredState.Roles,
			Site:          impact.DesiredState.Site,
			InternalZones: impact.DesiredState.InternalZones,
			TrustedCIDRs:  impact.DesiredState.TrustedCIDRs,
			AuthServers:   impact.DesiredState.AuthServers,
			ResolverPool:  impact.DesiredState.ResolverPool,
			ServicePorts:  impact.DesiredState.ServicePorts,
			StrictAirgap:  impact.DesiredState.StrictAirgap,
			CreatedBy:     actor.ID,
		}
		input, err = s.prepareDesiredStateForStorageWithZoneDeliveryFences(r.Context(), impact.NodeID, input, nil, desiredStatePrepareContext{
			Actor: actor, IdempotencyKey: idempotencyKey, CorrelationID: requestID(r),
		})
		if err != nil {
			if s.writeNodeDesiredStateZoneDeliveryFenceError(w, r, err) {
				return
			}
			s.writeStoreError(w, r, err, "TOPOLOGY_DESIRED_STATE_PREPARE_FAILED", "could not prepare topology desired state")
			return
		}
		state, err := s.store.SetNodeDesiredState(r.Context(), impact.NodeID, input, s.auditEventForActor(r, actor, idempotencyKey, "topology.desired_state.set", "node", impact.NodeID))
		if err != nil {
			s.writeStoreError(w, r, err, "TOPOLOGY_DESIRED_STATE_FAILED", "could not write topology desired state")
			return
		}
		desired = append(desired, state)
	}
	writeJSON(w, r, http.StatusOK, models.TopologyApplyResult{
		Version:       plan.Version,
		Status:        "applied",
		DesiredStates: desired,
		Validation:    plan.Validation,
		CreatedAt:     plan.CreatedAt,
	})
}

func (s *Server) listTopologyVersions(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "topology version inventory read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	writeJSON(w, r, http.StatusOK, []models.TopologyPlan{})
}

func (s *Server) getTopologyHealth(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "topology health read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	snapshot, err := s.store.GetTopology(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TOPOLOGY_HEALTH_FAILED", "could not get topology health")
		return
	}
	writeJSON(w, r, http.StatusOK, snapshot.Health)
}

func (s *Server) createAuthoritativeCluster(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "authoritative cluster creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload store.AuthoritativeClusterCreate
	if !decodeJSON(w, r, &payload) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	cluster, err := s.store.CreateAuthoritativeCluster(r.Context(), payload, s.auditEventForActor(r, actor, idempotencyKey, "topology.authoritative_cluster.create", "authoritative_cluster", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "AUTH_CLUSTER_CREATE_FAILED", "could not create authoritative cluster")
		return
	}
	writeJSON(w, r, http.StatusCreated, cluster)
}

func (s *Server) listAuthoritativeClusters(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "authoritative cluster inventory read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	clusters, err := s.store.ListAuthoritativeClusters(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "AUTH_CLUSTER_LIST_FAILED", "could not list authoritative clusters")
		return
	}
	writeJSON(w, r, http.StatusOK, clusters)
}

func (s *Server) getAuthoritativeCluster(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "authoritative cluster read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	cluster, err := s.store.GetAuthoritativeCluster(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "AUTH_CLUSTER_GET_FAILED", "could not get authoritative cluster")
		return
	}
	writeJSON(w, r, http.StatusOK, cluster)
}

func (s *Server) createResolverPool(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "resolver pool creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload store.ResolverPoolCreate
	if !decodeJSON(w, r, &payload) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	pool, err := s.store.CreateResolverPool(r.Context(), payload, s.auditEventForActor(r, actor, idempotencyKey, "topology.resolver_pool.create", "resolver_pool", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "RESOLVER_POOL_CREATE_FAILED", "could not create resolver pool")
		return
	}
	writeJSON(w, r, http.StatusCreated, pool)
}

func (s *Server) listResolverPools(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "resolver pool inventory read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	pools, err := s.store.ListResolverPools(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "RESOLVER_POOL_LIST_FAILED", "could not list resolver pools")
		return
	}
	writeJSON(w, r, http.StatusOK, pools)
}

func (s *Server) createEdgePool(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "edge pool creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload store.EdgePoolCreate
	if !decodeJSON(w, r, &payload) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	pool, err := s.store.CreateEdgePool(r.Context(), payload, s.auditEventForActor(r, actor, idempotencyKey, "topology.edge_pool.create", "edge_pool", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "EDGE_POOL_CREATE_FAILED", "could not create edge pool")
		return
	}
	writeJSON(w, r, http.StatusCreated, pool)
}

func (s *Server) listEdgePools(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "edge pool inventory read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	pools, err := s.store.ListEdgePools(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "EDGE_POOL_LIST_FAILED", "could not list edge pools")
		return
	}
	writeJSON(w, r, http.StatusOK, pools)
}

func rejectTopologyInventoryMutationQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	return rejectTopologyQuery(w, r, operation+" does not support query parameters; supply topology mutation fields in the JSON body when required")
}

func rejectTopologyReadQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	return rejectTopologyQuery(w, r, operation+" does not support query parameters")
}

func rejectTopologyPlanningQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	return rejectTopologyQuery(w, r, operation+" does not support query parameters; supply planning fields in the JSON body when required")
}

func rejectTopologyQuery(w http.ResponseWriter, r *http.Request, message string) bool {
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
	writeFieldError(w, r, http.StatusBadRequest, "INVALID_QUERY_PARAMETER", message, field)
	return true
}

func (s *Server) setZoneReplicationPolicy(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "zone replication policy update") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload store.ZoneReplicationPolicySet
	if !decodeJSON(w, r, &payload) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	policy, err := s.store.SetZoneReplicationPolicy(r.Context(), r.PathValue("id"), payload, s.auditEventForActor(r, actor, idempotencyKey, "topology.zone_replication_policy.set", "zone", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "REPLICATION_POLICY_SET_FAILED", "could not set replication policy")
		return
	}
	writeJSON(w, r, http.StatusOK, policy)
}

func (s *Server) getZoneReplicationPolicy(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "zone replication policy read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	policy, err := s.store.GetZoneReplicationPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "REPLICATION_POLICY_GET_FAILED", "could not get replication policy")
		return
	}
	writeJSON(w, r, http.StatusOK, policy)
}

func (s *Server) getZoneReplicationStatus(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "zone replication status read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	statuses, err := s.store.GetZoneReplicationStatus(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "REPLICATION_STATUS_GET_FAILED", "could not get replication status")
		return
	}
	writeJSON(w, r, http.StatusOK, statuses)
}

func (s *Server) listTopologyReplicationStatus(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "topology replication status read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	statuses, err := s.store.ListZoneReplicationStatus(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "REPLICATION_STATUS_LIST_FAILED", "could not list replication status")
		return
	}
	writeJSON(w, r, http.StatusOK, statuses)
}

func (s *Server) checkZoneReplicationStatus(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "zone replication status check") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	if !s.enableReplicationChecks {
		event := s.auditEventForActor(r, actor, idempotencyKey, "topology.replication_status.check.denied", "zone", r.PathValue("id"))
		event.Result = "denied"
		event.ErrorCode = "REPLICATION_CHECKS_DISABLED"
		event.ErrorMessage = "replication checks are disabled"
		_, _ = s.store.AppendAudit(r.Context(), event)
		writeError(w, r, http.StatusConflict, "REPLICATION_CHECKS_DISABLED", "replication checks are disabled")
		return
	}
	var payload replicationCheckRequest
	if !decodeRequiredJSON(w, r, &payload, maxReplicationCheckBodyBytes) {
		return
	}
	if strings.TrimSpace(payload.ZoneName) == "" {
		zone, err := s.store.GetZone(r.Context(), r.PathValue("id"))
		if err == nil {
			payload.ZoneName = zone.Name
		}
	}
	if strings.TrimSpace(payload.SourceAddress) == "" || strings.TrimSpace(payload.TargetAddress) == "" {
		writeError(w, r, http.StatusBadRequest, "REPLICATION_ENDPOINTS_REQUIRED", "sourceAddress and targetAddress are required for replication check")
		return
	}
	status := replication.NewChecker().Check(r.Context(), replication.CheckInput{
		ZoneID:        r.PathValue("id"),
		ZoneName:      payload.ZoneName,
		PolicyID:      payload.PolicyID,
		SourceNodeID:  defaultTopologyString(payload.SourceNodeID, "source"),
		TargetNodeID:  defaultTopologyString(payload.TargetNodeID, "target"),
		SourceAddress: payload.SourceAddress,
		TargetAddress: payload.TargetAddress,
		TransferMode:  defaultTopologyString(payload.TransferMode, "axfr"),
		TSIGKeyID:     payload.TSIGKeyID,
		TSIGRequired:  payload.TSIGRequired,
		TSIGValidated: payload.TSIGValidated,
		Timeout:       s.replicationCheckTimeout,
		LagWarning:    s.replicationLagWarning,
		LagCritical:   s.replicationLagCritical,
		SLOEnabled:    s.replicationSLOEnabled,
	})
	event := s.auditEventForActor(r, actor, idempotencyKey, "topology.replication_status.check", "zone", r.PathValue("id"))
	event.Result = "success"
	if status.Status == "failed" {
		event.Result = "failure"
		event.ErrorCode = "REPLICATION_CHECK_FAILED"
		event.ErrorMessage = status.LastError
	}
	stored, err := s.store.RecordZoneReplicationStatus(r.Context(), status, event)
	if err != nil {
		s.writeStoreError(w, r, err, "REPLICATION_STATUS_RECORD_FAILED", "could not record replication status")
		return
	}
	writeJSON(w, r, http.StatusOK, stored)
}

func (s *Server) getZoneObservedState(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "observed state read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	observed, err := s.store.GetZoneObservedState(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, r, http.StatusOK, nil)
			return
		}
		s.writeStoreError(w, r, err, "OBSERVED_STATE_GET_FAILED", "could not get observed state")
		return
	}
	writeJSON(w, r, http.StatusOK, observed)
}

func (s *Server) listTopologyObservedStates(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "observed state inventory read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	observed, err := s.store.ListZoneObservedStates(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "OBSERVED_STATE_LIST_FAILED", "could not list observed states")
		return
	}
	writeJSON(w, r, http.StatusOK, observed)
}

func (s *Server) listZoneObservedStateHistory(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "observed state history read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	observed, err := s.store.ListZoneObservedStateHistory(r.Context(), r.PathValue("id"), 50)
	if err != nil {
		s.writeStoreError(w, r, err, "OBSERVED_STATE_HISTORY_FAILED", "could not list observed state history")
		return
	}
	writeJSON(w, r, http.StatusOK, observed)
}

func (s *Server) recordZoneObservedState(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "observed state recording") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload models.ZoneObservedStateArtifact
	if !decodeRequiredJSON(w, r, &payload, maxObservedStateBodyBytes) {
		return
	}
	zoneID := r.PathValue("id")
	if field, message, ok := validateZoneObservedStateArtifact(zoneID, payload); !ok {
		writeFieldError(w, r, http.StatusBadRequest, "OBSERVED_STATE_INVALID", message, field)
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	observed, err := s.store.RecordZoneObservedState(r.Context(), zoneID, payload, s.auditEventForActor(r, actor, idempotencyKey, "topology.observed_state.record", "zone", zoneID))
	if err != nil {
		s.writeStoreError(w, r, err, "OBSERVED_STATE_RECORD_FAILED", "could not record observed state")
		return
	}
	writeJSON(w, r, http.StatusCreated, observed)
}

func validateZoneObservedStateArtifact(zoneID string, input models.ZoneObservedStateArtifact) (string, string, bool) {
	if input.SchemaVersion != "hexdns-observed-state-v1" {
		return "schemaVersion", "observed-state schemaVersion must be hexdns-observed-state-v1", false
	}
	if strings.TrimSpace(input.ZoneID) == "" || input.ZoneID != zoneID {
		return "zoneId", "observed-state zoneId must match the requested zone", false
	}
	if strings.TrimSpace(input.Zone) == "" || strings.TrimSpace(input.FQDN) == "" || strings.TrimSpace(input.RecordType) == "" {
		return "fqdn", "observed-state zone, fqdn, and recordType are required", false
	}
	if input.Zone != dns.CanonicalZoneName(input.Zone) || input.FQDN != dns.CanonicalZoneName(input.FQDN) ||
		input.RecordType != strings.ToUpper(strings.TrimSpace(input.RecordType)) {
		return "fqdn", "observed-state zone and fqdn must be canonical absolute DNS names and recordType must be uppercase", false
	}
	if !isLowercaseSHA256Hex(input.RRSetDigest) {
		return "rrsetDigest", "observed-state rrsetDigest must be a lowercase SHA-256 hex digest", false
	}
	if !isLowercaseSHA256Hex(input.ZoneDigest) {
		return "zoneDigest", "observed-state zoneDigest must be a lowercase SHA-256 hex digest", false
	}
	if strings.TrimSpace(input.SOASerial) == "" {
		return "soaSerial", "observed-state soaSerial is required", false
	}
	if strings.TrimSpace(input.ConvergenceState) == "" || strings.TrimSpace(input.DriftState) == "" {
		return "convergenceState", "observed-state convergenceState and driftState are required", false
	}
	if strings.TrimSpace(input.DNSSECState) == "" || strings.TrimSpace(input.SecondaryTransferState) == "" ||
		strings.TrimSpace(input.DNSDistVIPResult) == "" || strings.TrimSpace(input.ResolverResult) == "" {
		return "dnssecState", "observed-state DNSSEC, transfer, gateway, and resolver results are required", false
	}
	if _, err := time.Parse(time.RFC3339Nano, input.ObservationTimestamp); err != nil {
		return "observationTimestamp", "observed-state observationTimestamp must be RFC3339Nano", false
	}
	if len(input.Observations) == 0 {
		return "observations", "observed-state observations must contain at least one independent DNS observation", false
	}
	observedTTLBySource := map[string]int{}
	observedRRSetDigests := map[string]struct{}{}
	for i, observation := range input.Observations {
		if observation.ZoneID != zoneID {
			return "observations", "observed-state observation zoneId must match the requested zone", false
		}
		if strings.TrimSpace(observation.ObservationSource) == "" || strings.TrimSpace(observation.FQDN) == "" || strings.TrimSpace(observation.RecordType) == "" {
			return "observations", "observed-state observation source, fqdn, and recordType are required", false
		}
		if _, ok := observedTTLBySource[observation.ObservationSource]; ok {
			return "observations", "observed-state observation sources must be unique", false
		}
		if observation.Zone != input.Zone || observation.FQDN != input.FQDN || observation.RecordType != input.RecordType {
			return "observations", "observed-state observation identity must match the artifact identity", false
		}
		if len(observation.CompleteObservedRRSet) == 0 && len(input.ExpectedRRSet) != 0 {
			return "observations", "observed-state observation completeObservedRRset must not be empty unless expectedRRset is empty", false
		}
		if len(observation.CompleteObservedRRSet) == 0 && observation.ObservedTTL != 0 {
			return "observations", "observed-state empty RRset observation observedTTL must be zero", false
		}
		if len(observation.CompleteObservedRRSet) != 0 && observation.ObservedTTL <= 0 {
			return "observations", "observed-state non-empty RRset observation observedTTL must be positive", false
		}
		if !isLowercaseSHA256Hex(observation.RRSetDigest) || !isLowercaseSHA256Hex(observation.ZoneDigest) {
			return "observations", "observed-state observation digests must be lowercase SHA-256 hex digests", false
		}
		if strings.TrimSpace(observation.SOASerial) == "" || strings.TrimSpace(observation.RRSetState) == "" ||
			strings.TrimSpace(observation.ConvergenceState) == "" || strings.TrimSpace(observation.DriftState) == "" {
			return "observations", "observed-state observation serial and state fields are required", false
		}
		if _, err := time.Parse(time.RFC3339Nano, observation.ObservationTimestamp); err != nil {
			return "observations", "observed-state observation timestamp must be RFC3339Nano", false
		}
		if i >= 64 {
			return "observations", "observed-state observations exceed the maximum of 64", false
		}
		observedTTLBySource[observation.ObservationSource] = observation.ObservedTTL
		observedRRSetDigests[observation.RRSetDigest] = struct{}{}
	}
	if _, ok := observedRRSetDigests[input.RRSetDigest]; !ok {
		return "rrsetDigest", "observed-state rrsetDigest must be backed by a successful observation", false
	}
	if len(input.ObservedTTL) != len(observedTTLBySource) {
		return "observedTTL", "observed-state observedTTL must match successful observations exactly", false
	}
	for source, ttl := range observedTTLBySource {
		if input.ObservedTTL[source] != ttl {
			return "observedTTL", "observed-state observedTTL must match successful observations exactly", false
		}
	}
	if len(input.FailedObservations) > 64 {
		return "failedObservations", "observed-state failed observations exceed the maximum of 64", false
	}
	for _, failure := range input.FailedObservations {
		if failure.ZoneID != zoneID {
			return "failedObservations", "observed-state failed observation zoneId must match the requested zone", false
		}
		if strings.TrimSpace(failure.ObservationSource) == "" || strings.TrimSpace(failure.FQDN) == "" || strings.TrimSpace(failure.RecordType) == "" {
			return "failedObservations", "observed-state failed observation source, fqdn, and recordType are required", false
		}
		if failure.Zone != input.Zone || failure.FQDN != input.FQDN || failure.RecordType != input.RecordType {
			return "failedObservations", "observed-state failed observation identity must match the artifact identity", false
		}
		if strings.TrimSpace(failure.Message) == "" {
			return "failedObservations", "observed-state failed observation message is required", false
		}
		if _, err := time.Parse(time.RFC3339Nano, failure.ObservationTimestamp); err != nil {
			return "failedObservations", "observed-state failed observation timestamp must be RFC3339Nano", false
		}
	}
	return "", "", true
}

func (s *Server) createTSIGKey(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyTSIGMutationQuery(w, r, "TSIG key creation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload tsigKeyRequest
	if !decodeRequiredJSON(w, r, &payload, maxTSIGKeyCreateBodyBytes) {
		return
	}
	if strings.TrimSpace(payload.Name) == "" {
		writeError(w, r, http.StatusBadRequest, "TSIG_NAME_REQUIRED", "TSIG key name is required")
		return
	}
	secret, err := topologydomain.GenerateTSIGSecret()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "TSIG_GENERATION_FAILED", "could not generate TSIG key")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	secretInput, ok := s.prepareTSIGSecretForStorage(w, r, secret)
	if !ok {
		return
	}
	key, err := s.store.CreateTSIGKey(r.Context(), store.TSIGKeyCreate{
		Name:             payload.Name,
		Algorithm:        payload.Algorithm,
		Secret:           secretInput.secret,
		Status:           "active",
		EncryptionStatus: secretInput.encryptionStatus,
		EncryptionKeyID:  secretInput.encryptionKeyID,
		CustodyWarning:   secretInput.custodyWarning,
		RotationDueAt:    rotationDueAt(s.tsigRotationDays),
	}, s.auditEventForActor(r, actor, idempotencyKey, "topology.tsig_key.create", "tsig_key", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "TSIG_CREATE_FAILED", "could not create TSIG key")
		return
	}
	writeJSON(w, r, http.StatusCreated, key)
}

func (s *Server) listTSIGKeys(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "TSIG key inventory read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	keys, err := s.store.ListTSIGKeys(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TSIG_LIST_FAILED", "could not list TSIG keys")
		return
	}
	writeJSON(w, r, http.StatusOK, keys)
}

func (s *Server) getTSIGCustodyStatus(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "TSIG custody status read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	keys, err := s.store.ListTSIGKeys(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TSIG_LIST_FAILED", "could not list TSIG keys")
		return
	}
	status := models.TSIGCustodyStatus{
		Mode:                     secrets.ModeDisabled,
		RequireEncryptionForTSIG: s.secretsRequireTSIGEncryption,
		Warnings:                 []string{},
	}
	seenWarnings := make(map[string]struct{})
	appendWarning := func(warning string) {
		if warning == "" {
			return
		}
		if _, exists := seenWarnings[warning]; exists {
			return
		}
		seenWarnings[warning] = struct{}{}
		status.Warnings = append(status.Warnings, warning)
	}
	if s.secretsManager != nil {
		status.Mode = s.secretsManager.Mode()
		status.Enabled = s.secretsManager.Enabled()
		status.EncryptionKeyID = s.secretsManager.KeyID()
	}
	for _, key := range keys {
		switch key.EncryptionStatus {
		case secrets.StatusEncrypted:
			status.EncryptedKeys++
		default:
			status.UnencryptedKeys++
		}
		switch key.Status {
		case "deprecated":
			status.DeprecatedKeys++
		case "revoked":
			status.RevokedKeys++
		}
		appendWarning(key.CustodyWarning)
	}
	if !status.Enabled {
		appendWarning("TSIG encryption-at-rest is disabled; use file-key mode for production custody")
	}
	if s.secretsRequireTSIGEncryption && !status.Enabled {
		appendWarning("TSIG encryption is required but no encryption manager is available")
	}
	if status.UnencryptedKeys > 0 {
		appendWarning("one or more TSIG keys are unencrypted at rest")
	}
	status.ProductionReadyForTSIGSecret = status.Enabled && status.UnencryptedKeys == 0
	writeJSON(w, r, http.StatusOK, status)
}

func (s *Server) planTSIGRotation(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "TSIG rotation plan read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	keys, err := s.store.ListTSIGKeys(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TSIG_LIST_FAILED", "could not list TSIG keys")
		return
	}
	for _, key := range keys {
		if key.ID == r.PathValue("id") {
			writeJSON(w, r, http.StatusOK, topologydomain.PlanTSIGRotation(key, s.tsigRotationDays, s.tsigRotationOverlapHours, s.enableTSIGAutoRotation))
			return
		}
	}
	writeError(w, r, http.StatusNotFound, "TSIG_NOT_FOUND", "TSIG key not found")
}

func (s *Server) listTSIGRotationDue(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "TSIG rotation due read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	keys, err := s.store.ListTSIGKeys(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "TSIG_LIST_FAILED", "could not list TSIG keys")
		return
	}
	plans := topologydomain.RotationDue(keys, s.tsigRotationDays, s.tsigRotationOverlapHours, s.enableTSIGAutoRotation)
	writeJSON(w, r, http.StatusOK, plans)
}

func (s *Server) rotateTSIGKey(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyTSIGMutationQuery(w, r, "TSIG key rotation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	secret, err := topologydomain.GenerateTSIGSecret()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "TSIG_ROTATE_FAILED", "could not rotate TSIG key")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	secretInput, ok := s.prepareTSIGSecretForStorage(w, r, secret)
	if !ok {
		return
	}
	key, err := s.store.RotateTSIGKey(r.Context(), r.PathValue("id"), store.TSIGKeyRotate{
		Secret:           secretInput.secret,
		EncryptionStatus: secretInput.encryptionStatus,
		EncryptionKeyID:  secretInput.encryptionKeyID,
		CustodyWarning:   secretInput.custodyWarning,
		RotationDueAt:    rotationDueAt(s.tsigRotationDays),
	}, s.auditEventForActor(r, actor, idempotencyKey, "topology.tsig_key.rotate", "tsig_key", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "TSIG_ROTATE_FAILED", "could not rotate TSIG key")
		return
	}
	writeJSON(w, r, http.StatusOK, key)
}

func (s *Server) deprecateTSIGKey(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyTSIGMutationQuery(w, r, "TSIG key deprecation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	key, err := s.store.DeprecateTSIGKey(r.Context(), r.PathValue("id"), s.auditEventForActor(r, actor, idempotencyKey, "topology.tsig_key.deprecate", "tsig_key", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "TSIG_DEPRECATE_FAILED", "could not deprecate TSIG key")
		return
	}
	writeJSON(w, r, http.StatusOK, key)
}

func (s *Server) revokeTSIGKey(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyTSIGMutationQuery(w, r, "TSIG key revocation") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	key, err := s.store.RevokeTSIGKey(r.Context(), r.PathValue("id"), s.auditEventForActor(r, actor, idempotencyKey, "topology.tsig_key.revoke", "tsig_key", r.PathValue("id")))
	if err != nil {
		s.writeStoreError(w, r, err, "TSIG_REVOKE_FAILED", "could not revoke TSIG key")
		return
	}
	writeJSON(w, r, http.StatusOK, key)
}

func rejectTopologyTSIGMutationQuery(w http.ResponseWriter, r *http.Request, operation string) bool {
	return rejectTopologyQuery(w, r, operation+" does not support query parameters; supply identifiers in the path and mutation fields in the JSON body when required")
}

func (s *Server) planFailover(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyPlanningQuery(w, r, "failover plan") {
		return
	}
	var payload failoverRequest
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeJSON(w, r, &payload) {
			return
		}
	}
	writeJSON(w, r, http.StatusOK, failoverPlan(payload, false))
}

func (s *Server) simulateFailover(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyPlanningQuery(w, r, "failover simulation") {
		return
	}
	var payload failoverRequest
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeJSON(w, r, &payload) {
			return
		}
	}
	plan := failoverPlan(payload, true)
	writeJSON(w, r, http.StatusOK, map[string]any{"plan": plan, "simulated": true, "mutated": false})
}

func (s *Server) recordFailoverEvent(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "failover event recording") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	var payload failoverRequest
	if !decodeRequiredJSON(w, r, &payload, maxFailoverEventBodyBytes) {
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	event, err := s.store.CreateFailoverEvent(r.Context(), store.FailoverEventCreate{
		SiteID:     payload.SiteID,
		EventType:  defaultTopologyString(payload.EventType, "manual"),
		Result:     defaultTopologyString(payload.Result, "recorded"),
		Detail:     payload.Detail,
		Metadata:   payload.Metadata,
		RecordedBy: actor.ID,
	}, s.auditEventForActor(r, actor, idempotencyKey, "topology.failover.record_event", "failover_event", ""))
	if err != nil {
		s.writeStoreError(w, r, err, "FAILOVER_EVENT_CREATE_FAILED", "could not record failover event")
		return
	}
	writeJSON(w, r, http.StatusCreated, event)
}

func (s *Server) listFailoverEvents(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "failover event inventory read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	events, err := s.store.ListFailoverEvents(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "FAILOVER_EVENT_LIST_FAILED", "could not list failover events")
		return
	}
	writeJSON(w, r, http.StatusOK, events)
}

func (s *Server) listZoneReplicationHistory(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "zone replication history read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	statuses, err := s.store.GetZoneReplicationStatus(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeStoreError(w, r, err, "REPLICATION_HISTORY_GET_FAILED", "could not get replication history")
		return
	}
	writeJSON(w, r, http.StatusOK, statuses)
}

func (s *Server) listTopologyReplicationHistory(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "topology replication history read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	statuses, err := s.store.ListZoneReplicationStatus(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "REPLICATION_HISTORY_LIST_FAILED", "could not list replication history")
		return
	}
	writeJSON(w, r, http.StatusOK, statuses)
}

func (s *Server) getTopologyReplicationSLO(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyReadQuery(w, r, "topology replication SLO read") {
		return
	}
	if !requireNoRequestBody(w, r) {
		return
	}
	statuses, err := s.store.ListZoneReplicationStatus(r.Context())
	if err != nil {
		s.writeStoreError(w, r, err, "REPLICATION_SLO_GET_FAILED", "could not get replication SLO")
		return
	}
	counts := map[string]int{}
	for _, status := range statuses {
		slo := status.SLOStatus
		if slo == "" {
			slo = status.Status
		}
		counts[slo]++
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"enabled":                  s.replicationSLOEnabled,
		"warningThresholdSeconds":  int64(s.replicationLagWarning.Seconds()),
		"criticalThresholdSeconds": int64(s.replicationLagCritical.Seconds()),
		"counts":                   counts,
		"history":                  statuses,
	})
}

func (s *Server) checkTopologyReplication(w http.ResponseWriter, r *http.Request) {
	if rejectTopologyInventoryMutationQuery(w, r, "topology replication check") {
		return
	}
	idempotencyKey, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	if !s.enableReplicationChecks {
		writeError(w, r, http.StatusConflict, "REPLICATION_CHECKS_DISABLED", "replication checks are disabled")
		return
	}
	var payload replicationCheckRequest
	if !decodeJSON(w, r, &payload) {
		return
	}
	if strings.TrimSpace(payload.ZoneName) == "" || strings.TrimSpace(payload.SourceAddress) == "" || strings.TrimSpace(payload.TargetAddress) == "" {
		writeError(w, r, http.StatusBadRequest, "REPLICATION_CHECK_FIELDS_REQUIRED", "zoneName, sourceAddress, and targetAddress are required")
		return
	}
	actor, _ := auth.ActorFromContext(r.Context())
	status := replication.NewChecker().Check(r.Context(), replication.CheckInput{
		ZoneID:        defaultTopologyString(payload.PolicyID, "adhoc"),
		ZoneName:      payload.ZoneName,
		PolicyID:      payload.PolicyID,
		SourceNodeID:  defaultTopologyString(payload.SourceNodeID, "source"),
		TargetNodeID:  defaultTopologyString(payload.TargetNodeID, "target"),
		SourceAddress: payload.SourceAddress,
		TargetAddress: payload.TargetAddress,
		TransferMode:  defaultTopologyString(payload.TransferMode, "axfr"),
		TSIGKeyID:     payload.TSIGKeyID,
		TSIGRequired:  payload.TSIGRequired,
		TSIGValidated: payload.TSIGValidated,
		Timeout:       s.replicationCheckTimeout,
		LagWarning:    s.replicationLagWarning,
		LagCritical:   s.replicationLagCritical,
		SLOEnabled:    s.replicationSLOEnabled,
	})
	stored, err := s.store.RecordZoneReplicationStatus(r.Context(), status, s.auditEventForActor(r, actor, idempotencyKey, "topology.replication.check", "replication", status.ZoneID))
	if err != nil {
		s.writeStoreError(w, r, err, "REPLICATION_CHECK_FAILED", "could not record replication check")
		return
	}
	writeJSON(w, r, http.StatusOK, stored)
}

type tsigStorageInput struct {
	secret           string
	encryptionStatus string
	encryptionKeyID  string
	custodyWarning   string
}

func (s *Server) prepareTSIGSecretForStorage(w http.ResponseWriter, r *http.Request, rawSecret string) (tsigStorageInput, bool) {
	if s.secretsManager != nil && s.secretsManager.Enabled() {
		encrypted, err := s.secretsManager.Encrypt(rawSecret)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "TSIG_SECRET_ENCRYPT_FAILED", "could not encrypt TSIG secret")
			return tsigStorageInput{}, false
		}
		return tsigStorageInput{secret: encrypted, encryptionStatus: secrets.StatusEncrypted, encryptionKeyID: s.secretsManager.KeyID()}, true
	}
	if s.secretsRequireTSIGEncryption {
		writeError(w, r, http.StatusConflict, "TSIG_ENCRYPTION_REQUIRED", "TSIG encryption-at-rest is required but no encryption manager is enabled")
		return tsigStorageInput{}, false
	}
	return tsigStorageInput{
		secret:           rawSecret,
		encryptionStatus: secrets.StatusUnencrypted,
		custodyWarning:   "TSIG secret is stored without encryption-at-rest; enable file-key mode before production use",
	}, true
}

func rotationDueAt(days int) string {
	if days <= 0 {
		days = 90
	}
	return time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339Nano)
}

func failoverPlan(payload failoverRequest, simulated bool) models.FailoverPlan {
	scenario := defaultTopologyString(payload.Scenario, "site-edge-backend-failure")
	return models.FailoverPlan{
		ID:       "failover-plan-" + strings.ReplaceAll(scenario, " ", "-"),
		SiteID:   payload.SiteID,
		Scenario: scenario,
		Risk:     models.RiskMedium,
		Steps: []string{
			"verify site-local dnsdist edge health",
			"verify resolver pool has at least one healthy backend",
			"prefer site-local resolver backends before cross-site fallback",
			"record failover event for audit evidence",
		},
		Metadata: map[string]any{"simulated": simulated, "automaticFailover": false, "bgpAnycast": "deferred"},
	}
}

func defaultTopologyString(value string, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}
